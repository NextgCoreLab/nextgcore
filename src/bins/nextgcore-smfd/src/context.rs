//! SMF Context Management
//!
//! Port of src/smf/context.c, src/smf/context.h - SMF context with UE list, session list,
//! bearer list, packet filter list, and hash tables

#![allow(dead_code)]
#![allow(unused_imports)]
#![allow(unused_variables)]

use std::collections::{BTreeMap, HashMap};
use std::hash::BuildHasher;
use std::net::{Ipv4Addr, Ipv6Addr};

/// Write back the fields of a working copy that the caller changed (#2291). For each
/// listed field, `$from.f` replaces `$to.f` when it differs from `$before.f`, the value
/// read when the copy was taken, so a field the caller left alone keeps whatever
/// another task wrote meanwhile. Used inside [`SmfContext::sess_modify`] and
/// [`SmfContext::bearer_modify`] by the handlers that build up a copy across awaits.
macro_rules! merge_changed {
    ($to:expr, $from:expr, $before:expr; $($field:ident),+ $(,)?) => {
        $(
            if $from.$field != $before.$field {
                $to.$field = $from.$field.clone();
            }
        )+
    };
}
pub(crate) use merge_changed;

/// #2291: a deterministic interleaving point. Each handler that holds a working copy
/// across an await calls this right before it writes its changes back, so a test can
/// run "another task's" update exactly there (`set_interleave`). Nothing outside
/// tests. Called with no context lock held, so a hook may use the context.
#[inline]
pub(crate) fn interleave(site: &'static str) {
    #[cfg(test)]
    {
        let mut hooks = INTERLEAVE.lock().unwrap_or_else(|e| e.into_inner());
        for (at, f) in hooks.iter_mut() {
            if *at == site {
                f();
            }
        }
    }
    let _ = site;
}

#[cfg(test)]
type InterleaveHook = (&'static str, Box<dyn FnMut() + Send>);
#[cfg(test)]
static INTERLEAVE: std::sync::Mutex<Vec<InterleaveHook>> = std::sync::Mutex::new(Vec::new());

/// Run `f` at interleaving point `site` until the returned guard drops (tests). The
/// tests that use it hold [`PROCESS_STATE_TEST_LOCK`].
#[cfg(test)]
pub(crate) fn set_interleave(
    site: &'static str,
    f: impl FnMut() + Send + 'static,
) -> InterleaveGuard {
    INTERLEAVE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .push((site, Box::new(f)));
    InterleaveGuard(site)
}

#[cfg(test)]
pub(crate) struct InterleaveGuard(&'static str);

#[cfg(test)]
impl Drop for InterleaveGuard {
    fn drop(&mut self) {
        INTERLEAVE
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|(at, _)| *at != self.0);
    }
}
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};

/// The SMF context's lock type: every map of [`SmfContext`], and the global context
/// itself (#1178 follow-up 3).
type RwLock<T> = HealingRwLock<T>;

/// A `std::sync::RwLock` that recovers from a poison instead of reporting it (#1178
/// follow-up 3).
///
/// A panic while one of the context's locks was held poisoned it, and every caller that
/// skips on `Err` (`if let Ok(..) = .write()`, `.read().ok()?`, about 170 of them) then
/// skipped for ever: sessions created after it were never recorded, removals dropped,
/// and a poisoned global context failed every SMF path. A `HashMap` or `Vec` a panic
/// interrupted is still a valid one, so the guard is taken through the poison and the
/// poison is cleared, logged once per poisoning. `read` and `write` keep `RwLock`'s
/// signatures, so no caller changes; they never return `Err`.
#[derive(Debug, Default)]
pub struct HealingRwLock<T: ?Sized>(std::sync::RwLock<T>);

impl<T> HealingRwLock<T> {
    pub const fn new(value: T) -> Self {
        Self(std::sync::RwLock::new(value))
    }
}

impl<T: ?Sized> HealingRwLock<T> {
    /// Shared access, through a poison.
    pub fn read(&self) -> std::sync::LockResult<std::sync::RwLockReadGuard<'_, T>> {
        Ok(self.0.read().unwrap_or_else(|poisoned| {
            self.healed();
            poisoned.into_inner()
        }))
    }

    /// Exclusive access, through a poison.
    pub fn write(&self) -> std::sync::LockResult<std::sync::RwLockWriteGuard<'_, T>> {
        Ok(self.0.write().unwrap_or_else(|poisoned| {
            self.healed();
            poisoned.into_inner()
        }))
    }

    pub fn is_poisoned(&self) -> bool {
        self.0.is_poisoned()
    }

    pub fn clear_poison(&self) {
        self.0.clear_poison();
    }

    fn healed(&self) {
        log::error!(
            "SMF state: a context lock ({}) was poisoned by a panic while it was held; \
             used through the poison, which is cleared",
            std::any::type_name::<T>()
        );
        self.0.clear_poison();
    }
}

use crate::address_pools::Ipv4Pools;
use crate::ipv6_pools::Ipv6Pools;
use crate::session_address::SessionAddress;

// ============================================================================
// Constants
// ============================================================================

/// Maximum number of DNS servers
pub const MAX_NUM_OF_DNS: usize = 2;
/// Maximum number of P-CSCF servers
pub const MAX_NUM_OF_P_CSCF: usize = 16;
/// Maximum IMSI length
pub const NEXTGCORE_MAX_IMSI_LEN: usize = 15;
/// Maximum IMSI BCD length
pub const NEXTGCORE_MAX_IMSI_BCD_LEN: usize = 15;
/// Maximum MSISDN length
pub const NEXTGCORE_MAX_MSISDN_LEN: usize = 15;
/// Maximum MSISDN BCD length
pub const NEXTGCORE_MAX_MSISDN_BCD_LEN: usize = 15;
/// Maximum IMEISV length
pub const NEXTGCORE_MAX_IMEISV_LEN: usize = 8;
/// Maximum IMEISV BCD length
pub const NEXTGCORE_MAX_IMEISV_BCD_LEN: usize = 16;
/// Maximum number of PCC rules
pub const NEXTGCORE_MAX_NUM_OF_PCC_RULE: usize = 8;
/// Maximum number of flows in NAS
pub const NEXTGCORE_MAX_NUM_OF_FLOW_IN_NAS: usize = 16;
/// Maximum number of flows in bearer
pub const NEXTGCORE_MAX_NUM_OF_FLOW_IN_BEARER: usize = 16;
/// Invalid pool ID
pub const NEXTGCORE_INVALID_POOL_ID: u64 = 0;
/// NAS PDU session identity unassigned
pub const NEXTGCORE_NAS_PDU_SESSION_IDENTITY_UNASSIGNED: u8 = 0;

// ============================================================================
// Basic Types
// ============================================================================

/// CTF (Charging Trigger Function) enabled mode
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CtfEnabledMode {
    #[default]
    Auto,
    Yes,
    No,
}

/// CTF configuration
#[derive(Debug, Clone, Default)]
pub struct CtfConfig {
    pub enabled: CtfEnabledMode,
}

/// PLMN ID
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct PlmnId {
    pub mcc1: u8,
    pub mcc2: u8,
    pub mcc3: u8,
    pub mnc1: u8,
    pub mnc2: u8,
    pub mnc3: u8,
}

impl PlmnId {
    pub fn new(mcc: &str, mnc: &str) -> Self {
        let mcc_bytes: Vec<u8> = mcc
            .chars()
            .filter_map(|c| c.to_digit(10).map(|d| d as u8))
            .collect();
        let mnc_bytes: Vec<u8> = mnc
            .chars()
            .filter_map(|c| c.to_digit(10).map(|d| d as u8))
            .collect();

        Self {
            mcc1: mcc_bytes.first().copied().unwrap_or(0),
            mcc2: mcc_bytes.get(1).copied().unwrap_or(0),
            mcc3: mcc_bytes.get(2).copied().unwrap_or(0),
            mnc1: mnc_bytes.first().copied().unwrap_or(0),
            mnc2: mnc_bytes.get(1).copied().unwrap_or(0),
            mnc3: mnc_bytes.get(2).copied().unwrap_or(0xf),
        }
    }
}

/// S-NSSAI (Single Network Slice Selection Assistance Information)
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct SNssai {
    pub sst: u8,
    pub sd: Option<u32>,
}

/// 5GS TAI (Tracking Area Identity)
#[derive(Debug, Clone, Default)]
pub struct Tai5gs {
    pub plmn_id: PlmnId,
    pub tac: u32,
}

/// NR CGI (NR Cell Global Identity)
#[derive(Debug, Clone, Default)]
pub struct NrCgi {
    pub plmn_id: PlmnId,
    pub cell_id: u64,
}

/// EPS TAI
#[derive(Debug, Clone, Default)]
pub struct EpsTai {
    pub plmn_id: PlmnId,
    pub tac: u16,
}

/// E-CGI (E-UTRAN Cell Global Identity)
#[derive(Debug, Clone, Default)]
pub struct ECgi {
    pub plmn_id: PlmnId,
    pub cell_id: u32,
}

/// GUAMI (Globally Unique AMF Identifier)
#[derive(Debug, Clone, Default)]
pub struct Guami {
    pub plmn_id: PlmnId,
    pub amf_id: AmfId,
}

/// AMF ID
#[derive(Debug, Clone, Default)]
pub struct AmfId {
    pub region: u8,
    pub set: u16,
    pub pointer: u8,
}

/// PDU Session Type
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PduSessionType {
    #[default]
    Ipv4,
    Ipv6,
    Ipv4v6,
    Unstructured,
    Ethernet,
}

impl PduSessionType {
    /// Of a session this SMF has, by its type in TS 24.501 §9.11.4.11.
    pub fn of(selected: u8) -> Self {
        match selected {
            crate::policy::pdu_session_type::IPV6 => Self::Ipv6,
            crate::policy::pdu_session_type::IPV4V6 => Self::Ipv4v6,
            crate::policy::pdu_session_type::ETHERNET => Self::Ethernet,
            _ => Self::Ipv4,
        }
    }
}

/// Access Type
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AccessType {
    #[default]
    ThreeGppAccess,
    NonThreeGppAccess,
}

/// RAT Type
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RatType {
    #[default]
    Nr,
    Eutra,
    Wlan,
    Virtual,
}

/// UP Connection State
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UpCnxState {
    #[default]
    Deactivated,
    Activating,
    Activated,
}

/// Resource Status
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ResourceStatus {
    #[default]
    Released,
    Unchanged,
    Transferred,
}

/// Max Integrity Protected Data Rate
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MaxIntegrityProtectedDataRate {
    #[default]
    Bitrate64kbps,
    MaxUeRate,
}

/// IP Address (IPv4 or IPv6)
#[derive(Debug, Clone, Default, PartialEq)]
pub struct IpAddr {
    pub ipv4: Option<Ipv4Addr>,
    pub ipv6: Option<Ipv6Addr>,
}

/// QoS parameters
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Qos {
    pub index: u8, // 5QI
    pub arp_priority_level: u8,
    pub arp_preempt_cap: bool,
    pub arp_preempt_vuln: bool,
    pub mbr_uplink: u64,
    pub mbr_downlink: u64,
    pub gbr_uplink: u64,
    pub gbr_downlink: u64,
}

// ============================================================================
// Rel-18 Energy Saving Types
// ============================================================================

/// UE power saving preference (Rel-18).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PowerPreference {
    /// Normal operation
    #[default]
    Normal,
    /// Low power mode (prefer longer DRX, relaxed measurements)
    LowPower,
    /// Ultra-low power (aggressive PSM, extended eDRX)
    UltraLowPower,
}

/// Energy-aware session parameters.
#[derive(Debug, Clone, Default)]
pub struct EnergyConfig {
    /// UE power preference indication
    pub power_preference: PowerPreference,
    /// Inactivity detection timer (seconds, 0 = disabled)
    pub inactivity_timer_sec: u32,
    /// Buffered packet count suggestion (for UPF, 0 = no buffering)
    pub suggested_buffering_packets: u32,
    /// Whether to use reflective QoS to reduce signaling
    pub reflective_qos: bool,
}

// ============================================================================
// Rel-16: Network Slicing QoS Enforcement
// ============================================================================

/// Slice QoS Profile for per-slice resource enforcement (Rel-16 TS 23.501)
#[derive(Debug)]
pub struct SliceQosProfile {
    /// S-NSSAI for this slice
    pub s_nssai: SNssai,
    /// Maximum number of UEs allowed in this slice
    pub max_ues: u32,
    /// Current number of active UEs
    pub current_ues: AtomicU64,
    /// Maximum aggregate bandwidth for uplink (bps)
    pub max_ul_bandwidth_bps: u64,
    /// Maximum aggregate bandwidth for downlink (bps)
    pub max_dl_bandwidth_bps: u64,
    /// Current uplink bandwidth usage (bps)
    pub current_ul_bandwidth: AtomicU64,
    /// Current downlink bandwidth usage (bps)
    pub current_dl_bandwidth: AtomicU64,
    /// Priority level for slice (1=highest, 255=lowest)
    pub priority_level: u8,
    /// Whether slice is enabled
    pub enabled: AtomicBool,
}

impl SliceQosProfile {
    /// Create a new slice QoS profile
    pub fn new(
        s_nssai: SNssai,
        max_ues: u32,
        max_ul_bps: u64,
        max_dl_bps: u64,
        priority: u8,
    ) -> Self {
        Self {
            s_nssai,
            max_ues,
            current_ues: AtomicU64::new(0),
            max_ul_bandwidth_bps: max_ul_bps,
            max_dl_bandwidth_bps: max_dl_bps,
            current_ul_bandwidth: AtomicU64::new(0),
            current_dl_bandwidth: AtomicU64::new(0),
            priority_level: priority,
            enabled: AtomicBool::new(true),
        }
    }

    /// Check if a new session can be admitted to this slice
    pub fn can_admit_session(&self, ul_bandwidth: u64, dl_bandwidth: u64) -> bool {
        if !self.enabled.load(Ordering::Relaxed) {
            return false;
        }

        let current_ues = self.current_ues.load(Ordering::Relaxed);
        if current_ues >= self.max_ues as u64 {
            return false;
        }

        let current_ul = self.current_ul_bandwidth.load(Ordering::Relaxed);
        let current_dl = self.current_dl_bandwidth.load(Ordering::Relaxed);

        if current_ul + ul_bandwidth > self.max_ul_bandwidth_bps {
            return false;
        }

        if current_dl + dl_bandwidth > self.max_dl_bandwidth_bps {
            return false;
        }

        true
    }

    /// Admit a new session to the slice
    pub fn admit_session(&self, ul_bandwidth: u64, dl_bandwidth: u64) {
        self.current_ues.fetch_add(1, Ordering::Relaxed);
        self.current_ul_bandwidth
            .fetch_add(ul_bandwidth, Ordering::Relaxed);
        self.current_dl_bandwidth
            .fetch_add(dl_bandwidth, Ordering::Relaxed);
    }

    /// Remove a session from the slice
    pub fn remove_session(&self, ul_bandwidth: u64, dl_bandwidth: u64) {
        self.current_ues.fetch_sub(1, Ordering::Relaxed);
        self.current_ul_bandwidth
            .fetch_sub(ul_bandwidth, Ordering::Relaxed);
        self.current_dl_bandwidth
            .fetch_sub(dl_bandwidth, Ordering::Relaxed);
    }
}

impl Clone for SliceQosProfile {
    fn clone(&self) -> Self {
        Self {
            s_nssai: self.s_nssai.clone(),
            max_ues: self.max_ues,
            current_ues: AtomicU64::new(self.current_ues.load(Ordering::Relaxed)),
            max_ul_bandwidth_bps: self.max_ul_bandwidth_bps,
            max_dl_bandwidth_bps: self.max_dl_bandwidth_bps,
            current_ul_bandwidth: AtomicU64::new(self.current_ul_bandwidth.load(Ordering::Relaxed)),
            current_dl_bandwidth: AtomicU64::new(self.current_dl_bandwidth.load(Ordering::Relaxed)),
            priority_level: self.priority_level,
            enabled: AtomicBool::new(self.enabled.load(Ordering::Relaxed)),
        }
    }
}

// ============================================================================
// Rel-16: URLLC QoS Constraints
// ============================================================================

/// URLLC QoS constraints per TS 23.501
/// 5QI 80-85 are reserved for URLLC with strict latency/reliability requirements
pub struct UrllcConstraints;

impl UrllcConstraints {
    /// Check if 5QI is in the range 80-85
    pub fn is_urllc_5qi(five_qi: u8) -> bool {
        (80..=85).contains(&five_qi)
    }

    /// Check if 5QI is strict URLLC (80-81), without the delay-critical GBR ones (82-85)
    pub fn is_strict_urllc_5qi(five_qi: u8) -> bool {
        (80..=81).contains(&five_qi)
    }

    /// Enforce URLLC constraints on QoS flow
    /// Returns true if constraints are satisfied, false otherwise
    pub fn enforce_urllc_constraints(
        five_qi: u8,
        priority_level: u8,
        packet_delay_budget_ms: u16,
    ) -> bool {
        if !Self::is_urllc_5qi(five_qi) {
            return true; // Not URLLC, no constraints
        }

        // URLLC requirements per TS 23.501:
        // - Priority level must be ≤ 20 (higher priority)
        // - Packet delay budget must be ≤ 10ms

        if priority_level > 20 {
            log::warn!("URLLC 5QI {five_qi} requires priority level ≤ 20, got {priority_level}");
            return false;
        }

        if packet_delay_budget_ms > 10 {
            log::warn!("URLLC 5QI {five_qi} requires packet delay budget ≤ 10ms, got {packet_delay_budget_ms}ms");
            return false;
        }

        true
    }
}

// ============================================================================
// Rel-16: V2X QoS Profiles (TS 23.287)
// ============================================================================

/// V2X QoS profile for SST=3 (V2X services)
/// Defines 5QI values 75-79 for different V2X communication types
#[derive(Debug, Clone)]
pub struct V2xQosProfile {
    /// V2X communication type
    pub comm_type: V2xCommType,
    /// Recommended 5QI
    pub five_qi: u8,
    /// Priority level
    pub priority_level: u8,
    /// Packet delay budget (ms)
    pub packet_delay_budget_ms: u16,
    /// Packet error rate (10^-N)
    pub packet_error_rate_exp: u8,
}

/// V2X Communication Types (TS 23.287)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum V2xCommType {
    /// Vehicle-to-Vehicle
    V2V,
    /// Vehicle-to-Infrastructure
    V2I,
    /// Vehicle-to-Pedestrian
    V2P,
    /// Vehicle-to-Network
    V2N,
}

impl V2xQosProfile {
    /// Get V2X QoS profile for a communication type
    pub fn for_comm_type(comm_type: V2xCommType) -> Self {
        match comm_type {
            V2xCommType::V2V => Self {
                comm_type,
                five_qi: 75, // V2V - high priority, low latency
                priority_level: 25,
                packet_delay_budget_ms: 50,
                packet_error_rate_exp: 2,
            },
            V2xCommType::V2I => Self {
                comm_type,
                five_qi: 76, // V2I - infrastructure communication
                priority_level: 30,
                packet_delay_budget_ms: 100,
                packet_error_rate_exp: 3,
            },
            V2xCommType::V2P => Self {
                comm_type,
                five_qi: 77, // V2P - pedestrian safety
                priority_level: 20,
                packet_delay_budget_ms: 50,
                packet_error_rate_exp: 2,
            },
            V2xCommType::V2N => Self {
                comm_type,
                five_qi: 78, // V2N - network services
                priority_level: 40,
                packet_delay_budget_ms: 200,
                packet_error_rate_exp: 4,
            },
        }
    }

    /// Check if S-NSSAI is for V2X (SST=3)
    pub fn is_v2x_slice(s_nssai: &SNssai) -> bool {
        s_nssai.sst == 3
    }

    /// Get recommended 5QI for V2X slice based on priority
    pub fn get_v2x_5qi_for_priority(priority: u8) -> u8 {
        match priority {
            0..=20 => 75,  // V2V - highest priority
            21..=29 => 77, // V2P - pedestrian safety
            30..=39 => 76, // V2I - infrastructure
            _ => 78,       // V2N - network services (default)
        }
    }
}

/// Session AMBR
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SessionAmbr {
    pub uplink: u64,
    pub downlink: u64,
}

/// Flow direction
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FlowDirection {
    #[default]
    Bidirectional,
    UplinkOnly,
    DownlinkOnly,
}

/// IPFW Rule (IP Firewall Rule)
#[derive(Debug, Clone, Default)]
pub struct IpfwRule {
    pub proto: u8,
    pub src_addr: Option<Ipv4Addr>,
    pub src_mask: Option<Ipv4Addr>,
    pub dst_addr: Option<Ipv4Addr>,
    pub dst_mask: Option<Ipv4Addr>,
    pub src_addr6: Option<Ipv6Addr>,
    pub src_prefix_len6: u8,
    pub dst_addr6: Option<Ipv6Addr>,
    pub dst_prefix_len6: u8,
    pub src_port_low: u16,
    pub src_port_high: u16,
    pub dst_port_low: u16,
    pub dst_port_high: u16,
}

/// Packet Filter (alias for SmfPf for binding module)
pub type PacketFilter = SmfPf;

/// PCC Rule
#[derive(Debug, Clone, Default)]
pub struct PccRule {
    pub id: Option<String>,
    pub name: Option<String>,
    pub precedence: u32,
    pub flow_status: u8,
    pub qos: Qos,
}

// ============================================================================
// SMF UE Context
// ============================================================================

/// SMF UE context
/// Port of smf_ue_t from context.h
#[derive(Debug, Clone)]
pub struct SmfUe {
    pub id: u64,
    /// SUPI
    pub supi: Option<String>,
    /// GPSI
    pub gpsi: Option<String>,
    /// IMSI (binary)
    pub imsi: Vec<u8>,
    /// IMSI (BCD string)
    pub imsi_bcd: String,
    /// MSISDN (binary)
    pub msisdn: Vec<u8>,
    /// MSISDN (BCD string)
    pub msisdn_bcd: String,
    /// IMEISV (binary)
    pub imeisv: Vec<u8>,
    /// IMEISV (BCD string)
    pub imeisv_bcd: String,
    /// Session IDs belonging to this UE
    pub sess_ids: Vec<u64>,
}

impl SmfUe {
    pub fn new(id: u64) -> Self {
        Self {
            id,
            supi: None,
            gpsi: None,
            imsi: Vec::new(),
            imsi_bcd: String::new(),
            msisdn: Vec::new(),
            msisdn_bcd: String::new(),
            imeisv: Vec::new(),
            imeisv_bcd: String::new(),
            sess_ids: Vec::new(),
        }
    }

    pub fn is_last_session(&self) -> bool {
        self.sess_ids.len() == 1
    }
}

// ============================================================================
// SMF Packet Filter Context
// ============================================================================

/// SMF Packet Filter context
/// Port of smf_pf_t from context.h
#[derive(Debug, Clone)]
pub struct SmfPf {
    pub id: u64,
    /// Direction (2 bits)
    pub direction: FlowDirection,
    /// Identifier (4 bits)
    pub identifier: u8,
    /// Precedence (only used in EPC)
    pub precedence: u8,
    /// SDF Filter ID
    pub sdf_filter_id: u32,
    /// IPFW rule
    pub ipfw_rule: IpfwRule,
    /// Flow description string
    pub flow_description: Option<String>,
    /// Parent bearer ID
    pub bearer_id: u64,
}

impl SmfPf {
    pub fn new(id: u64, bearer_id: u64) -> Self {
        Self {
            id,
            direction: FlowDirection::default(),
            identifier: 0,
            precedence: 0,
            sdf_filter_id: 0,
            ipfw_rule: IpfwRule::default(),
            flow_description: None,
            bearer_id,
        }
    }
}

impl Default for SmfPf {
    fn default() -> Self {
        Self::new(0, 0)
    }
}

// ============================================================================
// SMF Bearer Context
// ============================================================================

/// SMF Bearer/QoS Flow context
/// Port of smf_bearer_t from context.h
#[derive(Debug, Clone)]
pub struct SmfBearer {
    pub id: u64,
    /// QFI (5GC QoS Flow Identifier)
    pub qfi: u8,
    /// EBI (EPC EPS Bearer ID)
    pub ebi: u8,
    /// PGW S5U TEID
    pub pgw_s5u_teid: u32,
    /// PGW S5U IPv4 address
    pub pgw_s5u_addr: Option<Ipv4Addr>,
    /// PGW S5U IPv6 address
    pub pgw_s5u_addr6: Option<Ipv6Addr>,
    /// SGW S5U TEID
    pub sgw_s5u_teid: u32,
    /// SGW S5U IP
    pub sgw_s5u_ip: IpAddr,
    /// PCC Rule name (EPC)
    pub pcc_rule_name: Option<String>,
    /// PCC Rule ID (5GC)
    pub pcc_rule_id: Option<String>,
    /// QoS parameters
    pub qos: Qos,
    /// Packet filter IDs
    pub pf_ids: Vec<u64>,
    /// PF identifiers to delete
    pub pf_to_delete: Vec<u8>,
    /// Parent session ID
    pub sess_id: u64,
    /// #619: the index of this dedicated EPS bearer's PGW-U rules (1..=15), 0 for none.
    ///
    /// The PGW-C must install the bearer's S5/S8-U uplink PDR before it sends the Create
    /// Bearer Request (the request carries the PGW-U F-TEID), but the EBI is assigned by
    /// the MME and is only known from the response (TS 29.274 §7.2.3: the PGW sends EBI
    /// 0). So the rule ids cannot be derived from the EBI as #583's are; they are derived
    /// from this index instead, which is unique among the session's bearers.
    pub eps_rule_index: u8,
    /// It is the bearer of a QoS flow of a session from 5GS ([`crate::eps_flows`]).
    pub is_of_qos_flow: bool,
    /// #3807: the AMF took `ebi` back. The UPF's rules of the QoS flow keep the IDs that they
    /// have by it.
    pub is_ebi_revoked: bool,
    /// #3811: the QoS rule that the UE has for the bearer, for its time in 5GS.
    pub rule_of_ue: Option<crate::eps_rules::RuleOfUe>,
    /// The one it has after the Update Bearer Request that is on its way.
    pub next_rule_of_ue: Option<crate::eps_rules::RuleOfUe>,
    /// What the UE has of the QoS flow for 5GS, if it is the bearer of one (#3805).
    pub at_ue: crate::eps_flow_changes::AtUe,
}

impl SmfBearer {
    /// The EBI assigned to this flow, or `None` when it has none (#117).
    ///
    /// `ebi` is a bare `u8` whose zero value is not a valid identity: TS 24.301
    /// §9.3.2 defines 0 as "no EPS bearer identity assigned" and reserves 1..=4,
    /// so an unset field and a real EBI are distinguishable without an `Option`.
    /// This accessor exists so no caller has to remember that — emitting a Mapped
    /// EPS bearer contexts IE with EBI 0 would tell the UE to build a bearer on
    /// the reserved identity.
    pub fn assigned_ebi(&self) -> Option<u8> {
        ((5..=15).contains(&self.ebi) && !self.is_ebi_revoked).then_some(self.ebi)
    }

    pub fn new(id: u64, sess_id: u64) -> Self {
        Self {
            id,
            qfi: 0,
            ebi: 0,
            pgw_s5u_teid: 0,
            pgw_s5u_addr: None,
            pgw_s5u_addr6: None,
            sgw_s5u_teid: 0,
            sgw_s5u_ip: IpAddr::default(),
            pcc_rule_name: None,
            pcc_rule_id: None,
            qos: Qos::default(),
            pf_ids: Vec::new(),
            pf_to_delete: Vec::new(),
            sess_id,
            eps_rule_index: 0,
            is_of_qos_flow: false,
            is_ebi_revoked: false,
            rule_of_ue: None,
            next_rule_of_ue: None,
            at_ue: Default::default(),
        }
    }

    pub fn is_qos_flow(&self) -> bool {
        self.qfi != 0
    }
}

impl Default for SmfBearer {
    fn default() -> Self {
        Self::new(0, 0)
    }
}

// ============================================================================
// SMF Session Context
// ============================================================================

/// Policy Association info
#[derive(Debug, Clone, Default)]
pub struct PolicyAssociation {
    pub resource_uri: Option<String>,
    pub id: Option<String>,
}

impl PolicyAssociation {
    pub fn is_associated(&self) -> bool {
        self.id.is_some()
    }

    pub fn clear(&mut self) {
        self.resource_uri = None;
        self.id = None;
    }

    pub fn store(&mut self, resource_uri: &str, id: &str) {
        self.resource_uri = Some(resource_uri.to_string());
        self.id = Some(id.to_string());
    }
}

/// Data Change Subscription info
#[derive(Debug, Clone, Default)]
pub struct DataChangeSubscription {
    pub resource_uri: Option<String>,
    pub id: Option<String>,
}

impl DataChangeSubscription {
    pub fn is_subscribed(&self) -> bool {
        self.id.is_some()
    }

    pub fn clear(&mut self) {
        self.resource_uri = None;
        self.id = None;
    }

    pub fn store(&mut self, resource_uri: &str, id: &str) {
        self.resource_uri = Some(resource_uri.to_string());
        self.id = Some(id.to_string());
    }
}

/// Handover info
#[derive(Debug, Clone, Default)]
pub struct HandoverInfo {
    pub prepared: bool,
    pub data_forwarding_not_possible: bool,
    pub indirect_data_forwarding: bool,
    /// gNB N3 TEID
    pub gnb_n3_teid: u32,
    /// gNB N3 IP
    pub gnb_n3_ip: IpAddr,
    /// Local DL TEID for indirect forwarding
    pub local_dl_teid: u32,
    /// Local DL IPv4 for indirect forwarding
    pub local_dl_addr: Option<Ipv4Addr>,
    /// Local DL IPv6 for indirect forwarding
    pub local_dl_addr6: Option<Ipv6Addr>,
    /// Remote DL TEID for indirect forwarding
    pub remote_dl_teid: u32,
    /// Remote DL IP for indirect forwarding
    pub remote_dl_ip: IpAddr,
    /// #475: this SM context was created by an EPS→5GS handover over N26 (TS 23.502
    /// §4.11.1.2.2), i.e. from a PDN connection this PGW-C+SMF already served over S5/S8.
    /// The execution phase then has EPS resources to release, which a 5GS-internal N2
    /// handover does not.
    pub eps_to_5gs: bool,
    /// #475: whether the target NG-RAN's DL N3 endpoint (`gnb_n3_teid`/`gnb_n3_ip`) was
    /// learned from the PREPARED update's HandoverRequestAcknowledgeTransfer.
    pub target_dl_known: bool,
    /// #2665: the QoS flows that message accepts.
    pub accepted_qfis: Vec<u8>,
    /// #475: the PDR this handover created for the N3 uplink at step 6, removed again on
    /// CANCELLED.
    pub n3_ul_pdr_id: Option<u16>,
    /// #583: the AMF indicated direct data forwarding (TS 29.502 `directForwardingFlag`).
    pub direct_data_forwarding: bool,
    /// The indirect forwarding tunnels this handover installed at the UPF, released by the
    /// indirect data forwarding timer after execution or on CANCELLED. Each id keys one
    /// forwarding PDR and QER (`eps_to_5gs::FORWARDING_RULE_BASE` + id):
    /// - #583, an EPS→5GS handover: the EPS bearers' EBIs (TS 23.502 §4.11.1.2.2.2 step 12);
    /// - #982, an intra-5GS N2 handover: the QFIs forwarded (TS 23.502 §4.9.1.3.2 step 11d).
    pub forwarding_ids: Vec<u8>,
    /// #2395: the dedicated EPS bearers an EPS→5GS preparation installed a QoS flow for
    /// at step 6 (uplink PDR and QER `0x10 + EBI`). Execution gives these, and only
    /// these, a downlink PDR naming that QER, and CANCELLED removes these: a bearer the
    /// preparation did not see (activated after it) has no such QER at the UPF, and a
    /// PDR naming it is refused (TS 29.244 §6.3.3.3).
    pub dedicated_ebis: Vec<u8>,
    /// #3698: the session had its SM context before this move from EPS, since it was in 5GS
    /// earlier. This is what the context held of its AMF then; a cancelled move restores it.
    pub amf_before: Option<AmfBefore>,
}

impl HandoverInfo {
    /// Whether the SM context is there only for this move from EPS, and goes when it is cancelled.
    pub fn creates_sm_context(&self) -> bool {
        self.eps_to_5gs && self.amf_before.is_none()
    }

    /// The target has refused the session. For a move from EPS this keeps what is installed, for
    /// the cancellation or the next preparation.
    pub fn refuse(&mut self) {
        let refused = std::mem::take(self);
        if refused.eps_to_5gs {
            *self = Self {
                eps_to_5gs: true,
                n3_ul_pdr_id: refused.n3_ul_pdr_id,
                forwarding_ids: refused.forwarding_ids,
                dedicated_ebis: refused.dedicated_ebis,
                amf_before: refused.amf_before,
                ..Self::default()
            };
        }
    }
}

/// The AMF that an SM context is bound to, and where it is told of the context's end.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AmfBefore {
    pub serving_amf: Option<String>,
    pub status_uri: Option<String>,
}

/// Charging info
#[derive(Debug, Clone, Default)]
pub struct ChargingInfo {
    pub id: u32,
}

/// Gy (Online Charging) info
#[derive(Debug, Clone, Default)]
pub struct GyInfo {
    pub ul_octets: u64,
    pub dl_octets: u64,
    pub duration: u64,
    pub reporting_reason: u32,
    pub final_unit: bool,
    pub last_report_ul_octets: u64,
    pub last_report_dl_octets: u64,
    pub last_report_duration: u64,
}

/// NGAP state for session
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NgapState {
    #[default]
    None,
    DeleteTriggerUeRequested,
    DeleteTriggerPcfInitiated,
    ErrorIndicationReceivedFrom5gAn,
    DeleteTriggerSmfInitiated,
}

/// State machine data for session
#[derive(Debug, Clone, Default)]
pub struct SmData {
    pub gx_ccr_init_in_flight: bool,
    pub gx_cca_init_err: u32,
    pub gy_ccr_init_in_flight: bool,
    pub gy_cca_init_err: u32,
    pub s6b_aar_in_flight: bool,
    pub s6b_aaa_err: u32,
    pub gx_ccr_term_in_flight: bool,
    pub gx_cca_term_err: u32,
    pub gy_ccr_term_in_flight: bool,
    pub gy_cca_term_err: u32,
    pub s6b_str_in_flight: bool,
    pub s6b_sta_err: u32,
}

/// SMF Session context
/// Port of smf_sess_t from context.h
#[derive(Debug, Clone)]
pub struct SmfSess {
    pub id: u64,
    pub index: u32,
    /// State machine data
    pub sm_data: SmData,
    /// EPC or 5GC mode
    pub epc: bool,
    /// #3698, #3701: a session with an SM context that is a PDN connection at an SGW-C now,
    /// from its first Modify Bearer Request until it is back in 5GS.
    pub moved_to_eps: bool,
    /// #3760: when an MME last got the PDN connection of this session. While it is in 5GS, it may
    /// be on its way to EPS. `None` once the UE has shown that it is not.
    pub asked_for_eps_at: Option<std::time::Instant>,
    /// #3707: its move to EPS without N26.
    pub takeover: crate::eps_takeover::Takeover,
    /// #3799: the changes of its QoS that an MME, or the UE in 5GS, has yet to get.
    pub qos_changes: crate::qos_in_eps::Changes,
    /// #582: the FARs this SMF created for the additional NG-U tunnels of a split PDU
    /// session (dual connectivity, TS 38.413 §8.2.5), replaced on the next indication.
    pub dc_tunnel_fars: Vec<u32>,
    /// #2395: the EBIs whose dedicated QoS flow has a downlink PDR (`0x30 + EBI`) at the
    /// UPF, as an EPS→5GS execution installed them. A split PDU session (#582) moves
    /// these PDRs with an Update PDR, which names a PDR the UPF must hold.
    pub dedicated_dl_ebis: Vec<u8>,
    /// #3807: the EBIs of the flows that ended with a move to EPS, whose rules (`0x10 + EBI`, and
    /// with `true` the PDR `0x30 + EBI`) the UPF has not removed yet.
    pub rules_of_ended_flows: Vec<(u8, bool)>,
    /// SBI features
    pub smpolicycontrol_features: u64,
    /// SMF N4 TEID
    pub smf_n4_teid: u32,
    /// SGW S5C TEID
    pub sgw_s5c_teid: u32,
    /// SGW S5C IP
    pub sgw_s5c_ip: IpAddr,
    /// #1194: the interface type of the SGW-C's (sender) F-TEID for control plane,
    /// part of what identifies a PDN connection at the PGW (TS 29.274 §7.2.1).
    pub sgw_s5c_interface_type: u8,
    /// #1198 review B1: the SGW-C Restart counter this PDN connection was set up under
    /// (the Create Session Request's Recovery IE), `None` when it carried none.
    pub sgw_restart_counter: Option<u8>,
    /// #1198 review B1: when the PDN connection was set up through, or moved to, its
    /// current SGW-C. With no counter, it is the old incarnation's only if this is no
    /// later than that incarnation's last proof of life.
    pub sgw_attached_at: Option<std::time::Instant>,
    /// SMF N4 SEID, that of its N4 session: [`derive_cp_n4_seid`] for a session from 5GS (#3819)
    pub smf_n4_seid: u64,
    /// UPF N4 SEID
    pub upf_n4_seid: u64,
    /// Local DL TEID
    pub local_dl_teid: u32,
    /// Local DL IPv4
    pub local_dl_addr: Option<Ipv4Addr>,
    /// Local DL IPv6
    pub local_dl_addr6: Option<Ipv6Addr>,
    /// Remote DL TEID
    pub remote_dl_teid: u32,
    /// Remote DL IP
    pub remote_dl_ip: IpAddr,
    /// Local UL TEID
    pub local_ul_teid: u32,
    /// Local UL IPv4
    pub local_ul_addr: Option<Ipv4Addr>,
    /// Local UL IPv6
    pub local_ul_addr6: Option<Ipv6Addr>,
    /// Remote UL TEID
    pub remote_ul_teid: u32,
    /// Remote UL IP
    pub remote_ul_ip: IpAddr,
    /// Gx Session ID
    pub gx_sid: Option<String>,
    /// Gy Session ID
    pub gy_sid: Option<String>,
    /// S6b Session ID
    pub s6b_sid: Option<String>,
    /// PDU Session Identity
    pub psi: u8,
    /// Procedure Transaction Identity
    pub pti: u8,
    /// Request type
    pub request_type: u8,
    /// SM Context Reference
    pub sm_context_ref: Option<String>,
    /// SM Context Status URI
    pub sm_context_status_uri: Option<String>,
    /// PDU Session Reference: the `pduSessionRef` an H-SMF / SMF minted for this
    /// session on the `pdu-sessions` service (TS 29.502 §5.2.2.7), so set only on
    /// the V-SMF / I-SMF side of a home-routed or I-SMF session. This SMF has no
    /// such split, so nothing sets it (#1891): it used to be the bare session index
    /// on every session, which made every session look home-routed and handed a
    /// sequential reference to a service with no caller binding.
    pub pdu_session_ref: Option<String>,
    /// PDU Session Resource URI
    pub pdu_session_resource_uri: Option<String>,
    /// Policy Association
    pub policy_association: PolicyAssociation,
    /// Data Change Subscription
    pub data_change_subscription: DataChangeSubscription,
    /// UP Connection State
    pub up_cnx_state: UpCnxState,
    /// `up_cnx_state` is from a snapshot, which can be a second behind the UPF, and
    /// nothing has set it since.
    pub up_cnx_restored: bool,
    /// Home PLMN ID
    pub home_plmn_id: PlmnId,
    /// EPS TAI
    pub e_tai: EpsTai,
    /// E-CGI
    pub e_cgi: ECgi,
    /// NR TAI
    pub nr_tai: Tai5gs,
    /// NR CGI
    pub nr_cgi: NrCgi,
    /// UE location timestamp
    pub ue_location_timestamp: u64,
    /// H-SMF URI (for home-routed roaming)
    pub h_smf_uri: Option<String>,
    /// H-SMF ID
    pub h_smf_id: Option<String>,
    /// V-SMF PDU Session URI (for home-routed roaming)
    pub vsmf_pdu_session_uri: Option<String>,
    /// PCF ID
    pub pcf_id: Option<String>,
    /// AMF NF ID
    pub amf_nf_id: Option<String>,
    /// GUAMI
    pub guami: Guami,
    /// Integrity protection max data rate DL
    pub integrity_protection_mbr_dl: MaxIntegrityProtectedDataRate,
    /// Integrity protection max data rate UL
    pub integrity_protection_mbr_ul: MaxIntegrityProtectedDataRate,
    /// S-NSSAI
    pub s_nssai: SNssai,
    /// Mapped HPLMN S-NSSAI
    pub mapped_hplmn: SNssai,
    /// Mapped HPLMN presence
    pub mapped_hplmn_presence: bool,
    /// Session name (DNN/APN)
    pub session_name: Option<String>,
    /// Full DNN
    pub full_dnn: Option<String>,
    /// Session type
    pub session_type: PduSessionType,
    /// UE requested session type
    pub ue_session_type: u8,
    /// UE requested SSC mode
    pub ue_ssc_mode: u8,
    /// Session AMBR
    pub session_ambr: SessionAmbr,
    /// Session QoS
    pub session_qos: Qos,
    /// IPv4 address
    pub ipv4_addr: Option<Ipv4Addr>,
    /// IPv6 prefix
    pub ipv6_prefix: Option<(u8, Ipv6Addr)>,
    /// #3542: the tunnel to the UPF for the router's packets, of a session in EPS. One in 5GS
    /// has it in its binding.
    pub router: Option<crate::cp_tunnel::Ends>,
    /// Access Type
    pub an_type: AccessType,
    /// GTP RAT Type
    pub gtp_rat_type: u8,
    /// SBI RAT Type
    pub sbi_rat_type: RatType,
    /// PCC Rules
    pub pcc_rules: Vec<PccRule>,
    /// Paging N1N2 message location
    pub paging_n1n2message_location: Option<String>,
    /// NGAP state
    pub ngap_state: NgapState,
    /// Handover info
    pub handover: HandoverInfo,
    /// Charging info
    pub charging: ChargingInfo,
    /// Gy info
    pub gy: GyInfo,
    /// Bearer IDs
    pub bearer_ids: Vec<u64>,
    /// QoS flows to modify list (for modification requests)
    pub qos_flow_to_modify_list: Vec<u64>,
    /// Parent UE ID
    pub smf_ue_id: u64,
    /// Resource status
    pub resource_status: ResourceStatus,
    /// N1 released flag
    pub n1_released: bool,
    /// N2 released flag
    pub n2_released: bool,
    /// Establishment accept sent flag
    pub establishment_accept_sent: bool,

    // Rel-17 Fields
    /// MBS session flag (Multicast/Broadcast Service, TS 23.247)
    pub is_mbs_session: bool,
    /// MBS session ID (if MBS)
    pub mbs_session_id: Option<String>,
    /// RedCap UE flag (reduced QoS for RedCap devices)
    pub is_redcap_ue: bool,
    /// #475: the PDU session ID the UE allocated for this PDN connection and sent in the
    /// PDN CONNECTIVITY REQUEST's (e)PCO, container 001AH (TS 24.008 §10.5.6.3, TS 24.301
    /// §6.5.1.2). `None` means the UE gave none, which is what TS 23.502 §4.11.1.2.2.2
    /// names as the case where *"session continuity from EPS to 5GS is not supported"*.
    pub eps_psi: Option<u8>,
    /// #3811: in EPS, the UE, the MME and the SGW-C support the extended PCO.
    pub extended_options: bool,
}

impl SmfSess {
    /// Whether an SGW-C has this session as a PDN connection.
    pub fn in_eps(&self) -> bool {
        self.epc || self.moved_to_eps
    }

    /// It is in 5GS now. Its next move to EPS counts as a new one, also through the same SGW-C.
    pub fn is_in_5gs(&mut self) {
        (self.epc, self.moved_to_eps) = (false, false);
        crate::eps_takeover::is_in_5gs(self);
        self.qos_changes.is_back();
        self.sgw_s5c_ip = IpAddr::default();
        (self.sgw_restart_counter, self.sgw_attached_at) = (None, None);
    }

    pub fn new(id: u64, index: u32, smf_ue_id: u64) -> Self {
        Self {
            id,
            index,
            sm_data: SmData::default(),
            epc: false,
            moved_to_eps: false,
            asked_for_eps_at: None,
            takeover: Default::default(),
            qos_changes: Default::default(),
            dc_tunnel_fars: Vec::new(),
            dedicated_dl_ebis: Vec::new(),
            rules_of_ended_flows: Vec::new(),
            smpolicycontrol_features: 0,
            smf_n4_teid: 0,
            sgw_s5c_teid: 0,
            sgw_s5c_ip: IpAddr::default(),
            sgw_s5c_interface_type: 0,
            sgw_restart_counter: None,
            sgw_attached_at: None,
            smf_n4_seid: 0,
            upf_n4_seid: 0,
            local_dl_teid: 0,
            local_dl_addr: None,
            local_dl_addr6: None,
            remote_dl_teid: 0,
            remote_dl_ip: IpAddr::default(),
            local_ul_teid: 0,
            local_ul_addr: None,
            local_ul_addr6: None,
            remote_ul_teid: 0,
            remote_ul_ip: IpAddr::default(),
            gx_sid: None,
            gy_sid: None,
            s6b_sid: None,
            psi: 0,
            pti: 0,
            request_type: 0,
            sm_context_ref: None,
            sm_context_status_uri: None,
            pdu_session_ref: None,
            pdu_session_resource_uri: None,
            policy_association: PolicyAssociation::default(),
            data_change_subscription: DataChangeSubscription::default(),
            up_cnx_state: UpCnxState::default(),
            up_cnx_restored: false,
            home_plmn_id: PlmnId::default(),
            e_tai: EpsTai::default(),
            e_cgi: ECgi::default(),
            nr_tai: Tai5gs::default(),
            nr_cgi: NrCgi::default(),
            ue_location_timestamp: 0,
            h_smf_uri: None,
            h_smf_id: None,
            vsmf_pdu_session_uri: None,
            pcf_id: None,
            amf_nf_id: None,
            guami: Guami::default(),
            integrity_protection_mbr_dl: MaxIntegrityProtectedDataRate::default(),
            integrity_protection_mbr_ul: MaxIntegrityProtectedDataRate::default(),
            s_nssai: SNssai::default(),
            mapped_hplmn: SNssai::default(),
            mapped_hplmn_presence: false,
            session_name: None,
            full_dnn: None,
            session_type: PduSessionType::default(),
            ue_session_type: 0,
            ue_ssc_mode: 0,
            session_ambr: SessionAmbr::default(),
            session_qos: Qos::default(),
            ipv4_addr: None,
            ipv6_prefix: None,
            router: None,
            an_type: AccessType::default(),
            gtp_rat_type: 0,
            sbi_rat_type: RatType::default(),
            pcc_rules: Vec::new(),
            paging_n1n2message_location: None,
            ngap_state: NgapState::default(),
            handover: HandoverInfo::default(),
            charging: ChargingInfo::default(),
            gy: GyInfo::default(),
            bearer_ids: Vec::new(),
            qos_flow_to_modify_list: Vec::new(),
            smf_ue_id,
            resource_status: ResourceStatus::default(),
            n1_released: false,
            n2_released: false,
            establishment_accept_sent: false,
            is_mbs_session: false,
            mbs_session_id: None,
            is_redcap_ue: false,
            eps_psi: None,
            extended_options: false,
        }
    }

    /// Check if this is a home-routed roaming session in V-SMF
    pub fn is_home_routed_roaming_in_vsmf(&self) -> bool {
        self.pdu_session_ref.is_some()
    }

    /// Check if this is a home-routed roaming session in H-SMF
    pub fn is_home_routed_roaming_in_hsmf(&self) -> bool {
        self.vsmf_pdu_session_uri.is_some()
    }

    /// Take over what the policy binding says about the session.
    fn describe(&mut self, b: &PolicyBinding) {
        self.session_name = Some(b.dnn.clone());
        self.full_dnn = Some(b.dnn.clone());
        self.pti = b.pti;
        self.ue_session_type = b.pdu_session_type;
        self.session_type = PduSessionType::of(b.pdu_session_type);
        self.ue_ssc_mode = b.ssc_mode;
        self.s_nssai = SNssai {
            sst: b.sst,
            sd: b
                .sd
                .as_deref()
                .and_then(|s| u32::from_str_radix(s, 16).ok()),
        };
        self.sm_context_status_uri = b.sm_context_status_uri.clone();
        self.session_ambr = SessionAmbr {
            uplink: b.ambr_ul_bps,
            downlink: b.ambr_dl_bps,
        };
    }

    /// Set IPv4 address
    pub fn set_ipv4_addr(&mut self, addr: Ipv4Addr) {
        self.ipv4_addr = Some(addr);
    }

    /// The addresses of the UE.
    pub fn address(&self) -> SessionAddress {
        SessionAddress {
            v4: self.ipv4_addr,
            v6: self.ipv6_prefix.map(|(_, prefix)| prefix),
        }
    }

    /// Set IPv6 prefix
    pub fn set_ipv6_prefix(&mut self, prefix_len: u8, addr: Ipv6Addr) {
        self.ipv6_prefix = Some((prefix_len, addr));
    }
}

impl Default for SmfSess {
    fn default() -> Self {
        Self::new(0, 0, 0)
    }
}

// ============================================================================
// Rel-17 MBS (Multicast/Broadcast Service) Types (TS 23.247)
// ============================================================================

/// TMGI (Temporary Mobile Group Identity) - TS 23.247
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct Tmgi {
    /// MBS Service ID (24 bits)
    pub mbs_service_id: u32,
    /// PLMN ID
    pub plmn_id: PlmnId,
}

/// MBS Session State
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MbsSessionState {
    #[default]
    Creating,
    Active,
    Releasing,
}

/// MBS Service Area for multicast delivery
#[derive(Debug, Clone, Default)]
pub struct MbsServiceArea {
    /// List of TAIs (Tracking Area Identifiers) for MBS coverage
    pub tais: Vec<u32>,
    /// List of Cell IDs for MBS coverage
    pub cell_ids: Vec<u64>,
}

/// MBS QoS Flow for multicast bearer
#[derive(Debug, Clone)]
pub struct MbsQosFlow {
    /// QoS Flow Identifier
    pub qfi: u8,
    /// 5QI (5G QoS Identifier) - e.g., 1-85
    pub fiveqi: u8,
    /// Guaranteed Flow Bit Rate (GFBR) in kbps
    pub gfbr: Option<u64>,
    /// Maximum Flow Bit Rate (MFBR) in kbps
    pub mfbr: Option<u64>,
    /// Priority level (1-127, lower = higher priority)
    pub priority: u8,
}

/// N4mb Session Context for PFCP multicast session with UPF
#[derive(Debug, Clone)]
pub struct N4mbSession {
    /// N4mb PFCP Session ID
    pub session_id: u64,
    /// UPF node ID (IPv4 or FQDN)
    pub upf_node_id: String,
    /// Multicast F-TEID (Fully Qualified Tunnel Endpoint Identifier)
    pub multicast_fteid: Option<u32>,
    /// Multicast transport IP (allocated by UPF)
    pub multicast_transport_ip: Option<std::net::Ipv4Addr>,
    /// Session state
    pub state: N4mbSessionState,
    /// QoS flows for this N4mb session
    pub qos_flows: Vec<MbsQosFlow>,
}

/// N4mb PFCP Session State
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum N4mbSessionState {
    /// Session establishment in progress
    Establishing,
    /// Session established and active
    Active,
    /// Session modification in progress
    Modifying,
    /// Session release in progress
    Releasing,
}

/// MBS Session Context (Rel-17 TS 23.247)
#[derive(Debug, Clone)]
pub struct MbsSession {
    /// Session ID
    pub id: u64,
    /// TMGI (Temporary Mobile Group Identity)
    pub tmgi: Tmgi,
    /// MBS Session ID (external identifier)
    pub session_id: String,
    /// Multicast IP address for content delivery
    pub multicast_addr: Option<std::net::Ipv4Addr>,
    /// List of UE IDs that have joined this MBS session
    pub joined_ues: Vec<u64>,
    /// Session state
    pub state: MbsSessionState,
    /// N4mb PFCP Session (for multicast user plane with UPF)
    pub n4mb_session: Option<N4mbSession>,
    /// MBS Service Area (coverage area for multicast)
    pub mbs_service_area: MbsServiceArea,
    /// QoS Flow list for multicast bearer
    pub qos_flow_list: Vec<MbsQosFlow>,
    /// Creation timestamp
    pub created_at: u64,
    /// Last state change timestamp
    pub updated_at: u64,
}

impl MbsSession {
    pub fn new(id: u64, tmgi: Tmgi, session_id: String) -> Self {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("value expected")
            .as_secs();
        Self {
            id,
            tmgi,
            session_id,
            multicast_addr: None,
            joined_ues: Vec::new(),
            state: MbsSessionState::Creating,
            n4mb_session: None,
            mbs_service_area: MbsServiceArea::default(),
            qos_flow_list: Vec::new(),
            created_at: now,
            updated_at: now,
        }
    }

    pub fn ue_count(&self) -> usize {
        self.joined_ues.len()
    }

    pub fn is_active(&self) -> bool {
        self.state == MbsSessionState::Active
    }

    /// Establish N4mb session with UPF for multicast bearer
    pub fn establish_n4mb_session(&mut self, upf_node_id: String, session_id: u64) {
        let n4mb = N4mbSession {
            session_id,
            upf_node_id,
            multicast_fteid: None,
            multicast_transport_ip: None,
            state: N4mbSessionState::Establishing,
            qos_flows: self.qos_flow_list.clone(),
        };
        self.n4mb_session = Some(n4mb);
        log::info!(
            "MBS Session {} N4mb establishment initiated with UPF",
            self.id
        );
    }

    /// Activate N4mb session after successful PFCP establishment
    pub fn activate_n4mb_session(&mut self, fteid: u32, transport_ip: std::net::Ipv4Addr) -> bool {
        if let Some(ref mut n4mb) = self.n4mb_session {
            n4mb.state = N4mbSessionState::Active;
            n4mb.multicast_fteid = Some(fteid);
            n4mb.multicast_transport_ip = Some(transport_ip);
            log::info!(
                "MBS Session {} N4mb session activated (F-TEID: {}, IP: {})",
                self.id,
                fteid,
                transport_ip
            );
            return true;
        }
        false
    }

    /// Release N4mb session
    pub fn release_n4mb_session(&mut self) -> bool {
        if let Some(ref mut n4mb) = self.n4mb_session {
            n4mb.state = N4mbSessionState::Releasing;
            log::info!("MBS Session {} N4mb session release initiated", self.id);
            return true;
        }
        false
    }

    /// Add QoS flow to multicast bearer
    pub fn add_qos_flow(&mut self, qos_flow: MbsQosFlow) {
        self.qos_flow_list.push(qos_flow);
        // Sync to N4mb session if active
        if let Some(ref mut n4mb) = self.n4mb_session {
            n4mb.qos_flows = self.qos_flow_list.clone();
        }
    }

    /// Update MBS service area
    pub fn update_service_area(&mut self, tais: Vec<u32>, cell_ids: Vec<u64>) {
        self.mbs_service_area.tais = tais;
        self.mbs_service_area.cell_ids = cell_ids;
        self.updated_at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("value expected")
            .as_secs();
    }
}

// ============================================================================
// SMF Context (Main)
// ============================================================================

/// Whether a UE identity is a PEI (TS 29.571 `Pei`) and not a SUPI (#2730): that UE is
/// no subscriber, so the UDM, the NSACF and event consumers are not told of it by SUPI.
pub fn is_pei(ue: &str) -> bool {
    ["imei-", "imeisv-", "mac-", "eui-"]
        .iter()
        .any(|kind| ue.starts_with(kind))
}

/// A UE for a log line at info or above (#3323): a name that is the same for a SUPI in all
/// lines of one run of the SMF, and says nothing of it. The key is random and not kept, so
/// nobody can try the SUPIs one after the other. The line `SM Context Create` at debug
/// level has the SUPI that belongs to a name.
pub fn log_ue<S: AsRef<str> + ?Sized>(ue: &S) -> String {
    static KEY: OnceLock<std::hash::RandomState> = OnceLock::new();
    // The EPC side has the digits only.
    let ue = ue.as_ref();
    let ue = ue.strip_prefix("imsi-").unwrap_or(ue);
    let name = KEY.get_or_init(Default::default).hash_one(ue);
    format!("ue-{:08x}", name as u32)
}

/// The PDU session type in the state file: a number, but "ETHERNET" for that type (#3509). An
/// SMF of before would go on with a session of type 5 as an IPv4 session with the address
/// 0.0.0.0. It cannot read the name, so it ends the session and tells the AMF.
mod stored_session_type {
    use crate::policy::pdu_session_type::ETHERNET;
    use serde::{Deserialize, Deserializer, Serializer};

    const NAME: &str = "ETHERNET";

    pub fn serialize<S: Serializer>(kind: &u8, s: S) -> Result<S::Ok, S::Error> {
        match *kind {
            ETHERNET => s.serialize_str(NAME),
            kind => s.serialize_u8(kind),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<u8, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Stored {
            Number(u8),
            Name(String),
        }
        match Stored::deserialize(d)? {
            Stored::Number(kind) => Ok(kind),
            Stored::Name(name) if name == NAME => Ok(ETHERNET),
            Stored::Name(_) => Err(serde::de::Error::custom("unknown PDU session type")),
        }
    }
}

/// Per-PDU-session policy binding: ties the SBI SM context to its PCF SM
/// policy association, the UE-requested N1 parameters and the QoS the PCF
/// authorized (applied to N1 NAS and N4 QERs/PDRs). Drives the GSM FSM.
///
/// Serialisable because it is one of the three things the durable snapshot
/// carries (issue #191): without it a restarted SMF cannot terminate or update
/// policy for a session that is still live. `serde(default)` throughout so a
/// snapshot written before a member existed still loads.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(default = "PolicyBinding::snapshot_default")]
pub struct PolicyBinding {
    /// smPolicyId returned by the PCF (None = config-default fallback)
    pub sm_policy_id: Option<String>,
    /// The association's resource URI at its PCF (#2724, TS 29.512 §4.2.2.2). `None`
    /// without an association, and in a snapshot of an older build.
    pub sm_policy_uri: Option<String>,
    /// The UE: its SUPI, or its PEI ([`is_pei`]) when it is emergency registered without
    /// an authenticated SUPI (#2730). The AMF names the UE the same way (TS 29.518
    /// §6.1.3.2.2).
    pub supi: String,
    /// The UE's GPSI, when the AMF sent one (#2718).
    pub gpsi: Option<String>,
    /// The groups the UE is in, by its subscription (#3211). Empty in a file of before.
    pub group_ids: Vec<String>,
    pub psi: u8,
    /// PTI from the UE's N1 SM container (echoed in network responses)
    pub pti: u8,
    /// Selected PDU session type (TS 24.501 §9.11.4.11). In the state file, Ethernet is
    /// "ETHERNET" ([`stored_session_type`]).
    #[serde(with = "stored_session_type")]
    pub pdu_session_type: u8,
    /// Its DNN and subscription allow IPv4 and IPv6 (#2668). `false` in a file of before,
    /// when there was IPv4 alone.
    pub either_ip_allowed: bool,
    /// Selected SSC mode
    pub ssc_mode: u8,
    /// 0.0.0.0 for a session without an IPv4 address.
    pub ue_ip: [u8; 4],
    /// #2668: the /64 of an IPv6 or IPv4v6 session, and its tunnel to the UPF. An SMF before
    /// that ignores them and writes them no more.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ue_ipv6: Option<Ipv6Addr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub router: Option<crate::cp_tunnel::Ends>,
    /// #3509: what an Ethernet session has beyond the others. `None` for an IP session.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ethernet: Option<crate::ethernet::Session>,
    /// #3563: the networks behind the UE.
    pub framed_routes: crate::framed_routes::Held,
    pub dnn: String,
    /// QFI of the default QoS flow
    pub qfi: u8,
    /// Authorized default 5QI
    pub five_qi: u8,
    /// ARP priority level of the default QoS flow, as authorised at establishment.
    /// Kept so a re-activation (`upCnxState: ACTIVATING`, TS 29.502 §5.2.2.3.2.2)
    /// can rebuild the same PDUSessionResourceSetupRequestTransfer (#518).
    pub arp_priority_level: u8,
    /// #2666: the user plane security the NG-RAN is told, decided at the establishment.
    /// `None` when there is no policy, and in an older snapshot.
    pub up_security: Option<crate::up_security::Enforcement>,
    /// Authorized session AMBR (bps)
    pub ambr_ul_bps: u64,
    pub ambr_dl_bps: u64,
    /// #2313: the PCF's PCC rules in force and the decisions they reference, merged
    /// decision by decision (TS 29.512 §4.2.6.1), so the next delta is merged onto
    /// them. Empty for a session with no PCF, and in a snapshot written before.
    pub pcc_decisions: crate::policy::PccDecisions,
    /// #2727: what the AMF said last of the UE's access. Empty in an older snapshot.
    pub access: crate::ue_access::UeAccess,
    /// #2727: the running timer for `pcc_decisions.revalidation_time`, 0 for none.
    #[serde(skip)]
    pub revalidation_timer: u64,
    /// #2315: the PCF's PCC rules the UPF enforces on this session, as it accepted
    /// them. Empty with `smf.policy.pcc_sdf_enforcement` off, and in an older snapshot.
    pub pcc_sdf: Vec<crate::pcc_sdf::SdfRule>,
    /// #2315: the authorized default QoS flow's whole ARP (`authDefQos.arp`), merged
    /// decision by decision like the rest, to which a PCC rule binds by 5QI and ARP
    /// (TS 23.503 §6.1.3.2.4). `arp_priority_level` is its level alone. `None` when
    /// the PCF gave none, for a session without a PCF, and in an older snapshot.
    pub def_arp: Option<crate::policy::Arp>,
    /// #2741: the bit rates authorised for the default QoS flow. Empty in an older snapshot.
    pub default_rates: crate::default_flow::DefaultRates,
    /// #2315: the default QoS flow's QER and QFI at the UPF, which the PDRs and QERs
    /// of the PCC rules an UpdateNotify adds name. Set by the establishment; `None`
    /// for a session moved from EPS and in an older snapshot, which an UpdateNotify
    /// then adds no rule to.
    pub pcc_sdf_flow: Option<crate::pcc_sdf::FlowRefs>,
    /// #2315 review R2 m7: the SDF PDR and QER IDs a Session Modification that timed
    /// out was to create, which the next one removes. Empty in an older snapshot.
    pub pcc_sdf_unconfirmed: crate::pcc_sdf::Unconfirmed,
    /// #3157: the PCF's usage monitoring at the UPF, and the usage it has not taken yet.
    /// Empty in an older snapshot.
    pub usage: crate::usage_mon::UsageMonitoring,
    /// #2665: the QoS flows of `pcc_sdf` besides the default one, and what the UE and the
    /// NG-RAN have not confirmed of them. Empty in an older snapshot.
    pub qos_flows: Vec<crate::qos_flow::QosFlow>,
    pub qos_unsynced: crate::qos_flow::Unsynced,
    /// #3156: the QFIs whose QoS the NG-RAN said it cannot keep, and how often it has since it
    /// last could.
    pub qos_not_guaranteed: std::collections::BTreeMap<u8, u32>,
    /// #2740: the PCC rules the UE asked for, which it may modify and delete.
    pub ue_created_rules: std::collections::BTreeSet<String>,
    /// #3682: which DN-AAA server authenticated the session, and the ID that it has for it.
    /// `None` without a secondary authentication, and in an older snapshot.
    pub dn_aaa: Option<crate::dn_aaa::Authenticated>,
    /// SM context status URI provided by the AMF (TS 29.502)
    pub sm_context_status_uri: Option<String>,
    /// #1860: the verified NF Instance ID of the serving AMF, the one consumer
    /// allowed to modify, release or retrieve this SM context (TS 29.502
    /// §5.2.2.3-§5.2.2.5, TS 33.501 §13.4.1). Recorded from the creating AMF's
    /// access token / client certificate, never from the body, and moved only by
    /// an AMF change the new AMF itself proves (`servingNfId` = its own verified
    /// identity). `None` for a context created with no verified identity (the
    /// `dev` profile) or restored from a snapshot written before #1860.
    pub serving_amf: Option<String>,
    /// #2003 review MAJOR: which UpdateSMContext last recorded an AMF change on
    /// this binding (its request sequence number; 0 for none). A failed or
    /// cancelled update undoes its AMF change only while it is still the last
    /// writer, so a later update that wrote the SAME values is never undone.
    /// Process-local, so not persisted.
    #[serde(skip)]
    pub serving_amf_writer: u64,
    /// GSM (5G session management) FSM for this session
    pub fsm: crate::gsm_sm::GsmFsm,
    /// EASDF DNS-context id for this session, when one was created (#114,
    /// TS 23.501 §5.6.7). `None` when the EASDF leg is disabled, the DNN is not
    /// edge-enabled, or no EASDF is registered.
    ///
    /// Held here rather than in a side map so it is removed with the binding at
    /// release: a DNS context whose session is gone is exactly the orphan the
    /// delete exists to prevent.
    pub easdf_dns_context_id: Option<String>,
    /// #3050: the EASDF that has it. `None` in a snapshot of an earlier release.
    pub easdf: Option<crate::easdf::Easdf>,
    /// The address of that EASDF for the UE, its first DNS server (#3059). Kept for the next
    /// accept of the session, when the UE takes it over.
    pub easdf_dns_server: Option<std::net::Ipv4Addr>,
    /// And its IPv6 address (#3052).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub easdf_dns_server_v6: Option<Ipv6Addr>,
    /// Its DNS security information for the UE (#3423), as it gave it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub easdf_dns_security: Vec<String>,
    /// The EPS Bearer Identity the AMF assigned this session's default QoS flow
    /// (#117), or `None` when EPS interworking is off or the assignment failed.
    ///
    /// Held on the binding rather than only on the `SmfSess` because the binding is
    /// what the release, update and retrieve paths already key off; a value only on
    /// the session would be invisible to them.
    pub mapped_eps_bearer_id: Option<u8>,
    /// #2664: the session is from EPS, and no modification that the UE asked for has been
    /// completed. `false` in an older snapshot.
    pub first_ue_modification_pending: bool,
    /// EAS address(es) the EASDF last reported for this session (#114).
    ///
    /// Recorded, not yet acted on: inserting a UL-CL toward the reported EAS is
    /// traffic-influence work with its own N4 and PSA implications. This is where
    /// that work will read from, and keeping it empty-by-default means a session
    /// that never got a report is indistinguishable from the pre-#114 state.
    pub easdf_reported_eas: Vec<String>,
    /// The session's S-NSSAI, as the create request stated it (#293).
    ///
    /// Kept here because a re-read of the subscriber's SM data has to be scoped to the
    /// same slice the session was created for: `sm-data` is one entry per S-NSSAI, and
    /// a lookup that guessed would apply another slice's session-AMBR to this session.
    /// The `sd` is the hex string as received, not a parsed integer, so the value
    /// compared against the UDM's document is the one the AMF sent rather than a
    /// re-formatting of it.
    pub sst: u8,
    pub sd: Option<String>,
    /// The `Nudm_SDM_Subscribe` subscription id for this session (#293), or `None`
    /// when the UDM leg is off, no UDM was discoverable, or the subscribe failed.
    ///
    /// Held here for the same reason as `easdf_dns_context_id`: it is removed with the
    /// binding at release, and a subscription whose session is gone is an orphan that
    /// keeps notifying a callback URI whose `smContextRef` no longer resolves.
    pub sdm_subscription_id: Option<String>,
    /// The UDM that has the subscription, when the SCP found it (#2931): another one does not
    /// know the id. `None`, and in a snapshot written before it existed, a discovered UDM is
    /// asked.
    #[serde(default)]
    pub sdm_subscription_udm: Option<(String, u16)>,
    /// #2733: the expiry that the UDM confirmed for it.
    #[serde(default)]
    pub sdm_subscription_expiry: Option<crate::udm::SdmExpiry>,
    /// #3567: the registration that the UDM has. `None` when it took none, and in a snapshot
    /// written before it was kept.
    pub udm_registration: Option<crate::udm::UdmRegistration>,
    /// Whether the NSACF admitted this session (Nnsacf_NSAC_NumOfPDUsUpdate INCREASE,
    /// TS 29.536) at create (#959). Its release then sends the DECREASE, or the
    /// slice's PDU-session count at the NSACF only ever grows.
    pub nsac_admitted: bool,
    /// The `nfId` the admission's INCREASE carried (#1075, #1072 round 2 m3), so its
    /// DECREASE names the same SMF instance: the NSACF tells one UE's entries apart by
    /// it (TS 23.502 §4.2.11.2). `None` for a snapshot written before it existed; the
    /// DECREASE then uses this instance's current id.
    #[serde(default)]
    pub nsac_nf_id: Option<String>,
    /// The NSACF that admitted the session (#1164 follow-up): its DECREASE goes there,
    /// not to whichever NSACF a fresh discovery names then. With two NSACFs for one
    /// slice, and the NRF's order changed since, the count leaked on the first one.
    /// `None` for a snapshot written before it existed, or an admission through
    /// `NSACF_URI`; the DECREASE then resolves the NSACF again.
    #[serde(default)]
    pub nsac_nsacf: Option<crate::policy::NsacfEndpoint>,
    /// The serving PLMN `(mcc, mnc)` the admission's NSACF was resolved for (#1164
    /// follow-up 2), so a DECREASE that has to resolve the NSACF again reads the same
    /// `perPlmnSnssaiList` entry.
    #[serde(default)]
    pub nsac_plmn: Option<(String, String)>,
    /// Whether this binding was made since #1518, when every callback URI this SMF
    /// hands out for a session carries a token. `false` only for a binding restored
    /// from a snapshot written before then (the member is absent, and serde takes
    /// [`PolicyBinding::snapshot_default`]'s `false`): its PCF and UDM hold the
    /// token-less URIs, which are therefore still served for it, and only while it
    /// has no token ([`PolicyBinding::admits_callback`]). A rewrite keeps the value.
    pub callback_tokens: bool,
    /// The token in the `SmPolicyContextData.notificationUri` handed to the PCF
    /// (#1518, TS 29.512 §4.2.2.2): `{ref}/sm-policy-notify/{token}`, to which the PCF
    /// appends `/update` or `/terminate`. One per binding, so a reused `smContextRef`
    /// inherits nothing. `None` when no URI was handed out (an EPS move, #475) and
    /// for a pre-#1518 binding.
    pub sm_policy_notify_token: Option<nextgcore_sbi::callback_auth::CallbackToken>,
    /// The token in the Nudm_SDM `callbackReference` (#1518, TS 29.503 §5.2.2.3.2):
    /// `{ref}/sdm-notify/{token}`. Its own token, not the PCF's: the UDM and the PCF
    /// each hold only their own URI.
    pub sdm_notify_token: Option<nextgcore_sbi::callback_auth::CallbackToken>,
    /// The token in the Nudm_UECM `deregCallbackUri` (#2777, TS 29.503 §6.2.6.2.7).
    /// `None`: none was handed out.
    pub dereg_notify_token: Option<nextgcore_sbi::callback_auth::CallbackToken>,
    /// The network-triggered paging in progress for this session (#1631, TS 23.502
    /// §4.2.3.3 step 3a), from the N1N2MessageTransfer the AMF answered 202
    /// ATTEMPTING_TO_REACH_UE until the user plane is activated, deactivated, or the
    /// AMF's N1N2TransferFailure notification arrives. Held in memory only: after a
    /// restart the SMF pages again rather than wait on a paging it cannot know is
    /// still running.
    #[serde(skip)]
    pub network_paging: Option<NetworkPaging>,
    /// The UP F-SEID of the PFCP session that has a BAR (#3241).
    pub bar_at: Option<u64>,
    /// Whether this is an emergency PDU session (#2729): a UE has one at most, whatever
    /// its PDU session ID (TS 29.502 §5.2.2.2.1).
    pub emergency: bool,
    /// The PDU SESSION RELEASE COMMAND of a release in progress (#2735): from the PCF's
    /// termination, or T3592's start, until the context goes. A restart in between
    /// resumes the release with it; the timer itself is not durable.
    pub release_command: Option<Vec<u8>>,
    /// The token in the EASDF DNS context's `notifyUri` (#1518, TS 23.548
    /// §6.2.3.2.2): `{ref}/easdf-dns-report/{token}`. Minted with the binding, so a
    /// DNS context created since always has one. `None` only for a binding from
    /// before, whose DNS context (if any) holds the token-less
    /// `nsmf-pdusession/v1/easdf-dns-reports`: that URI is served for exactly that
    /// context, matched by its `dnsContextId`.
    pub easdf_report_token: Option<nextgcore_sbi::callback_auth::CallbackToken>,
    /// The PCF the SM policy association was created at (#1518): its instance id
    /// and NF sets, from the NRF profile the create was sent to. The
    /// sm-policy-notify exemption admits a verified PCF only when it is that
    /// instance or a member of one of those sets (`policy::pcf_may_notify_for`).
    /// Default (no instance) for a config-default or `PCF_URI` session and for a
    /// binding from before, which then admits any verified PCF.
    pub sm_policy_pcf: crate::policy::PcfIdentity,
    /// The subscribed QoS that PCF was told last (#2723). `None` without an association,
    /// and in a snapshot of an older build.
    pub told_pcf: Option<crate::udm::ToldPcf>,
    /// The AMF said the UE is unreachable (#1707, TS 23.502 §4.2.3.3 step 3c), and
    /// this session holds the record: while it does, a Downlink Data Report pages
    /// nothing (step 3a), for this session or, when it is UE-wide, for any session of
    /// the UE. Held in memory only, like `network_paging`: after a restart the SMF
    /// pages again, and the AMF answers again.
    #[serde(skip)]
    pub ue_unreachable: Option<UeUnreachable>,
    /// The UPF reported downlink data that it buffers, and the user plane has not been
    /// activated since (#3543).
    #[serde(skip)]
    pub dl_data_pending: bool,
    /// The UPF has not confirmed where the downlink goes; it may be at an SGW (#3817).
    pub downlink_unknown: bool,
}

/// The AMF's indication that a UE is unreachable (#1707, TS 23.502 §4.2.3.3 step 3c),
/// and what the SMF did about it: the step 3c policy toward the UPF, and the
/// Namf_EventExposure REACHABILITY_REPORT subscription it waits on.
#[derive(Debug, Clone)]
pub struct UeUnreachable {
    /// From a 504 UE_NOT_REACHABLE (the UE is not reachable for paging): every
    /// session of the UE. A failure notification with UE_NOT_REACHABLE_FOR_SESSION
    /// names this non-3GPP session only (TS 29.518 Table 6.1.6.3.x), so `false`.
    pub ue_wide: bool,
    /// The UE is in a non-allowed area, so it is reachable only for regulatory prioritized
    /// service (#3543): this does not hold an emergency session.
    pub regulatory_only: bool,
    /// When the record was made.
    pub since: std::time::Instant,
    /// The token in the subscription's `eventNotifyUri`
    /// (`{ref}/ue-reachability/{token}`). One per record, so a notification for a
    /// record already cleared changes nothing.
    pub notify_token: nextgcore_sbi::callback_auth::CallbackToken,
    /// The serving AMF the subscription is created at, as its `smContextStatusUri`.
    pub amf_uri: String,
    /// The AMF's `subscriptionId`, once it answered the subscription.
    pub subscription_id: Option<String>,
    /// The step 3c Apply Action the downlink FAR was set to, once the UPF took it;
    /// `None` while it buffers and notifies as before.
    pub upf_action: Option<u16>,
    /// The Estimated Maximum Wait time of the AMF (#3241): the record ends with it.
    pub wait: Option<std::time::Duration>,
    /// The UPF took it.
    pub is_extended: bool,
    /// Notified when the record ends, so its hold task stops waiting (#1773 R13 m4).
    pub ended: std::sync::Arc<tokio::sync::Notify>,
}

/// A network-triggered paging in progress (#1631): what step 3a's re-paging rule
/// and the failure notification need.
#[derive(Debug, Clone)]
pub struct NetworkPaging {
    /// The token in the transfer's `n1n2FailureTxfNotifURI`
    /// (`{ref}/n1-n2-failure/{token}`). One per transfer: a re-page mints a new
    /// one, so the failure of a superseded transfer changes nothing.
    pub failure_token: nextgcore_sbi::callback_auth::CallbackToken,
    /// The ARP priority level the transfer indicated to the AMF (`arp`), `None` when
    /// it carried none. A further Downlink Data Report pages again only for a higher
    /// priority, a lower level (TS 23.502 §4.2.3.3 step 3a).
    pub arp_priority_level: Option<u8>,
    /// When the transfer was sent, for the SMF's guard on the paging (#1631 review):
    /// the AMF supervises the paging (step 5), and a paging it never reports on
    /// (an AMF restart, a lost notification) must not block re-paging for good.
    pub started: std::time::Instant,
    /// The QoS flow the buffered packet was reported for, which the transfer's `arp`
    /// and `5qi` came from: a re-invocation toward a new AMF carries the same (#1705).
    pub qfi: Option<u8>,
    /// The AMF the transfer was sent to, as the `smContextStatusUri` it was addressed
    /// from; `None` when not recorded. A message from a different AMF while the
    /// paging is in progress re-invokes the transfer there (#1705, TS 23.502
    /// §4.2.3.3 step 3a).
    pub amf_uri: Option<String>,
    /// The AMF temporarily rejected the transfer (#1706, TS 23.502 §4.2.3.3 step 3b:
    /// a registration or handover is ongoing). `started` is then when the guard
    /// timer started; the next message from an AMF re-invokes the transfer there,
    /// and the guard's expiry ends the paging (step 3c).
    pub temporarily_rejected: bool,
}

impl NetworkPaging {
    /// Whether a transfer at `arp_priority_level` is of a higher priority than this
    /// one (TS 23.501 §5.7.2.2: 1 is the highest). No ARP ranks below every ARP.
    /// Whether the SMF's guard on this paging has run out at `now` (#1631 review).
    pub fn expired(&self, guard: std::time::Duration, now: std::time::Instant) -> bool {
        now.saturating_duration_since(self.started) >= guard
    }

    pub fn is_outranked_by(&self, arp_priority_level: Option<u8>) -> bool {
        let rank = |level: Option<u8>| level.map_or(u16::MAX, u16::from);
        rank(arp_priority_level) < rank(self.arp_priority_level)
    }
}

/// The session callbacks this SMF hands out a URI for (#1518).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionCallback {
    /// Npcf_SMPolicyControl UpdateNotify (TS 29.512 §4.2.3.2, §4.2.3.3).
    SmPolicyNotify,
    /// Nudm_SDM_Notification (TS 29.503 §5.2.2.5.2).
    SdmNotify,
    /// Nudm_UECM_DeregistrationNotification (TS 29.503 §5.3.2.3.2), #2777.
    DeregNotify,
    /// Nchf_ConvergedCharging_Notify (TS 32.291 §5.2.2.5), #2737.
    ChargingNotify,
    /// Namf_Communication N1N2TransferFailure notification (TS 29.518 §5.2.2.3.2),
    /// #1631: the `n1n2FailureTxfNotifURI` of a paging transfer.
    N1n2TransferFailure,
    /// The EASDF's DNS message report (TS 23.548 §6.2.3.2.2), #1518.
    EasdfDnsReport,
    /// The AMF's Namf_EventExposure REACHABILITY_REPORT notification (TS 29.518
    /// §5.3.2.4.1), #1707: the `eventNotifyUri` of the subscription a UE-unreachable
    /// record waits on.
    UeReachabilityNotify,
}

impl PolicyBinding {
    pub fn ue_address(&self) -> SessionAddress {
        SessionAddress::of(self.ue_ip, self.ue_ipv6)
    }

    /// The addresses of [`Self::easdf`] for the UE.
    pub fn easdf_dns_servers(&self) -> SessionAddress {
        SessionAddress {
            v4: self.easdf_dns_server,
            v6: self.easdf_dns_server_v6,
        }
    }

    /// The session's SM policy association, with the PCF it is at (#2724).
    pub fn sm_policy(&self) -> Option<crate::sm_policy_association::SmPolicyAssociation> {
        let sm_policy_id = self.sm_policy_id.clone()?;
        Some(crate::sm_policy_association::SmPolicyAssociation {
            sm_policy_id,
            sm_policy_uri: self.sm_policy_uri.clone(),
            pcf: self.sm_policy_pcf.clone(),
            usage: Default::default(),
            usage_of: (self.usage.smf_seid != 0).then_some(self.usage.smf_seid),
        })
    }

    /// Whether a notification of `kind` to this session may be acted on (#1518).
    /// `presented` is the token in the request's path, `None` for the token-less URI
    /// of before #1518:
    /// - a token is accepted only when it is the one this binding holds for `kind`
    ///   (constant time);
    /// - the token-less URI is accepted only for a binding restored from before
    ///   #1518, and only while it holds no token for `kind`. A binding made, adopted
    ///   or moved here since never handed one out, so its token-less URI is refused:
    ///   otherwise dropping the token from the path would skip it (#1625 review M1).
    pub fn admits_callback(&self, kind: SessionCallback, presented: Option<&str>) -> bool {
        let held = match kind {
            SessionCallback::SmPolicyNotify => &self.sm_policy_notify_token,
            SessionCallback::SdmNotify => &self.sdm_notify_token,
            SessionCallback::DeregNotify => {
                return presented.is_some_and(|token| {
                    let held = self.dereg_notify_token.as_ref();
                    held.is_some_and(|held| held.matches(token))
                });
            }
            SessionCallback::ChargingNotify => {
                let held = self.usage.charging.as_ref();
                return presented.is_some_and(|t| held.is_some_and(|s| s.token.matches(t)));
            }
            // #1631: no token-less form was ever handed out.
            // The token-less form is matched by the DNS context, in the handler.
            SessionCallback::EasdfDnsReport => {
                return presented.is_some_and(|token| {
                    self.easdf_report_token
                        .as_ref()
                        .is_some_and(|held| held.matches(token))
                });
            }
            SessionCallback::UeReachabilityNotify => {
                return presented.is_some_and(|token| {
                    self.ue_unreachable
                        .as_ref()
                        .is_some_and(|u| u.notify_token.matches(token))
                });
            }
            SessionCallback::N1n2TransferFailure => {
                return presented.is_some_and(|token| {
                    self.network_paging
                        .as_ref()
                        .is_some_and(|p| p.failure_token.matches(token))
                });
            }
        };
        match presented {
            Some(token) => held.as_ref().is_some_and(|h| h.matches(token)),
            None => !self.callback_tokens && held.is_none(),
        }
    }

    /// The session's SDM subscription, to end it.
    pub(crate) fn sdm_subscription(&self) -> Option<crate::udm::SdmSubscription> {
        Some(crate::udm::SdmSubscription {
            id: self.sdm_subscription_id.clone()?,
            udm: self.sdm_subscription_udm.clone(),
            expiry: self.sdm_subscription_expiry,
        })
    }

    /// The session has the SDM subscription `made`.
    pub(crate) fn has_sdm_subscription(&mut self, made: Option<crate::udm::SdmSubscription>) {
        self.sdm_subscription_expiry = made.as_ref().and_then(|s| s.expiry);
        self.sdm_subscription_udm = made.as_ref().and_then(|s| s.udm.clone());
        self.sdm_subscription_id = made.map(|s| s.id);
    }

    /// Per-field fallback for deserialising a durable snapshot written before a
    /// member existed (issue #191).
    ///
    /// Not a `Default` impl: an empty `supi` with `psi` 0 names no session, and a
    /// binding is only ever created from a real SM context request. Only serde
    /// reaches this, and only for a member the snapshot does not carry.
    pub(crate) fn snapshot_default() -> Self {
        Self {
            sm_policy_id: None,
            sm_policy_uri: None,
            supi: String::new(),
            gpsi: None,
            group_ids: Vec::new(),
            psi: 0,
            pti: 0,
            pdu_session_type: 0,
            either_ip_allowed: false,
            ssc_mode: 0,
            ue_ip: [0; 4],
            ue_ipv6: None,
            router: None,
            ethernet: None,
            framed_routes: Default::default(),
            dnn: String::new(),
            qfi: 0,
            five_qi: 0,
            // TS 23.501 §5.7.2.2's lowest ordinary priority: what an absent value
            // in an older snapshot most plausibly was.
            arp_priority_level: 8,
            up_security: None,
            ambr_ul_bps: 0,
            ambr_dl_bps: 0,
            // #2313: written before it existed, when no PCC rule was held anyway.
            pcc_decisions: crate::policy::PccDecisions::default(),
            // #2315: written before it existed, when the UPF enforced none.
            pcc_sdf: Vec::new(),
            qos_flows: Vec::new(),
            qos_unsynced: Default::default(),
            qos_not_guaranteed: Default::default(),
            ue_created_rules: Default::default(),
            def_arp: None,
            default_rates: Default::default(),
            pcc_sdf_flow: None,
            pcc_sdf_unconfirmed: Default::default(),
            usage: Default::default(),
            dn_aaa: None,
            sm_context_status_uri: None,
            serving_amf: None,
            serving_amf_writer: 0,
            fsm: crate::gsm_sm::GsmFsm::new(0),
            easdf_dns_context_id: None,
            easdf: None,
            easdf_dns_server: None,
            easdf_dns_server_v6: None,
            easdf_dns_security: Vec::new(),
            mapped_eps_bearer_id: None,
            first_ue_modification_pending: false,
            easdf_reported_eas: Vec::new(),
            sst: 0,
            sd: None,
            sdm_subscription_id: None,
            sdm_subscription_udm: None,
            sdm_subscription_expiry: None,
            udm_registration: None,
            nsac_admitted: false,
            nsac_nf_id: None,
            nsac_nsacf: None,
            nsac_plmn: None,
            // Absent from a snapshot only when it was written before #1518.
            callback_tokens: false,
            sm_policy_notify_token: None,
            sdm_notify_token: None,
            dereg_notify_token: None,
            network_paging: None,
            bar_at: None,
            release_command: None,
            emergency: false,
            easdf_report_token: None,
            sm_policy_pcf: crate::policy::PcfIdentity::default(),
            told_pcf: None,
            ue_unreachable: None,
            dl_data_pending: false,
            downlink_unknown: false,
            access: Default::default(),
            revalidation_timer: 0,
        }
    }
}

/// The durable state, as written to the state file ([`SmfContext::set_state_file`]).
///
/// `BTreeMap`, not `HashMap`: a `HashMap` iterates in a different order on every process,
/// so the file would change wholesale on each write and a diff would never show which
/// record changed.
#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct Snapshot {
    version: u64,
    pfcp_sessions: BTreeMap<String, u64>,
    policy_bindings: BTreeMap<String, PolicyBinding>,
    ipv4_allocations: Vec<Ipv4Addr>,
    /// #2668: the released prefixes that rest, and since when (Unix time). The others are with
    /// the binding of their session, or with its N4 deletion.
    ipv6_resting: Vec<(Ipv6Addr, u64)>,
    #[serde(rename = "cpN4Seids")]
    cp_n4_seids: BTreeMap<String, u64>,
    far_peers: BTreeMap<String, BTreeMap<u32, FarPeer>>,
    session_upfs: BTreeMap<String, String>,
    iupf_legs: BTreeMap<String, crate::iupf::IupfLeg>,
    upf_ul_endpoints: BTreeMap<String, UplinkEndpoint>,
    failed_up_paths: BTreeMap<String, u64>,
    boot_epoch: u64,
    /// #1875: the release-side cleanups still owed a peer, so a restart does not forget
    /// them.
    pending_cleanups: Vec<crate::reconcile::Cleanup>,
    /// #2658: the N4 sessions a UPF may still have, and the addresses held for them. The
    /// process's records, so the global context's.
    #[serde(rename = "pendingN4Deletions")]
    pending_n4_deletions: Vec<crate::n4_release::Pending>,
    /// #2737: the ended sessions whose last usage no CHF has taken. The process's, too.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    kept_charging: Vec<crate::usage_mon::Kept>,
}

/// A UPF's N3 uplink F-TEID.
#[derive(serde::Serialize)]
struct UplinkEndpoint {
    teid: u32,
    addr: Ipv4Addr,
}

/// A snapshot and where it goes, so that it is written without the context.
struct StateToWrite {
    started: std::time::Instant,
    number: u64,
    doc: Snapshot,
    store: Arc<nextgcore_core::state_store::StateStore>,
    /// The number of the last one written.
    last_written: Arc<std::sync::Mutex<u64>>,
}

impl StateToWrite {
    /// Write it, unless a newer one has been (#1150 review m2).
    fn write(self) -> Result<(), nextgcore_core::state_store::StateStoreError> {
        let mut last = self.last_written.lock().unwrap_or_else(|e| e.into_inner());
        if *last > self.number {
            return Ok(());
        }
        let result = self.store.persist_compact(&self.doc);
        if result.is_ok() {
            *last = self.number;
        }
        crate::state_writer::observe(self.started.elapsed(), result.is_err());
        result
    }
}

/// Write the global context's state: the snapshot under its read lock, the write without.
pub(crate) fn write_global_state() -> Result<(), String> {
    let handle = smf_self();
    let state = handle
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .state_to_write();
    state.map_or(Ok(()), |s| s.write().map_err(|e| e.to_string()))
}

/// How long a [`SmfContext::persist_soon`] waits, gathering changes, before it writes.
pub const PERSIST_COALESCE: std::time::Duration = std::time::Duration::from_millis(200);

/// The base of every 5G SM context's PFCP CP SEID (#718 review M2).
///
/// EPC sessions take their CP SEID from `n4_seid_generator`, which counts from 1,
/// so 5G SEIDs live above 2^48 and the two can never meet.
/// One FAR's GTP-U peer (#994): the Outer Header Creation address the FAR sends to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct FarPeer {
    /// The remote GTP-U peer (gNB/eNB, SGW-U, or another UPF).
    pub ip: std::net::IpAddr,
    /// Its IPv6 address too, for a dual-stack Outer Header Creation (#1028 review m4).
    #[serde(default)]
    pub ip6: Option<std::net::IpAddr>,
    /// Destination Interface Access (TS 29.244 §8.2.24): the AN side, N3 or S1-U/S5-U.
    pub access: bool,
    /// Whether the FAR forwards (Apply Action FORW); a buffering FAR sends nothing.
    pub forwarding: bool,
}

impl FarPeer {
    /// Whether `peer` is this FAR's GTP-U peer, by either of its addresses.
    pub fn matches(&self, peer: std::net::IpAddr) -> bool {
        let peer = peer.to_canonical();
        self.ip.to_canonical() == peer || self.ip6.is_some_and(|a| a.to_canonical() == peer)
    }
}

pub const FIVE_G_CP_SEID_BASE: u64 = 1 << 48;

/// The PFCP CP SEID of a 5G SM context with no recorded one in `cp_n4_seids`
/// (#718 review M2).
///
/// Injective on the numeric references the SMF mints. The legacy `ref | 0x1000`
/// was not: ref 1 and ref 4097 both gave 0x1001, so two live sessions shared a CP
/// SEID and the UPF's Session Reports for one were applied to the other. It also
/// overlapped the EPC SEIDs from `n4_seid_generator`.
pub fn derive_cp_n4_seid(sm_context_ref: &str) -> u64 {
    let index = sm_context_ref_index(sm_context_ref).map_or(0, u64::from);
    FIVE_G_CP_SEID_BASE | (index & (FIVE_G_CP_SEID_BASE - 1))
}

/// The derivation snapshot version 1 used: the SEID a version-1 session was
/// established under, and that the UPF still holds it under.
pub fn legacy_cp_n4_seid(sm_context_ref: &str) -> u64 {
    sm_context_ref_index(sm_context_ref).map_or(1, u64::from) | 0x1000
}

/// The network part of a UE's address: the key of its session.
fn first_64(addr: Ipv6Addr) -> [u8; 8] {
    ((addr.to_bits() >> 64) as u64).to_be_bytes()
}

/// The session index an `smContextRef` carries (#1860).
///
/// A reference is `{index}-{32 random hex}` since #1860, so a peer that holds
/// one cannot derive another (TS 29.502 §5.2.2.3: only the serving AMF holds a
/// context's reference). A reference minted before then, or restored from a
/// snapshot written before then, is the bare index. Only the index part is
/// numeric, so the SEID derivation and the lookups stay what they were.
pub fn sm_context_ref_index(sm_context_ref: &str) -> Option<u32> {
    sm_context_ref
        .split_once('-')
        .map_or(sm_context_ref, |(index, _)| index)
        .parse()
        .ok()
}

/// A new `smContextRef` for session `index` (#1860): see [`sm_context_ref_index`].
pub fn mint_sm_context_ref(index: u32) -> String {
    format!("{index}-{}", crate::owner_binding::unguessable_id())
}

/// SMF Context - main context structure for SMF
/// Port of smf_context_t from context.h
pub struct SmfContext {
    /// CTF configuration
    pub ctf_config: CtfConfig,
    /// DNS servers (IPv4)
    pub dns: [Option<String>; MAX_NUM_OF_DNS],
    /// DNS servers (IPv6)
    pub dns6: [Option<String>; MAX_NUM_OF_DNS],
    /// P-CSCF servers (IPv4)
    pub p_cscf: Vec<String>,
    /// P-CSCF servers (IPv6)
    pub p_cscf6: Vec<String>,
    /// P-CSCF index (for round-robin)
    pub p_cscf_index: usize,
    /// P-CSCF6 index (for round-robin)
    pub p_cscf6_index: usize,
    /// MTU to advertise in PCO
    pub mtu: u16,
    /// #2666: `smf.up_security`, checked.
    pub up_security: Vec<crate::up_security::LocalPolicy>,
    /// #2664: `smf.always_on`, checked.
    pub always_on: Vec<crate::always_on::Entry>,
    /// #2670: `smf.emergency_dnns`, checked.
    pub emergency_dnns: Vec<String>,
    /// #2670: `smf.secondary_authentication`, checked.
    pub secondary_auth: Vec<crate::secondary_auth::Entry>,
    /// #2813: `smf.served_slices`, checked.
    pub served_slices: Vec<crate::served_slices::ServedSlice>,
    /// #3724: `smf.nsi_list`, checked.
    pub nsi_list: Vec<String>,
    /// #3008: `smf.nsac_service_area`, checked.
    pub nsac_service_area: Option<String>,

    // Lists
    /// SMF UE list (by pool ID)
    smf_ue_list: RwLock<HashMap<u64, SmfUe>>,
    /// Session list (by pool ID)
    sess_list: RwLock<HashMap<u64, SmfSess>>,
    /// Bearer list (by pool ID)
    bearer_list: RwLock<HashMap<u64, SmfBearer>>,
    /// Packet filter list (by pool ID)
    pf_list: RwLock<HashMap<u64, SmfPf>>,
    /// MBS Session list (by pool ID) - Rel-17
    mbs_sess_list: RwLock<HashMap<u64, MbsSession>>,

    // Hash tables
    /// SUPI -> UE ID hash
    supi_hash: RwLock<HashMap<String, u64>>,
    /// IMSI -> UE ID hash
    imsi_hash: RwLock<HashMap<Vec<u8>, u64>>,
    /// IPv4 address -> Session ID hash
    ipv4_hash: RwLock<HashMap<u32, u64>>,
    /// IPv6 prefix -> Session ID hash
    ipv6_hash: RwLock<HashMap<[u8; 8], u64>>,
    /// SMF N4 SEID -> Session ID hash
    smf_n4_seid_hash: RwLock<HashMap<u64, u64>>,
    /// #2161: this node's S5/S8-C TEID (`smf_n4_teid`) -> Session ID. Not
    /// derivable from the SEID: once durable state arms a boot epoch the EPC
    /// SEIDs live above 2^32 (`begin_boot_epoch`), and the TEID is only their
    /// low 32 bits.
    s5c_teid_hash: RwLock<HashMap<u32, u64>>,
    /// N1N2 message location -> Session ID hash
    n1n2message_hash: RwLock<HashMap<String, u64>>,
    /// TMGI -> MBS Session ID hash - Rel-17
    tmgi_hash: RwLock<HashMap<Tmgi, u64>>,

    // ID generators
    /// Next UE ID
    next_ue_id: AtomicUsize,
    /// Next session ID
    next_sess_id: AtomicUsize,
    /// Next bearer ID
    next_bearer_id: AtomicUsize,
    /// Next PF ID
    next_pf_id: AtomicUsize,
    /// Session index counter
    sess_index: AtomicU64,
    /// N4 SEID generator
    n4_seid_generator: AtomicU64,
    /// This incarnation's boot epoch, with durable state (#718 review n3): one more
    /// than the snapshot's, written back at once. The EPC SEIDs of this
    /// incarnation start at `epoch << 32`, so they cannot meet those of an earlier
    /// incarnation that crashed and left its EPC sessions in the PGW-U (EPC sessions
    /// are not in the snapshot, so nothing else records how far it counted). 0
    /// without durable state, where every SEID counts from 1 as before.
    boot_epoch: AtomicU64,
    /// Next MBS session ID
    next_mbs_sess_id: AtomicUsize,

    // Pool limits
    /// Maximum number of UEs
    max_num_of_ue: usize,
    /// Maximum number of sessions
    max_num_of_sess: usize,
    /// Maximum number of bearers
    max_num_of_bearer: usize,

    /// Bitmap-based IPv4 address pool (10.45.0.0/16)
    pub ipv4_pool: Ipv4Pools,
    /// #2668: the IPv6 prefixes of `smf.session`.
    pub ipv6_pool: Ipv6Pools,
    /// #2668: `smf.pdu_session_types`, checked.
    pub session_types: Vec<crate::session_types::DnnTypes>,
    /// #3509: `smf.ethernet`, checked.
    pub ethernet: Vec<crate::ethernet::DnnSettings>,

    /// Counter for allocating GTPv1 TEIDs on the Gn interface
    pub gn_teid_counter: AtomicU32,

    /// GGSN address for the Gn interface (used in Create/Update PDP Context Response)
    pub gn_addr: std::net::Ipv4Addr,

    /// Context initialized flag
    initialized: AtomicBool,

    /// PFCP session map: sm_context_ref -> UPF SEID
    ///
    /// Previously a standalone global (`PFCP_SESSIONS`). Moved here so that
    /// test code can construct isolated `SmfContext` instances and avoid
    /// cross-test contamination from a process-wide singleton.
    pub pfcp_sessions: RwLock<HashMap<String, u64>>,

    /// The UPF's N3 uplink endpoint per SM context: `sm_context_ref -> (TEID, IPv4)`
    /// (#70).
    ///
    /// Recorded at establishment, when the UPF's Created PDR names it, so the
    /// `PATH_SWITCH_REQ` handler can put it in the
    /// `PathSwitchRequestAcknowledgeTransfer` it owes the target gNB
    /// (TS 38.413 §9.3.4.9). Before #70 nothing kept it past establishment, so the only
    /// acknowledge the SMF could have built would have carried no UL tunnel at all — and
    /// the AMF echoed the gNB's own request transfer back instead, telling the target to
    /// send uplink traffic to itself.
    ///
    /// Separate from `pfcp_sessions` rather than widened into it: that map is keyed and
    /// consumed as "which N4 session serves this context", and every one of its readers
    /// wants exactly the SEID.
    pub upf_ul_endpoints: RwLock<HashMap<String, (u32, [u8; 4])>>,

    /// The SMF-side N4 SEID per SM context, for contexts whose N4 session existed BEFORE
    /// the SM context did (#475).
    ///
    /// Every other SM context's N4 SEID is derived from its reference
    /// (`main.rs`'s `smf_n4_seid_for`), because the create establishes the N4 session with
    /// that derived SEID. An EPS→5GS handover is the exception: the PFCP session was
    /// established for the PDN connection over S5/S8, with the session's own `smf_n4_seid`,
    /// and the UPF addresses its reports to that F-SEID. Re-deriving it from the new
    /// reference would point every later modification and release at a session the UPF
    /// does not have. Persisted with the session map for the same reason that map is.
    pub cp_n4_seids: RwLock<HashMap<String, u64>>,

    /// The GTP-U peer of each FAR of each PFCP session, by SMF-side N4 SEID, then FAR
    /// ID (#994). Learnt from every accepted Session Establishment and Modification
    /// Request. A UPF's Node Report names the remote GTP-U peer of a failed or recovered
    /// path (TS 29.244 §5.10A); this map says which sessions use it. Persisted per SM
    /// context with the session map, so a restored session is still found.
    pub far_peers: RwLock<HashMap<u64, std::collections::BTreeMap<u32, FarPeer>>>,

    /// The GTP-U paths a UPF reported failed and not recovered, as "UPF key|peer IP"
    /// → when, in Unix seconds (#1028 review m2). A UP function reports a transition
    /// once, so without this a path still down across a restart was never held or
    /// released. Persisted; the boot re-arms each hold for what is left of it.
    pub failed_up_paths: RwLock<HashMap<String, u64>>,

    /// The UPF each PFCP session was established on, by SMF-side N4 SEID: the pool
    /// member's `recovery_time_stamp_key` (#1031). The in-memory endpoint binding
    /// (`pfcp_path::SESSION_PEERS`) does not survive a restart; without this every
    /// restored session routed to the default UPF, so in a pool the UPF actually
    /// holding it got its modifications nowhere and its Session Reports refused.
    /// Persisted per SM context with the session map.
    pub session_upfs: RwLock<HashMap<u64, String>>,
    /// #2208: the I-UPF leg of each session that has one, by the PSA session's
    /// SMF-side SEID (`crate::iupf`). Persisted per SM context as `iupfLegs`.
    pub iupf_legs: RwLock<HashMap<u64, crate::iupf::IupfLeg>>,
    /// A [`SmfContext::persist_soon`] write is scheduled (#1075).
    pub persist_pending: std::sync::atomic::AtomicBool,
    /// Snapshot writes this context made: the coalescing's observable (#1075).
    pub persist_writes: std::sync::atomic::AtomicU64,
    /// The number of the last snapshot written, locked during a write, so an older one is
    /// not written over a newer one (#1150 review m2).
    last_written: Arc<std::sync::Mutex<u64>>,
    /// The number of the last snapshot taken.
    snapshots: std::sync::atomic::AtomicU64,
    /// Whether this is the process-global context, the one a scheduled write flushes.
    /// A context of its own (a test's) persists at once instead.
    is_global: bool,

    /// SM policy bindings: sm_context_ref -> PCF policy association + GSM FSM
    pub policy_bindings: RwLock<HashMap<String, PolicyBinding>>,

    /// Sessions a restore could not fully reinstate, with whatever consumer
    /// callback could be salvaged (issue #193).
    ///
    /// Populated by [`Self::restore_from`] and drained once at boot by
    /// `restoration::notify_unrestorable_at_boot`. Not persisted: it describes one
    /// restore, not durable state, and re-notifying on every subsequent boot would
    /// tell an AMF about a context it released long ago.
    pub unrestorable_sessions: RwLock<Vec<UnrestorableSession>>,
    /// #1230: restored SM contexts to release with #39 at boot: EPS→5GS-migrated ones
    /// the snapshot kept no uplink endpoint for. Not persisted, like the list above.
    pub reactivate_at_boot: RwLock<Vec<String>>,

    /// Durable snapshot of the PFCP session map, the policy bindings and the
    /// IPv4 pool's allocations (issue #191). Disabled unless a state file is
    /// configured, in which case behaviour is byte-identical to before.
    ///
    /// `StateStore` rather than the `read_snapshot`/`write_snapshot` free
    /// functions: it enforces "never overwrite a snapshot you could not read"
    /// internally, and a new adopter has no reason to take that on manually.
    state: Arc<nextgcore_core::state_store::StateStore>,
}

/// A session the SMF restored but cannot actually serve, because the record that
/// carried its policy state did not survive (issue #193).
///
/// The typed `PolicyBinding` deserialisation is per-record precisely so one
/// schema change does not discard the whole snapshot -- but a session whose
/// binding is gone has no PCF association, no authorized QoS and no GSM FSM
/// state, so the SMF can neither modify nor cleanly release it. The consumer
/// still believes it exists.
///
/// `status_uri` is salvaged from the RAW JSON of the failed record rather than
/// from the typed value, which is the whole point: the file was already validated
/// as JSON by the store, so `smContextStatusUri` is still readable even when the
/// record as a whole is not. Without that salvage there would be nobody to tell.
#[derive(Debug, Clone)]
pub struct UnrestorableSession {
    /// The key the AMF holds.
    pub sm_context_ref: String,
    /// The AMF's status callback, if it could be salvaged.
    pub status_uri: Option<String>,
    /// What went wrong, for the operator-facing log and the notification cause.
    pub reason: String,
    /// The UE's IPv4 address, if it could be salvaged from the raw record: the
    /// restored allocation that boot must free (#912 review M3).
    pub ue_ip: Option<[u8; 4]>,
    /// And its prefix (#2668).
    pub ue_ipv6: Option<Ipv6Addr>,
    /// The NSACF admission, if the raw record says it was admitted (#1072 review
    /// m1): SUPI, PSI, SST and SD, so boot can count the session out.
    pub nsac: Option<(String, u8, u8, Option<String>)>,
}

/// Why smfd durable state could not be loaded (issue #191).
#[derive(Debug, thiserror::Error)]
pub enum SmfStateError {
    /// The snapshot file itself could not be read or parsed.
    #[error(transparent)]
    Store(#[from] nextgcore_core::state_store::StateStoreError),
    /// The snapshot was written by a newer build. Refused rather than partially
    /// restored: restoring only what this build recognises and then persisting
    /// would rewrite a newer-format file in the older format, discarding the rest.
    #[error(
        "state file {path} was written by a newer smfd (snapshot version {found}; this build \
         understands {supported}). Refusing to restore or overwrite it. Run the newer build, or \
         move the file aside to start fresh."
    )]
    UnsupportedVersion {
        path: std::path::PathBuf,
        found: u64,
        supported: u64,
    },
}

impl SmfContext {
    /// Create a new SMF context
    pub fn new() -> Self {
        Self {
            ctf_config: CtfConfig::default(),
            dns: [None, None],
            dns6: [None, None],
            p_cscf: Vec::with_capacity(MAX_NUM_OF_P_CSCF),
            p_cscf6: Vec::with_capacity(MAX_NUM_OF_P_CSCF),
            p_cscf_index: 0,
            p_cscf6_index: 0,
            mtu: 0,
            up_security: Vec::new(),
            served_slices: Vec::new(),
            nsi_list: Vec::new(),
            nsac_service_area: None,
            always_on: Vec::new(),
            emergency_dnns: crate::emergency_dnns::default(),
            secondary_auth: Vec::new(),
            smf_ue_list: RwLock::new(HashMap::new()),
            sess_list: RwLock::new(HashMap::new()),
            bearer_list: RwLock::new(HashMap::new()),
            pf_list: RwLock::new(HashMap::new()),
            mbs_sess_list: RwLock::new(HashMap::new()),
            supi_hash: RwLock::new(HashMap::new()),
            imsi_hash: RwLock::new(HashMap::new()),
            ipv4_hash: RwLock::new(HashMap::new()),
            ipv6_hash: RwLock::new(HashMap::new()),
            smf_n4_seid_hash: RwLock::new(HashMap::new()),
            s5c_teid_hash: RwLock::new(HashMap::new()),
            n1n2message_hash: RwLock::new(HashMap::new()),
            tmgi_hash: RwLock::new(HashMap::new()),
            next_ue_id: AtomicUsize::new(1),
            next_sess_id: AtomicUsize::new(1),
            next_bearer_id: AtomicUsize::new(1),
            next_pf_id: AtomicUsize::new(1),
            sess_index: AtomicU64::new(1),
            n4_seid_generator: AtomicU64::new(1),
            boot_epoch: AtomicU64::new(0),
            next_mbs_sess_id: AtomicUsize::new(1),
            max_num_of_ue: 0,
            max_num_of_sess: 0,
            max_num_of_bearer: 0,
            ipv4_pool: Ipv4Pools::default(),
            ipv6_pool: Ipv6Pools::default(),
            session_types: Vec::new(),
            ethernet: Vec::new(),
            gn_teid_counter: AtomicU32::new(1),
            gn_addr: std::env::var("SMF_GN_ADDR")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(std::net::Ipv4Addr::new(127, 0, 0, 1)),
            initialized: AtomicBool::new(false),
            pfcp_sessions: RwLock::new(HashMap::new()),
            upf_ul_endpoints: RwLock::new(HashMap::new()),
            cp_n4_seids: RwLock::new(HashMap::new()),
            far_peers: RwLock::new(HashMap::new()),
            failed_up_paths: RwLock::new(HashMap::new()),
            session_upfs: RwLock::new(HashMap::new()),
            iupf_legs: RwLock::new(HashMap::new()),
            persist_pending: std::sync::atomic::AtomicBool::new(false),
            persist_writes: std::sync::atomic::AtomicU64::new(0),
            last_written: Arc::default(),
            snapshots: std::sync::atomic::AtomicU64::new(0),
            is_global: false,
            unrestorable_sessions: RwLock::new(Vec::new()),
            reactivate_at_boot: RwLock::new(Vec::new()),
            policy_bindings: RwLock::new(HashMap::new()),
            state: Arc::default(),
        }
    }

    /// Initialize the SMF context
    pub fn init(&mut self, max_ue: usize, max_sess: usize, max_bearer: usize) {
        if self.initialized.load(Ordering::SeqCst) {
            return;
        }

        self.max_num_of_ue = max_ue;
        self.max_num_of_sess = max_sess;
        self.max_num_of_bearer = max_bearer;
        self.initialized.store(true, Ordering::SeqCst);

        log::info!(
            "SMF context initialized with max {} UEs, {} sessions, {} bearers",
            self.max_num_of_ue,
            self.max_num_of_sess,
            self.max_num_of_bearer
        );
    }

    /// Finalize the SMF context
    pub fn fini(&mut self) {
        if !self.initialized.load(Ordering::SeqCst) {
            return;
        }

        // Issue #191: DISABLE the store before clearing anything. `ue_remove_all`
        // empties every list and releases every IP, and smfd has background tasks
        // (the PFCP listener, the association loop, the timer loop) that can still
        // reach a mutation during shutdown -- so a persist reached afterwards would
        // write an empty snapshot over a good one and lose every live session and
        // its address. Disabling first is the only ordering that cannot lose data
        // regardless of what runs next.
        // #3232: what the writer thread was asked for and has not taken yet is written
        // here, for the last time.
        self.persist_now();
        self.state = Arc::default();
        self.ue_remove_all();
        self.initialized.store(false, Ordering::SeqCst);
        log::info!("SMF context finalized");
    }

    // ── durable state (issue #191) ───────────────────────────────────────────

    /// Snapshot document version. Bump ONLY for a change no `#[serde(default)]`
    /// can absorb. A newer snapshot is refused (a downgrade must not misread it);
    /// an older one is migrated by [`restore_from`](Self::restore_from).
    ///
    /// - 1: the 5G CP SEID of an SM context was derived as `ref | 0x1000`.
    /// - 2 (#718 review M2): it is [`derive_cp_n4_seid`]. A version-1 session is
    ///   restored under its legacy SEID, recorded in `cp_n4_seids`, because that is
    ///   the SEID the UPF holds it under.
    ///
    /// #1230 adds `upfUlEndpoints` (each SM context's UPF N3 uplink F-TEID) as an
    /// optional field, not a new version. A 0.1.x build ignores it and can still read
    /// the file after a rollback. A snapshot without it (from 0.1.x, or rewritten by
    /// one) has its endpoints recovered on first need; see
    /// [`restore_from`](Self::restore_from).
    pub const SNAPSHOT_VERSION: u64 = 2;

    /// Point this context at a snapshot file and restore any prior state,
    /// returning how many records were installed.
    ///
    /// Call once at startup, **after** [`init`](Self::init) and **before** the SBI
    /// server or the PFCP association loop can run, so a restored session is never
    /// shadowed by a fresh one and the restored peer Recovery Time Stamps are in
    /// place for the first Association Setup.
    ///
    /// An unreadable snapshot is an **error**: the caller should refuse to start
    /// rather than come up with an empty IPv4 pool that will re-issue addresses
    /// live UEs still hold.
    /// Disarm the state file again (a test that armed one on the global context).
    #[cfg(test)]
    pub(crate) fn clear_state_file_for_test(&mut self) {
        self.state = Arc::default();
    }

    pub fn set_state_file(&mut self, path: std::path::PathBuf) -> Result<usize, SmfStateError> {
        use nextgcore_core::state_store::{Loaded, StateStore};
        let mut store = StateStore::new(Some(path.clone()));
        let loaded = store.load();
        self.state = Arc::new(store);
        let restored = match loaded? {
            Loaded::Snapshot(doc) => {
                let restored = self.restore_from(&doc, &path);
                if restored.is_err() {
                    // The store is not poisoned (the load itself succeeded), so a
                    // caller that logged and carried on could otherwise overwrite a
                    // snapshot this build cannot fully read. Disable instead.
                    self.state = Arc::default();
                    return restored;
                }
                let previous = doc.get("bootEpoch").and_then(|v| v.as_u64()).unwrap_or(0);
                self.begin_boot_epoch(previous);
                restored
            }
            Loaded::Absent => {
                self.begin_boot_epoch(0);
                Ok(0)
            }
        };
        // Written now, not at the first mutation: a crash before any would
        // otherwise let the next incarnation reuse this one's epoch.
        self.persist_now();
        restored
    }

    /// A context of a test's own that saves and restores the process's N4 records.
    #[cfg(test)]
    pub(crate) fn into_global_for_test(mut self) -> Self {
        self.is_global = true;
        self
    }

    /// The largest boot epoch; EPC SEIDs stay below the 5G base (2^48).
    const MAX_BOOT_EPOCH: u64 = 0xFFFF;

    /// The state as it is written, and read again.
    #[cfg(test)]
    pub(crate) fn state_for_test(&self) -> serde_json::Value {
        serde_json::to_value(self.snapshot()).expect("JSON")
    }

    #[cfg(test)]
    pub(crate) fn restore_for_test(&self, doc: &serde_json::Value) {
        let restored = self.restore_from(doc, std::path::Path::new("test"));
        restored.expect("it is read");
    }

    /// Start this incarnation's boot epoch after `previous` (#718 review n3) and
    /// move the EPC SEID counter into it.
    fn begin_boot_epoch(&self, previous: u64) {
        let epoch = if previous >= Self::MAX_BOOT_EPOCH {
            1
        } else {
            previous + 1
        };
        self.boot_epoch.store(epoch, Ordering::SeqCst);
        self.n4_seid_generator
            .fetch_max(epoch << 32, Ordering::SeqCst);
    }

    /// Whether durable state is armed. `false` is the shipped default.
    pub fn state_is_enabled(&self) -> bool {
        self.state.is_enabled()
    }

    /// Serialize the three durable concerns to one snapshot document.
    ///
    /// **Takes one lock at a time, holding at most one at any instant.** This
    /// file carries several documented lock-ordering rules (see `sess_remove`,
    /// `sess_modify`, `sess_find_by_ipv4`); a function holding three guards at
    /// once would be a new inversion waiting to happen. Cloning each map out and
    /// dropping its guard before taking the next means this function cannot
    /// participate in any cycle, whatever order the mutators use.
    ///
    /// The cost is that the document is not one atomic instant across all three.
    /// That is acceptable: every mutation persists immediately after its guards
    /// drop, so the next write reconciles any skew -- and the alternative risks
    /// wedging the NF, which no amount of snapshot precision is worth.
    fn snapshot(&self) -> Snapshot {
        // Each of these acquires and releases before the next begins.
        // #1178: a poisoned map is read through the poison. Its contents are what the
        // panicking writer left, which is the state the SMF runs on; the empty default
        // written instead replaced the last good snapshot with nothing, and the next
        // restart restored no session.
        let pfcp_sessions: std::collections::BTreeMap<String, u64> =
            read_through(&self.pfcp_sessions, "pfcp_sessions")
                .iter()
                .map(|(k, v)| (k.clone(), *v))
                .collect();
        let policy_bindings: std::collections::BTreeMap<String, PolicyBinding> =
            read_through(&self.policy_bindings, "policy_bindings")
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
        let cp_n4_seids: std::collections::BTreeMap<String, u64> =
            read_through(&self.cp_n4_seids, "cp_n4_seids")
                .iter()
                .map(|(k, v)| (k.clone(), *v))
                .collect();
        // #994: per SM context, keyed by the reference like `cpN4Seids`. EPC sessions
        // are not durable, so theirs are not written.
        let far_peers: std::collections::BTreeMap<
            String,
            std::collections::BTreeMap<u32, FarPeer>,
        > = {
            let seids: Vec<(String, u64)> = pfcp_sessions
                .keys()
                .map(|r| {
                    (
                        r.clone(),
                        cp_n4_seids
                            .get(r)
                            .copied()
                            .unwrap_or_else(|| derive_cp_n4_seid(r)),
                    )
                })
                .collect();
            let m = read_through(&self.far_peers, "far_peers");
            seids
                .into_iter()
                .filter_map(|(r, seid)| m.get(&seid).map(|f| (r, f.clone())))
                .collect()
        };
        // #1031: per SM context, keyed by the reference like `cpN4Seids`.
        let session_upfs: std::collections::BTreeMap<String, String> = {
            let seids: Vec<(String, u64)> = pfcp_sessions
                .keys()
                .map(|r| {
                    (
                        r.clone(),
                        cp_n4_seids
                            .get(r)
                            .copied()
                            .unwrap_or_else(|| derive_cp_n4_seid(r)),
                    )
                })
                .collect();
            let m = read_through(&self.session_upfs, "session_upfs");
            seids
                .into_iter()
                .filter_map(|(r, seid)| m.get(&seid).map(|k| (r, k.clone())))
                .collect()
        };
        // #1230: per SM context, keyed by the reference like `cpN4Seids`: the UPF's N3
        // uplink F-TEID, which the UP activation, the network-triggered Service
        // Request, a handover and a path switch all have to name, and which the UPF
        // gave only at establishment.
        // #2208: per SM context, like `sessionUpfs`.
        let iupf_legs: std::collections::BTreeMap<String, crate::iupf::IupfLeg> = {
            let m = read_through(&self.iupf_legs, "iupf_legs");
            pfcp_sessions
                .keys()
                .filter_map(|r| {
                    let seid = cp_n4_seids
                        .get(r)
                        .copied()
                        .unwrap_or_else(|| derive_cp_n4_seid(r));
                    m.get(&seid).map(|l| (r.clone(), *l))
                })
                .collect()
        };
        let upf_ul_endpoints: std::collections::BTreeMap<String, UplinkEndpoint> =
            read_through(&self.upf_ul_endpoints, "upf_ul_endpoints")
                .iter()
                .filter(|(r, _)| pfcp_sessions.contains_key(*r))
                .map(|(r, (teid, addr))| {
                    (
                        r.clone(),
                        UplinkEndpoint {
                            teid: *teid,
                            addr: Ipv4Addr::from(*addr),
                        },
                    )
                })
                .collect();
        // Ascending already (see `Ipv4Pools::allocated_addrs`), and as strings so
        // the file is readable by an operator diagnosing a double assignment.
        let ipv4_allocations = self.ipv4_pool.allocated_addrs();
        let mut pending_n4_deletions = match self.is_global {
            true => crate::n4_release::snapshot(),
            false => Vec::new(),
        };
        let recorded: Vec<u64> = pending_n4_deletions.iter().map(|p| p.smf_seid).collect();
        // One that moves to 5GS has an SM context already, which ends it.
        let kept: std::collections::HashSet<u64> = pfcp_sessions
            .keys()
            .map(|r| {
                let inherited = cp_n4_seids.get(r).copied();
                inherited.unwrap_or_else(|| derive_cp_n4_seid(r))
            })
            .collect();
        let in_eps = self.eps_sessions_to_delete().into_iter();
        pending_n4_deletions.extend(
            in_eps.filter(|p| !recorded.contains(&p.smf_seid) && !kept.contains(&p.smf_seid)),
        );

        Snapshot {
            version: Self::SNAPSHOT_VERSION,
            pfcp_sessions,
            policy_bindings,
            ipv4_allocations,
            ipv6_resting: self.ipv6_pool.resting(),
            cp_n4_seids,
            far_peers,
            session_upfs,
            iupf_legs,
            upf_ul_endpoints,
            failed_up_paths: read_through(&self.failed_up_paths, "failed_up_paths")
                .iter()
                .map(|(k, v)| (k.clone(), *v))
                .collect(),
            boot_epoch: self.boot_epoch.load(Ordering::SeqCst),
            pending_cleanups: crate::reconcile::snapshot(),
            pending_n4_deletions,
            // After the bindings: one that ends meanwhile is then in both, not in none.
            kept_charging: if self.is_global {
                crate::usage_mon::kept()
            } else {
                Vec::new()
            },
        }
    }

    /// #3542: the N4 sessions of the PDN connections in EPS, which end with this process. The
    /// next one deletes them at their UPF, and gives no address of theirs out before that.
    fn eps_sessions_to_delete(&self) -> Vec<crate::n4_release::Pending> {
        let sessions = self.sess_find_all_by(|s| s.epc && s.upf_n4_seid != 0);
        let upfs = read_through(&self.session_upfs, "session_upfs");
        let pending = sessions.into_iter().filter_map(|s| {
            let address = s.address();
            Some(crate::n4_release::Pending {
                smf_seid: s.smf_n4_seid,
                upf_seids: vec![s.upf_n4_seid],
                establishment: None,
                upf: upfs.get(&s.smf_n4_seid)?.clone(),
                address: address.v4,
                prefix: address.v6,
                away: false,
            })
        });
        pending.collect()
    }

    /// Restore the three durable concerns.
    ///
    /// # Why the IPv4 pool is restored by re-marking, not by counting
    ///
    /// The pool is a bitmap plus a count. Restoring the count alone would leave
    /// every bit clear, so the very next `allocate()` returns `10.45.0.2` — an
    /// address a live UE is still using. Re-marking each snapshotted address is
    /// the only restore that makes the pool's answer to "is this free?" agree with
    /// reality. `reserve` reports whether it was this call that marked the bit, so
    /// the reserved `.0.0`/`.0.1` that `allocated_addrs` also reports do not
    /// double-count.
    ///
    /// # Why a restored PFCP session is not assumed usable
    ///
    /// A restored `sm_context_ref -> SEID` mapping is SMF-side bookkeeping about
    /// state that lives on the UPF, and the UPF may have restarted while the SMF
    /// was down. The first Association Setup after a reload asks the UPF to retain
    /// the sessions this SMF holds (#718, TS 29.244 §6.2.6.2.1); one that does not
    /// confirm it (PSREI) tears the association down and flushes exactly these
    /// restored sessions. A peer Recovery Time Stamp is not persisted for this
    /// (#966): TS 23.007 §19A keeps it in volatile memory and has the Association
    /// Setup's stamp ignored. Reconciling *which* sessions survived, and telling
    /// peers about the ones that did not, is TS 23.527 restoration signalling and
    /// belongs to #193.
    fn restore_from(
        &self,
        doc: &serde_json::Value,
        path: &std::path::Path,
    ) -> Result<usize, SmfStateError> {
        let found = doc
            .get("version")
            .and_then(|v| v.as_u64())
            // Every snapshot ever written carries a version; one without is from
            // before versions existed, which is version 1.
            .unwrap_or(1);
        if found > Self::SNAPSHOT_VERSION {
            return Err(SmfStateError::UnsupportedVersion {
                path: path.to_path_buf(),
                found,
                supported: Self::SNAPSHOT_VERSION,
            });
        }

        let pfcp_sessions: HashMap<String, u64> = doc
            .get("pfcpSessions")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default();
        // Per-record, so one binding whose schema moved does not discard the rest:
        // the file was already validated as JSON by the store, so a bad record
        // means a schema change, not corruption.
        // #193: a skipped binding is not merely lost state. The session under the
        // same key restores independently below, so the SMF ends up holding a PDU
        // session with no PCF association, no authorized QoS and no FSM state --
        // one it can neither modify nor cleanly release -- while the AMF still
        // believes in it. The consumer callback is salvaged from the RAW record so
        // boot has somebody to tell; the record failed TYPED deserialisation, not
        // JSON parsing, so the field is still readable.
        let mut unrestorable: Vec<UnrestorableSession> = Vec::new();
        let policy_bindings: HashMap<String, PolicyBinding> = doc
            .get("policyBindings")
            .and_then(|v| v.as_object().cloned())
            .map(|obj| {
                obj.into_iter()
                    .filter_map(|(k, v)| {
                        // #912 review N3: `PolicyBinding` serialises its field names
                        // as they are (`sm_context_status_uri`, `ue_ip`); the camelCase
                        // spellings are what the hand-written #193 fixtures used, and
                        // are still accepted.
                        let field = |snake: &str, camel: &str| {
                            v.get(snake).or_else(|| v.get(camel)).cloned()
                        };
                        let salvaged = field("sm_context_status_uri", "smContextStatusUri")
                            .and_then(|u| u.as_str().map(str::to_string));
                        let salvaged_ip: Option<[u8; 4]> = field("ue_ip", "ueIp")
                            .and_then(|ip| serde_json::from_value::<[u8; 4]>(ip).ok())
                            .filter(|ip| *ip != [0; 4]);
                        let salvaged_prefix: Option<Ipv6Addr> = v
                            .get("ue_ipv6")
                            .and_then(|p| serde_json::from_value(p.clone()).ok());
                        // #1072 review m1: an admitted session is counted out at boot.
                        let salvaged_nsac = field("nsac_admitted", "nsacAdmitted")
                            .and_then(|a| a.as_bool())
                            .filter(|a| *a)
                            .and_then(|_| {
                                let supi = v.get("supi")?.as_str()?.to_string();
                                let psi = u8::try_from(v.get("psi")?.as_u64()?).ok()?;
                                let sst = u8::try_from(v.get("sst")?.as_u64()?).ok()?;
                                let sd = v.get("sd").and_then(|d| d.as_str()).map(str::to_string);
                                Some((supi, psi, sst, sd))
                            });
                        match serde_json::from_value::<PolicyBinding>(v) {
                            Ok(b) => Some((k, b)),
                            Err(e) => {
                                let binding_ref = &k;
                                log::warn!(
                                    "skipping unreadable SMF policy binding {binding_ref}: {e}"
                                );
                                unrestorable.push(UnrestorableSession {
                                    sm_context_ref: k,
                                    status_uri: salvaged,
                                    ue_ip: salvaged_ip,
                                    ue_ipv6: salvaged_prefix,
                                    nsac: salvaged_nsac,
                                    reason: format!("policy binding could not be restored: {e}"),
                                });
                                None
                            }
                        }
                    })
                    .collect()
            })
            .unwrap_or_default();
        let ipv4_allocations: Vec<Ipv4Addr> = doc
            .get("ipv4Allocations")
            .and_then(|v| v.as_array().cloned())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str())
                    .filter_map(|s| match s.parse::<Ipv4Addr>() {
                        Ok(a) => Some(a),
                        Err(e) => {
                            log::warn!("skipping unreadable SMF IPv4 allocation {s}: {e}");
                            None
                        }
                    })
                    .collect()
            })
            .unwrap_or_default();
        // #966: a pre-#966 snapshot's `upfRecoveryTimeStamps` is not read. TS 23.007
        // §19A keeps a peer's Recovery Time Stamp in volatile memory, cleared at a
        // restart; whether the UPF still holds the restored sessions is the session
        // retention's answer at the first Association Setup (#718), not a stamp's.

        // #475: absent in every snapshot written before it existed, which is exactly the
        // set with no EPS→5GS-migrated contexts in it, so an empty default is correct.
        let mut cp_n4_seids: HashMap<String, u64> = doc
            .get("cpN4Seids")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default();
        // #718 review M2: a version-1 session was established under the legacy
        // derivation. The UPF holds it under that SEID, so it keeps it, recorded
        // explicitly; only new sessions use the collision-free derivation.
        // #1230: the SM contexts that inherited their CP SEID from an EPS PDN connection
        // (an EPS→5GS handover), as the snapshot recorded them, before the version-1
        // fill below adds the legacy ones.
        // A legacy SEID (`legacy_cp_n4_seid`), whether filled below for a version-1
        // snapshot or recorded by a later write of one, is a native 5G context's (#1230
        // review 2).
        let inherited_refs: std::collections::HashSet<String> = cp_n4_seids
            .iter()
            .filter(|(r, seid)| **seid != legacy_cp_n4_seid(r))
            .map(|(r, _)| r.clone())
            .collect();
        if found < 2 {
            for r in pfcp_sessions.keys() {
                cp_n4_seids
                    .entry(r.clone())
                    .or_insert_with(|| legacy_cp_n4_seid(r));
            }
        }
        // ...and no new SM context, N4 SEID or EPC session may reuse an identifier a
        // restored session still holds. `sess_index` restarts at 1 in every process,
        // so without this the first new SM context after a restart was minted ref
        // "1" again: it overwrote the restored `pfcp_sessions["1"]` and was
        // established under the same CP SEID the UPF had retained for the old one,
        // so the old session's Session Reports reached the new UE.
        // #2737: absent before it existed.
        let kept: Vec<crate::usage_mon::Kept> = (doc.get("keptCharging"))
            .and_then(|v| v.as_array())
            .into_iter()
            .flatten()
            .filter_map(|v| match serde_json::from_value(v.clone()) {
                Ok(k) => Some(k),
                Err(e) => {
                    log::warn!("skipping an unreadable ended charging session: {e}");
                    None
                }
            })
            // One that ended while the snapshot was taken is in both.
            .filter(|k: &crate::usage_mon::Kept| {
                let binding = policy_bindings.get(&k.reference);
                binding.is_none_or(|b| b.usage.charging.is_none())
            })
            .collect();
        let max_ref = pfcp_sessions
            .keys()
            .chain(policy_bindings.keys())
            .chain(cp_n4_seids.keys())
            .chain(kept.iter().map(|k| &k.reference))
            .filter_map(|r| sm_context_ref_index(r).map(u64::from))
            .max();
        if let Some(max_ref) = max_ref {
            self.sess_index
                .fetch_max(max_ref.saturating_add(1), Ordering::SeqCst);
        }
        let max_seid = cp_n4_seids
            .values()
            .copied()
            .chain(kept.iter().map(|k| k.usage.smf_seid))
            .filter(|seid| *seid < FIVE_G_CP_SEID_BASE)
            .max();
        if self.is_global {
            crate::usage_mon::restore_kept(kept);
        }
        if let Some(max_seid) = max_seid {
            self.n4_seid_generator
                .fetch_max(max_seid.saturating_add(1), Ordering::SeqCst);
        }

        let n_sessions = pfcp_sessions.len();
        let n_bindings = policy_bindings.len();

        // #994: absent before it existed; then nothing is known about the restored
        // sessions' GTP-U peers until their next modification, as before.
        let far_peers: Option<HashMap<String, std::collections::BTreeMap<u32, FarPeer>>> = doc
            .get("farPeers")
            .and_then(|v| serde_json::from_value(v.clone()).ok());
        self.restore_sessions(&policy_bindings, &cp_n4_seids, far_peers.as_ref());
        let far_peers = far_peers.unwrap_or_default();
        let far_peers: Vec<(u64, std::collections::BTreeMap<u32, FarPeer>)> = far_peers
            .into_iter()
            .filter(|(r, _)| pfcp_sessions.contains_key(r))
            .map(|(r, f)| {
                let seid = cp_n4_seids
                    .get(&r)
                    .copied()
                    .unwrap_or_else(|| derive_cp_n4_seid(&r));
                (seid, f)
            })
            .collect();
        // #1031: absent before it existed; then every restored session routes to
        // the default UPF, as before.
        let session_upfs: HashMap<String, String> = doc
            .get("sessionUpfs")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default();
        let session_upfs: Vec<(u64, String)> = session_upfs
            .into_iter()
            .filter(|(r, _)| pfcp_sessions.contains_key(r))
            .map(|(r, key)| {
                let seid = cp_n4_seids
                    .get(&r)
                    .copied()
                    .unwrap_or_else(|| derive_cp_n4_seid(&r));
                (seid, key)
            })
            .collect();
        // #2208: absent before it existed (no session had an I-UPF).
        let iupf_legs: Vec<(u64, crate::iupf::IupfLeg)> = doc
            .get("iupfLegs")
            .and_then(|v| {
                serde_json::from_value::<HashMap<String, crate::iupf::IupfLeg>>(v.clone()).ok()
            })
            .unwrap_or_default()
            .into_iter()
            .filter(|(r, _)| pfcp_sessions.contains_key(r))
            .map(|(r, leg)| {
                let seid = cp_n4_seids
                    .get(&r)
                    .copied()
                    .unwrap_or_else(|| derive_cp_n4_seid(&r));
                (seid, leg)
            })
            .collect();
        let restored_refs: Vec<String> = pfcp_sessions.keys().cloned().collect();
        // One lock at a time, as in `snapshot`.
        if let Ok(mut map) = self.pfcp_sessions.write() {
            map.extend(pfcp_sessions);
        }
        if let Ok(mut map) = self.policy_bindings.write() {
            map.extend(policy_bindings);
        }
        if let Ok(mut map) = self.cp_n4_seids.write() {
            map.extend(cp_n4_seids);
        }
        if let Ok(mut map) = self.far_peers.write() {
            map.extend(far_peers);
        }
        // #1028 review m2: absent before it existed, which means none.
        let failed_up_paths: HashMap<String, u64> = doc
            .get("failedUpPaths")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default();
        if let Ok(mut map) = self.failed_up_paths.write() {
            map.extend(failed_up_paths);
        }
        // #1875: absent before it existed, which means none owed. Per record, so one
        // whose schema moved does not discard the rest.
        let pending_cleanups: Vec<crate::reconcile::Cleanup> = doc
            .get("pendingCleanups")
            .and_then(|v| v.as_array().cloned())
            .map(|arr| {
                arr.into_iter()
                    .filter_map(|v| match serde_json::from_value(v) {
                        Ok(c) => Some(c),
                        Err(e) => {
                            log::warn!("skipping unreadable SMF pending cleanup: {e}");
                            None
                        }
                    })
                    .collect()
            })
            .unwrap_or_default();
        crate::reconcile::restore(pending_cleanups);
        if let Ok(mut map) = self.session_upfs.write() {
            map.extend(session_upfs);
        }
        if let Ok(mut map) = self.iupf_legs.write() {
            map.extend(iupf_legs);
        }
        // #1230: the UPF N3 uplink endpoint of each restored SM context. A record that
        // does not read is skipped, and its session is then handled like one from an
        // older snapshot, below.
        let upf_ul_endpoints: HashMap<String, (u32, [u8; 4])> = doc
            .get("upfUlEndpoints")
            .and_then(|v| v.as_object().cloned())
            .map(|obj| {
                obj.into_iter()
                    .filter(|(r, _)| restored_refs.contains(r))
                    .filter_map(|(r, v)| {
                        let teid = u32::try_from(v.get("teid")?.as_u64()?).ok()?;
                        let addr: Ipv4Addr = v.get("addr")?.as_str()?.parse().ok()?;
                        Some((r, (teid, addr.octets())))
                    })
                    .collect()
            })
            .unwrap_or_default();
        // No endpoint: a snapshot written before #1230 (or by a rolled-back 0.1.x), or
        // a record that does not read. A native 5G SM context keeps everything else,
        // and its endpoint is recovered the first time one is needed: the UPF chooses
        // a new uplink F-TEID for PDR 1 (`recover_upf_ul_endpoint` in main). An
        // EPS→5GS-migrated one (an inherited CP SEID) has its uplink on other PDRs
        // (the N3 PDR and one per dedicated bearer). It is released at boot with #39
        // "reactivation requested" (TS 24.501 §6.3.3), so its UE re-establishes it.
        let reactivate: Vec<String> = restored_refs
            .iter()
            .filter(|r| !upf_ul_endpoints.contains_key(*r) && inherited_refs.contains(*r))
            .cloned()
            .collect();
        let n_recover = restored_refs
            .iter()
            .filter(|r| !upf_ul_endpoints.contains_key(*r) && !inherited_refs.contains(*r))
            .count();
        if n_recover > 0 {
            log::warn!(
                "{n_recover} restored SM context(s) have no UPF N3 uplink endpoint in the \
                 snapshot; each is recovered from the UPF on first need"
            );
        }
        if !reactivate.is_empty() {
            log::warn!(
                "{} restored EPS→5GS SM context(s) have no UPF N3 uplink endpoint; they are \
                 released for reactivation at boot",
                reactivate.len()
            );
            if let Ok(mut pending) = self.reactivate_at_boot.write() {
                pending.extend(reactivate);
            }
        }
        if let Ok(mut map) = self.upf_ul_endpoints.write() {
            map.extend(upf_ul_endpoints);
        }
        // #2658: absent before it existed.
        let pending_n4: Vec<crate::n4_release::Pending> = doc
            .get("pendingN4Deletions")
            .and_then(|v| v.as_array())
            .into_iter()
            .flatten()
            .filter_map(|v| match serde_json::from_value(v.clone()) {
                Ok(p) => Some(p),
                Err(e) => {
                    log::warn!("skipping unreadable SMF pending N4 deletion: {e}");
                    None
                }
            })
            .collect();
        let (bound, bound6): (std::collections::HashSet<[u8; 4]>, Vec<Option<Ipv6Addr>>) =
            read_through(&self.policy_bindings, "policy_bindings")
                .values()
                .map(|b| (b.ue_ip, b.ue_ipv6))
                .unzip();
        // #2668: before the resting ones, which such a one never is. A binding that cannot
        // be read has its prefix until it is released.
        let bound6: std::collections::HashSet<Ipv6Addr> = bound6.into_iter().flatten().collect();
        let unread = unrestorable.iter().filter_map(|u| u.ue_ipv6);
        let pending = pending_n4.iter().filter_map(|p| p.prefix);
        for prefix in bound6.iter().copied().chain(unread).chain(pending) {
            self.ipv6_pool.reserve(prefix);
        }
        // The addresses go back into their pools before the records hold them.
        let mut n_addrs = 0usize;
        let mut outside = Vec::new();
        for addr in &ipv4_allocations {
            let used = || {
                bound.contains(&addr.octets())
                    || pending_n4.iter().any(|p| p.address == Some(*addr))
            };
            if self.ipv4_pool.reserve(*addr) {
                n_addrs += 1;
            } else if used() && self.ipv4_pool.keep_outside(*addr) {
                outside.push(*addr);
            }
        }
        if let (Some(first), Some(last)) = (outside.first(), outside.last()) {
            log::warn!(
                "{} restored session(s) have an address outside the configured subnets \
                 ({first} to {last}); each keeps it until it ends",
                outside.len()
            );
        }
        if self.is_global {
            let in_use = |a: SessionAddress| {
                a.v4.is_some_and(|ip| bound.contains(&ip.octets()))
                    || a.v6.is_some_and(|p| bound6.contains(&p))
            };
            crate::n4_release::restore(pending_n4, self, in_use);
        }
        let resting = doc.get("ipv6Resting").cloned().unwrap_or_default();
        match serde_json::from_value::<Option<Vec<(Ipv6Addr, u64)>>>(resting) {
            Ok(resting) => self.ipv6_pool.restore_resting(&resting.unwrap_or_default()),
            Err(e) => log::warn!("skipping the unreadable resting prefixes: {e}"),
        }

        // #193: only sessions that actually restored are worth signalling about --
        // an entry for a binding with no session under the same key describes
        // nothing the consumer can be told is released.
        let n_unrestorable = {
            let sessions_present: Vec<UnrestorableSession> = match self.pfcp_sessions.read() {
                Ok(map) => unrestorable
                    .into_iter()
                    .filter(|u| map.contains_key(&u.sm_context_ref))
                    .collect(),
                Err(_) => Vec::new(),
            };
            let n = sessions_present.len();
            if let Ok(mut pending) = self.unrestorable_sessions.write() {
                pending.extend(sessions_present);
            }
            n
        };
        if n_unrestorable > 0 {
            log::error!(
                "{n_unrestorable} restored PFCP session(s) have NO policy binding: the SMF can \
                 neither modify nor cleanly release them. Their consumers are notified at boot \
                 where a callback could be salvaged."
            );
        }

        let restored = n_sessions + n_bindings + n_addrs;
        log::info!(
            "SMF durable state restored: {n_sessions} PFCP session(s), {n_bindings} policy \
             binding(s), {n_addrs} IPv4 allocation(s) re-marked. The PFCP sessions are \
             UNRECONCILED: they are flushed on the first Association Setup if the UPF does \
             not confirm it retained them (PSREI)."
        );
        Ok(restored)
    }

    /// Learn the GTP-U peers of the session with SMF-side SEID `smf_seid` from one of
    /// this SMF's own session requests and the UPF's answer (#994).
    ///
    /// An accepted Establishment or Modification applies its Create, Update and
    /// Remove FAR IEs; an accepted Deletion, or any answer that the session does not
    /// exist (cause 65), forgets the session. A change to a durable (5G) session's
    /// peers is persisted at once (#1028 review M1): an N3 peer installed or moved by
    /// a modification (the N2 setup response, a Service Request, a handover) must
    /// survive a restart, or a later path failure misses the session, or releases
    /// one that moved. Returns whether anything changed.
    pub fn note_far_edits(
        &self,
        smf_seid: u64,
        msg_type: u8,
        request: &[u8],
        response: &[u8],
    ) -> bool {
        use crate::pfcp_path::pfcp_message_type as mt;
        let cause = crate::pfcp_path::parse_cause(response);
        let changed = {
            let Ok(mut map) = self.far_peers.write() else {
                return false;
            };
            let before = map.get(&smf_seid).cloned();
            match (msg_type, cause) {
                // #3899: seen after the answer to the deletion. Under this guard, as an end of
                // the session removes these peers last.
                (mt::SESSION_MODIFICATION_REQUEST, Some(1))
                    if before.is_none() && !self.has_n4_session(smf_seid) =>
                {
                    return false;
                }
                (mt::SESSION_ESTABLISHMENT_REQUEST | mt::SESSION_MODIFICATION_REQUEST, Some(1)) => {
                    let fars = map.entry(smf_seid).or_default();
                    if msg_type == mt::SESSION_ESTABLISHMENT_REQUEST {
                        fars.clear();
                    }
                    crate::up_path::apply_far_edits(fars, request);
                    if fars.is_empty() {
                        map.remove(&smf_seid);
                    }
                }
                (mt::SESSION_DELETION_REQUEST, Some(1))
                | (mt::SESSION_MODIFICATION_REQUEST | mt::SESSION_DELETION_REQUEST, Some(65)) => {
                    map.remove(&smf_seid);
                }
                _ => {}
            }
            map.get(&smf_seid) != before.as_ref()
        };
        if changed && self.is_durable_session_seid(smf_seid) {
            self.persist_soon();
        }
        changed
    }

    /// Whether the N4 session of `smf_seid` has not ended: its UPF is recorded, or its leg at
    /// an I-UPF. A state file of 0.1.0 does not name the UPF; its sessions have an SM context.
    fn has_n4_session(&self, smf_seid: u64) -> bool {
        if crate::iupf::is_leg_seid(smf_seid) {
            let psa_seid = crate::iupf::psa_seid_of(smf_seid);
            return read_through(&self.iupf_legs, "iupf_legs").contains_key(&psa_seid);
        }
        if read_through(&self.session_upfs, "session_upfs").contains_key(&smf_seid) {
            return true;
        }
        let sess = self.sess_find_by_seid(smf_seid);
        sess.and_then(|s| s.sm_context_ref)
            .is_some_and(|r| read_through(&self.pfcp_sessions, "pfcp_sessions").contains_key(&r))
    }

    /// Whether `smf_seid` is a 5G session's, the kind the snapshot carries.
    ///
    /// Told from the SEID, without a scan of the sessions for each change (#1075): from
    /// [`FIVE_G_CP_SEID_BASE`] on they are [`derive_cp_n4_seid`]'s, but for those of the
    /// I-UPF legs, whose peers are not in the snapshot. The reference itself cannot be
    /// told, as the SEID has only its index (#3237); for a session that is gone this costs
    /// one write. Below are the SEIDs a session inherited (a version-1 snapshot's, an
    /// EPS→5GS handover's EPC one), looked up among the inherited ones alone.
    fn is_durable_session_seid(&self, smf_seid: u64) -> bool {
        if smf_seid >= FIVE_G_CP_SEID_BASE {
            return !crate::iupf::is_leg_seid(smf_seid);
        }
        let Ok(sessions) = self.pfcp_sessions.read() else {
            return false;
        };
        let Ok(inherited) = self.cp_n4_seids.read() else {
            return false;
        };
        inherited
            .iter()
            .any(|(r, &seid)| seid == smf_seid && sessions.contains_key(r))
    }

    /// Persist soon rather than now (#1075, #1028 round 2 m2): a FAR-peer change on the
    /// N4 response path -- every Service Request and handover -- marks the snapshot
    /// dirty, and one write follows within [`PERSIST_COALESCE`], however many changes
    /// came meanwhile. Outside a runtime it persists at once. A graceful shutdown
    /// flushes what is pending ([`Self::flush_pending_persist`]).
    pub fn persist_soon(&self) {
        if !self.state.is_enabled() {
            return;
        }
        let runtime = match tokio::runtime::Handle::try_current() {
            Ok(runtime) if self.is_global => runtime,
            // No runtime to write later on, or a context of its own: now.
            _ => {
                self.persist();
                return;
            }
        };
        if self
            .persist_pending
            .swap(true, std::sync::atomic::Ordering::AcqRel)
        {
            return; // a write is already scheduled
        }
        runtime.spawn(async {
            tokio::time::sleep(PERSIST_COALESCE).await;
            // #1150 review m3: a poisoned lock still clears the pending flag and
            // writes, or every later coalesced write would be skipped silently.
            let handle = smf_self();
            let ctx = handle.read().unwrap_or_else(|e| e.into_inner());
            ctx.flush_pending_persist();
        });
    }

    /// Write the snapshot if a [`Self::persist_soon`] is pending.
    fn flush_pending_persist(&self) {
        if self.persist_pending.swap(false, Ordering::AcqRel) {
            self.persist();
        }
    }

    /// The same at shutdown, before returning: nothing may be left to a later task.
    pub fn flush_pending_persist_now(&self) {
        if self.persist_pending.swap(false, Ordering::AcqRel) {
            self.persist_now();
        }
    }

    /// Write the snapshot after a mutation. A no-op with no state file, and
    /// refused (loudly) when the previous load failed.
    ///
    /// **Every caller must have dropped its write guards first.** `persist` ->
    /// `snapshot` takes read locks on the same maps and `std::sync::RwLock` is not
    /// reentrant, so calling this while still holding `pfcp_sessions.write()` or
    /// `policy_bindings.write()` deadlocks the calling thread. Every call site
    /// closes its `if let Ok(mut …) = ….write()` block first.
    pub fn persist(&self) {
        // #1178 follow-up: whatever the durable state setting (off by default), so a
        // map a panic poisoned does not stay frozen for every writer that skips on `Err`.
        self.heal_poisoned_maps();
        if !self.state.is_enabled() {
            return;
        }
        // #3232: the global context's is written by a thread of its own, and an async
        // caller waits for it in `state_writer::written`. Without a runtime (the boot, a
        // test) nobody could wait: it is written here.
        let deferred = self.is_global
            && tokio::runtime::Handle::try_current().is_ok()
            && crate::state_writer::request();
        if !deferred {
            self.persist_now();
        }
    }

    /// Write the snapshot before returning, on the calling thread: the boot, the shutdown
    /// and a context of a test's own.
    pub(crate) fn persist_now(&self) {
        if let Err(e) = self.state_to_write().map_or(Ok(()), StateToWrite::write) {
            log::error!("SMF state was NOT persisted: {e}");
        }
    }

    /// The snapshot, to be written once the caller has released this context. `None`
    /// without a state file.
    fn state_to_write(&self) -> Option<StateToWrite> {
        if !self.state.is_enabled() {
            return None;
        }
        let started = std::time::Instant::now();
        // Numbered before it is taken, so it has every change that asked for a write
        // before a snapshot of a lower number was taken.
        let number = self.snapshots.fetch_add(1, Ordering::SeqCst) + 1;
        self.persist_writes.fetch_add(1, Ordering::Relaxed);
        Some(StateToWrite {
            started,
            number,
            doc: self.snapshot(),
            store: self.state.clone(),
            last_written: self.last_written.clone(),
        })
    }

    /// Clear the poison of every context map a panic left poisoned (#1178 follow-up),
    /// logged once per poisoning. Their writers skip a poisoned lock (`if let
    /// Ok(..) = .write()`, `.write().ok()?`), so a poisoned map froze at the panic:
    /// sessions created after it were never recorded, removals were dropped, and with
    /// the durable state off (the default) nothing else ever cleared it. A `HashMap` a
    /// panic interrupted is still a valid map. Takes no lock, so it is safe wherever
    /// `persist` is called.
    pub fn heal_poisoned_maps(&self) {
        fn heal<T>(lock: &RwLock<T>, what: &str) {
            if lock.is_poisoned() {
                log::error!(
                    "SMF state: the {what} lock was poisoned (a panic while it was held); \
                     the poison is cleared so its writers resume"
                );
                lock.clear_poison();
            }
        }
        heal(&self.smf_ue_list, "smf_ue_list");
        heal(&self.sess_list, "sess_list");
        heal(&self.bearer_list, "bearer_list");
        heal(&self.pf_list, "pf_list");
        heal(&self.mbs_sess_list, "mbs_sess_list");
        heal(&self.supi_hash, "supi_hash");
        heal(&self.imsi_hash, "imsi_hash");
        heal(&self.ipv4_hash, "ipv4_hash");
        heal(&self.ipv6_hash, "ipv6_hash");
        heal(&self.smf_n4_seid_hash, "smf_n4_seid_hash");
        heal(&self.s5c_teid_hash, "s5c_teid_hash");
        heal(&self.n1n2message_hash, "n1n2message_hash");
        heal(&self.tmgi_hash, "tmgi_hash");
        heal(&self.pfcp_sessions, "pfcp_sessions");
        heal(&self.upf_ul_endpoints, "upf_ul_endpoints");
        heal(&self.cp_n4_seids, "cp_n4_seids");
        heal(&self.far_peers, "far_peers");
        heal(&self.failed_up_paths, "failed_up_paths");
        heal(&self.session_upfs, "session_upfs");
        heal(&self.iupf_legs, "iupf_legs");
        heal(&self.policy_bindings, "policy_bindings");
        heal(&self.unrestorable_sessions, "unrestorable_sessions");
    }

    /// Check if context is initialized
    pub fn is_initialized(&self) -> bool {
        self.initialized.load(Ordering::SeqCst)
    }

    /// Generate next N4 SEID
    fn next_n4_seid(&self) -> u64 {
        self.n4_seid_generator.fetch_add(1, Ordering::SeqCst)
    }

    /// #2161: the next N4 SEID whose low 32 bits are usable as this node's
    /// S5/S8-C TEID: non-zero (TS 29.274 §5.5.2: TEID 0 addresses no session)
    /// and held by no live session. Under a boot epoch (`begin_boot_epoch`) the
    /// generator starts at `epoch << 32`, whose low 32 bits are 0, and two
    /// SEIDs 2^32 apart would share a TEID.
    fn next_n4_seid_with_teid(&self, teids: &HashMap<u32, u64>) -> u64 {
        loop {
            let seid = self.next_n4_seid();
            let teid = seid as u32;
            if teid != 0 && !teids.contains_key(&teid) {
                return seid;
            }
        }
    }

    // ========================================================================
    // UE Management
    // ========================================================================

    /// Whether `held` records fill `max`; then the refusal is counted and logged.
    fn at_limit(held: usize, max: usize, kind: crate::session_metrics::Limit) -> bool {
        if held < max {
            return false;
        }
        crate::session_metrics::observe_limit(kind);
        log::error!(
            "All {max} {} contexts are in use (the limits follow from global.max.ue)",
            kind.name()
        );
        true
    }

    /// The UE of `supi`, added when there is none. No limit.
    fn supi_ue_id(
        &self,
        ues: &mut HashMap<u64, SmfUe>,
        supi_hash: &mut HashMap<String, u64>,
        supi: &str,
    ) -> u64 {
        if let Some(id) = supi_hash.get(supi) {
            return *id;
        }
        let id = self.next_ue_id.fetch_add(1, Ordering::SeqCst) as u64;
        let mut ue = SmfUe::new(id);
        ue.supi = Some(supi.to_string());
        supi_hash.insert(supi.to_string(), id);
        ues.insert(id, ue);
        log::debug!("SMF UE added (id={id})");
        id
    }

    /// The UE of `imsi`, added when there is none. No limit.
    fn imsi_ue_id(
        &self,
        ues: &mut HashMap<u64, SmfUe>,
        imsi_hash: &mut HashMap<Vec<u8>, u64>,
        imsi: &[u8],
    ) -> u64 {
        if let Some(id) = imsi_hash.get(imsi) {
            return *id;
        }
        let id = self.next_ue_id.fetch_add(1, Ordering::SeqCst) as u64;
        let mut ue = SmfUe::new(id);
        ue.imsi = imsi.to_vec();
        ue.imsi_bcd = Self::buffer_to_bcd(imsi);
        imsi_hash.insert(imsi.to_vec(), id);
        ues.insert(id, ue);
        log::debug!("SMF UE added (id={id})");
        id
    }

    /// Set the limit of UEs; the one of before.
    #[cfg(test)]
    pub(crate) fn set_max_ue_for_test(&mut self, ues: usize) -> usize {
        std::mem::replace(&mut self.max_num_of_ue, ues)
    }

    /// Whether there is room for one more session, and for its UE if that is new.
    fn has_room(&self, sessions: usize, ues: usize, new_ue: bool) -> bool {
        use crate::session_metrics::Limit;
        if Self::at_limit(sessions, self.max_num_of_sess, Limit::Session) {
            return false;
        }
        !new_ue || !Self::at_limit(ues, self.max_num_of_ue, Limit::Ue)
    }

    /// A UE without a session. Tests only: [`Self::sm_context_add`] and
    /// [`Self::pdn_connection_add`] add a UE with its first session.
    #[cfg(test)]
    pub fn ue_add_by_supi(&self, supi: &str) -> Option<SmfUe> {
        let mut smf_ue_list = self.smf_ue_list.write().ok()?;
        let mut supi_hash = self.supi_hash.write().ok()?;
        self.has_room(0, smf_ue_list.len(), true).then_some(())?;
        let id = self.supi_ue_id(&mut smf_ue_list, &mut supi_hash, supi);
        smf_ue_list.get(&id).cloned()
    }

    #[cfg(test)]
    pub fn ue_add_by_imsi(&self, imsi: &[u8]) -> Option<SmfUe> {
        let mut smf_ue_list = self.smf_ue_list.write().ok()?;
        let mut imsi_hash = self.imsi_hash.write().ok()?;
        self.has_room(0, smf_ue_list.len(), true).then_some(())?;
        let id = self.imsi_ue_id(&mut smf_ue_list, &mut imsi_hash, imsi);
        smf_ue_list.get(&id).cloned()
    }

    /// Convert binary buffer to BCD string
    fn buffer_to_bcd(buf: &[u8]) -> String {
        let mut result = String::new();
        for byte in buf {
            let low = byte & 0x0f;
            let high = (byte >> 4) & 0x0f;
            if low < 10 {
                result.push((b'0' + low) as char);
            }
            if high < 10 {
                result.push((b'0' + high) as char);
            }
        }
        result
    }

    /// Remove a UE by ID
    #[cfg(test)]
    pub fn ue_remove(&self, id: u64) -> Option<SmfUe> {
        let ue = self.ue_find_by_id(id)?;
        // The record goes with the last session. A UE without one is removed here.
        self.sess_remove_all_for_ue(id);
        let mut smf_ue_list = self.smf_ue_list.write().ok()?;
        let mut supi_hash = self.supi_hash.write().ok()?;
        let mut imsi_hash = self.imsi_hash.write().ok()?;
        if smf_ue_list.remove(&id).is_some() {
            if let Some(supi) = &ue.supi {
                supi_hash.remove(supi);
            }
            imsi_hash.remove(&ue.imsi);
        }
        Some(ue)
    }

    /// Remove all UEs
    pub fn ue_remove_all(&self) {
        if let (Ok(mut smf_ue_list), Ok(mut supi_hash), Ok(mut imsi_hash)) = (
            self.smf_ue_list.write(),
            self.supi_hash.write(),
            self.imsi_hash.write(),
        ) {
            smf_ue_list.clear();
            supi_hash.clear();
            imsi_hash.clear();
        }

        // Clear sessions, bearers, and PFs
        if let Ok(mut sess_list) = self.sess_list.write() {
            sess_list.clear();
        }
        if let Ok(mut bearer_list) = self.bearer_list.write() {
            bearer_list.clear();
        }
        if let Ok(mut pf_list) = self.pf_list.write() {
            pf_list.clear();
        }
        // Clear hash tables
        if let Ok(mut ipv4_hash) = self.ipv4_hash.write() {
            ipv4_hash.clear();
        }
        if let Ok(mut ipv6_hash) = self.ipv6_hash.write() {
            ipv6_hash.clear();
        }
        if let Ok(mut smf_n4_seid_hash) = self.smf_n4_seid_hash.write() {
            smf_n4_seid_hash.clear();
        }
        if let Ok(mut s5c_teid_hash) = self.s5c_teid_hash.write() {
            s5c_teid_hash.clear();
        }
        if let Ok(mut n1n2message_hash) = self.n1n2message_hash.write() {
            n1n2message_hash.clear();
        }
    }

    /// Find UE by SUPI
    pub fn ue_find_by_supi(&self, supi: &str) -> Option<SmfUe> {
        // Lock order smf_ue_list < supi_hash (matches ue_add_by_supi/ue_remove);
        // taking supi_hash first would be an AB-BA deadlock vs the mutation paths.
        let smf_ue_list = self.smf_ue_list.read().ok()?;
        let supi_hash = self.supi_hash.read().ok()?;
        supi_hash
            .get(supi)
            .and_then(|&id| smf_ue_list.get(&id).cloned())
    }

    /// Find UE by IMSI
    pub fn ue_find_by_imsi(&self, imsi: &[u8]) -> Option<SmfUe> {
        // Lock order smf_ue_list < imsi_hash (matches ue_add_by_imsi/ue_remove).
        let smf_ue_list = self.smf_ue_list.read().ok()?;
        let imsi_hash = self.imsi_hash.read().ok()?;
        imsi_hash
            .get(imsi)
            .and_then(|&id| smf_ue_list.get(&id).cloned())
    }

    /// Find a UE by its IMSI digits, as the S5/S8 path renders them in `imsi_bcd` (#475).
    ///
    /// The SBI side names a UE by SUPI (`imsi-<digits>`) and the S5/S8 side by the IMSI IE's
    /// BCD octets; an EPS→5GS handover is where the two meet, so the comparison is on the
    /// decoded digits rather than on either encoding.
    pub fn ue_find_by_imsi_bcd(&self, digits: &str) -> Option<SmfUe> {
        let smf_ue_list = self.smf_ue_list.read().ok()?;
        smf_ue_list
            .values()
            .find(|ue| ue.imsi_bcd == digits)
            .cloned()
    }

    /// Find UE by ID
    pub fn ue_find_by_id(&self, id: u64) -> Option<SmfUe> {
        let smf_ue_list = self.smf_ue_list.read().ok()?;
        smf_ue_list.get(&id).cloned()
    }

    /// Change UE `id` in place under the UE list's write lock (#2291); see
    /// [`Self::sess_modify`]. A UE removed meanwhile is not resurrected (`None`).
    /// `f` must not call back into the context.
    pub fn ue_modify<R>(&self, id: u64, f: impl FnOnce(&mut SmfUe) -> R) -> Option<R> {
        let mut list = self.smf_ue_list.write().ok()?;
        let ue = list.get_mut(&id)?;
        let r = f(ue);
        ue.id = id;
        Some(r)
    }

    /// Write a whole UE copy back (tests only, #2291; see `sess_update`).
    #[cfg(test)]
    pub fn ue_update(&self, ue: &SmfUe) -> bool {
        if let Ok(mut smf_ue_list) = self.smf_ue_list.write() {
            if let Some(existing) = smf_ue_list.get_mut(&ue.id) {
                *existing = ue.clone();
                return true;
            }
        }
        false
    }

    /// Get number of UEs
    pub fn ue_count(&self) -> usize {
        self.smf_ue_list.read().map(|l| l.len()).unwrap_or(0)
    }

    // ========================================================================
    // Session Management
    // ========================================================================

    /// Add the session of a new SM context, and its UE if this is its first session.
    ///
    /// Both under one set of locks: a UE's record goes with its last session, so a UE
    /// found first could be gone before its session is added. `None` at a limit; then
    /// nothing is added.
    pub fn sm_context_add(&self, supi: &str, psi: u8) -> Option<SmfSess> {
        let mut sess_list = self.sess_list.write().ok()?;
        let mut smf_n4_seid_hash = self.smf_n4_seid_hash.write().ok()?;
        let mut s5c_teid_hash = self.s5c_teid_hash.write().ok()?;
        let mut smf_ue_list = self.smf_ue_list.write().ok()?;
        let mut supi_hash = self.supi_hash.write().ok()?;

        let new_ue = !supi_hash.contains_key(supi);
        self.has_room(sess_list.len(), smf_ue_list.len(), new_ue)
            .then_some(())?;
        let ue_id = self.supi_ue_id(&mut smf_ue_list, &mut supi_hash, supi);
        let mut sess = self.new_session(&s5c_teid_hash, ue_id);
        sess.psi = psi;
        let reference = mint_sm_context_ref(sess.index);
        sess.smf_n4_seid = derive_cp_n4_seid(&reference);
        sess.sm_context_ref = Some(reference);

        smf_n4_seid_hash.insert(sess.smf_n4_seid, sess.id);
        s5c_teid_hash.insert(sess.smf_n4_teid, sess.id);
        let ue = smf_ue_list.get_mut(&ue_id)?;
        ue.sess_ids.push(sess.id);
        sess_list.insert(sess.id, sess.clone());
        log::debug!("[psi={psi}] SMF session added (id={})", sess.id);
        Some(sess)
    }

    /// The same for a PDN connection on S5/S8.
    pub fn pdn_connection_add(
        &self,
        imsi: &[u8],
        apn: &str,
        rat_type: u8,
    ) -> Option<(SmfUe, SmfSess)> {
        let mut sess_list = self.sess_list.write().ok()?;
        let mut smf_n4_seid_hash = self.smf_n4_seid_hash.write().ok()?;
        let mut s5c_teid_hash = self.s5c_teid_hash.write().ok()?;
        let mut smf_ue_list = self.smf_ue_list.write().ok()?;
        let mut imsi_hash = self.imsi_hash.write().ok()?;

        let new_ue = !imsi_hash.contains_key(imsi);
        self.has_room(sess_list.len(), smf_ue_list.len(), new_ue)
            .then_some(())?;
        let ue_id = self.imsi_ue_id(&mut smf_ue_list, &mut imsi_hash, imsi);
        let mut sess = self.new_session(&s5c_teid_hash, ue_id);
        sess.epc = true;
        sess.session_name = Some(apn.to_string());
        sess.gtp_rat_type = rat_type;

        smf_n4_seid_hash.insert(sess.smf_n4_seid, sess.id);
        s5c_teid_hash.insert(sess.smf_n4_teid, sess.id);
        let ue = smf_ue_list.get_mut(&ue_id)?;
        ue.sess_ids.push(sess.id);
        let ue = ue.clone();
        sess_list.insert(sess.id, sess.clone());
        log::debug!("[apn={apn}] SMF session added (id={})", sess.id);
        Some((ue, sess))
    }

    /// A session's record with identifiers of its own.
    fn new_session(&self, s5c_teid_hash: &HashMap<u32, u64>, ue_id: u64) -> SmfSess {
        let index = self.sess_index.fetch_add(1, Ordering::SeqCst) as u32;
        self.session_with_index(s5c_teid_hash, ue_id, index)
    }

    fn session_with_index(
        &self,
        s5c_teid_hash: &HashMap<u32, u64>,
        ue_id: u64,
        index: u32,
    ) -> SmfSess {
        let id = self.next_sess_id.fetch_add(1, Ordering::SeqCst) as u64;
        let mut sess = SmfSess::new(id, index, ue_id);
        sess.smf_n4_seid = self.next_n4_seid_with_teid(s5c_teid_hash);
        sess.smf_n4_teid = sess.smf_n4_seid as u32;
        sess.charging.id = index;
        sess
    }

    /// The UE and session records of the bindings a snapshot had (#3261), which are not
    /// in it themselves. They count for the limits, and are kept above them.
    ///
    /// The user plane is taken as active when the UPF forwards to a GTP-U peer, or when
    /// the snapshot is from before it had the peers (`far_peers` is `None`).
    fn restore_sessions(
        &self,
        bindings: &HashMap<String, PolicyBinding>,
        cp_n4_seids: &HashMap<String, u64>,
        far_peers: Option<&HashMap<String, std::collections::BTreeMap<u32, FarPeer>>>,
    ) {
        let (
            Ok(mut sess_list),
            Ok(mut smf_n4_seid_hash),
            Ok(mut s5c_teid_hash),
            Ok(mut ipv4_hash),
            Ok(mut ipv6_hash),
            Ok(mut smf_ue_list),
            Ok(mut supi_hash),
        ) = (
            self.sess_list.write(),
            self.smf_n4_seid_hash.write(),
            self.s5c_teid_hash.write(),
            self.ipv4_hash.write(),
            self.ipv6_hash.write(),
            self.smf_ue_list.write(),
            self.supi_hash.write(),
        )
        else {
            return;
        };
        for (reference, b) in bindings {
            let Some(index) = sm_context_ref_index(reference) else {
                continue;
            };
            let ue_id = self.supi_ue_id(&mut smf_ue_list, &mut supi_hash, &b.supi);
            let mut sess = self.session_with_index(&s5c_teid_hash, ue_id, index);
            sess.psi = b.psi;
            sess.sm_context_ref = Some(reference.clone());
            let seid = cp_n4_seids.get(reference).copied();
            sess.smf_n4_seid = seid.unwrap_or_else(|| derive_cp_n4_seid(reference));
            sess.describe(b);
            sess.establishment_accept_sent = true;
            let forwards = far_peers.is_none_or(|m| {
                m.get(reference)
                    .is_some_and(|fars| fars.values().any(|p| p.forwarding))
            });
            if forwards {
                sess.up_cnx_state = UpCnxState::Activated;
            }
            sess.up_cnx_restored = true;
            if b.ue_ip != [0; 4] {
                let ip = Ipv4Addr::from(b.ue_ip);
                sess.set_ipv4_addr(ip);
                ipv4_hash.insert(u32::from(ip), sess.id);
            }
            if let Some(prefix) = b.ue_ipv6 {
                sess.set_ipv6_prefix(64, prefix);
                ipv6_hash.insert(first_64(prefix), sess.id);
            }
            smf_n4_seid_hash.insert(sess.smf_n4_seid, sess.id);
            s5c_teid_hash.insert(sess.smf_n4_teid, sess.id);
            if let Some(ue) = smf_ue_list.get_mut(&ue_id) {
                ue.sess_ids.push(sess.id);
            }
            sess_list.insert(sess.id, sess);
        }
    }

    /// Add a session to the UE `smf_ue_id`. Tests only, see [`Self::sm_context_add`].
    #[cfg(test)]
    pub fn sess_add_by_psi(&self, smf_ue_id: u64, psi: u8) -> Option<SmfSess> {
        let supi = self.ue_find_by_id(smf_ue_id)?.supi?;
        self.sm_context_add(&supi, psi)
    }

    /// Add a PDN connection to the UE `smf_ue_id`, which may be one with a SUPI. Tests
    /// only, see [`Self::pdn_connection_add`].
    #[cfg(test)]
    pub fn sess_add_by_apn(&self, smf_ue_id: u64, apn: &str, rat_type: u8) -> Option<SmfSess> {
        let mut ue = self.ue_find_by_id(smf_ue_id)?;
        if ue.imsi.is_empty() {
            ue.imsi = ue.supi.as_ref()?.as_bytes().to_vec();
            self.imsi_hash.write().ok()?.insert(ue.imsi.clone(), ue.id);
            self.ue_update(&ue);
        }
        let (_, sess) = self.pdn_connection_add(&ue.imsi, apn, rat_type)?;
        Some(sess)
    }

    /// Remove a session by ID
    pub fn sess_remove(&self, id: u64) -> Option<SmfSess> {
        // First, remove all bearers for this session (must be done before acquiring session locks)
        self.bearer_remove_all_for_sess(id);

        // Issue #191: scoped so every guard is dropped before `persist` runs --
        // `persist` re-reads the IPv4 pool bitmap and neither `RwLock` nor `Mutex`
        // is reentrant. The `?` operators inside still return early from
        // `sess_remove`, which is the pre-#191 behaviour and needs no persist
        // because nothing was removed.
        let removed = {
            // Now remove the session itself
            let mut sess_list = self.sess_list.write().ok()?;
            let mut smf_n4_seid_hash = self.smf_n4_seid_hash.write().ok()?;
            let mut s5c_teid_hash = self.s5c_teid_hash.write().ok()?;
            let mut ipv4_hash = self.ipv4_hash.write().ok()?;
            let mut ipv6_hash = self.ipv6_hash.write().ok()?;
            let mut n1n2message_hash = self.n1n2message_hash.write().ok()?;
            let mut smf_ue_list = self.smf_ue_list.write().ok()?;
            let mut supi_hash = self.supi_hash.write().ok()?;
            let mut imsi_hash = self.imsi_hash.write().ok()?;

            match sess_list.remove(&id) {
                Some(sess) => {
                    smf_n4_seid_hash.remove(&sess.smf_n4_seid);
                    if s5c_teid_hash.get(&sess.smf_n4_teid) == Some(&id) {
                        s5c_teid_hash.remove(&sess.smf_n4_teid);
                    }

                    if let Some(addr) = sess.ipv4_addr {
                        ipv4_hash.remove(&u32::from(addr));
                        self.ipv4_pool.release(addr);
                    }
                    if let Some((_, addr)) = sess.ipv6_prefix {
                        ipv6_hash.remove(&first_64(addr));
                        self.ipv6_pool.release(addr);
                    }
                    if let Some(ref location) = sess.paging_n1n2message_location {
                        n1n2message_hash.remove(location);
                    }

                    // Remove session ID from UE
                    let last = smf_ue_list.get_mut(&sess.smf_ue_id).is_some_and(|ue| {
                        ue.sess_ids.retain(|&sid| sid != id);
                        ue.sess_ids.is_empty()
                    });
                    // #3258: the UE's record goes with its last session.
                    if last {
                        if let Some(ue) = smf_ue_list.remove(&sess.smf_ue_id) {
                            if let Some(supi) = &ue.supi {
                                supi_hash.remove(supi);
                            }
                            imsi_hash.remove(&ue.imsi);
                        }
                    }

                    log::info!("[Removed] SMF session (id={}, psi={})", id, sess.psi);
                    Some(sess)
                }
                None => None,
            }
        };
        crate::close_router(removed.as_ref().and_then(|s| s.router));
        // Issue #191: a released address that is not persisted stays held in the
        // snapshot forever, which leaks the pool across restarts.
        if removed.is_some() {
            self.persist();
        }
        removed
    }

    /// Remove all sessions for a UE
    #[cfg(test)]
    fn sess_remove_all_for_ue(&self, smf_ue_id: u64) {
        let sess_ids: Vec<u64> = {
            if let Ok(sess_list) = self.sess_list.read() {
                sess_list
                    .values()
                    .filter(|s| s.smf_ue_id == smf_ue_id)
                    .map(|s| s.id)
                    .collect()
            } else {
                return;
            }
        };
        for id in sess_ids {
            self.sess_remove(id);
        }
    }

    /// Find session by ID
    pub fn sess_find_by_id(&self, id: u64) -> Option<SmfSess> {
        let sess_list = self.sess_list.read().ok()?;
        sess_list.get(&id).cloned()
    }

    /// Find session by index
    pub fn sess_find_by_index(&self, index: u32) -> Option<SmfSess> {
        let sess_list = self.sess_list.read().ok()?;
        sess_list.values().find(|s| s.index == index).cloned()
    }

    /// Find session by TEID
    /// The session this node's S5/S8-C TEID `teid` addresses (#2161: by the
    /// TEID index, not `teid as u64` taken for a SEID, which stops matching once
    /// a boot epoch moves the SEIDs above 2^32).
    pub fn sess_find_by_teid(&self, teid: u32) -> Option<SmfSess> {
        // Lock order sess_list < s5c_teid_hash (matches sess_add_*/sess_remove).
        let sess_list = self.sess_list.read().ok()?;
        let s5c_teid_hash = self.s5c_teid_hash.read().ok()?;
        s5c_teid_hash
            .get(&teid)
            .and_then(|&id| sess_list.get(&id).cloned())
    }

    /// Find session by SEID
    pub fn sess_find_by_seid(&self, seid: u64) -> Option<SmfSess> {
        // Lock order sess_list < smf_n4_seid_hash (matches sess_add_*/sess_remove).
        let sess_list = self.sess_list.read().ok()?;
        let smf_n4_seid_hash = self.smf_n4_seid_hash.read().ok()?;
        smf_n4_seid_hash
            .get(&seid)
            .and_then(|&id| sess_list.get(&id).cloned())
    }

    /// Find the session whose SM context reference satisfies `matches` (#540).
    pub fn sess_find_by(&self, matches: impl Fn(&SmfSess) -> bool) -> Option<SmfSess> {
        let sess_list = self.sess_list.read().ok()?;
        sess_list.values().find(|s| matches(s)).cloned()
    }

    /// Every session satisfying `matches` (#687: the EPC PDN connections a restarted
    /// PGW-U no longer holds).
    pub fn sess_find_all_by(&self, matches: impl Fn(&SmfSess) -> bool) -> Vec<SmfSess> {
        match self.sess_list.read() {
            Ok(sess_list) => sess_list.values().filter(|s| matches(s)).cloned().collect(),
            Err(_) => Vec::new(),
        }
    }

    /// Find session by APN (EPC)
    pub fn sess_find_by_apn(&self, smf_ue_id: u64, apn: &str, rat_type: u8) -> Option<SmfSess> {
        let sess_list = self.sess_list.read().ok()?;
        sess_list
            .values()
            .find(|s| {
                s.smf_ue_id == smf_ue_id
                    && s.session_name.as_deref() == Some(apn)
                    && s.gtp_rat_type == rat_type
            })
            .cloned()
    }

    /// Find session by PSI (5GC)
    pub fn sess_find_by_psi(&self, smf_ue_id: u64, psi: u8) -> Option<SmfSess> {
        let sess_list = self.sess_list.read().ok()?;
        sess_list
            .values()
            .find(|s| s.smf_ue_id == smf_ue_id && s.psi == psi)
            .cloned()
    }

    /// Find session by charging ID
    pub fn sess_find_by_charging_id(&self, charging_id: u32) -> Option<SmfSess> {
        self.sess_find_by_index(charging_id)
    }

    /// Find session by SM context ref
    pub fn sess_find_by_sm_context_ref(&self, sm_context_ref: &str) -> Option<SmfSess> {
        // #1860: the whole reference must match, not only its index, or the random
        // part would be decoration and `7-anything` would resolve session 7.
        self.sess_find_by_index(sm_context_ref_index(sm_context_ref)?)
            .filter(|s| match s.sm_context_ref.as_deref() {
                Some(own) => own == sm_context_ref,
                // A session given no reference yet (an EPC PDN connection) answers
                // to its bare index only, as before.
                None => !sm_context_ref.contains('-'),
            })
    }

    /// Find session by IPv4 address
    pub fn sess_find_by_ipv4(&self, addr: Ipv4Addr) -> Option<SmfSess> {
        // Lock order sess_list < ipv4_hash (matches sess_remove/sess_modify).
        let sess_list = self.sess_list.read().ok()?;
        let ipv4_hash = self.ipv4_hash.read().ok()?;
        ipv4_hash
            .get(&u32::from(addr))
            .and_then(|&id| sess_list.get(&id).cloned())
    }

    /// Find session by IPv6 prefix
    pub fn sess_find_by_ipv6(&self, addr: &[u8; 8]) -> Option<SmfSess> {
        // Lock order sess_list < ipv6_hash (matches sess_remove/sess_modify).
        let sess_list = self.sess_list.read().ok()?;
        let ipv6_hash = self.ipv6_hash.read().ok()?;
        ipv6_hash
            .get(addr)
            .and_then(|&id| sess_list.get(&id).cloned())
    }

    /// Find session by paging N1N2 message location
    pub fn sess_find_by_paging_n1n2message_location(&self, location: &str) -> Option<SmfSess> {
        // Lock order sess_list < n1n2message_hash (matches sess_remove/sess_modify/
        // sess_set_paging_n1n2message_location).
        let sess_list = self.sess_list.read().ok()?;
        let n1n2message_hash = self.n1n2message_hash.read().ok()?;
        n1n2message_hash
            .get(location)
            .and_then(|&id| sess_list.get(&id).cloned())
    }

    /// Change session `id` in place, under the session list's write lock, and keep the
    /// IPv4, IPv6 and N1N2-location indexes in step with what `f` changed (#2291).
    ///
    /// The way to update a session: a task that takes a copy (`sess_find_*`), awaits
    /// (a PFCP round trip, an SBI call) and then writes the whole copy back reverts
    /// whatever another task changed meanwhile (a report, a release, a
    /// modification). Here only the fields `f` touches change. A session removed
    /// meanwhile is not found, so it is never resurrected; `None` is returned.
    ///
    /// `f` runs with the session list and the three indexes locked, so it must not
    /// call back into the context, and it cannot await.
    pub fn sess_modify<R>(&self, id: u64, f: impl FnOnce(&mut SmfSess) -> R) -> Option<R> {
        let (mut sess_list, mut ipv4_hash, mut ipv6_hash, mut n1n2message_hash) = (
            self.sess_list.write().ok()?,
            self.ipv4_hash.write().ok()?,
            self.ipv6_hash.write().ok()?,
            self.n1n2message_hash.write().ok()?,
        );
        let sess = sess_list.get_mut(&id)?;
        let (ipv4, ipv6, location) = (
            sess.ipv4_addr,
            sess.ipv6_prefix,
            sess.paging_n1n2message_location.clone(),
        );
        let state = sess.up_cnx_state;
        let r = f(sess);
        sess.up_cnx_restored &= sess.up_cnx_state == state;
        // The id is the key: `f` cannot move the session to another one.
        sess.id = id;
        if ipv4 != sess.ipv4_addr {
            if let Some(old) = ipv4 {
                ipv4_hash.remove(&u32::from(old));
            }
            if let Some(new) = sess.ipv4_addr {
                ipv4_hash.insert(u32::from(new), id);
            }
        }
        if ipv6 != sess.ipv6_prefix {
            if let Some((_, old)) = ipv6 {
                ipv6_hash.remove(&first_64(old));
            }
            if let Some((_, new)) = sess.ipv6_prefix {
                ipv6_hash.insert(first_64(new), id);
            }
        }
        if location != sess.paging_n1n2message_location {
            if let Some(old) = location {
                n1n2message_hash.remove(&old);
            }
            if let Some(ref new) = sess.paging_n1n2message_location {
                n1n2message_hash.insert(new.clone(), id);
            }
        }
        Some(r)
    }

    /// [`Self::sess_modify`] on the session `sm_context_ref` names.
    pub fn sess_modify_by_sm_context_ref<R>(
        &self,
        sm_context_ref: &str,
        f: impl FnOnce(&mut SmfSess) -> R,
    ) -> Option<R> {
        let id = self.sess_find_by_sm_context_ref(sm_context_ref)?.id;
        // Re-checked under the lock: the reference may have moved meanwhile.
        self.sess_modify(id, |s| {
            (s.sm_context_ref.as_deref() == Some(sm_context_ref)).then(|| f(s))
        })
        .flatten()
    }

    /// Write a whole session copy back (tests only, #2291): outside tests a copy
    /// written back whole is a lost update, so production code uses
    /// [`Self::sess_modify`].
    #[cfg(test)]
    pub fn sess_update(&self, sess: &SmfSess) -> bool {
        self.sess_modify(sess.id, |existing| *existing = sess.clone())
            .is_some()
    }

    /// Set paging N1N2 message location for session
    pub fn sess_set_paging_n1n2message_location(&self, sess_id: u64, location: &str) -> bool {
        if let (Ok(mut sess_list), Ok(mut n1n2message_hash)) =
            (self.sess_list.write(), self.n1n2message_hash.write())
        {
            if let Some(sess) = sess_list.get_mut(&sess_id) {
                // Remove old location from hash
                if let Some(ref old_loc) = sess.paging_n1n2message_location {
                    n1n2message_hash.remove(old_loc);
                }
                // Set new location
                sess.paging_n1n2message_location = Some(location.to_string());
                n1n2message_hash.insert(location.to_string(), sess_id);
                return true;
            }
        }
        false
    }

    /// Get number of sessions
    pub fn sess_count(&self) -> usize {
        self.sess_list.read().map(|l| l.len()).unwrap_or(0)
    }

    /// Get next session index (monotonically increasing, unique per SM context ref)
    pub fn next_sess_index(&self) -> u64 {
        self.sess_index.fetch_add(1, Ordering::Relaxed)
    }

    // ========================================================================
    // Bearer/QoS Flow Management
    // ========================================================================

    /// Add a new QoS flow (5GC)
    pub fn qos_flow_add(&self, sess_id: u64) -> Option<SmfBearer> {
        let mut bearer_list = self.bearer_list.write().ok()?;
        let mut sess_list = self.sess_list.write().ok()?;

        if bearer_list.len() >= self.max_num_of_bearer {
            log::error!(
                "Maximum number of bearers [{}] reached",
                self.max_num_of_bearer
            );
            return None;
        }

        let id = self.next_bearer_id.fetch_add(1, Ordering::SeqCst) as u64;
        let bearer = SmfBearer::new(id, sess_id);

        bearer_list.insert(id, bearer.clone());

        // Add bearer ID to session
        if let Some(sess) = sess_list.get_mut(&sess_id) {
            sess.bearer_ids.push(id);
        }

        log::debug!("[sess_id={sess_id}] QoS flow added (id={id})");
        Some(bearer)
    }

    /// Add a new bearer (EPC)
    pub fn bearer_add(&self, sess_id: u64) -> Option<SmfBearer> {
        self.qos_flow_add(sess_id)
    }

    /// Remove a bearer by ID
    pub fn bearer_remove(&self, id: u64) -> Option<SmfBearer> {
        // First, remove all PFs for this bearer (must be done before acquiring bearer locks)
        self.pf_remove_all_for_bearer(id);

        // Now remove the bearer itself
        let mut bearer_list = self.bearer_list.write().ok()?;
        let mut sess_list = self.sess_list.write().ok()?;

        if let Some(bearer) = bearer_list.remove(&id) {
            // Remove bearer ID from session
            if let Some(sess) = sess_list.get_mut(&bearer.sess_id) {
                sess.bearer_ids.retain(|&bid| bid != id);
            }

            log::debug!("Bearer removed (id={id})");
            return Some(bearer);
        }
        None
    }

    /// Remove all bearers for a session
    fn bearer_remove_all_for_sess(&self, sess_id: u64) {
        let bearer_ids: Vec<u64> = {
            if let Ok(bearer_list) = self.bearer_list.read() {
                bearer_list
                    .values()
                    .filter(|b| b.sess_id == sess_id)
                    .map(|b| b.id)
                    .collect()
            } else {
                return;
            }
        };
        for id in bearer_ids {
            self.bearer_remove(id);
        }
    }

    /// Find bearer by ID
    pub fn bearer_find_by_id(&self, id: u64) -> Option<SmfBearer> {
        let bearer_list = self.bearer_list.read().ok()?;
        bearer_list.get(&id).cloned()
    }

    /// Find QoS flow by ID (alias for bearer_find_by_id)
    pub fn qos_flow_find_by_id(&self, id: u64) -> Option<SmfBearer> {
        self.bearer_find_by_id(id)
    }

    /// Find QoS flow by QFI within a session
    pub fn qos_flow_find_by_qfi(&self, sess_id: u64, qfi: u8) -> Option<SmfBearer> {
        let bearer_list = self.bearer_list.read().ok()?;
        bearer_list
            .values()
            .find(|b| b.sess_id == sess_id && b.qfi == qfi)
            .cloned()
    }

    /// Find QoS flow by PCC rule ID within a session
    pub fn qos_flow_find_by_pcc_rule_id(
        &self,
        sess_id: u64,
        pcc_rule_id: &str,
    ) -> Option<SmfBearer> {
        let bearer_list = self.bearer_list.read().ok()?;
        bearer_list
            .values()
            .find(|b| b.sess_id == sess_id && b.pcc_rule_id.as_deref() == Some(pcc_rule_id))
            .cloned()
    }

    /// Find bearer by EBI within a session
    pub fn bearer_find_by_ebi(&self, sess_id: u64, ebi: u8) -> Option<SmfBearer> {
        let bearer_list = self.bearer_list.read().ok()?;
        bearer_list
            .values()
            .find(|b| b.sess_id == sess_id && b.ebi == ebi && !b.is_ebi_revoked)
            .cloned()
    }

    /// Find bearer by PCC rule name within a session
    pub fn bearer_find_by_pcc_rule_name(
        &self,
        sess_id: u64,
        pcc_rule_name: &str,
    ) -> Option<SmfBearer> {
        let bearer_list = self.bearer_list.read().ok()?;
        bearer_list
            .values()
            .find(|b| b.sess_id == sess_id && b.pcc_rule_name.as_deref() == Some(pcc_rule_name))
            .cloned()
    }

    /// Find bearer by PGW S5U TEID within a session
    pub fn bearer_find_by_pgw_s5u_teid(
        &self,
        sess_id: u64,
        pgw_s5u_teid: u32,
    ) -> Option<SmfBearer> {
        let bearer_list = self.bearer_list.read().ok()?;
        bearer_list
            .values()
            .find(|b| b.sess_id == sess_id && b.pgw_s5u_teid == pgw_s5u_teid)
            .cloned()
    }

    /// Get default bearer in session
    pub fn default_bearer_in_sess(&self, sess_id: u64) -> Option<SmfBearer> {
        // Lock order bearer_list < sess_list (matches qos_flow_add/bearer_remove,
        // which hold bearer_list while taking sess_list).
        let bearer_list = self.bearer_list.read().ok()?;
        let sess_list = self.sess_list.read().ok()?;

        if let Some(sess) = sess_list.get(&sess_id) {
            if let Some(&first_bearer_id) = sess.bearer_ids.first() {
                return bearer_list.get(&first_bearer_id).cloned();
            }
        }
        None
    }

    /// Change bearer `id` in place under the bearer list's write lock (#2291); see
    /// [`Self::sess_modify`]. A bearer removed meanwhile is not resurrected (`None`).
    /// `f` must not call back into the context.
    pub fn bearer_modify<R>(&self, id: u64, f: impl FnOnce(&mut SmfBearer) -> R) -> Option<R> {
        let mut bearer_list = self.bearer_list.write().ok()?;
        let bearer = bearer_list.get_mut(&id)?;
        let r = f(bearer);
        bearer.id = id;
        Some(r)
    }

    /// Write a whole bearer copy back (tests only, #2291; see `sess_update`).
    #[cfg(test)]
    pub fn bearer_update(&self, bearer: &SmfBearer) -> bool {
        if let Ok(mut bearer_list) = self.bearer_list.write() {
            if let Some(existing) = bearer_list.get_mut(&bearer.id) {
                *existing = bearer.clone();
                return true;
            }
        }
        false
    }

    /// Get number of bearers
    pub fn bearer_count(&self) -> usize {
        self.bearer_list.read().map(|l| l.len()).unwrap_or(0)
    }

    // ========================================================================
    // Packet Filter Management
    // ========================================================================

    /// Add a new packet filter
    pub fn pf_add(&self, bearer_id: u64) -> Option<SmfPf> {
        let mut pf_list = self.pf_list.write().ok()?;
        let mut bearer_list = self.bearer_list.write().ok()?;

        let id = self.next_pf_id.fetch_add(1, Ordering::SeqCst) as u64;
        let pf = SmfPf::new(id, bearer_id);

        pf_list.insert(id, pf.clone());

        // Add PF ID to bearer
        if let Some(bearer) = bearer_list.get_mut(&bearer_id) {
            bearer.pf_ids.push(id);
        }

        log::debug!("[bearer_id={bearer_id}] PF added (id={id})");
        Some(pf)
    }

    /// Remove a packet filter by ID
    pub fn pf_remove(&self, id: u64) -> Option<SmfPf> {
        let mut pf_list = self.pf_list.write().ok()?;
        let mut bearer_list = self.bearer_list.write().ok()?;

        if let Some(pf) = pf_list.remove(&id) {
            // Remove PF ID from bearer
            if let Some(bearer) = bearer_list.get_mut(&pf.bearer_id) {
                bearer.pf_ids.retain(|&pid| pid != id);
            }

            log::debug!("PF removed (id={id})");
            return Some(pf);
        }
        None
    }

    /// Remove all PFs for a bearer
    fn pf_remove_all_for_bearer(&self, bearer_id: u64) {
        let pf_ids: Vec<u64> = {
            if let Ok(pf_list) = self.pf_list.read() {
                pf_list
                    .values()
                    .filter(|pf| pf.bearer_id == bearer_id)
                    .map(|pf| pf.id)
                    .collect()
            } else {
                return;
            }
        };
        for id in pf_ids {
            self.pf_remove(id);
        }
    }

    /// Find PF by ID
    pub fn pf_find_by_id(&self, id: u64) -> Option<SmfPf> {
        let pf_list = self.pf_list.read().ok()?;
        pf_list.get(&id).cloned()
    }

    /// Find PF by identifier within a bearer
    pub fn pf_find_by_identifier(&self, bearer_id: u64, identifier: u8) -> Option<SmfPf> {
        let pf_list = self.pf_list.read().ok()?;
        pf_list
            .values()
            .find(|pf| pf.bearer_id == bearer_id && pf.identifier == identifier)
            .cloned()
    }

    /// Find PF by flow description within a bearer
    pub fn pf_find_by_flow(
        &self,
        bearer_id: u64,
        direction: FlowDirection,
        flow_description: &str,
    ) -> Option<SmfPf> {
        let pf_list = self.pf_list.read().ok()?;
        pf_list
            .values()
            .find(|pf| {
                pf.bearer_id == bearer_id
                    && pf.direction == direction
                    && pf.flow_description.as_deref() == Some(flow_description)
            })
            .cloned()
    }

    /// Update PF in the context
    pub fn pf_update(&self, pf: &SmfPf) -> bool {
        if let Ok(mut pf_list) = self.pf_list.write() {
            if let Some(existing) = pf_list.get_mut(&pf.id) {
                *existing = pf.clone();
                return true;
            }
        }
        false
    }

    /// Get number of PFs
    pub fn pf_count(&self) -> usize {
        self.pf_list.read().map(|l| l.len()).unwrap_or(0)
    }

    // ========================================================================
    // PCC Rule Management
    // ========================================================================

    /// Find PCC rule by ID within a session
    pub fn pcc_rule_find_by_id(&self, sess_id: u64, pcc_rule_id: &str) -> Option<PccRule> {
        let sess_list = self.sess_list.read().ok()?;
        if let Some(sess) = sess_list.get(&sess_id) {
            return sess
                .pcc_rules
                .iter()
                .find(|r| r.id.as_deref() == Some(pcc_rule_id))
                .cloned();
        }
        None
    }

    // ========================================================================
    // MBS Session Management (Rel-17 TS 23.247)
    // ========================================================================

    /// Create a new MBS session
    pub fn create_mbs_session(&self, tmgi: Tmgi, session_id: String) -> Option<MbsSession> {
        let mut mbs_sess_list = self.mbs_sess_list.write().ok()?;
        let mut tmgi_hash = self.tmgi_hash.write().ok()?;

        let id = self.next_mbs_sess_id.fetch_add(1, Ordering::SeqCst) as u64;
        let session = MbsSession::new(id, tmgi.clone(), session_id);

        tmgi_hash.insert(tmgi, id);
        mbs_sess_list.insert(id, session.clone());

        log::info!(
            "[MBS] Session created: id={} session_id={} state={:?}",
            id,
            session.session_id,
            session.state
        );
        Some(session)
    }

    /// Activate an MBS session with N4mb PFCP session
    pub fn activate_mbs_session(
        &self,
        mbs_sess_id: u64,
        multicast_addr: std::net::Ipv4Addr,
        upf_node_id: String,
        n4mb_session_id: u64,
        fteid: u32,
        transport_ip: std::net::Ipv4Addr,
    ) -> bool {
        if let Ok(mut mbs_sess_list) = self.mbs_sess_list.write() {
            if let Some(session) = mbs_sess_list.get_mut(&mbs_sess_id) {
                session.state = MbsSessionState::Active;
                session.multicast_addr = Some(multicast_addr);

                // Establish N4mb session
                session.establish_n4mb_session(upf_node_id, n4mb_session_id);
                session.activate_n4mb_session(fteid, transport_ip);

                session.updated_at = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .expect("value expected")
                    .as_secs();
                log::info!(
                    "[MBS] Session activated: id={mbs_sess_id} mcast_addr={multicast_addr} n4mb_seid={n4mb_session_id}"
                );
                return true;
            }
        }
        false
    }

    /// Release an MBS session
    pub fn release_mbs_session(&self, mbs_sess_id: u64) -> Option<MbsSession> {
        let mut mbs_sess_list = self.mbs_sess_list.write().ok()?;
        let mut tmgi_hash = self.tmgi_hash.write().ok()?;

        if let Some(mut session) = mbs_sess_list.remove(&mbs_sess_id) {
            session.state = MbsSessionState::Releasing;
            tmgi_hash.remove(&session.tmgi);
            log::info!(
                "[MBS] Session released: id={} ue_count={} session_id={}",
                mbs_sess_id,
                session.ue_count(),
                session.session_id
            );
            return Some(session);
        }
        None
    }

    /// Add a UE to an MBS session
    pub fn add_ue_to_mbs(&self, mbs_sess_id: u64, ue_id: u64) -> bool {
        if let Ok(mut mbs_sess_list) = self.mbs_sess_list.write() {
            if let Some(session) = mbs_sess_list.get_mut(&mbs_sess_id) {
                if !session.joined_ues.contains(&ue_id) {
                    session.joined_ues.push(ue_id);
                    session.updated_at = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .expect("value expected")
                        .as_secs();
                    log::debug!(
                        "[MBS] UE added to session: mbs_sess_id={} ue_id={} total_ues={}",
                        mbs_sess_id,
                        ue_id,
                        session.ue_count()
                    );
                    return true;
                }
            }
        }
        false
    }

    /// Remove a UE from an MBS session
    pub fn remove_ue_from_mbs(&self, mbs_sess_id: u64, ue_id: u64) -> bool {
        if let Ok(mut mbs_sess_list) = self.mbs_sess_list.write() {
            if let Some(session) = mbs_sess_list.get_mut(&mbs_sess_id) {
                let before = session.joined_ues.len();
                session.joined_ues.retain(|&id| id != ue_id);
                if session.joined_ues.len() < before {
                    session.updated_at = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .expect("value expected")
                        .as_secs();
                    log::debug!(
                        "[MBS] UE removed from session: mbs_sess_id={} ue_id={} total_ues={}",
                        mbs_sess_id,
                        ue_id,
                        session.ue_count()
                    );
                    return true;
                }
            }
        }
        false
    }

    /// Find MBS session by ID
    pub fn mbs_sess_find_by_id(&self, mbs_sess_id: u64) -> Option<MbsSession> {
        let mbs_sess_list = self.mbs_sess_list.read().ok()?;
        mbs_sess_list.get(&mbs_sess_id).cloned()
    }

    /// Find MBS session by TMGI
    pub fn mbs_sess_find_by_tmgi(&self, tmgi: &Tmgi) -> Option<MbsSession> {
        // Lock order mbs_sess_list < tmgi_hash (matches create_mbs_session/release_mbs_session).
        let mbs_sess_list = self.mbs_sess_list.read().ok()?;
        let tmgi_hash = self.tmgi_hash.read().ok()?;
        tmgi_hash
            .get(tmgi)
            .and_then(|&id| mbs_sess_list.get(&id).cloned())
    }

    /// Get all active MBS sessions
    pub fn mbs_sess_active_list(&self) -> Vec<MbsSession> {
        self.mbs_sess_list
            .read()
            .map(|list| list.values().filter(|s| s.is_active()).cloned().collect())
            .expect("value expected")
    }

    /// Get number of MBS sessions
    pub fn mbs_sess_count(&self) -> usize {
        self.mbs_sess_list.read().map(|l| l.len()).unwrap_or(0)
    }

    // ========================================================================
    // Utility Functions
    // ========================================================================

    /// Get instance load percentage
    pub fn get_load(&self) -> i32 {
        let ue_count = self.ue_count();
        let sess_count = self.sess_count();
        let total = ue_count + sess_count;
        let max = self.max_num_of_ue + self.max_num_of_sess;
        if max == 0 {
            return 0;
        }
        ((total * 100) / max) as i32
    }
}

impl Default for SmfContext {
    fn default() -> Self {
        Self::new()
    }
}

// ============================================================================
// Global SMF Context (Thread-safe Singleton)
// ============================================================================

/// Global SMF context
static GLOBAL_SMF_CONTEXT: std::sync::OnceLock<Arc<RwLock<SmfContext>>> =
    std::sync::OnceLock::new();

/// Get the global SMF context
pub fn smf_self() -> Arc<RwLock<SmfContext>> {
    GLOBAL_SMF_CONTEXT
        .get_or_init(|| {
            let mut ctx = SmfContext::new();
            ctx.is_global = true;
            Arc::new(RwLock::new(ctx))
        })
        .clone()
}

/// Initialize the global SMF context
pub fn smf_context_init(max_ue: usize, max_sess: usize, max_bearer: usize) {
    // #779: not a wipe (`SmfContext::init` is idempotent; only `fini` clears), but
    // every test that calls this goes on to read or write the process-wide context,
    // and under the #308 rule those readers and writers hold the ambient lock. This
    // makes the serial CI run name a test that forgets it.
    #[cfg(test)]
    require_test_lock(
        &PROCESS_STATE_TEST_LOCK,
        "PROCESS_STATE_TEST_LOCK",
        "smf_context_init (a test that then uses the process-wide SMF context)",
    );
    // In a test binary the context is one per process and `init` takes the first
    // caller's limits, while every test adds its own UEs and sessions to it. With
    // 64 UEs, the tests of #928, #941 and #912 together ran out, and whichever test
    // came late failed to register a UE. A test's limits say nothing about the
    // process's, so a test binary gets room for all of them.
    #[cfg(test)]
    let (max_ue, max_sess, max_bearer) =
        (max_ue.max(4096), max_sess.max(8192), max_bearer.max(16384));
    let ctx = smf_self();
    if let Ok(mut context) = ctx.write() {
        context.init(max_ue, max_sess, max_bearer);
    };
}

/// The ONE agreement about this process's ambient SMF state, for tests (#308).
///
/// Four globals are involved and they cannot be guarded separately, because the
/// production paths under test read all four together:
/// - [`GLOBAL_SMF_CONTEXT`] — its UE, session, bearer, policy-binding and PFCP-session
///   maps are shared by every test in the process. (`SmfContext::init`, which
///   [`smf_context_init`] calls, is idempotent and clears nothing; the bulk removers
///   are `fini` and `pfcp_path::clear_pfcp_sessions`, the latter reached through the
///   PFCP teardown, #762/#779);
/// - `udm::UDM_ENABLED`, `easdf`'s config slot and `eps_iwk::EPS_IWK_ENABLED` — the
///   feature switches `handle_sm_context_create` / `_release` consult, so a sibling
///   that turns one ON changes what a create does in a test that never mentions it;
/// - the `UDM_SBI_ADDR` / `UDM_SBI_PORT` / `NRF_URI` environment — the fallback
///   `discover_udm_service_endpoint` resolves, which names one UDM for every `nudm`
///   service, so whoever wrote it last owns every sibling's UDM traffic.
///
/// Before #308 the writers of the last two were locked (three per-module
/// `SWITCH_LOCK`s plus a crate-root `UDM_ENV_TEST_LOCK`) and the READERS were not,
/// and the context wipe was not guarded at all. That asymmetry is not a smaller
/// version of the same protection, it is none: `cargo test --workspace` failed
/// about 1 run in 5 in three different tests, each one a locked writer and an
/// unlocked reader disagreeing about a global neither test names —
/// - a create-path test read a sibling's subscribed session-AMBR (40/80 Mbps) in
///   place of the config default, because the sibling's UDM switch was still on;
/// - a release-path test's `DELETE` landed on another test's recording UDM, which
///   then found it instead of its own `PUT`;
/// - a sibling `smf_context_init` cleared the policy bindings between a create and
///   the assertion that the create had stored one.
///
/// Four locks over one ambient state were four disjoint agreements: each
/// serialised its own writers and none could order a test that did not know about
/// it. This is deliberately ONE lock, declared beside the largest of the globals
/// it guards rather than inside any `mod tests`, so every module reaches the same
/// static (`pub(crate)`) instead of declaring its own — #276 showed that a second
/// lock over shared state HANGS the suite rather than merely flaking it.
///
/// Lock order, for a test that needs a UPF as well: take THIS one first, then
/// [`crate::pfcp_path::N4_TEST_LOCK`] (which
/// [`crate::pfcp_path::stand_in::associated_upf`] takes on the test's behalf and
/// holds for the life of the returned value). Every call site in the crate follows
/// that order; reversing it anywhere reintroduces a deadlock.
///
/// Sync `#[test]` functions take it with `blocking_lock()`, which is sound
/// precisely because they have no runtime to block.
///
/// #1092: releasing it checks that the test left the SMF context's UEs, sessions
/// and policy bindings as it found them ([`TestLock::with_census`]).
#[cfg(test)]
pub(crate) static PROCESS_STATE_TEST_LOCK: TestLock = TestLock::with_census();

/// #2270 (R47 on #2282): the environment knobs smfd tests set. They are read
/// on the session paths every [`PROCESS_STATE_TEST_LOCK`] holder runs, so that
/// lock owns them. `every_env_knob_a_test_sets_is_restored_2270` fails if a test
/// sets one not listed here.
#[cfg(test)]
pub(crate) const AMBIENT_ENV: &[&str] = &[
    "NRF_URI",
    "NSACF_URI",
    "PCF_URI",
    "SMF_INDIRECT_FORWARDING_TIMER_MS",
    "SMF_N2_INDIRECT_FORWARDING",
    "SMF_IWK_SNSSAI",
    "SMF_PGW_FQDN",
    "SMF_UE_UNREACHABLE_UPF_POLICY",
    "SMF_UP_PATH_FAILURE_HOLD_SECS",
    "SMF_URR_MEASUREMENT_PERIOD",
    "SMF_URR_TIME_QUOTA",
    "SMF_URR_VOLUME_QUOTA",
    "SMF_URR_VOLUME_THRESHOLD",
    "UDM_SBI_ADDR",
    "UDM_SBI_PORT",
];

/// #2270 (R47 on #2282): puts the process-globals [`PROCESS_STATE_TEST_LOCK`]
/// owns back as they were when it was made, when it drops, whether the test
/// passed or panicked. Before, a test cleared what it set only on success, so a
/// failing test left `PCF_URI` (or a UDM, a switch, an I-UPF) set and the next
/// lock holder met it.
///
/// It restores:
/// - the [`AMBIENT_ENV`] knobs;
/// - the udm, easdf and eps_iwk switches;
/// - the configured I-UPF;
/// - the up_path test hold;
/// - `smf.policy.no_pcf_listed`;
/// - amfd's PGW-discovery NRF override. No smfd production code sets that, so
///   its baseline in this binary is `None`.
///
/// It borrows the lock's guard: it can be made only while the lock is held, and
/// it drops (restores) before the lock is released. Make it right after taking
/// the lock, before the test sets anything.
///
/// REVERT-VERIFIED (knock-on): with a panic forced in
/// `a_late_create_failure_releases_the_session_without_announcing_it` right after
/// it sets `PCF_URI`, `only_the_serving_amf_..._1860` run after it still passes.
/// With that test's `AmbientRestore` removed as well, the `PCF_URI` it leaves
/// names a stopped PCF, and `_1860` fails `504 PEER_NOT_RESPONDING` (#2270).
#[cfg(test)]
#[must_use = "it restores when it drops"]
pub(crate) struct AmbientRestore<'held> {
    env: Vec<(&'static str, Option<std::ffi::OsString>)>,
    udm: bool,
    easdf: Option<crate::easdf::EasdfConfig>,
    eps_iwk: bool,
    iupf: Option<(Arc<crate::pfcp_path::PfcpClient>, Vec<String>)>,
    up_hold: Option<std::time::Duration>,
    no_pcf_listed: crate::pcf_selection::NoPcfListed,
    gbr_default_flows: Vec<crate::default_flow::GbrDefaultFlow>,
    eps_bearers_per_session: u8,
    _held: &'held TestLockGuard,
}

#[cfg(test)]
impl<'held> AmbientRestore<'held> {
    pub(crate) fn new(held: &'held TestLockGuard) -> Self {
        assert!(
            held.is_of(&PROCESS_STATE_TEST_LOCK),
            "AmbientRestore restores PROCESS_STATE_TEST_LOCK's globals: pass its guard"
        );
        Self {
            env: AMBIENT_ENV
                .iter()
                .map(|k| (*k, std::env::var_os(k)))
                .collect(),
            udm: crate::udm::enabled(),
            easdf: crate::easdf::config_for_test(),
            eps_iwk: crate::eps_iwk::enabled(),
            iupf: crate::iupf::get_for_test(),
            up_hold: crate::up_path::hold_for_test(),
            no_pcf_listed: crate::pcf_selection::no_pcf_listed(),
            gbr_default_flows: crate::default_flow::configured(),
            eps_bearers_per_session: crate::eps_flows::per_session(),
            _held: held,
        }
    }
}

#[cfg(test)]
impl Drop for AmbientRestore<'_> {
    fn drop(&mut self) {
        for (k, v) in &self.env {
            match v {
                Some(v) => std::env::set_var(k, v),
                None => std::env::remove_var(k),
            }
        }
        crate::pcf_selection::set_no_pcf_listed(self.no_pcf_listed);
        crate::default_flow::configure(std::mem::take(&mut self.gbr_default_flows));
        crate::eps_flows::configure(self.eps_bearers_per_session);
        crate::charging::configure(Default::default());
        crate::udm::set_for_test(self.udm);
        crate::easdf::set_for_test(self.easdf.take());
        crate::eps_iwk::set_for_test(self.eps_iwk);
        crate::iupf::set(self.iupf.take());
        crate::up_path::set_hold_for_test(self.up_hold);
        nextgcore_amfd::sbi_path::set_pgw_discovery_nrf_for_test(None);
    }
}

/// A test lock that knows its holder (#979).
///
/// A `tokio::sync::Mutex<()>` cannot say who holds it, so [`require_test_lock`]
/// could only ask whether ANYONE did: an unlocked test passed while a sibling held
/// the lock. This records the holder's thread. A `current_thread` test (the
/// default `#[tokio::test]`), and a sync `#[test]`, run everything, the tasks they
/// spawn included, on that thread; so does a `multi_thread` test's own body. Code on
/// a runtime worker thread (a `multi_thread` test's spawned tasks) has no holder
/// to compare with, and falls back to "someone holds it", exact in CI's serial run
/// and in the nightly parallel loop (#979 option C).
///
/// A plain `std::thread::spawn`ed thread is neither: it is not the holder and not a
/// runtime worker, so guarded code it reaches (the 5GSM timer map,
/// `teardown_association`, `smf_context_init`) is reported as unlocked, and the
/// guard aborts the run naming the test that spawned it, even while that test holds
/// the lock. Run such code on the test's own thread or in a runtime task instead
/// (#1200 review m2).
#[cfg(test)]
pub(crate) struct TestLock {
    inner: tokio::sync::Mutex<()>,
    holder: std::sync::Mutex<Option<std::thread::ThreadId>>,
    census: bool,
}

#[cfg(test)]
impl TestLock {
    /// A lock with no census on release.
    pub(crate) const fn new() -> Self {
        Self {
            inner: tokio::sync::Mutex::const_new(()),
            holder: std::sync::Mutex::new(None),
            census: false,
        }
    }

    /// A lock whose release checks the SMF context's UE, session and policy binding
    /// counts against those at acquisition (#1092): a test that leaves its UEs
    /// behind fails, by name, instead of filling the context for its successors.
    pub(crate) const fn with_census() -> Self {
        // The fields written out, not `..Self::new()` (#2388): the functional update
        // drops the rest of `new()`'s value at compile time, and `std::sync::Mutex`
        // has a destructor on macOS (pthread-backed), which a `const fn` cannot run
        // (E0493). On Linux (futex-backed) it has none, so this only broke macOS.
        Self {
            inner: tokio::sync::Mutex::const_new(()),
            holder: std::sync::Mutex::new(None),
            census: true,
        }
    }

    pub(crate) async fn lock(&'static self) -> TestLockGuard {
        let guard = self.inner.lock().await;
        TestLockGuard::new(self, guard)
    }

    /// For a sync `#[test]`, which has no runtime to block.
    pub(crate) fn blocking_lock(&'static self) -> TestLockGuard {
        let guard = self.inner.blocking_lock();
        TestLockGuard::new(self, guard)
    }

    fn holder(&self) -> Option<std::thread::ThreadId> {
        *self.holder.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn set_holder(&self, holder: Option<std::thread::ThreadId>) {
        *self.holder.lock().unwrap_or_else(|e| e.into_inner()) = holder;
    }

    /// Whether the code calling this runs on behalf of the lock's holder; see the
    /// type's doc for what the answer rests on.
    fn held_by_caller(&self) -> bool {
        if self.inner.try_lock().is_ok() {
            return false;
        }
        let me = std::thread::current();
        // A runtime worker runs any test's spawned task: only "someone holds it".
        if me.name() == Some("tokio-runtime-worker") {
            return true;
        }
        self.holder() == Some(me.id())
    }
}

/// The SMF context's UE, session and policy binding counts (#1092), and its
/// per-session maps' and armed 5GSM timers' (#1200 review m1).
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Census {
    ues: usize,
    sessions: usize,
    bindings: usize,
    pfcp_sessions: usize,
    upf_ul_endpoints: usize,
    cp_n4_seids: usize,
    far_peers: usize,
    session_upfs: usize,
    gsm_timers: usize,
}

#[cfg(test)]
impl Census {
    fn take() -> Option<Self> {
        let ctx = smf_self();
        let ctx = ctx.read().ok()?;
        let census = Self {
            ues: ctx.ue_count(),
            sessions: ctx.sess_count(),
            bindings: ctx.policy_bindings.read().ok()?.len(),
            pfcp_sessions: ctx.pfcp_sessions.read().ok()?.len(),
            upf_ul_endpoints: ctx.upf_ul_endpoints.read().ok()?.len(),
            cp_n4_seids: ctx.cp_n4_seids.read().ok()?.len(),
            far_peers: ctx.far_peers.read().ok()?.len(),
            session_upfs: ctx.session_upfs.read().ok()?.len(),
            gsm_timers: crate::gsm_timer_refs_for_test().len(),
        };
        Some(census)
    }

    fn grew_from(&self, before: &Self) -> bool {
        self.ues > before.ues
            || self.sessions > before.sessions
            || self.bindings > before.bindings
            || self.pfcp_sessions > before.pfcp_sessions
            || self.upf_ul_endpoints > before.upf_ul_endpoints
            || self.cp_n4_seids > before.cp_n4_seids
            || self.far_peers > before.far_peers
            || self.session_upfs > before.session_upfs
            || self.gsm_timers > before.gsm_timers
    }
}

/// The keys of a keyed map, for [`SeededState`]; empty when poisoned.
#[cfg(test)]
fn keys_of<K: Clone + Eq + std::hash::Hash, V>(
    map: &RwLock<HashMap<K, V>>,
) -> std::collections::HashSet<K> {
    map.read()
        .map(|m| m.keys().cloned().collect())
        .unwrap_or_default()
}

/// Removes from a keyed map every key not in `kept`, for [`SeededState`].
#[cfg(test)]
fn retain_keys<K: Eq + std::hash::Hash, V>(
    map: &RwLock<HashMap<K, V>>,
    kept: &std::collections::HashSet<K>,
) {
    if let Ok(mut m) = map.write() {
        m.retain(|k, _| kept.contains(k));
    }
}

/// The UEs, sessions and policy bindings a test seeds, removed when this drops
/// (#1092), with the per-session map entries and the armed 5GSM timers it added
/// (#1200 review m1).
///
/// Taken right after [`PROCESS_STATE_TEST_LOCK`], it records what the shared SMF
/// context already holds; on drop it removes every UE, session and policy binding
/// added since, whether the test seeded it directly, through a `seed_*` helper, or
/// by driving a handler that registered an SM context. So it does for the maps
/// keyed by SM context reference or SMF N4 SEID (`pfcp_sessions`,
/// `upf_ul_endpoints`, `cp_n4_seids`, `far_peers`, `session_upfs`), which later
/// tests sweep (#994's path failure walks `far_peers`, #1031's routing reads
/// `session_upfs`) and whose derived SEIDs collide with a later test's fixed refs,
/// and it cancels the 5GSM timers armed meanwhile, which would otherwise fire into a
/// later test. The lock serialises every writer of the context, so what was added
/// meanwhile is this test's. Declared after the lock guard, it drops first, so the
/// lock's census sees the context restored.
#[cfg(test)]
#[must_use = "the seeded state is removed when this drops"]
pub(crate) struct SeededState {
    ues: std::collections::HashSet<u64>,
    sessions: std::collections::HashSet<u64>,
    bindings: std::collections::HashSet<String>,
    pfcp_sessions: std::collections::HashSet<String>,
    upf_ul_endpoints: std::collections::HashSet<String>,
    cp_n4_seids: std::collections::HashSet<String>,
    far_peers: std::collections::HashSet<u64>,
    session_upfs: std::collections::HashSet<u64>,
    iupf_legs: std::collections::HashSet<u64>,
    gsm_timers: std::collections::HashSet<String>,
    n4_deletions: std::collections::HashSet<u64>,
}

#[cfg(test)]
impl SeededState {
    pub(crate) fn track() -> Self {
        let ctx = smf_self();
        let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
        Self {
            ues: keys_of(&ctx.smf_ue_list),
            sessions: keys_of(&ctx.sess_list),
            bindings: keys_of(&ctx.policy_bindings),
            pfcp_sessions: keys_of(&ctx.pfcp_sessions),
            upf_ul_endpoints: keys_of(&ctx.upf_ul_endpoints),
            cp_n4_seids: keys_of(&ctx.cp_n4_seids),
            far_peers: keys_of(&ctx.far_peers),
            session_upfs: keys_of(&ctx.session_upfs),
            iupf_legs: keys_of(&ctx.iupf_legs),
            gsm_timers: crate::gsm_timer_refs_for_test(),
            n4_deletions: crate::n4_release::recorded_for_test(),
        }
    }
}

#[cfg(test)]
impl Drop for SeededState {
    fn drop(&mut self) {
        let ctx = smf_self();
        let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
        // Collected first: removing takes the same maps' write locks.
        let sessions: Vec<u64> = ctx
            .sess_list
            .read()
            .map(|m| {
                m.keys()
                    .filter(|id| !self.sessions.contains(id))
                    .copied()
                    .collect()
            })
            .unwrap_or_default();
        for id in sessions {
            ctx.sess_remove(id);
        }
        let ues: Vec<u64> = ctx
            .smf_ue_list
            .read()
            .map(|m| {
                m.keys()
                    .filter(|id| !self.ues.contains(id))
                    .copied()
                    .collect()
            })
            .unwrap_or_default();
        for id in ues {
            ctx.ue_remove(id);
        }
        retain_keys(&ctx.policy_bindings, &self.bindings);
        retain_keys(&ctx.pfcp_sessions, &self.pfcp_sessions);
        retain_keys(&ctx.upf_ul_endpoints, &self.upf_ul_endpoints);
        retain_keys(&ctx.cp_n4_seids, &self.cp_n4_seids);
        retain_keys(&ctx.far_peers, &self.far_peers);
        retain_keys(&ctx.session_upfs, &self.session_upfs);
        retain_keys(&ctx.iupf_legs, &self.iupf_legs);
        crate::retain_gsm_timers_for_test(&self.gsm_timers);
        crate::n4_release::retain_for_test(&self.n4_deletions, &ctx);
    }
}

/// A held [`TestLock`]: names the holder until dropped.
#[cfg(test)]
pub(crate) struct TestLockGuard {
    lock: &'static TestLock,
    census: Option<Census>,
    _guard: tokio::sync::MutexGuard<'static, ()>,
}

#[cfg(test)]
impl TestLockGuard {
    /// #2270: whether this guard holds `lock`, for a restore that borrows it.
    pub(crate) fn is_of(&self, lock: &'static TestLock) -> bool {
        std::ptr::eq(self.lock, lock)
    }

    fn new(lock: &'static TestLock, guard: tokio::sync::MutexGuard<'static, ()>) -> Self {
        lock.set_holder(Some(std::thread::current().id()));
        let census = if lock.census { Census::take() } else { None };
        Self {
            lock,
            census,
            _guard: guard,
        }
    }
}

#[cfg(test)]
impl Drop for TestLockGuard {
    fn drop(&mut self) {
        // A failing test has already said why; its leftovers are not the news. The
        // census is taken while this thread is still the named holder: it reads the
        // 5GSM timer map, whose guard asks for exactly that.
        let after = if std::thread::panicking() {
            None
        } else {
            self.census.and_then(|_| Census::take())
        };
        // Before `_guard` unlocks, so the next holder never sees this one named.
        self.lock.set_holder(None);
        if let (Some(before), Some(after)) = (self.census, after) {
            assert!(
                !after.grew_from(&before),
                "TEST STATE LEAK (#1092): this test left SMF context state behind \
                 (before {before:?}, after {after:?}); remove the UEs, sessions, \
                 policy bindings, per-session map entries and 5GSM timers it added \
                 (see context::SeededState)"
            );
        }
    }
}

/// #723: the guard for code a test may reach only while holding `lock`.
///
/// #979: it asks whether the CALLER's test holds the lock, by the holder's thread
/// ([`TestLock`]), not whether any test does. On a runtime worker thread, where no
/// holder can be named, it falls back to "someone holds it", which is exact under
/// `--test-threads=1` (which CI runs for this crate). A legitimate caller holds the
/// lock and never trips it, in any run.
///
/// It ABORTS rather than panics. Several guarded paths run in a task the test
/// spawned (the PFCP packet pump, an SBI handler), where a panic only kills that
/// task and the test then fails later for some unrelated-looking reason, or not at
/// all. An abort fails the whole run with this message on stderr, so the offender
/// is named instead of a sibling.
#[cfg(test)]
pub(crate) fn require_test_lock(lock: &TestLock, lock_name: &str, what: &str) {
    if !lock.held_by_caller() {
        // Straight to the stderr handle: libtest captures `eprintln!`, and a
        // captured line is lost with the process.
        use std::io::Write as _;
        let _ = writeln!(
            std::io::stderr(),
            "TEST ISOLATION VIOLATION (#723): a test reached {what} without holding \
             {lock_name}; take it at the top of the test (PROCESS_STATE_TEST_LOCK first, \
             then N4_TEST_LOCK)\n{}",
            std::backtrace::Backtrace::force_capture()
        );
        std::process::abort();
    }
}

/// Read `lock` for the durable snapshot, through a poison (#1178): the data the
/// panicking writer left is what is written. Falling back to an empty map wrote that
/// over the last good snapshot.
///
/// #1178 follow-up: the poison is then cleared. Every writer of these maps skips on
/// `Err` (`if let Ok(..) = .write()`), so a map left poisoned froze at the panic:
/// sessions created after it were never recorded, released ones stayed in every later
/// snapshot. Cleared, they resume and the snapshot follows the process again. A
/// `HashMap` a panic interrupted is still a valid map. That also logs once per
/// poisoning, not at every `persist()`.
fn read_through<'a, T>(lock: &'a RwLock<T>, what: &str) -> std::sync::RwLockReadGuard<'a, T> {
    lock.read().unwrap_or_else(|poisoned| {
        log::error!(
            "SMF state: the {what} lock was poisoned (a panic while it was held); the \
             snapshot is taken through the poison, and the poison is cleared so its \
             writers resume"
        );
        lock.clear_poison();
        poisoned.into_inner()
    })
}

/// Finalize the global SMF context
pub fn smf_context_final() {
    let ctx = smf_self();
    if let Ok(mut context) = ctx.write() {
        context.fini();
    };
}

/// Get instance load (for NF instance load reporting)
pub fn smf_instance_get_load() -> i32 {
    let ctx = smf_self();
    if let Ok(context) = ctx.read() {
        return context.get_load();
    }
    0
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_smf_context_new() {
        let ctx = SmfContext::new();
        assert!(!ctx.is_initialized());
        assert_eq!(ctx.ue_count(), 0);
        assert_eq!(ctx.sess_count(), 0);
        assert_eq!(ctx.bearer_count(), 0);
    }

    /// #2164 (#2161): once durable state arms a boot epoch, the EPC SEIDs
    /// start at `epoch << 32`, so a session's S5/S8-C TEID (the SEID's low 32
    /// bits) is no longer the SEID. The session must still be found by the TEID
    /// it advertised, and that TEID must not be 0 (`epoch << 32` itself; TS
    /// 29.274 §5.5.2 reserves TEID 0 for messages that address no session).
    ///
    /// REVERT-VERIFIED: with `sess_find_by_teid` back to `sess_find_by_seid(teid
    /// as u64)`, "found by the TEID it advertised" fails; with
    /// `next_n4_seid_with_teid` back to `next_n4_seid`, the TEID is 0.
    #[test]
    fn an_epc_session_is_found_by_its_teid_under_a_boot_epoch_2164() {
        let mut ctx = SmfContext::new();
        ctx.init(16, 16, 16);
        ctx.begin_boot_epoch(0);
        let ue = ctx.ue_add_by_supi("imsi-001010000002164").unwrap();
        let sess = ctx.sess_add_by_apn(ue.id, "internet", 6).unwrap();
        assert!(sess.smf_n4_seid >= 1 << 32, "the SEID is in the boot epoch");
        assert_ne!(sess.smf_n4_teid, 0, "TEID 0 addresses no session");
        assert_eq!(
            ctx.sess_find_by_teid(sess.smf_n4_teid).map(|s| s.id),
            Some(sess.id),
            "found by the TEID it advertised"
        );
        // And a 5G session (EPS interworking reuses its TEID) likewise.
        let five_g = ctx.sess_add_by_psi(ue.id, 1).unwrap();
        assert_eq!(
            ctx.sess_find_by_teid(five_g.smf_n4_teid).map(|s| s.id),
            Some(five_g.id)
        );
    }

    /// #2184: releasing a session takes its S5/S8-C TEID out of the index
    /// itself, not merely out of reach of a lookup (which misses once the
    /// session is gone whether or not the index leaks); and once the SEID
    /// counter wraps onto that TEID's low 32 bits, a new session gets it again.
    /// A leaked entry would grow the index without bound and keep the released
    /// TEID allocated forever.
    ///
    /// REVERT-VERIFIED: with `sess_remove` leaving the TEID in the index, "the
    /// index no longer holds it" fails (a lookup-miss assertion would not:
    /// the session itself is gone either way).
    #[test]
    fn a_released_sessions_teid_leaves_the_index_and_is_reusable_2184() {
        let mut ctx = SmfContext::new();
        ctx.init(16, 16, 16);
        let ue = ctx.ue_add_by_supi("imsi-001010000002184").unwrap();
        let released = ctx.sess_add_by_apn(ue.id, "internet", 6).unwrap();
        let kept = ctx.sess_add_by_apn(ue.id, "ims", 6).unwrap();
        let teid = released.smf_n4_teid;
        assert_eq!(
            ctx.s5c_teid_hash.read().unwrap().get(&teid),
            Some(&released.id),
            "indexed while live"
        );
        ctx.sess_remove(released.id);
        {
            let index = ctx.s5c_teid_hash.read().unwrap();
            assert!(!index.contains_key(&teid), "the index no longer holds it");
            assert_eq!(index.get(&kept.smf_n4_teid), Some(&kept.id));
            assert_eq!(index.len(), 1, "only the live session is indexed");
        }
        // The counter wraps onto the released TEID's low 32 bits: it is free.
        ctx.n4_seid_generator
            .store(released.smf_n4_seid + (1 << 32), Ordering::SeqCst);
        let reused = ctx.sess_add_by_apn(ue.id, "internet", 6).unwrap();
        assert_eq!(
            reused.smf_n4_teid, teid,
            "a released TEID is allocated again"
        );
        assert_eq!(ctx.sess_find_by_teid(teid).map(|s| s.id), Some(reused.id));
    }

    /// #2164: two live sessions never share an S5/S8-C TEID, even when their
    /// SEIDs are 2^32 apart (the same low 32 bits), and a removed session's
    /// TEID stops resolving.
    ///
    /// REVERT-VERIFIED: with `next_n4_seid_with_teid` back to `next_n4_seid`,
    /// the second session gets the first's TEID and the inequality fails.
    #[test]
    fn live_sessions_never_share_an_s5c_teid_2164() {
        let mut ctx = SmfContext::new();
        ctx.init(16, 16, 16);
        let ue = ctx.ue_add_by_supi("imsi-001010000012164").unwrap();
        let first = ctx.sess_add_by_apn(ue.id, "internet", 6).unwrap();
        ctx.n4_seid_generator
            .store(first.smf_n4_seid + (1 << 32), Ordering::SeqCst);
        let second = ctx.sess_add_by_apn(ue.id, "ims", 6).unwrap();
        assert_ne!(second.smf_n4_teid, first.smf_n4_teid);
        assert_ne!(second.smf_n4_teid, 0);
        for s in [&first, &second] {
            assert_eq!(
                ctx.sess_find_by_teid(s.smf_n4_teid).map(|f| f.id),
                Some(s.id)
            );
        }
        ctx.sess_remove(first.id);
        assert!(ctx.sess_find_by_teid(first.smf_n4_teid).is_none());
        assert_eq!(
            ctx.sess_find_by_teid(second.smf_n4_teid).map(|s| s.id),
            Some(second.id)
        );
    }

    #[test]
    fn test_smf_context_init_fini() {
        let mut ctx = SmfContext::new();
        ctx.init(100, 200, 400);
        assert!(ctx.is_initialized());
        ctx.fini();
        assert!(!ctx.is_initialized());
    }

    #[test]
    fn test_ue_add_remove_by_supi() {
        let mut ctx = SmfContext::new();
        ctx.init(100, 200, 400);

        let ue = ctx.ue_add_by_supi("imsi-001010000000001").unwrap();
        assert_eq!(ue.supi.as_deref(), Some("imsi-001010000000001"));
        assert_eq!(ctx.ue_count(), 1);

        let found = ctx.ue_find_by_supi("imsi-001010000000001");
        assert!(found.is_some());

        ctx.ue_remove(ue.id);
        assert_eq!(ctx.ue_count(), 0);
    }

    #[test]
    fn test_ue_add_remove_by_imsi() {
        let mut ctx = SmfContext::new();
        ctx.init(100, 200, 400);

        let imsi = vec![0x00, 0x10, 0x10, 0x00, 0x00, 0x00, 0x00, 0x01];
        let ue = ctx.ue_add_by_imsi(&imsi).unwrap();
        assert_eq!(ctx.ue_count(), 1);

        let found = ctx.ue_find_by_imsi(&imsi);
        assert!(found.is_some());

        ctx.ue_remove(ue.id);
        assert_eq!(ctx.ue_count(), 0);
    }

    #[test]
    fn test_sess_add_remove_by_psi() {
        let mut ctx = SmfContext::new();
        ctx.init(100, 200, 400);

        let ue = ctx.ue_add_by_supi("imsi-001010000000001").unwrap();
        let sess = ctx.sess_add_by_psi(ue.id, 1).unwrap();
        assert_eq!(sess.psi, 1);
        assert_eq!(ctx.sess_count(), 1);

        let found = ctx.sess_find_by_psi(ue.id, 1);
        assert!(found.is_some());

        ctx.sess_remove(sess.id);
        assert_eq!(ctx.sess_count(), 0);
    }

    #[test]
    fn test_sess_add_remove_by_apn() {
        let mut ctx = SmfContext::new();
        ctx.init(100, 200, 400);

        let ue = ctx.ue_add_by_imsi(&[0x00, 0x10, 0x10]).unwrap();
        let sess = ctx.sess_add_by_apn(ue.id, "internet", 1).unwrap();
        assert_eq!(sess.session_name.as_deref(), Some("internet"));
        assert!(sess.epc);
        assert_eq!(ctx.sess_count(), 1);

        let found = ctx.sess_find_by_apn(ue.id, "internet", 1);
        assert!(found.is_some());

        ctx.sess_remove(sess.id);
        assert_eq!(ctx.sess_count(), 0);
    }

    #[test]
    fn test_sess_find_by_seid() {
        let mut ctx = SmfContext::new();
        ctx.init(100, 200, 400);

        let ue = ctx.ue_add_by_supi("imsi-001010000000001").unwrap();
        let sess = ctx.sess_add_by_psi(ue.id, 1).unwrap();
        let seid = sess.smf_n4_seid;

        let found = ctx.sess_find_by_seid(seid);
        assert!(found.is_some());
        assert_eq!(found.unwrap().id, sess.id);
    }

    #[test]
    fn test_bearer_add_remove() {
        let mut ctx = SmfContext::new();
        ctx.init(100, 200, 400);

        let ue = ctx.ue_add_by_supi("imsi-001010000000001").unwrap();
        let sess = ctx.sess_add_by_psi(ue.id, 1).unwrap();
        let bearer = ctx.qos_flow_add(sess.id).unwrap();
        assert_eq!(ctx.bearer_count(), 1);

        ctx.bearer_remove(bearer.id);
        assert_eq!(ctx.bearer_count(), 0);
    }

    #[test]
    fn test_pf_add_remove() {
        let mut ctx = SmfContext::new();
        ctx.init(100, 200, 400);

        let ue = ctx.ue_add_by_supi("imsi-001010000000001").unwrap();
        let sess = ctx.sess_add_by_psi(ue.id, 1).unwrap();
        let bearer = ctx.qos_flow_add(sess.id).unwrap();
        let pf = ctx.pf_add(bearer.id).unwrap();
        assert_eq!(ctx.pf_count(), 1);

        ctx.pf_remove(pf.id);
        assert_eq!(ctx.pf_count(), 0);
    }

    #[test]
    fn test_sess_ipv4_lookup() {
        let mut ctx = SmfContext::new();
        ctx.init(100, 200, 400);

        let ue = ctx.ue_add_by_supi("imsi-001010000000001").unwrap();
        let mut sess = ctx.sess_add_by_psi(ue.id, 1).unwrap();
        sess.ipv4_addr = Some("10.45.0.1".parse().unwrap());
        ctx.sess_update(&sess);

        let found = ctx.sess_find_by_ipv4("10.45.0.1".parse().unwrap());
        assert!(found.is_some());
        assert_eq!(found.unwrap().psi, 1);
    }

    /// #2291: `sess_modify` changes only what its closure touches, keeps the IPv4
    /// index in step, and does nothing to a session that is gone (no resurrection);
    /// `bearer_modify` likewise.
    #[test]
    fn modify_in_place_reindexes_and_never_resurrects_2291() {
        let mut ctx = SmfContext::new();
        ctx.init(100, 200, 400);
        let ue = ctx.ue_add_by_supi("imsi-001010000022911").unwrap();
        let sess = ctx.sess_add_by_psi(ue.id, 1).unwrap();
        let old: Ipv4Addr = "10.45.22.1".parse().unwrap();
        let new: Ipv4Addr = "10.45.22.2".parse().unwrap();
        ctx.sess_modify(sess.id, |s| {
            s.ipv4_addr = Some(old);
            s.full_dnn = Some("kept".into());
        });
        assert_eq!(
            ctx.sess_modify(sess.id, |s| s.ipv4_addr = Some(new)),
            Some(())
        );
        assert!(
            ctx.sess_find_by_ipv4(old).is_none(),
            "the old address is unindexed"
        );
        let found = ctx
            .sess_find_by_ipv4(new)
            .expect("the new address is indexed");
        assert_eq!(
            found.full_dnn.as_deref(),
            Some("kept"),
            "untouched fields stay"
        );

        let bearer = ctx.qos_flow_add(sess.id).unwrap();
        ctx.bearer_modify(bearer.id, |b| b.qfi = 9);
        assert_eq!(ctx.bearer_find_by_id(bearer.id).unwrap().qfi, 9);

        ctx.bearer_remove(bearer.id);
        ctx.sess_remove(sess.id);
        assert_eq!(ctx.sess_modify(sess.id, |s| s.psi = 7), None);
        assert_eq!(ctx.bearer_modify(bearer.id, |b| b.qfi = 7), None);
        assert!(ctx.sess_find_by_id(sess.id).is_none(), "not resurrected");
        assert!(ctx.bearer_find_by_id(bearer.id).is_none(), "nor its bearer");
        assert!(ctx.sess_find_by_ipv4(new).is_none());
    }

    #[test]
    fn test_cascade_removal() {
        let _state = crate::context::PROCESS_STATE_TEST_LOCK.blocking_lock();
        let mut ctx = SmfContext::new();
        ctx.init(100, 200, 400);

        let ue = ctx.ue_add_by_supi("imsi-001010000000001").unwrap();
        let sess = ctx.sess_add_by_psi(ue.id, 1).unwrap();
        let bearer = ctx.qos_flow_add(sess.id).unwrap();
        let _pf = ctx.pf_add(bearer.id).unwrap();

        assert_eq!(ctx.ue_count(), 1);
        assert_eq!(ctx.sess_count(), 1);
        assert_eq!(ctx.bearer_count(), 1);
        assert_eq!(ctx.pf_count(), 1);

        // Removing UE should cascade remove session, bearer, and PF
        ctx.ue_remove(ue.id);
        assert_eq!(ctx.ue_count(), 0);
        assert_eq!(ctx.sess_count(), 0);
        assert_eq!(ctx.bearer_count(), 0);
        assert_eq!(ctx.pf_count(), 0);
    }

    // ── test locks (#979, #1092) ─────────────────────────────────────────────

    /// #979: a lock held by ANOTHER test's thread is not held by the caller. The guard
    /// passed `try_lock`'s "someone holds it" for every unlocked test while a sibling held
    /// the lock; it now asks for the holder. This probe lock guards nothing, so it is not
    /// a second lock over any global.
    #[test]
    fn a_test_lock_held_by_another_thread_is_not_held_by_the_caller() {
        static PROBE: TestLock = TestLock::new();
        let (held, release) = (std::sync::mpsc::channel(), std::sync::mpsc::channel::<()>());
        let (held_tx, held_rx) = held;
        let (release_tx, release_rx) = release;
        let sibling = std::thread::spawn(move || {
            let _guard = PROBE.blocking_lock();
            held_tx.send(()).unwrap();
            release_rx.recv().unwrap();
        });
        held_rx.recv().unwrap();
        let while_sibling_holds = PROBE.held_by_caller();
        release_tx.send(()).unwrap();
        sibling.join().unwrap();
        let unheld = PROBE.held_by_caller();
        let mine = {
            let _guard = PROBE.blocking_lock();
            PROBE.held_by_caller()
        };
        assert!(
            !while_sibling_holds,
            "a sibling's lock is not the caller's (#979)"
        );
        assert!(!unheld, "nobody holds it");
        assert!(mine, "the holder holds it");
    }

    /// #1092: releasing a census lock with a UE more than at acquisition fails the
    /// releasing test, by name; `SeededState` puts the context back so it passes.
    #[test]
    fn a_census_lock_fails_a_test_that_leaves_a_ue_and_seeded_state_cleans_up() {
        static PROBE: TestLock = TestLock::with_census();
        let _state = PROCESS_STATE_TEST_LOCK.blocking_lock();
        let _seeded = SeededState::track();
        smf_context_init(64, 256, 512);
        let imsi = b"\x09\x91\x07\x00\x00\x10\x92\x01";

        let leaked = std::panic::catch_unwind(|| {
            let _probe = PROBE.blocking_lock();
            let ctx = smf_self();
            let ctx = ctx.read().unwrap();
            ctx.ue_add_by_imsi(imsi).expect("ue");
        });
        // The probe's guard is gone with the panic; tidy the UE it left.
        let ue = smf_self().read().unwrap().ue_find_by_imsi(imsi);
        if let Some(ue) = ue {
            smf_self().read().unwrap().ue_remove(ue.id);
        }

        let cleaned = std::panic::catch_unwind(|| {
            let _probe = PROBE.blocking_lock();
            let _seeded = SeededState::track();
            let ctx = smf_self();
            let ctx = ctx.read().unwrap();
            let ue = ctx.ue_add_by_imsi(imsi).expect("ue");
            ctx.sess_add_by_apn(ue.id, "internet", 6).expect("sess");
            ctx.policy_bindings
                .write()
                .unwrap()
                .insert("1092-probe".to_string(), PolicyBinding::snapshot_default());
        });

        assert!(leaked.is_err(), "the leaking body fails at release");
        assert!(
            cleaned.is_ok(),
            "SeededState removes the UE, session and binding"
        );
        assert!(smf_self().read().unwrap().ue_find_by_imsi(imsi).is_none());
    }

    /// #1200 review m1: the per-session maps and the armed 5GSM timers are in the
    /// census too, and `SeededState` removes the entries a test added to them. A body
    /// that leaves only a FAR peer behind fails at release; one that adds an entry to
    /// every per-session map and arms a T3591 under `SeededState` passes, and leaves
    /// none of them.
    #[test]
    fn seeded_state_removes_the_per_session_entries_and_5gsm_timers_a_test_added() {
        static PROBE: TestLock = TestLock::with_census();
        let _state = PROCESS_STATE_TEST_LOCK.blocking_lock();
        let _seeded = SeededState::track();
        smf_context_init(64, 256, 512);
        let r = "1200-m1-probe";
        let seid = derive_cp_n4_seid(r);
        let peer = FarPeer {
            ip: std::net::IpAddr::from([10, 12, 0, 1]),
            ip6: None,
            access: true,
            forwarding: true,
        };

        let leaked = std::panic::catch_unwind(|| {
            let _probe = PROBE.blocking_lock();
            let ctx = smf_self();
            let ctx = ctx.read().unwrap();
            ctx.far_peers
                .write()
                .unwrap()
                .insert(seid, [(1u32, peer)].into_iter().collect());
        });
        smf_self()
            .read()
            .unwrap()
            .far_peers
            .write()
            .unwrap()
            .remove(&seid);

        let cleaned = std::panic::catch_unwind(|| {
            let _probe = PROBE.blocking_lock();
            let _seeded = SeededState::track();
            let ctx = smf_self();
            let ctx = ctx.read().unwrap();
            ctx.pfcp_sessions.write().unwrap().insert(r.into(), 0x1200);
            ctx.upf_ul_endpoints
                .write()
                .unwrap()
                .insert(r.into(), (0x1200, [10, 12, 0, 2]));
            ctx.cp_n4_seids.write().unwrap().insert(r.into(), seid);
            ctx.far_peers
                .write()
                .unwrap()
                .insert(seid, [(1u32, peer)].into_iter().collect());
            ctx.session_upfs
                .write()
                .unwrap()
                .insert(seid, "upf.1200:8805".into());
            crate::arm_gsm_timer(
                r,
                crate::timer::SmfTimerId::T3591,
                &[0x2e],
                "imsi-1200",
                5,
                None,
            );
        });

        let ctx = smf_self();
        let ctx = ctx.read().unwrap();
        let left = (
            ctx.pfcp_sessions.read().unwrap().contains_key(r),
            ctx.upf_ul_endpoints.read().unwrap().contains_key(r),
            ctx.cp_n4_seids.read().unwrap().contains_key(r),
            ctx.far_peers.read().unwrap().contains_key(&seid),
            ctx.session_upfs.read().unwrap().contains_key(&seid),
            crate::gsm_timer_refs_for_test().contains(r),
        );
        assert!(
            leaked.is_err(),
            "a leaked FAR peer fails the body at release"
        );
        assert!(cleaned.is_ok(), "SeededState removes what the body added");
        assert_eq!(left, (false, false, false, false, false, false));
    }

    // ── durable state (issue #191) ───────────────────────────────────────────
    //
    // Every test here builds its own `SmfContext`, never `smf_self()`: arming a
    // state file on the process-global context would make one test's snapshot the
    // next test's restored state.

    /// Unique snapshot path per test so parallel runs cannot collide.
    fn temp_state_path(tag: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!(
            "nextgcore-smf-state-{}-{tag}-{nanos}.json",
            std::process::id()
        ))
    }

    fn ctx_with_state(path: &std::path::Path) -> SmfContext {
        let mut ctx = SmfContext::new();
        ctx.init(100, 200, 400);
        ctx.set_state_file(path.to_path_buf())
            .expect("arming a fresh state file must succeed");
        ctx
    }

    /// #1875: a parked release cleanup is written into the snapshot and restored from
    /// it, so a restart does not forget a cleanup still owed a peer.
    ///
    /// REVERT-VERIFIED: with `pendingCleanups` left out of the snapshot, this fails:
    /// the restarted SMF holds nothing parked.
    #[tokio::test]
    async fn a_parked_cleanup_survives_a_restart_1875() {
        let _state = PROCESS_STATE_TEST_LOCK.lock().await;
        crate::reconcile::clear_for_test();
        let path = temp_state_path("pending-cleanups-1875");
        let owed = crate::reconcile::Cleanup::UecmDeregister {
            supi: "imsi-001010000018755".to_string(),
            psi: 9,
        };
        {
            let ctx = ctx_with_state(&path);
            crate::reconcile::restore(vec![owed.clone()]);
            ctx.persist();
        }
        let written = std::fs::read_to_string(&path).unwrap_or_default();
        crate::reconcile::clear_for_test();

        let _restarted = ctx_with_state(&path);
        let restored = crate::reconcile::snapshot();
        crate::reconcile::clear_for_test();
        let _ = std::fs::remove_file(&path);

        assert!(written.contains("pendingCleanups"), "{written}");
        assert_eq!(restored, vec![owed], "restored at boot");
    }

    fn binding(
        supi: &str,
        psi: u8,
        ue_ip: [u8; 4],
        state: crate::gsm_sm::GsmState,
    ) -> PolicyBinding {
        let mut b = PolicyBinding::snapshot_default();
        b.sm_policy_id = Some(format!("pol-{supi}-{psi}"));
        b.supi = supi.to_string();
        b.psi = psi;
        b.pti = 3;
        b.pdu_session_type = 1;
        b.ssc_mode = 1;
        b.ue_ip = ue_ip;
        b.dnn = "internet".to_string();
        b.qfi = 1;
        b.five_qi = 9;
        b.ambr_ul_bps = 100_000_000;
        b.ambr_dl_bps = 200_000_000;
        b.sm_context_status_uri = Some("http://amf/status".to_string());
        b.fsm.state = state;
        b.easdf_dns_context_id = Some("dns-ctx-9".to_string());
        b.easdf_dns_server = Some(Ipv4Addr::new(10, 60, 0, 53));
        b.easdf_dns_security = vec!["ADEAAgAA".to_string()];
        b
    }

    // ── #718 review M2: identifiers a restored session holds are never re-issued ──

    /// After a restart the next SM context gets a fresh reference and a fresh CP
    /// SEID. Before, `sess_index` restarted at 1, so the first new SM context was
    /// minted ref "1" again: it overwrote the restored session and was established
    /// under the CP SEID the UPF had retained for it.
    #[test]
    fn a_restored_session_s_reference_and_seids_are_never_reissued() {
        let path = temp_state_path("m2-fresh-ids");
        let doc = serde_json::json!({
            "version": SmfContext::SNAPSHOT_VERSION,
            "pfcpSessions": { "1": 0x11u64, "7": 0x17u64 },
            "policyBindings": { "9": binding("imsi-001010000000009", 1, [10, 45, 0, 9],
                crate::gsm_sm::GsmState::Initial) },
            "ipv4Allocations": [],
            "upfRecoveryTimeStamps": {},
            "cpN4Seids": { "7": 0x40u64 }
        });
        std::fs::write(&path, serde_json::to_string(&doc).unwrap()).unwrap();
        let ctx = ctx_with_state(&path);

        let ue = ctx.ue_add_by_supi("imsi-001010000000718").expect("ue");
        let sess = ctx.sess_add_by_psi(ue.id, 5).expect("sess");
        // #1860: `{index}-{random}`; the index is what must be past the restored ones.
        let r = u64::from(sm_context_ref_index(sess.sm_context_ref.as_deref().unwrap()).unwrap());
        assert!(r > 9, "the new reference {r} is past every restored one");
        assert_ne!(derive_cp_n4_seid(&r.to_string()), derive_cp_n4_seid("1"));
        // An EPC session's SEID is past the inherited one restored for ref 7.
        let epc = ctx.sess_add_by_apn(ue.id, "internet", 6).expect("epc");
        assert!(epc.smf_n4_seid > 0x40, "EPC SEID {:#x}", epc.smf_n4_seid);
    }

    /// #3258: the limits count the UEs that have a session, and a full SMF adds nothing.
    #[tokio::test]
    async fn a_place_is_free_again_after_the_ues_last_session_3258() {
        use crate::session_metrics::value;
        let _state = PROCESS_STATE_TEST_LOCK.lock().await;
        let mut ctx = SmfContext::new();
        ctx.init(2, 3, 8);
        let refused = |limit| value(&format!("smf_limit_refusals_total{{limit=\"{limit}\"}}"));
        let before = (refused("ue"), refused("session"));
        let add = |n: u8, psi| ctx.sm_context_add(&format!("imsi-00101000032580{n}"), psi);

        let first = add(1, 5).expect("the first UE");
        let second = add(2, 5).expect("the second UE");
        assert!(add(3, 5).is_none(), "a third UE");
        let more = add(1, 6).expect("the first UE's second session");
        assert_eq!(more.smf_ue_id, first.smf_ue_id);
        assert!(add(2, 6).is_none(), "a fourth session");
        assert_eq!(
            (refused("ue"), refused("session")),
            (before.0 + 1.0, before.1 + 1.0)
        );

        ctx.sess_remove(first.id);
        assert!(add(3, 5).is_none(), "the first UE has a session left");
        ctx.sess_remove(more.id);
        assert!(ctx.ue_find_by_id(first.smf_ue_id).is_none());
        assert!(ctx.ue_find_by_supi("imsi-001010000325801").is_none());
        let third = add(3, 5).expect("the place of the first UE");
        ctx.sess_remove(second.id);
        ctx.sess_remove(third.id);
        assert_eq!(ctx.sess_count(), 0);

        // The same for a PDN connection, known by its IMSI.
        for n in 0..5 {
            let pdn = |apn| ctx.pdn_connection_add(&[n; 8], apn, 6);
            let (ue, first) = pdn("internet").expect("a UE and its session");
            let (same, second) = pdn("ims").expect("a second session");
            assert_eq!(same.id, ue.id);
            ctx.sess_remove(first.id);
            assert!(ctx.ue_find_by_imsi(&[n; 8]).is_some());
            ctx.sess_remove(second.id);
            assert!(ctx.ue_find_by_imsi(&[n; 8]).is_none());
        }
    }

    /// #3258: creates and releases for one UE at the same time leave neither a session
    /// without its UE nor a UE without a session.
    #[test]
    fn a_ue_is_there_as_long_as_it_has_a_session_3258() {
        let mut ctx = SmfContext::new();
        ctx.init(2, 100, 100);
        std::thread::scope(|scope| {
            for psi in 1..=4 {
                let ctx = &ctx;
                scope.spawn(move || {
                    for _ in 0..500 {
                        let sess = ctx.sm_context_add("imsi-001010000032581", psi).unwrap();
                        let ue = ctx.ue_find_by_id(sess.smf_ue_id).expect("its UE");
                        assert!(ue.sess_ids.contains(&sess.id));
                        ctx.sess_remove(sess.id);
                    }
                });
            }
        });
        assert_eq!(ctx.sess_count(), 0);
        assert!(ctx.smf_ue_list.read().unwrap().is_empty());
        assert!(ctx.supi_hash.read().unwrap().is_empty());
    }

    /// #3261: a restored session has its UE and session records again, whatever the
    /// limits, and its user plane state is what the UPF was last told.
    #[test]
    fn a_restored_session_has_its_records_3261() {
        let path = temp_state_path("records-3261");
        let bound = |supi, psi, ip| binding(supi, psi, ip, crate::gsm_sm::GsmState::Initial);
        let peer = |forwarding| serde_json::json!({ "2": { "ip": "10.0.0.7", "access": true, "forwarding": forwarding } });
        let mut slice = bound("imsi-001010000032611", 6, [10, 45, 0, 8]);
        (slice.sst, slice.sd) = (2, Some("0000a1".to_string()));
        let mut doc = serde_json::json!({
            "version": SmfContext::SNAPSHOT_VERSION,
            "pfcpSessions": { "7-aa": 0x17u64, "8-bb": 0x18u64, "9-cc": 0x19u64 },
            "policyBindings": {
                "7-aa": bound("imsi-001010000032611", 5, [10, 45, 0, 7]),
                "8-bb": slice,
                "9-cc": bound("imsi-001010000032612", 5, [10, 45, 0, 9]),
            },
            "ipv4Allocations": ["10.45.0.7", "10.45.0.8", "10.45.0.9"],
            "farPeers": { "7-aa": peer(true), "8-bb": peer(false) },
            "cpN4Seids": { "8-bb": 0x88u64 },
        });
        let restore = |doc: &serde_json::Value| {
            std::fs::write(&path, serde_json::to_string(doc).unwrap()).unwrap();
            let mut ctx = SmfContext::new();
            ctx.init(1, 1, 1);
            ctx.set_state_file(path.clone()).unwrap();
            ctx
        };
        let ctx = restore(&doc);
        let sess = |r: &str| ctx.sess_find_by_sm_context_ref(r).expect(r);
        let states = ["7-aa", "8-bb", "9-cc"].map(|r| sess(r).up_cnx_state);
        let (up, down) = (UpCnxState::Activated, UpCnxState::Deactivated);
        assert_eq!(states, [up, down, down]);
        // #3819: each has the SEID of its N4 session, the one from EPS as well.
        let seids = ["7-aa", "8-bb"].map(|r| sess(r).smf_n4_seid);
        assert_eq!(seids, [derive_cp_n4_seid("7-aa"), 0x88]);
        let found = ctx.sess_find_by_seid(0x88).map(|s| s.id);
        assert_eq!(found, Some(sess("8-bb").id));

        let s = sess("8-bb");
        assert_eq!(s.session_name.as_deref(), Some("internet"));
        assert_eq!((s.s_nssai.sst, s.s_nssai.sd), (2, Some(0xa1)));
        assert_eq!(
            (s.psi, s.pti, s.ue_session_type, s.ue_ssc_mode),
            (6, 3, 1, 1)
        );
        assert_eq!(s.ipv4_addr, Some(Ipv4Addr::new(10, 45, 0, 8)));
        assert_eq!(s.session_ambr.downlink, 200_000_000);
        assert_eq!(
            s.sm_context_status_uri.as_deref(),
            Some("http://amf/status")
        );
        assert_eq!(s.smf_ue_id, sess("7-aa").smf_ue_id, "one UE for both");
        let by_ip = ctx.sess_find_by_ipv4(Ipv4Addr::new(10, 45, 0, 8));
        assert_eq!(by_ip.map(|s| s.id), Some(s.id));

        // They count, and their places and addresses become free.
        assert_eq!(ctx.sess_count(), 3);
        assert!(ctx.sm_context_add("imsi-001010000032613", 5).is_none());
        let ue = s.smf_ue_id;
        ctx.sess_remove(sess("7-aa").id);
        assert!(ctx.ue_find_by_id(ue).is_some(), "it has a session left");
        ctx.sess_remove(s.id);
        assert!(ctx.ue_find_by_id(ue).is_none());
        ctx.sess_remove(sess("9-cc").id);
        assert!(ctx.smf_ue_list.read().unwrap().is_empty());
        assert!(ctx.ipv4_pool.reserve(Ipv4Addr::new(10, 45, 0, 8)));
        let new = ctx.sm_context_add("imsi-001010000032613", 5).expect("free");
        assert!(new.index > 9, "not a restored reference");

        // A file from before it had the peers does not say who is idle.
        doc.as_object_mut().unwrap().remove("farPeers");
        let old = restore(&doc);
        let _ = std::fs::remove_file(&path);
        let s = old.sess_find_by_sm_context_ref("9-cc").expect("restored");
        assert_eq!((s.up_cnx_state, s.up_cnx_restored), (up, true));
    }

    /// #718 review n3: EPC sessions are not in the snapshot, so after a crash with
    /// durable state the PGW-U can still hold the previous incarnation's. Each boot
    /// takes a new epoch, written at once, and its EPC SEIDs start inside it, so
    /// they never meet the previous incarnation's.
    #[test]
    fn each_boot_with_durable_state_mints_epc_seids_in_a_new_epoch() {
        let path = temp_state_path("n3-epoch");
        let first = ctx_with_state(&path);
        let ue = first.ue_add_by_imsi(b"001010000071830").expect("ue");
        let a = first
            .sess_add_by_apn(ue.id, "internet", 6)
            .expect("sess")
            .smf_n4_seid;
        // A crash: nothing else was persisted after the boot.
        drop(first);
        let second = ctx_with_state(&path);
        let ue = second.ue_add_by_imsi(b"001010000071830").expect("ue");
        let b = second
            .sess_add_by_apn(ue.id, "internet", 6)
            .expect("sess")
            .smf_n4_seid;
        assert_eq!(a >> 32, 1, "first boot, epoch 1: {a:#x}");
        assert_eq!(b >> 32, 2, "second boot, epoch 2: {b:#x}");
        assert!(b < FIVE_G_CP_SEID_BASE, "EPC SEIDs stay below the 5G range");
    }

    /// #966: a pre-#966 snapshot's `upfRecoveryTimeStamps` is not read, and the next
    /// persist does not write it back. TS 23.007 §19A keeps a peer's Recovery Time
    /// Stamp in volatile memory; the rest of the snapshot restores as before.
    #[test]
    fn a_pre_966_snapshots_upf_recovery_time_stamps_are_dropped() {
        let path = temp_state_path("966-rts");
        let doc = serde_json::json!({
            "version": SmfContext::SNAPSHOT_VERSION,
            "pfcpSessions": { "96610": 7 },
            "policyBindings": {},
            "ipv4Allocations": [],
            "upfRecoveryTimeStamps": { "upf-a:8805": 3_976_214_400u32 }
        });
        std::fs::write(&path, serde_json::to_string(&doc).unwrap()).unwrap();
        let ctx = ctx_with_state(&path);
        assert_eq!(
            ctx.pfcp_sessions.read().unwrap().get("96610").copied(),
            Some(7),
            "the sessions still restore"
        );
        ctx.persist();
        let written: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        let _ = std::fs::remove_file(&path);
        assert!(written.get("pfcpSessions").is_some(), "{written}");
        assert!(
            written.get("upfRecoveryTimeStamps").is_none(),
            "no remote stamp is persisted: {written}"
        );
    }

    /// #1230: an SM context's UPF N3 uplink endpoint is in the snapshot and comes back
    /// on restore, so a restored session can still name the uplink tunnel (UP
    /// activation, network-triggered Service Request, handover). One of a session
    /// that is gone is not written.
    #[test]
    fn the_upf_uplink_endpoint_survives_a_restart() {
        let path = temp_state_path("ul-endpoint");
        {
            let ctx = ctx_with_state(&path);
            ctx.pfcp_sessions.write().unwrap().insert("12".into(), 0x0C);
            {
                let mut m = ctx.upf_ul_endpoints.write().unwrap();
                m.insert("12".into(), (0x1230_0012, [10, 45, 12, 30]));
                m.insert("gone".into(), (0x0BAD, [10, 0, 0, 1]));
            }
            ctx.persist();
            let written: serde_json::Value =
                serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
            assert_eq!(
                written["version"], 2,
                "no new version: 0.1.x can read it back"
            );
            assert_eq!(
                written["upfUlEndpoints"],
                serde_json::json!({ "12": { "teid": 0x1230_0012u32, "addr": "10.45.12.30" } })
            );
        }
        let restored = ctx_with_state(&path);
        let _ = std::fs::remove_file(&path);
        assert_eq!(
            restored.upf_ul_endpoints.read().unwrap().get("12").copied(),
            Some((0x1230_0012, [10, 45, 12, 30]))
        );
        assert!(restored.unrestorable_sessions.read().unwrap().is_empty());
    }

    /// #1230: a snapshot written before #1230 (or by a rolled-back 0.1.x) has no
    /// uplink endpoints. A native 5G SM context is kept whole, its endpoint left to
    /// be recovered on first need: nothing is released. An EPS→5GS-migrated one (an
    /// inherited CP SEID) is listed for release with #39 at boot.
    #[test]
    fn a_snapshot_without_endpoints_keeps_its_sessions() {
        let path = temp_state_path("ul-endpoint-absent");
        let b = binding(
            "imsi-001010000001230",
            5,
            [10, 45, 12, 31],
            crate::gsm_sm::GsmState::Operational,
        );
        // "9" carries the legacy SEID a version-1 snapshot's session was migrated to
        // and a later write recorded (#1230 review 2): a native context, not EPS→5GS.
        let doc = serde_json::json!({
            "version": 2,
            "pfcpSessions": { "7": 0x07u64, "8": 0x08u64, "9": 0x09u64 },
            "policyBindings": { "7": b.clone(), "8": b.clone(), "9": b },
            "cpN4Seids": { "8": 0x0123_0008u64, "9": legacy_cp_n4_seid("9") },
            "ipv4Allocations": ["10.45.12.31"],
        });
        std::fs::write(&path, serde_json::to_string(&doc).unwrap()).unwrap();
        let ctx = ctx_with_state(&path);
        let _ = std::fs::remove_file(&path);
        assert!(ctx.unrestorable_sessions.read().unwrap().is_empty());
        assert_eq!(
            *ctx.reactivate_at_boot.read().unwrap(),
            vec!["8".to_string()]
        );
        assert!(ctx.pfcp_sessions.read().unwrap().contains_key("7"), "kept");
        assert!(
            ctx.policy_bindings.read().unwrap().contains_key("7"),
            "kept"
        );
        assert!(ctx.upf_ul_endpoints.read().unwrap().get("7").is_none());
    }

    /// #1230 review 2: a version-1 snapshot's sessions get legacy SEIDs filled in on
    /// load. They are native 5G contexts, kept for recovery, not released.
    #[test]
    fn a_version_1_snapshots_sessions_are_not_taken_for_eps_ones() {
        let path = temp_state_path("ul-endpoint-v1");
        let b = binding(
            "imsi-001010000001231",
            5,
            [10, 45, 12, 32],
            crate::gsm_sm::GsmState::Operational,
        );
        let doc = serde_json::json!({
            "version": 1,
            "pfcpSessions": { "5": 0x05u64 },
            "policyBindings": { "5": b },
        });
        std::fs::write(&path, serde_json::to_string(&doc).unwrap()).unwrap();
        let ctx = ctx_with_state(&path);
        let _ = std::fs::remove_file(&path);
        assert_eq!(
            ctx.cp_n4_seids.read().unwrap().get("5"),
            Some(&legacy_cp_n4_seid("5"))
        );
        assert!(ctx.reactivate_at_boot.read().unwrap().is_empty());
        assert!(ctx.unrestorable_sessions.read().unwrap().is_empty());
    }

    /// A version-1 snapshot's sessions keep the legacy CP SEID (`ref | 0x1000`): the
    /// UPF holds them under it. Only new sessions use the new derivation.
    #[test]
    fn a_version_1_session_keeps_its_legacy_cp_seid() {
        let path = temp_state_path("m2-legacy");
        let doc = serde_json::json!({
            "version": 1,
            "pfcpSessions": { "1": 0x11u64, "3": 0x13u64 },
            "policyBindings": {},
            "ipv4Allocations": [],
            "upfRecoveryTimeStamps": {},
            "cpN4Seids": { "3": 0x99u64 }
        });
        std::fs::write(&path, serde_json::to_string(&doc).unwrap()).unwrap();
        let ctx = ctx_with_state(&path);
        let seids = ctx.cp_n4_seids.read().unwrap().clone();
        assert_eq!(seids.get("1"), Some(&0x1001), "legacy derivation recorded");
        assert_eq!(
            seids.get("3"),
            Some(&0x99),
            "an inherited SEID is kept as it was"
        );
        // And a version-2 snapshot is NOT migrated: its sessions use the new one.
        let path2 = temp_state_path("m2-current");
        let doc2 = serde_json::json!({
            "version": SmfContext::SNAPSHOT_VERSION,
            "pfcpSessions": { "1": 0x11u64 },
            "policyBindings": {},
            "ipv4Allocations": [],
            "upfRecoveryTimeStamps": {}
        });
        std::fs::write(&path2, serde_json::to_string(&doc2).unwrap()).unwrap();
        let ctx2 = ctx_with_state(&path2);
        assert!(ctx2.cp_n4_seids.read().unwrap().get("1").is_none());
    }

    /// The new derivation is injective: ref 1 and ref 4097 collided under the legacy
    /// `ref | 0x1000` (both 0x1001), within one incarnation.
    #[test]
    fn distinct_references_never_share_a_cp_seid() {
        assert_eq!(legacy_cp_n4_seid("1"), legacy_cp_n4_seid("4097"));
        assert_ne!(derive_cp_n4_seid("1"), derive_cp_n4_seid("4097"));
        let seids: std::collections::HashSet<u64> = (1..=10_000u64)
            .map(|r| derive_cp_n4_seid(&r.to_string()))
            .collect();
        assert_eq!(seids.len(), 10_000);
        assert!(seids.iter().all(|s| *s >= FIVE_G_CP_SEID_BASE));
    }

    /// #912 review N3: a REAL snapshot (written by `snapshot`, not hand-written)
    /// whose binding record no longer types still yields its consumer callback and its
    /// UE address, so boot can tell the AMF and free the restored allocation. The
    /// salvage read camelCase keys a real snapshot never contains.
    #[test]
    fn a_real_snapshots_unreadable_binding_salvages_its_callback_and_address() {
        let path = temp_state_path("n3-salvage");
        {
            let ctx = ctx_with_state(&path);
            let mut b = PolicyBinding::snapshot_default();
            b.supi = "imsi-001010000009130".to_string();
            b.psi = 5;
            b.ue_ip = [10, 45, 9, 30];
            b.sm_context_status_uri = Some("http://amf.example/sm-status".to_string());
            ctx.policy_bindings
                .write()
                .unwrap()
                .insert("9130".to_string(), b);
            ctx.pfcp_sessions
                .write()
                .unwrap()
                .insert("9130".to_string(), 0x9130);
            ctx.persist();
        }
        // Corrupt the binding the way a schema move would: one field of a wrong type.
        let mut doc: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        doc["policyBindings"]["9130"]["psi"] = serde_json::json!("not-a-number");
        std::fs::write(&path, doc.to_string()).unwrap();

        let ctx = ctx_with_state(&path);
        let pending = ctx.unrestorable_sessions.read().unwrap().clone();
        let entry = pending
            .iter()
            .find(|u| u.sm_context_ref == "9130")
            .expect("the unreadable binding is reported");
        assert_eq!(
            entry.status_uri.as_deref(),
            Some("http://amf.example/sm-status")
        );
        assert_eq!(entry.ue_ip, Some([10, 45, 9, 30]));
    }

    // ── #193: a session whose binding record did not survive ──

    /// A snapshot whose binding record cannot be typed still yields its consumer
    /// callback, because the file is valid JSON and only the TYPED read failed.
    ///
    /// That salvage is what makes a boot-time notification possible at all. It is
    /// asserted here, on the context, rather than only through the notifier: the
    /// notifier can be given the entry by any means, and what must hold is that
    /// `restore_from` produces it from a record it could not read.
    #[test]
    fn an_unreadable_binding_yields_its_session_and_a_salvaged_callback() {
        let path = temp_state_path("unrestorable");
        // Hand-written snapshot: `policyBindings` holds a record with a member of
        // the wrong TYPE, which is what a schema move looks like. `psi` is a u8 in
        // `PolicyBinding`, so a string fails deserialisation while the object
        // remains perfectly good JSON.
        let doc = serde_json::json!({
            "version": SmfContext::SNAPSHOT_VERSION,
            "pfcpSessions": { "orphan-ref": 0x0193_2000u64 },
            "policyBindings": {
                "orphan-ref": {
                    "psi": "not-a-number",
                    "smContextStatusUri": "http://amf.example/callbacks/sm-status"
                }
            },
            "ipv4Allocations": [],
            "upfRecoveryTimeStamps": {}
        });
        std::fs::write(&path, serde_json::to_string(&doc).expect("json")).expect("write snapshot");

        let ctx = ctx_with_state(&path);

        assert!(
            ctx.policy_bindings
                .read()
                .expect("bindings")
                .get("orphan-ref")
                .is_none(),
            "precondition: the binding record must have been skipped"
        );
        assert_eq!(
            ctx.pfcp_sessions
                .read()
                .expect("sessions")
                .get("orphan-ref")
                .copied(),
            Some(0x0193_2000),
            "the session restores independently -- which is exactly why it is left \
             unserviceable"
        );
        let pending = ctx.unrestorable_sessions.read().expect("pending").clone();
        assert_eq!(pending.len(), 1, "the orphaned session must be recorded");
        assert_eq!(pending[0].sm_context_ref, "orphan-ref");
        assert_eq!(
            pending[0].status_uri.as_deref(),
            Some("http://amf.example/callbacks/sm-status"),
            "the callback must be SALVAGED from the raw record; without it there is nobody to \
             notify and the whole boot signal is impossible"
        );
        let _ = std::fs::remove_file(&path);
    }

    /// A skipped binding with NO session under the same key is not a stranded
    /// resource: there is nothing the consumer could be told is released, so it
    /// must not be queued for notification.
    #[test]
    fn an_unreadable_binding_with_no_session_is_not_queued() {
        let path = temp_state_path("unrestorable-no-session");
        let doc = serde_json::json!({
            "version": SmfContext::SNAPSHOT_VERSION,
            "pfcpSessions": {},
            "policyBindings": {
                "binding-only-ref": {
                    "psi": "not-a-number",
                    "smContextStatusUri": "http://amf.example/callbacks/sm-status"
                }
            },
            "ipv4Allocations": [],
            "upfRecoveryTimeStamps": {}
        });
        std::fs::write(&path, serde_json::to_string(&doc).expect("json")).expect("write snapshot");

        let ctx = ctx_with_state(&path);

        assert!(
            ctx.unrestorable_sessions
                .read()
                .expect("pending")
                .is_empty(),
            "with no session there is no stranded resource, so notifying would invent one"
        );
        let _ = std::fs::remove_file(&path);
    }

    /// #994: the GTP-U peers of a restored session's FARs come back with it, under its
    /// SMF-side SEID, so a Node Report after a restart still finds the session. A
    /// session the snapshot does not restore leaves none behind.
    #[test]
    fn far_peers_survive_a_restore() {
        let path = temp_state_path("far-peers");
        let peer = FarPeer {
            ip: "10.0.0.5".parse().unwrap(),
            ip6: None,
            access: true,
            forwarding: true,
        };
        let (derived, inherited) = {
            let ctx = ctx_with_state(&path);
            ctx.pfcp_sessions
                .write()
                .unwrap()
                .insert("9941".to_string(), 0x0994);
            ctx.pfcp_sessions
                .write()
                .unwrap()
                .insert("9942".to_string(), 0x0995);
            ctx.cp_n4_seids
                .write()
                .unwrap()
                .insert("9942".to_string(), 0x0042);
            let derived = derive_cp_n4_seid("9941");
            {
                let mut m = ctx.far_peers.write().unwrap();
                m.insert(derived, std::collections::BTreeMap::from([(2, peer)]));
                m.insert(0x0042, std::collections::BTreeMap::from([(2, peer)]));
                // An EPC session's: not durable, not written.
                m.insert(0x0777, std::collections::BTreeMap::from([(2, peer)]));
            }
            ctx.persist();
            (derived, 0x0042u64)
        };

        let restored = ctx_with_state(&path);
        let m = restored.far_peers.read().unwrap();
        assert_eq!(m.get(&derived).and_then(|f| f.get(&2)), Some(&peer));
        assert_eq!(
            m.get(&inherited).and_then(|f| f.get(&2)),
            Some(&peer),
            "under the inherited SEID"
        );
        assert!(!m.contains_key(&0x0777), "only restored sessions' peers");
        drop(m);
        let _ = std::fs::remove_file(&path);
    }

    /// The requests of [`late_modification`]: one that gives FAR 2 a peer.
    fn far_2_toward(ip: [u8; 4]) -> Vec<u8> {
        use crate::n4_build::{build_session_modification_request, SessionModificationParams};
        build_session_modification_request(&SessionModificationParams {
            update_fars_activate: vec![(2, 0, Some((0x0100, 0x78, Some(ip), None)), false)],
            ..Default::default()
        })
    }

    /// #3899: the answer to a modification can be seen after that to the deletion. It brings
    /// no session back. One that is there gets its first peer, also one from the state file of
    /// 0.1.0, which does not name the UPF, and the leg at an I-UPF.
    #[test]
    fn a_late_modification_brings_no_session_back_3899() {
        let accepted = [0u8, 19, 0, 1, 1];
        let moved = far_2_toward([10, 0, 0, 6]);
        let mut ctx = SmfContext::new();
        ctx.init(64, 256, 512);
        let old = ctx.sm_context_add("imsi-001010000003899", 5).unwrap();
        let reference = old.sm_context_ref.clone().unwrap();
        let (psa, leg) = (0x3899, crate::iupf::leg_seid(0x3899));
        let upf = "upf:8805".to_string();
        ctx.session_upfs.write().unwrap().insert(psa, upf);
        ctx.iupf_legs.write().unwrap().insert(
            psa,
            serde_json::from_value(serde_json::json!({
                "smfSeid": leg, "upfSeid": 1, "n3": [1, [10, 0, 0, 1]],
                "n9": [2, [10, 0, 0, 1]], "psaUl": [3, [10, 0, 0, 2]],
            }))
            .unwrap(),
        );
        ctx.pfcp_sessions
            .write()
            .unwrap()
            .insert(reference.clone(), 0x99);
        let has = |seid: u64| ctx.far_peers.read().unwrap().contains_key(&seid);
        let all = [psa, leg, old.smf_n4_seid];
        for seid in all {
            // The establishment gave no peer.
            assert!(!ctx.note_far_edits(seid, 50, &[], &accepted));
            assert!(ctx.note_far_edits(seid, 52, &moved, &accepted));
            assert!(has(seid), "{seid:#x} is there");
            assert!(ctx.note_far_edits(seid, 54, &[], &accepted));
        }
        ctx.session_upfs.write().unwrap().remove(&psa);
        ctx.iupf_legs.write().unwrap().remove(&psa);
        ctx.pfcp_sessions.write().unwrap().remove(&reference);
        for seid in all {
            assert!(!ctx.note_far_edits(seid, 52, &moved, &accepted));
            assert!(!has(seid), "{seid:#x} is gone");
        }
    }

    /// #3899: the same while the session ends, whichever comes first.
    #[tokio::test]
    async fn no_peer_stays_of_a_session_that_ends_meanwhile_3899() {
        let _state = PROCESS_STATE_TEST_LOCK.lock().await;
        let _seeded = SeededState::track();
        smf_context_init(64, 256, 512);
        let accepted = [0u8, 19, 0, 1, 1];
        let moved = far_2_toward([10, 0, 0, 6]);
        let handle = smf_self();
        for n in 0..300u64 {
            let (seid, reference) = {
                let ctx = handle.read().unwrap();
                let sess = ctx.sm_context_add("imsi-001010000003899", 5).unwrap();
                let reference = sess.sm_context_ref.clone().unwrap();
                let seid = derive_cp_n4_seid(&reference);
                let upf = "upf:8805".to_string();
                ctx.session_upfs.write().unwrap().insert(seid, upf);
                let mut sessions = ctx.pfcp_sessions.write().unwrap();
                sessions.insert(reference.clone(), 0x99);
                (seid, reference)
            };
            let note = |kind, request: &[u8]| {
                crate::up_path::note_session_request(seid, kind, request, &accepted);
            };
            std::thread::scope(|threads| {
                threads.spawn(|| (0..20).for_each(|_| note(52, &moved)));
                if n.is_multiple_of(2) {
                    // As a session in EPS, or one whose UPF has restarted.
                    let ctx = handle.read().unwrap();
                    ctx.pfcp_sessions.write().unwrap().remove(&reference);
                    drop(ctx);
                    note(54, &[]);
                    note(52, &moved);
                    crate::pfcp_path::forget_session_peer(seid);
                } else {
                    crate::take_sm_context(&reference);
                }
            });
            let ctx = handle.read().unwrap();
            let left = ctx.far_peers.read().unwrap().contains_key(&seid);
            drop(ctx);
            crate::take_sm_context(&reference);
            assert!(!left, "round {n}");
        }
    }

    /// #1028 review M1: the N3 peer a modification installs or moves is persisted
    /// by the edit itself, with no other write to carry it, so a restart restores
    /// the session's current gNB. #1028 review m2: so are the failed paths.
    #[test]
    fn far_peer_edits_and_failed_paths_are_persisted_as_they_happen() {
        use crate::n4_build::{
            build_create_far, build_session_modification_request, FarParams, PfcpMessageBuilder,
            SessionModificationParams,
        };
        // A reference of before #1860, and one as the SMF mints it (#3237).
        for reference in ["10281".to_string(), mint_sm_context_ref(10282)] {
            let path = temp_state_path("far-edits");
            let accepted = [0u8, 19, 0, 1, 1];
            let seid = derive_cp_n4_seid(&reference);
            {
                let ctx = ctx_with_state(&path);
                ctx.pfcp_sessions.write().unwrap().insert(reference, 0x1028);
                let far = build_create_far(&FarParams {
                    far_id: 2,
                    apply_action: crate::n4_build::apply_action::FORW,
                    destination_interface: Some(0),
                    outer_header_creation: Some((0x0100, 0x77, Some([10, 0, 0, 5]), None)),
                    network_instance: None,
                    proxying: 0,
                    redirect: None,
                });
                let mut est = PfcpMessageBuilder::new();
                est.add_tlv(crate::n4_build::pfcp_ie::CREATE_FAR, &far);
                assert!(ctx.note_far_edits(seid, 50, &est.build(), &accepted));
                // A handover to the gNB at 10.0.0.6.
                let moved = build_session_modification_request(&SessionModificationParams {
                    update_fars_activate: vec![(
                        2,
                        0,
                        Some((0x0100, 0x78, Some([10, 0, 0, 6]), None)),
                        false,
                    )],
                    ..Default::default()
                });
                assert!(ctx.note_far_edits(seid, 52, &moved, &accepted));
                assert!(
                    !ctx.note_far_edits(seid, 52, &moved, &accepted),
                    "no change"
                );
                // No explicit persist: the edits wrote the snapshot themselves.
            }
            let restored = ctx_with_state(&path);
            let peer = restored
                .far_peers
                .read()
                .unwrap()
                .get(&seid)
                .and_then(|f| f.get(&2))
                .copied();
            assert_eq!(peer.map(|p| p.ip), Some("10.0.0.6".parse().unwrap()));
            drop(restored);
            let _ = std::fs::remove_file(&path);
        }

        // The failed paths go into the snapshot and come back.
        let path = temp_state_path("failed-paths");
        {
            let ctx = ctx_with_state(&path);
            ctx.failed_up_paths
                .write()
                .unwrap()
                .insert("upf-a.example:8805|10.0.0.9".to_string(), 1_700_000_000);
            ctx.persist();
        }
        let restored = ctx_with_state(&path);
        assert_eq!(
            restored
                .failed_up_paths
                .read()
                .unwrap()
                .get("upf-a.example:8805|10.0.0.9")
                .copied(),
            Some(1_700_000_000)
        );
        let _ = std::fs::remove_file(&path);
    }

    /// #2208: the I-UPF leg of each restored session comes back with it, under the
    /// PSA session's SMF-side SEID, so its modifications keep being split; one
    /// whose session the snapshot does not restore does not.
    #[test]
    fn i_upf_legs_survive_a_restore_2208() {
        let path = temp_state_path("iupf-legs");
        let leg = crate::iupf::IupfLeg {
            smf_seid: 0,
            upf_seid: 0x22,
            n3: (0x1, [127, 0, 0, 2]),
            n9: (0x2, [127, 0, 0, 2]),
            psa_ul: (0x3, [127, 0, 0, 3]),
            dl_tunnel: Some((0x4, [10, 0, 0, 4])),
            idle_action: None,
        };
        let derived = {
            let ctx = ctx_with_state(&path);
            ctx.pfcp_sessions
                .write()
                .unwrap()
                .insert("22081".to_string(), 0x2208);
            let derived = derive_cp_n4_seid("22081");
            {
                let mut m = ctx.iupf_legs.write().unwrap();
                m.insert(
                    derived,
                    crate::iupf::IupfLeg {
                        smf_seid: crate::iupf::leg_seid(derived),
                        ..leg
                    },
                );
                m.insert(0x0777, leg);
            }
            ctx.persist();
            derived
        };
        let restored = ctx_with_state(&path);
        let m = restored.iupf_legs.read().unwrap();
        assert_eq!(
            m.get(&derived).copied(),
            Some(crate::iupf::IupfLeg {
                smf_seid: crate::iupf::leg_seid(derived),
                ..leg
            })
        );
        assert!(!m.contains_key(&0x0777));
        drop(m);
        let _ = std::fs::remove_file(&path);
    }

    /// #1031: the UPF each restored session was established on comes back with it,
    /// under its SMF-side SEID; a session the snapshot does not restore leaves none.
    #[test]
    fn session_upfs_survive_a_restore() {
        let path = temp_state_path("session-upfs");
        let derived = {
            let ctx = ctx_with_state(&path);
            ctx.pfcp_sessions
                .write()
                .unwrap()
                .insert("10311".to_string(), 0x1031);
            let derived = derive_cp_n4_seid("10311");
            {
                let mut m = ctx.session_upfs.write().unwrap();
                m.insert(derived, "upf-b.example:8805".to_string());
                m.insert(0x0777, "upf-a.example:8805".to_string());
            }
            ctx.persist();
            derived
        };
        let restored = ctx_with_state(&path);
        let m = restored.session_upfs.read().unwrap();
        assert_eq!(
            m.get(&derived).map(String::as_str),
            Some("upf-b.example:8805")
        );
        assert!(!m.contains_key(&0x0777));
        drop(m);
        let _ = std::fs::remove_file(&path);
    }

    /// #1178: a map poisoned by a panic while it was written is snapshotted through
    /// the poison. Read with `unwrap_or_default`, it was written as empty over the last
    /// good snapshot, and a restart restored no session and no binding.
    #[test]
    fn a_poisoned_map_is_snapshotted_through_the_poison() {
        let path = temp_state_path("1178-poison");
        let ctx = ctx_with_state(&path);
        ctx.pfcp_sessions
            .write()
            .unwrap()
            .insert("11780".to_string(), 0x1178);
        ctx.policy_bindings
            .write()
            .unwrap()
            .insert("11780".to_string(), PolicyBinding::snapshot_default());
        let addr = ctx.ipv4_pool.allocate().expect("an address");
        ctx.persist();
        // A panic while each lock is held for writing.
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = ctx.pfcp_sessions.write().unwrap();
            panic!("poison pfcp_sessions");
        }));
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = ctx.policy_bindings.write().unwrap();
            panic!("poison policy_bindings");
        }));
        assert!(ctx.pfcp_sessions.is_poisoned() && ctx.policy_bindings.is_poisoned());
        ctx.persist();

        let written: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        let restored = ctx_with_state(&path);
        let restored_session = restored.pfcp_sessions.read().unwrap().get("11780").copied();
        let restored_binding = restored
            .policy_bindings
            .read()
            .unwrap()
            .contains_key("11780");
        let restored_addr = restored.ipv4_pool.allocated_addrs().contains(&addr);
        let _ = std::fs::remove_file(&path);
        assert_eq!(written["pfcpSessions"]["11780"], serde_json::json!(0x1178));
        assert_eq!(
            restored_session,
            Some(0x1178),
            "the session survives the poison"
        );
        assert!(restored_binding, "and its binding");
        assert!(restored_addr, "and its address");
    }

    /// #1178 follow-up: the snapshot clears the poison it read through, so the map's
    /// writers (which skip a poisoned lock) resume: a session created after the panic
    /// is recorded, one released after it leaves the next snapshot. Left poisoned, the
    /// map froze at the panic and every later snapshot carried the released session.
    #[test]
    fn a_poisoned_map_resumes_after_the_snapshot() {
        let path = temp_state_path("1178-resume");
        let ctx = ctx_with_state(&path);
        ctx.pfcp_sessions
            .write()
            .unwrap()
            .insert("11781".to_string(), 0x1181);
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = ctx.pfcp_sessions.write().unwrap();
            panic!("poison pfcp_sessions");
        }));
        ctx.persist();
        // What every production writer does: skip on Err.
        if let Ok(mut m) = ctx.pfcp_sessions.write() {
            m.remove("11781");
            m.insert("11782".to_string(), 0x1182);
        }
        ctx.persist();
        let written: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        let _ = std::fs::remove_file(&path);
        assert!(!ctx.pfcp_sessions.is_poisoned(), "the poison is cleared");
        assert_eq!(written["pfcpSessions"]["11782"], serde_json::json!(0x1182));
        assert!(
            written["pfcpSessions"]["11781"].is_null(),
            "the released session left the snapshot"
        );
    }

    /// #1178 follow-up, with the durable state OFF (the default): a map a panic
    /// poisoned is healed at the next `persist()` (called after every mutation), so its
    /// writers resume. Before, only the snapshot cleared it, and with no state file no
    /// snapshot is ever taken: the map stayed frozen.
    #[test]
    fn a_poisoned_map_resumes_with_the_durable_state_off() {
        let ctx = SmfContext::new();
        assert!(!ctx.state.is_enabled(), "no state file");
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = ctx.sess_list.write().unwrap();
            panic!("poison sess_list");
        }));
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = ctx.pfcp_sessions.write().unwrap();
            panic!("poison pfcp_sessions");
        }));
        ctx.persist();
        let recorded = if let Ok(mut m) = ctx.pfcp_sessions.write() {
            m.insert("11783".to_string(), 0x1183);
            true
        } else {
            false
        };
        assert!(!ctx.sess_list.is_poisoned() && !ctx.pfcp_sessions.is_poisoned());
        assert!(recorded, "the writer that skips on Err resumes");
    }

    /// #1178 follow-up 3: a poisoned global context recovers at its next use. Every SMF
    /// path reads `smf_self()`, and those that skip on `Err` (most) would have skipped
    /// for ever.
    #[test]
    fn a_poisoned_global_context_recovers() {
        let _state = PROCESS_STATE_TEST_LOCK.blocking_lock();
        let _seeded = SeededState::track();
        smf_context_init(64, 256, 512);
        let _ = std::panic::catch_unwind(|| {
            let handle = smf_self();
            let _guard = handle.write().unwrap();
            panic!("poison the global context");
        });
        assert!(smf_self().is_poisoned());
        let imsi = b"\x09\x91\x07\x00\x00\x11\x78\x03";
        let added = smf_self()
            .read()
            .ok()
            .and_then(|ctx| ctx.ue_add_by_imsi(imsi))
            .is_some();
        let poisoned_after = smf_self().is_poisoned();
        if let Some(ue) = smf_self().read().unwrap().ue_find_by_imsi(imsi) {
            smf_self().read().unwrap().ue_remove(ue.id);
        }
        assert!(added, "a skip-on-Err path goes on");
        assert!(!poisoned_after, "and the poison is cleared");
    }

    /// #1178 follow-up 3: a skip-on-Err writer recovers by itself, without waiting for a
    /// `persist()` elsewhere to heal the map.
    #[test]
    fn a_skip_on_err_writer_recovers_without_a_persist() {
        let ctx = SmfContext::new();
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = ctx.cp_n4_seids.write().unwrap();
            panic!("poison cp_n4_seids");
        }));
        let written = if let Ok(mut m) = ctx.cp_n4_seids.write() {
            m.insert("11784".to_string(), 0x1184);
            true
        } else {
            false
        };
        assert!(written);
        assert!(!ctx.cp_n4_seids.is_poisoned());
    }

    /// #2669: a restart with other subnets. A session keeps its address, in a pool or not,
    /// and the snapshot has it again; an address no session has is not kept.
    #[test]
    fn a_session_keeps_its_address_when_the_subnets_change_2669() {
        let path = temp_state_path("subnets");
        let lost: Ipv4Addr;
        let addr = {
            let ctx = ctx_with_state(&path);
            let addr = ctx.ipv4_pool.allocate().unwrap();
            lost = ctx.ipv4_pool.allocate().unwrap();
            ctx.policy_bindings.write().unwrap().insert(
                "ref-1".to_string(),
                binding(
                    "imsi-001010000026690",
                    5,
                    addr.octets(),
                    crate::gsm_sm::GsmState::Operational,
                ),
            );
            ctx.persist();
            addr
        };
        for _ in 0..2 {
            let entries = serde_yaml::from_str::<Vec<crate::address_pools::SessionYaml>>(
                "[{subnet: 10.60.0.0/16}]",
            );
            let mut ctx = SmfContext::new();
            ctx.init(100, 200, 400);
            let entries = crate::address_pools::parse(&entries.unwrap(), false)
                .unwrap()
                .0;
            ctx.ipv4_pool = Ipv4Pools::new(&entries);
            ctx.set_state_file(path.clone()).unwrap();
            assert_eq!(ctx.ipv4_pool.active_count(), 1);
            let held = ctx.ipv4_pool.allocated_addrs();
            assert!(held.contains(&addr) && !held.contains(&lost));
            assert_eq!(ctx.ipv4_pool.allocate(), Some("10.60.0.2".parse().unwrap()));
            assert!(ctx.ipv4_pool.release("10.60.0.2".parse().unwrap()));
            ctx.persist();
        }
        let _ = std::fs::remove_file(&path);
    }

    /// #2668: the prefixes of sessions, of a binding that cannot be read, of a session that a
    /// UPF has not deleted yet, and those that rest, are not given out after a restart. An
    /// SMF of before writes the file without what it does not know.
    #[test]
    fn no_prefix_is_given_out_again_after_a_restart_2668() {
        let path = temp_state_path("prefixes");
        let _ = std::fs::remove_file(&path);
        let subnets = "[{subnet: '2001:db8:7::/61'}]";
        let started = || {
            let entries: Vec<crate::address_pools::SessionYaml> =
                serde_yaml::from_str(subnets).unwrap();
            let pools = crate::address_pools::parse(&entries, true).unwrap().1;
            let mut ctx = SmfContext::new();
            ctx.init(100, 200, 400);
            ctx.ipv6_pool = Ipv6Pools::new(&pools);
            ctx.set_state_file(path.clone()).unwrap();
            ctx
        };
        let next = |ctx: &SmfContext| ctx.ipv6_pool.allocate_for("internet", None);
        let ends = crate::cp_tunnel::Ends {
            smf_teid: 1,
            upf_teid: 2,
            upf: Ipv4Addr::new(192, 0, 2, 7),
        };
        let prefixes: Vec<Ipv6Addr>;
        {
            let ctx = started();
            prefixes = (0..3).map(|_| next(&ctx).unwrap()).collect();
            for (n, reference) in ["ref-1", "ref-2"].into_iter().enumerate() {
                let state = crate::gsm_sm::GsmState::Operational;
                let mut b = binding("imsi-001010000026680", n as u8 + 5, [0; 4], state);
                b.pdu_session_type = 2;
                b.ue_ipv6 = Some(prefixes[n]);
                b.router = Some(ends);
                ctx.policy_bindings
                    .write()
                    .unwrap()
                    .insert(reference.to_string(), b);
                ctx.pfcp_sessions
                    .write()
                    .unwrap()
                    .insert(reference.to_string(), 7);
            }
            assert!(ctx.ipv6_pool.release(prefixes[2]));
            ctx.persist();
        }
        let read = || -> serde_json::Value {
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap()
        };
        let mut doc = read();
        doc["policyBindings"]["ref-2"]["psi"] = "x".into();
        std::fs::write(&path, doc.to_string()).unwrap();

        let ctx = started();
        let b = ctx.policy_bindings.read().unwrap()["ref-1"].clone();
        assert_eq!((b.ue_ipv6, b.router), (Some(prefixes[0]), Some(ends)));
        let lost = ctx.unrestorable_sessions.read().unwrap()[0].ue_ipv6;
        assert_eq!(lost, Some(prefixes[1]));
        assert_eq!(ctx.ipv6_pool.allocated(), prefixes[..2]);
        // Seven without the gateway's, less these three.
        let others: Vec<_> = (0..4).map(|_| next(&ctx).unwrap()).collect();
        assert!(others.iter().all(|p| !prefixes.contains(p)));
        assert!(next(&ctx).is_err());

        // The file of an SMF of before: no resting prefixes, and no member of a binding.
        let mut old = read();
        old.as_object_mut().unwrap().remove("ipv6Resting");
        let b = old["policyBindings"]["ref-1"].as_object_mut().unwrap();
        assert!(b.remove("ue_ipv6").is_some() && b.remove("router").is_some());
        std::fs::write(&path, old.to_string()).unwrap();
        let ctx = started();
        let b = ctx.policy_bindings.read().unwrap()["ref-1"].clone();
        assert_eq!((b.ue_ipv6, b.router), (None, None));
        assert!(ctx.ipv6_pool.resting().is_empty());
        let _ = std::fs::remove_file(&path);
    }

    /// The whole point of #191: a session created before a restart, and the
    /// address it holds, are both still there afterwards.
    #[test]
    fn snapshot_restores_sessions_bindings_and_ip_allocations() {
        let path = temp_state_path("roundtrip");
        let addr = {
            let ctx = ctx_with_state(&path);
            let addr = ctx.ipv4_pool.allocate().expect("pool has addresses");
            // The allocate call site persists; here the pool is driven directly, so
            // the mutation is followed by the same explicit persist.
            ctx.persist();
            {
                let mut sessions = ctx.pfcp_sessions.write().unwrap();
                sessions.insert("ref-1".to_string(), 0x0102_0304_0506_0708);
            }
            ctx.persist();
            {
                let mut bindings = ctx.policy_bindings.write().unwrap();
                bindings.insert(
                    "ref-1".to_string(),
                    binding(
                        "imsi-001010000000001",
                        5,
                        addr.octets(),
                        crate::gsm_sm::GsmState::Operational,
                    ),
                );
            }
            ctx.persist();
            addr
        };

        // A cold rebuild from the same file: a different process would do exactly
        // this, and nothing carries over except the snapshot.
        let restored_ctx = ctx_with_state(&path);

        assert_eq!(
            restored_ctx
                .pfcp_sessions
                .read()
                .unwrap()
                .get("ref-1")
                .copied(),
            Some(0x0102_0304_0506_0708),
            "the UPF SEID must survive, or the SMF cannot delete the N4 session"
        );
        let b = restored_ctx
            .policy_bindings
            .read()
            .unwrap()
            .get("ref-1")
            .cloned()
            .expect("policy binding restored");
        assert_eq!(b.supi, "imsi-001010000000001");
        assert_eq!(b.psi, 5);
        assert_eq!(b.ue_ip, addr.octets());
        assert_eq!(b.ambr_dl_bps, 200_000_000);
        assert_eq!(
            b.sm_policy_id.as_deref(),
            Some("pol-imsi-001010000000001-5")
        );
        assert_eq!(b.easdf_dns_context_id.as_deref(), Some("dns-ctx-9"));
        assert_eq!(b.easdf_dns_server, Some(Ipv4Addr::new(10, 60, 0, 53)));
        assert_eq!(b.easdf_dns_security, ["ADEAAgAA"]);
        assert_eq!(
            b.fsm.state,
            crate::gsm_sm::GsmState::Operational,
            "a binding restored into Initial would re-run establishment for a live session"
        );
        // The allocation itself, not merely the copy of it inside the binding.
        assert!(
            restored_ctx.ipv4_pool.allocated_addrs().contains(&addr),
            "the pool must know {addr} is held"
        );

        let _ = std::fs::remove_file(&path);
    }

    fn callback_token_1518(token: &str) -> nextgcore_sbi::callback_auth::CallbackToken {
        serde_json::from_value(serde_json::json!(token)).expect("token")
    }

    /// #2931: a binding from a snapshot written before it had the UDM of its SDM subscription
    /// restores without one, and the UDM of a newer one is kept.
    #[test]
    fn the_udm_of_a_subscription_is_in_the_snapshot_and_an_older_one_loads_2931() {
        let mut held = PolicyBinding::snapshot_default();
        held.sdm_subscription_id = Some("sub-1".to_string());
        held.sdm_subscription_udm = Some(("udm-a.invalid".to_string(), 81));
        let mut json = serde_json::to_value(&held).unwrap();
        let read = |json: &serde_json::Value| {
            let binding: PolicyBinding = serde_json::from_value(json.clone()).expect("it loads");
            binding.sdm_subscription().expect("the subscription")
        };
        assert_eq!(read(&json).udm, held.sdm_subscription_udm);
        let udm = json.as_object_mut().unwrap().remove("sdm_subscription_udm");
        assert!(udm.is_some(), "the binding writes the member");
        let old = read(&json);
        assert_eq!((old.id.as_str(), old.udm), ("sub-1", None));
    }

    /// #1518: a binding from a snapshot written before #1518 (no `callback_tokens`,
    /// no tokens) restores as pre-#1518, and a rewrite keeps it so; a tokened binding
    /// restores with its marker and both tokens. The marker is what decides whether
    /// the token-less URIs are served ([`PolicyBinding::admits_callback`]), so losing
    /// it on a rewrite would either drop a live PCF's notifications or serve the
    /// token-less form for a session that was handed a token.
    ///
    /// REVERT-VERIFIED: with `snapshot_default` marking bindings tokened, the
    /// pre-#1518 binding restores unmarked and this fails.
    #[test]
    fn a_pre_1518_binding_restores_unmarked_and_a_rewrite_keeps_it_1518() {
        let path = temp_state_path("1518-marker");
        let mut legacy = serde_json::to_value(binding(
            "imsi-001010000015180",
            1,
            [10, 45, 15, 18],
            crate::gsm_sm::GsmState::Operational,
        ))
        .unwrap();
        let obj = legacy.as_object_mut().unwrap();
        for member in [
            "callback_tokens",
            "sm_policy_notify_token",
            "sdm_notify_token",
            "easdf_report_token",
        ] {
            obj.remove(member).expect("the binding writes the member");
        }
        let mut tokened = binding(
            "imsi-001010000015181",
            2,
            [10, 45, 15, 19],
            crate::gsm_sm::GsmState::Operational,
        );
        tokened.callback_tokens = true;
        tokened.sm_policy_notify_token = Some(callback_token_1518("smp-secret-1518"));
        tokened.sdm_notify_token = Some(callback_token_1518("sdm-secret-1518"));
        tokened.easdf_report_token = Some(callback_token_1518("eas-secret-1518"));
        let doc = serde_json::json!({
            "version": SmfContext::SNAPSHOT_VERSION,
            "pfcpSessions": {},
            "policyBindings": { "3": legacy, "4": tokened },
            "ipv4Allocations": [],
            "cpN4Seids": {}
        });
        std::fs::write(&path, serde_json::to_string(&doc).unwrap()).unwrap();

        let check = |ctx: &SmfContext| {
            let bindings = ctx.policy_bindings.read().unwrap();
            let old = bindings.get("3").expect("the pre-#1518 binding restores");
            assert!(!old.callback_tokens, "restored as pre-#1518");
            assert!(old.sm_policy_notify_token.is_none() && old.sdm_notify_token.is_none());
            assert!(old.admits_callback(SessionCallback::SmPolicyNotify, None));
            assert!(old.admits_callback(SessionCallback::SdmNotify, None));
            let new = bindings.get("4").expect("the tokened binding restores");
            assert!(new.callback_tokens);
            assert!(new.admits_callback(SessionCallback::SmPolicyNotify, Some("smp-secret-1518")));
            assert!(new.admits_callback(SessionCallback::SdmNotify, Some("sdm-secret-1518")));
            assert!(new.admits_callback(SessionCallback::EasdfDnsReport, Some("eas-secret-1518")));
            assert!(old.easdf_report_token.is_none(), "a pre-#1518 DNS context");
            assert!(!new.admits_callback(SessionCallback::SmPolicyNotify, None));
            assert!(!new.admits_callback(SessionCallback::SdmNotify, None));
        };
        {
            let ctx = ctx_with_state(&path);
            check(&ctx);
            // A rewrite, as any later change to the session makes.
            ctx.persist();
        }
        let raw: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(raw["policyBindings"]["3"]["callback_tokens"], false);
        assert_eq!(raw["policyBindings"]["4"]["callback_tokens"], true);
        check(&ctx_with_state(&path));
        let _ = std::fs::remove_file(&path);
    }

    /// #1518: the session callback rule. A token is accepted only for its own
    /// callback and binding; the token-less URI only for a pre-#1518 binding that
    /// holds no token for it. A binding made since without a URI handed out (the
    /// EPS move) accepts neither form.
    ///
    /// REVERT-VERIFIED: with the `callback_tokens` condition dropped, the EPS-moved
    /// binding accepts the token-less form; with `held.is_none()` dropped, the
    /// partly tokened legacy binding does.
    #[test]
    fn a_session_callback_is_admitted_only_on_its_own_token_1518() {
        use SessionCallback::{SdmNotify, SmPolicyNotify};
        let mut b = PolicyBinding::snapshot_default();
        b.callback_tokens = true;
        b.sm_policy_notify_token = Some(callback_token_1518("smp-a"));
        b.sdm_notify_token = Some(callback_token_1518("sdm-a"));
        assert!(b.admits_callback(SmPolicyNotify, Some("smp-a")));
        assert!(b.admits_callback(SdmNotify, Some("sdm-a")));
        // Each callback's token is its own.
        assert!(!b.admits_callback(SmPolicyNotify, Some("sdm-a")));
        assert!(!b.admits_callback(SdmNotify, Some("smp-a")));
        assert!(!b.admits_callback(SmPolicyNotify, Some("smp-b")));
        assert!(!b.admits_callback(SmPolicyNotify, Some("")));
        assert!(!b.admits_callback(SmPolicyNotify, None));
        assert!(!b.admits_callback(SdmNotify, None));

        // An EPS-moved binding: made since #1518, no URI handed out.
        let mut moved = PolicyBinding::snapshot_default();
        moved.callback_tokens = true;
        for kind in [SmPolicyNotify, SdmNotify] {
            assert!(!moved.admits_callback(kind, None), "{kind:?}");
            assert!(!moved.admits_callback(kind, Some("")), "{kind:?}");
        }

        // A pre-#1518 binding: its token-less URIs, while it holds no token.
        let mut legacy = PolicyBinding::snapshot_default();
        assert!(legacy.admits_callback(SmPolicyNotify, None));
        assert!(!legacy.admits_callback(SdmNotify, Some("x")));
        legacy.sm_policy_notify_token = Some(callback_token_1518("smp-l"));
        assert!(
            !legacy.admits_callback(SmPolicyNotify, None),
            "tokened since"
        );
        assert!(legacy.admits_callback(SmPolicyNotify, Some("smp-l")));
        assert!(legacy.admits_callback(SdmNotify, None), "still token-less");
    }

    /// #1518: a binding's Debug output (logged on several paths) carries neither
    /// callback token.
    ///
    /// REVERT-VERIFIED: with `CallbackToken`'s Debug derived, this fails.
    #[test]
    fn a_binding_s_debug_output_carries_no_callback_token_1518() {
        let mut b = PolicyBinding::snapshot_default();
        b.sm_policy_notify_token = Some(callback_token_1518("smp-secret-debug"));
        b.sdm_notify_token = Some(callback_token_1518("sdm-secret-debug"));
        let out = format!("{b:?}");
        assert!(!out.contains("smp-secret-debug"), "{out}");
        assert!(!out.contains("sdm-secret-debug"), "{out}");
        assert!(out.contains("<redacted>"), "{out}");
    }

    /// The consequence that makes this a correctness fix and not just resilience:
    /// a restored allocation must not be handed to a second UE.
    #[test]
    fn a_restored_allocation_is_not_reissued() {
        let path = temp_state_path("no-reissue");
        let held = {
            let ctx = ctx_with_state(&path);
            let held: Vec<Ipv4Addr> = (0..3)
                .map(|_| ctx.ipv4_pool.allocate().expect("pool has addresses"))
                .collect();
            ctx.persist();
            held
        };
        // .0.0 and .0.1 are reserved, so the first three allocations are .0.2-.0.4.
        assert_eq!(
            held,
            vec![
                Ipv4Addr::new(10, 45, 0, 2),
                Ipv4Addr::new(10, 45, 0, 3),
                Ipv4Addr::new(10, 45, 0, 4)
            ]
        );

        let restored_ctx = ctx_with_state(&path);
        // POSITIVE assertion: the next free address is the one after the restored
        // run, not merely "different from the three". A pool that restored nothing
        // would answer .0.2 here, and a pool that restored the bits but lost the
        // count would answer .0.5 too -- so the count is checked as well.
        let fresh = restored_ctx
            .ipv4_pool
            .allocate()
            .expect("pool has addresses");
        assert_eq!(fresh, Ipv4Addr::new(10, 45, 0, 5));
        assert_eq!(
            restored_ctx.ipv4_pool.active_count(),
            4,
            "three restored plus one fresh; the reserved .0.0/.0.1 are not counted"
        );

        let _ = std::fs::remove_file(&path);
    }

    /// Releasing an address must reach the snapshot, or the pool leaks across
    /// restarts -- the mirror of the double-assignment above.
    #[test]
    fn a_released_allocation_is_not_restored() {
        let path = temp_state_path("release");
        {
            let ctx = ctx_with_state(&path);
            let ue = ctx.ue_add_by_supi("imsi-001010000000009").expect("ue");
            let mut sess = ctx.sess_add_by_psi(ue.id, 1).expect("sess");
            let addr = ctx.ipv4_pool.allocate().expect("pool has addresses");
            sess.ipv4_addr = Some(addr);
            ctx.sess_update(&sess);
            ctx.persist();
            assert!(ctx.ipv4_pool.allocated_addrs().contains(&addr));
            // sess_remove releases the address and persists.
            ctx.sess_remove(sess.id).expect("session removed");
            assert!(!ctx.ipv4_pool.allocated_addrs().contains(&addr));
        }

        let restored_ctx = ctx_with_state(&path);
        assert_eq!(
            restored_ctx.ipv4_pool.active_count(),
            0,
            "a released address must not come back as held"
        );
        assert_eq!(
            restored_ctx.ipv4_pool.allocate(),
            Some(Ipv4Addr::new(10, 45, 0, 2)),
            "the released address is reusable again"
        );

        let _ = std::fs::remove_file(&path);
    }

    /// The shipped default: no state file means no file operations at all.
    #[test]
    fn without_a_state_file_nothing_is_persisted() {
        let dir = std::env::temp_dir().join(format!(
            "nextgcore-smf-nostate-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");

        // Positive control FIRST, so the absence assertion below is known to be
        // capable of failing: an armed context writing into this same directory
        // must be visible to the scan. Without this the test would also pass if
        // the scan were looking in the wrong place.
        {
            let armed = ctx_with_state(&dir.join("armed.json"));
            let _ = armed.ipv4_pool.allocate();
            armed.persist();
        }
        assert!(
            dir.join("armed.json").exists(),
            "positive control: an armed store must write into the watched directory"
        );
        std::fs::remove_file(dir.join("armed.json")).expect("clear the control");

        let mut ctx = SmfContext::new();
        ctx.init(100, 200, 400);
        assert!(!ctx.state_is_enabled());
        let _ = ctx.ipv4_pool.allocate();
        {
            let mut sessions = ctx.pfcp_sessions.write().unwrap();
            sessions.insert("ref-x".to_string(), 7);
        }
        ctx.persist();
        let ue = ctx.ue_add_by_supi("imsi-001010000000002").expect("ue");
        let sess = ctx.sess_add_by_psi(ue.id, 1).expect("sess");
        ctx.sess_remove(sess.id);
        ctx.fini();

        let entries: Vec<_> = std::fs::read_dir(&dir)
            .expect("read temp dir")
            .filter_map(|e| e.ok())
            .map(|e| e.file_name())
            .collect();
        assert!(
            entries.is_empty(),
            "a memory-only SMF must touch no files, found {entries:?}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A snapshot from a newer build must be refused AND left alone, not
    /// partially restored and then rewritten in the older format.
    #[test]
    fn a_newer_snapshot_is_refused_and_not_overwritten() {
        let path = temp_state_path("newer");
        let doc = serde_json::json!({
            "version": SmfContext::SNAPSHOT_VERSION + 1,
            "pfcpSessions": { "ref-future": 99 },
            "policyBindings": {},
            "ipv4Allocations": ["10.45.7.7"],
            "upfRecoveryTimeStamps": {},
        });
        let before = serde_json::to_vec_pretty(&doc).expect("serialise");
        std::fs::write(&path, &before).expect("write snapshot");

        let mut ctx = SmfContext::new();
        ctx.init(100, 200, 400);
        let err = ctx
            .set_state_file(path.clone())
            .expect_err("a newer snapshot must be refused");
        assert!(
            matches!(err, SmfStateError::UnsupportedVersion { .. }),
            "got {err:?}"
        );
        assert!(
            !ctx.state_is_enabled(),
            "the store must be disabled so a later mutation cannot rewrite the file"
        );

        // Prove the refusal protects the file: a mutation after the failed load
        // must not rewrite it.
        let _ = ctx.ipv4_pool.allocate();
        ctx.persist();
        assert_eq!(
            std::fs::read(&path).expect("file still there"),
            before,
            "the newer-format file must be byte-identical after a refused load"
        );

        let _ = std::fs::remove_file(&path);
    }

    /// #3232: two writers can overlap, the thread and the shutdown. Of two changes of a
    /// session the file keeps the later one, whichever is written last; a write that is
    /// not needed any more is no error, and the next one is written again.
    #[test]
    fn an_older_state_does_not_replace_a_newer_one_3232() {
        let path = temp_state_path("order-3232");
        let _ = std::fs::remove_file(&path);
        let mut ctx = SmfContext::new();
        ctx.init(100, 200, 400);
        ctx.set_state_file(path.clone()).expect("armed");
        let change = |to: u64| {
            let mut sessions = ctx.pfcp_sessions.write().unwrap();
            sessions.insert("3232".to_string(), to);
            drop(sessions);
            ctx.state_to_write().expect("a state file")
        };
        let on_file = || {
            let doc: serde_json::Value =
                serde_json::from_slice(&std::fs::read(&path).expect("a file")).expect("JSON");
            doc["pfcpSessions"]["3232"].as_u64()
        };
        let (older, newer) = (change(1), change(2));
        newer.write().expect("written");
        let first = on_file();
        older.write().expect("nothing to do");
        let second = on_file();
        change(3).write().expect("written");
        let third = on_file();
        let _ = std::fs::remove_file(&path);
        assert_eq!((first, second, third), (Some(2), Some(2), Some(3)));
    }

    /// The smfd sources, as (file, text).
    fn smfd_sources_2270() -> Vec<(String, String)> {
        fn walk(dir: &std::path::Path, out: &mut Vec<(String, String)>) {
            for e in std::fs::read_dir(dir).expect("src") {
                let p = e.expect("entry").path();
                if p.is_dir() {
                    walk(&p, out);
                } else if p.extension().is_some_and(|x| x == "rs") {
                    let text = std::fs::read_to_string(&p).expect("read");
                    out.push((p.display().to_string(), text));
                }
            }
        }
        let mut out = Vec::new();
        walk(
            &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
            &mut out,
        );
        out
    }

    /// The fns of `text`: (name, is a test, body). A fn ends at the first line
    /// back at its own indentation that starts with `}`.
    fn fns_2270(text: &str) -> Vec<(String, bool, String)> {
        let lines: Vec<&str> = text.lines().collect();
        let mut out = Vec::new();
        let mut test_attr = false;
        for (i, l) in lines.iter().enumerate() {
            let t = l.trim_start();
            if t.starts_with("#[test]") || t.starts_with("#[tokio::test") {
                test_attr = true;
            }
            let Some(at) = t.find("fn ") else { continue };
            let head = &t[..at];
            if !head
                .split_whitespace()
                .all(|w| matches!(w, "pub" | "pub(crate)" | "async" | "const" | "unsafe"))
                || t.trim_end().ends_with(';')
            {
                continue;
            }
            let name: String = t[at + 3..]
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            let indent = l.len() - t.len();
            let end = lines[i + 1..]
                .iter()
                .position(|m| {
                    m.len() - m.trim_start().len() == indent && m.trim_start().starts_with('}')
                })
                .map_or(lines.len(), |p| i + 1 + p);
            out.push((name, test_attr, lines[i + 1..end].join("\n")));
            test_attr = false;
        }
        out
    }

    /// Sets every global [`AmbientRestore`] covers, for its test.
    fn set_every_ambient_global_2270(
        client: &Arc<crate::pfcp_path::PfcpClient>,
        udm: bool,
        eps_iwk: bool,
    ) {
        for k in AMBIENT_ENV {
            std::env::set_var(k, "set-2270");
        }
        crate::udm::set_for_test(udm);
        crate::easdf::set_for_test(Some(crate::easdf::EasdfConfig {
            nrf_uri: "http://127.0.0.1:2270".to_string(),
            edge_fqdn_patterns: vec!["edge.2270.example".to_string()],
        }));
        crate::eps_iwk::set_for_test(eps_iwk);
        crate::iupf::set(Some((client.clone(), Vec::new())));
        crate::up_path::set_hold_for_test(Some(std::time::Duration::from_millis(2270)));
        nextgcore_amfd::sbi_path::set_pgw_discovery_nrf_for_test(Some(
            "http://127.0.0.1:2270".to_string(),
        ));
        let flow = "[{dnn: a, five_qi: 87, gfbr_ul: 1 bps, gfbr_dl: 1 bps, mfbr_ul: 1 bps, mfbr_dl: 1 bps}]";
        let flows = crate::default_flow::checked(serde_yaml::from_str(flow).unwrap());
        crate::default_flow::configure(flows.unwrap());
    }

    /// **#2270** (R47 on #2285, 2): [`AmbientRestore`] puts back every global it
    /// covers, when it drops and when a panic drops it. Every test that sets one
    /// of them relies on this.
    ///
    /// REVERT-VERIFIED: with `AmbientRestore::drop` emptied, "put back when the
    /// guard drops" fails.
    #[tokio::test]
    async fn ambient_restore_puts_every_global_back_on_drop_and_on_panic_2270() {
        let state = PROCESS_STATE_TEST_LOCK.lock().await;
        let sock = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let peer = sock.local_addr().unwrap();
        let client = Arc::new(crate::pfcp_path::PfcpClient::new(
            sock,
            peer,
            [127, 0, 0, 1],
        ));
        let now = || {
            (
                AMBIENT_ENV.iter().map(std::env::var_os).collect::<Vec<_>>(),
                crate::udm::enabled(),
                crate::easdf::config_for_test().map(|c| (c.nrf_uri, c.edge_fqdn_patterns)),
                crate::eps_iwk::enabled(),
                crate::iupf::client().map(|c| Arc::as_ptr(&c) as usize),
                crate::up_path::hold_for_test(),
                nextgcore_amfd::sbi_path::pgw_discovery_nrf_for_test(),
                crate::default_flow::configured().len(),
            )
        };
        let before = now();
        {
            let _restore = AmbientRestore::new(&state);
            set_every_ambient_global_2270(&client, !before.1, !before.3);
            let set = now();
            assert!(
                set.0
                    .iter()
                    .all(|v| v.as_deref() == Some("set-2270".as_ref()))
                    && set.1 != before.1
                    && set.2.is_some()
                    && set.3 != before.3
                    && set.4.is_some()
                    && set.5.is_some()
                    && set.6.is_some()
                    && set.7 != before.7,
                "every global is set"
            );
        }
        assert_eq!(now(), before, "put back when the guard drops");
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _restore = AmbientRestore::new(&state);
            set_every_ambient_global_2270(&client, !before.1, !before.3);
            panic!("a test fails while it holds the guard (#2270)");
        }));
        assert!(panicked.is_err(), "the body panicked");
        assert_eq!(now(), before, "put back when a panic drops it");
    }

    /// **#2270** (R47 on #2282, b): every environment knob an smfd test sets is
    /// one [`AmbientRestore`] puts back, and every fn that takes the process-state
    /// lock and sets one of its globals, itself or through a helper, holds an
    /// `AmbientRestore`. A test that cleared what it set only on success left it
    /// set for the next lock holder when it panicked.
    ///
    /// REVERT-VERIFIED: with `PCF_URI` taken out of `AMBIENT_ENV`, the first half
    /// fails naming it; with one test's `AmbientRestore` line removed, the second
    /// fails naming that test.
    #[test]
    fn every_env_knob_a_test_sets_is_restored_2270() {
        const SETTERS: &[&str] = &[
            "udm::set_for_test(",
            "easdf::set_for_test(",
            "eps_iwk::set_for_test(",
            "iupf::set(",
            "up_path::set_hold_for_test(",
            "set_pgw_discovery_nrf_for_test(",
            "default_flow::configure(",
            "set_no_pcf_listed(",
        ];
        const LOCKS: &[&str] = &[
            "PROCESS_STATE_TEST_LOCK.lock()",
            "UP_PATH_TEST_LOCK.lock()",
            "RELEASE_STATE_TEST_LOCK.lock()",
            "PROCESS_STATE_TEST_LOCK.blocking_lock()",
        ];
        // Not helpers: production startup, and the setters and restores themselves.
        const NOT_HELPERS: &[&str] = &["main", "set", "drop", "new", "set_for_test", "enable"];
        // This scanner names the patterns it looks for.
        const SCANNER: &[&str] = &[
            "every_env_knob_a_test_sets_is_restored_2270",
            "fns_2270",
            "smfd_sources_2270",
        ];
        let sources = smfd_sources_2270();
        let mut unlisted = Vec::new();
        for (file, text) in &sources {
            let mut rest = text.as_str();
            while let Some(at) = rest.find("std::env::set_var(") {
                rest = &rest[at + "std::env::set_var(".len()..];
                let arg = rest.trim_start();
                if let Some(q) = arg.strip_prefix('"') {
                    let key = &q[..q.find('"').expect("closing quote")];
                    // An env key, not this scanner's own pattern literals.
                    let is_key = !key.is_empty()
                        && key
                            .chars()
                            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_');
                    if is_key && !AMBIENT_ENV.contains(&key) {
                        unlisted.push(format!("{file}: {key}"));
                    }
                }
            }
        }
        assert!(
            unlisted.is_empty(),
            "set by a test, not in AMBIENT_ENV: {unlisted:#?}"
        );

        let all: Vec<(String, bool, String)> = sources
            .iter()
            .flat_map(|(_, t)| fns_2270(t))
            .filter(|(n, _, _)| !SCANNER.contains(&n.as_str()))
            .collect();
        let direct =
            |b: &str| b.contains("std::env::set_var(") || SETTERS.iter().any(|s| b.contains(s));
        let mut helpers: std::collections::BTreeSet<String> = all
            .iter()
            .filter(|(n, t, b)| !t && !NOT_HELPERS.contains(&n.as_str()) && direct(b))
            .map(|(n, _, _)| n.clone())
            .collect();
        loop {
            let more: Vec<String> = all
                .iter()
                .filter(|(n, t, b)| {
                    !t && !NOT_HELPERS.contains(&n.as_str())
                        && !helpers.contains(n)
                        && helpers.iter().any(|h| b.contains(&format!("{h}(")))
                })
                .map(|(n, _, _)| n.clone())
                .collect();
            if more.is_empty() {
                break;
            }
            helpers.extend(more);
        }
        // R47 on #2285 (1): a guard counts only bound to a name. `let _ = ...` (or
        // no `let`) drops it at once, restoring before the test sets anything.
        let named_guard_at = |b: &str| -> Option<usize> {
            let mut off = 0;
            for line in b.split_inclusive('\n') {
                if line.contains("AmbientRestore::new(") {
                    let t = line.trim_start();
                    if let Some(rest) = t.strip_prefix("let ") {
                        let rest = rest.strip_prefix("mut ").unwrap_or(rest);
                        let name: String = rest
                            .chars()
                            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                            .collect();
                        if !name.is_empty() && name != "_" {
                            return Some(off);
                        }
                    }
                }
                off += line.len();
            }
            None
        };
        // Where the fn first sets a global, itself or through a helper.
        let first_set_at = |b: &str| -> Option<usize> {
            std::iter::once("std::env::set_var(".to_string())
                .chain(SETTERS.iter().map(|s| s.to_string()))
                .chain(helpers.iter().map(|h| format!("{h}(")))
                .filter_map(|p| b.find(&p))
                .min()
        };
        let unguarded: Vec<&String> = all
            .iter()
            .filter(|(_, _, b)| {
                LOCKS.iter().any(|l| b.contains(l))
                    && first_set_at(b).is_some_and(|set| {
                        // Named, and made before the first set (R47's option).
                        named_guard_at(b).is_none_or(|g| g > set)
                    })
            })
            .map(|(n, _, _)| n)
            .collect();
        assert!(
            unguarded.is_empty(),
            "take the process-state lock and set its globals without a named \
             AmbientRestore made before the first set: {unguarded:#?}"
        );
        let dropped_at_once: Vec<&String> = all
            .iter()
            .filter(|(_, _, b)| {
                b.lines().any(|l| {
                    l.contains("AmbientRestore::new(") && {
                        let t = l.trim_start();
                        !t.starts_with("let ")
                            || t.starts_with("let _ =")
                            || t.starts_with("let _=")
                    }
                })
            })
            .map(|(n, _, _)| n)
            .collect();
        assert!(
            dropped_at_once.is_empty(),
            "an AmbientRestore not bound to a name drops at once: {dropped_at_once:#?}"
        );
    }
}
