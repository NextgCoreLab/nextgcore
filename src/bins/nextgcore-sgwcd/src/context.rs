//! SGWC Context Management
//!
//! Port of src/sgwc/context.c, src/sgwc/context.h - SGWC context with UE list,
//! session list, bearer list, tunnel list, and hash tables

use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};

// ============================================================================
// Constants
// ============================================================================

/// Maximum IMSI length
pub const NEXTGCORE_MAX_IMSI_LEN: usize = 15;
/// Maximum IMSI BCD length
pub const NEXTGCORE_MAX_IMSI_BCD_LEN: usize = 15;
/// Invalid pool ID
pub const NEXTGCORE_INVALID_POOL_ID: u64 = 0;

// ============================================================================
// Basic Types
// ============================================================================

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

/// EPS TAI (Tracking Area Identity)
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

/// IP Address (IPv4 or IPv6)
#[derive(Debug, Clone, Default)]
pub struct IpAddr {
    pub ipv4: Option<Ipv4Addr>,
    pub ipv6: Option<Ipv6Addr>,
}

/// Session configuration (APN/DNN)
#[derive(Debug, Clone, Default)]
pub struct SessionConfig {
    pub name: Option<String>,
}

/// PDN Address Allocation
#[derive(Debug, Clone, Default)]
pub struct Paa {
    pub pdn_type: u8,
    pub ipv4_addr: Option<Ipv4Addr>,
    pub ipv6_addr: Option<Ipv6Addr>,
}

// ============================================================================
// GTP Interface Types (from NEXTGCORE_GTP2_F_TEID_*)
// ============================================================================

/// GTP F-TEID interface types
pub mod gtp_interface {
    /// S5/S8 SGW GTP-U (downlink)
    pub const S5_S8_SGW_GTP_U: u8 = 4;
    /// S1-U SGW GTP-U (uplink)
    pub const S1_U_SGW_GTP_U: u8 = 1;
    /// SGW GTP-U for DL data forwarding (indirect)
    pub const SGW_GTP_U_DL_DATA_FORWARDING: u8 = 22;
    /// SGW GTP-U for UL data forwarding (indirect)
    pub const SGW_GTP_U_UL_DATA_FORWARDING: u8 = 23;
}

// ============================================================================
// SGWC UE Context
// ============================================================================

/// SGWC UE context
/// Port of sgwc_ue_t from context.h
#[derive(Debug, Clone)]
pub struct SgwcUe {
    pub id: u64,
    /// SGW-S11-TEID (derived from pool)
    pub sgw_s11_teid: u32,
    /// MME-S11-TEID (received from MME)
    pub mme_s11_teid: u32,
    /// IMSI (binary)
    pub imsi: Vec<u8>,
    /// IMSI (BCD string)
    pub imsi_bcd: String,
    /// User-Location-Info presence
    pub uli_presence: bool,
    /// EPS TAI
    pub e_tai: EpsTai,
    /// E-CGI
    pub e_cgi: ECgi,
    /// Session IDs belonging to this UE
    pub sess_ids: Vec<u64>,
    /// GTP node ID (for MME connection)
    pub gnode_id: Option<u64>,
    /// RAT Type received in Create Session Request (TS 29.274 Section 8.17)
    pub rat_type: u8,
    /// MME S11 peer address (learned from the received UDP datagram)
    pub mme_addr: Option<std::net::SocketAddr>,
    /// The session a Downlink Data Notification is outstanding for (#54).
    ///
    /// Set when a DDN goes to the MME, cleared when it is acknowledged or fails. It is
    /// what ties a DDN Acknowledge — which names the UE, not the session — back to the
    /// session whose buffered packets have to be discarded (TS 23.401 §5.3.4.2).
    pub ddn_outstanding_sess_id: Option<u64>,
    /// When the next Downlink Data Notification toward this MME may be sent.
    ///
    /// TS 29.274 §7.2.11.2: the Data Notification Delay in the DDN Acknowledge throttles
    /// the SGW's next notification, in units of 50ms. It was PARSED into
    /// `ParsedDdnAck.data_notification_delay` and then dropped by the handler, so the
    /// throttling the IE exists to provide could not happen and a busy idle UE could
    /// produce a DDN storm.
    pub ddn_not_before: Option<std::time::Instant>,
}

impl SgwcUe {
    pub fn new(id: u64, sgw_s11_teid: u32) -> Self {
        Self {
            id,
            sgw_s11_teid,
            mme_s11_teid: 0,
            imsi: Vec::new(),
            imsi_bcd: String::new(),
            uli_presence: false,
            e_tai: EpsTai::default(),
            e_cgi: ECgi::default(),
            sess_ids: Vec::new(),
            gnode_id: None,
            rat_type: 0,
            mme_addr: None,
            ddn_outstanding_sess_id: None,
            ddn_not_before: None,
        }
    }

    /// Set IMSI from binary buffer
    pub fn set_imsi(&mut self, imsi: &[u8]) {
        self.imsi = imsi.to_vec();
        self.imsi_bcd = Self::buffer_to_bcd(imsi);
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

    /// How much of the Data Notification Delay is left, or `None` when a Downlink Data
    /// Notification may be sent now (TS 29.274 §7.2.11.2). Issue #54.
    pub fn ddn_delay_remaining(&self) -> Option<std::time::Duration> {
        let not_before = self.ddn_not_before?;
        let now = std::time::Instant::now();
        (not_before > now).then(|| not_before - now)
    }

    /// Apply the Data Notification Delay the MME asked for, in its 50ms units.
    ///
    /// Zero means "no delay", which is what an absent IE also means -- so both clear the
    /// throttle rather than pinning it at `now`.
    pub fn set_ddn_delay(&mut self, delay_50ms_units: Option<u8>) {
        self.ddn_not_before = match delay_50ms_units {
            Some(units) if units > 0 => Some(
                std::time::Instant::now() + std::time::Duration::from_millis(units as u64 * 50),
            ),
            _ => None,
        };
    }
}

impl Default for SgwcUe {
    fn default() -> Self {
        Self::new(0, 0)
    }
}

// ============================================================================
// SGWC Session Context
// ============================================================================

/// SGWC Session context
/// Port of sgwc_sess_t from context.h
#[derive(Debug, Clone)]
pub struct SgwcSess {
    pub id: u64,
    /// SGW-S5C-TEID (derived from pool)
    pub sgw_s5c_teid: u32,
    /// PGW-S5C-TEID (received from PGW)
    pub pgw_s5c_teid: u32,
    /// SGWC-SXA-SEID (derived from pool)
    pub sgwc_sxa_seid: u64,
    /// SGWU-SXA-SEID (received from peer)
    pub sgwu_sxa_seid: u64,
    /// PGW S5/S8 control-plane IPv4 address (learned from PGW F-TEID)
    pub pgw_addr: Option<Ipv4Addr>,
    /// PGW S5/S8 control-plane IPv6 address (learned from PGW F-TEID; #1208: a PGW
    /// reached over IPv6, or a dual-stack F-TEID).
    pub pgw_addr6: Option<Ipv6Addr>,
    /// APN Configuration
    pub session: SessionConfig,
    /// PDN Address Allocation
    pub paa: Paa,
    /// The PAA the MME's S11 Create Session Request carried (#491). A REQUEST,
    /// never applied to `paa` (#52 criterion 5: only the PGW allocates), but relayed
    /// on S5/S8, where TS 29.274 Table 7.2.1-1 requires a PAA for an E-UTRAN initial
    /// attach.
    pub requested_paa: Option<nextgcore_gtp::v2::Gtp2PaaIe>,
    /// The Dual Address Bearer Flag of the MME's Create Session Request (#3542), for S5/S8.
    pub dual_address_bearer: bool,
    /// The Handover and the Unauthenticated IMSI Indication of that request (#3707), for S5/S8.
    pub handover_indicated: bool,
    pub unauthenticated: bool,
    /// The MME's Modify Bearer Request has the Handover Indication (#3707): the PGW is told once
    /// the SGW-U has switched, and sends the downlink here from then on.
    pub hands_over: bool,
    /// The UE and the MME support the extended PCO (#3775), for S5/S8.
    pub extended_options: bool,
    /// The UE's protocol configuration options, until the PGW has answered.
    pub ue_options: Option<nextgcore_gtp::v2::ProtocolOptions>,
    /// Those of the PGW's answer, for the UE.
    pub pgw_options: Option<nextgcore_gtp::v2::ProtocolOptions>,
    /// It was set up elsewhere and moved to this SGW-C (#3703): the MME named its PGW.
    pub moved_here: bool,
    /// Since when it is prepared here for a handover (#3706): the UE and the PGW use it elsewhere,
    /// until the MME's Modify Bearer Request.
    pub handover_prepared: Option<std::time::Instant>,
    /// APN-AMBR uplink (bps, TS 29.274 Section 8.7)
    pub ambr_ul: u32,
    /// APN-AMBR downlink (bps)
    pub ambr_dl: u32,
    /// Bearer IDs belonging to this session
    pub bearer_ids: Vec<u64>,
    /// GTP node ID (for PGW connection)
    pub gnode_id: Option<u64>,
    /// PFCP node ID
    pub pfcp_node_id: Option<u64>,
    /// Parent UE ID
    pub sgwc_ue_id: u64,
    /// Serving Network (TS 29.274 §8.18) from the MME's Create Session Request, held so
    /// the S5/S8 leg can relay it (#52). A conformant PGW requires it for E-UTRAN.
    pub serving_network: Option<Vec<u8>>,
    /// User Location Information (§8.21), likewise relayed rather than re-derived.
    pub uli: Option<Vec<u8>>,
}

impl SgwcSess {
    /// Whether `ip` is one of the PGW's S5/S8-C F-TEID addresses (#1208).
    /// An IPv4-mapped IPv6 address (`::ffff:a.b.c.d`, how a dual-stack `[::]`
    /// socket shows an IPv4 peer) is the IPv4 address (#1208 review).
    pub fn anchored_at(&self, ip: std::net::IpAddr) -> bool {
        match ip.to_canonical() {
            std::net::IpAddr::V4(v4) => self.pgw_addr == Some(v4),
            std::net::IpAddr::V6(v6) => self.pgw_addr6 == Some(v6),
        }
    }

    pub fn new(id: u64, sgwc_ue_id: u64) -> Self {
        Self {
            id,
            sgw_s5c_teid: 0,
            pgw_s5c_teid: 0,
            sgwc_sxa_seid: 0,
            sgwu_sxa_seid: 0,
            pgw_addr: None,
            pgw_addr6: None,
            session: SessionConfig::default(),
            paa: Paa::default(),
            requested_paa: None,
            dual_address_bearer: false,
            handover_indicated: false,
            unauthenticated: false,
            hands_over: false,
            extended_options: false,
            ue_options: None,
            pgw_options: None,
            moved_here: false,
            handover_prepared: None,
            ambr_ul: 0,
            ambr_dl: 0,
            bearer_ids: Vec::new(),
            gnode_id: None,
            pfcp_node_id: None,
            sgwc_ue_id,
            serving_network: None,
            uli: None,
        }
    }

    /// Set APN name
    pub fn set_apn(&mut self, apn: &str) {
        self.session.name = Some(apn.to_string());
    }

    /// Get APN name
    pub fn apn(&self) -> Option<&str> {
        self.session.name.as_deref()
    }
}

impl Default for SgwcSess {
    fn default() -> Self {
        Self::new(0, 0)
    }
}

// ============================================================================
// SGWC Bearer Context
// ============================================================================

/// SGWC Bearer context
/// Port of sgwc_bearer_t from context.h
#[derive(Debug, Clone)]
pub struct SgwcBearer {
    pub id: u64,
    /// EPS Bearer ID
    pub ebi: u8,
    /// QoS Class Identifier (TS 29.274 Section 8.15 Bearer QoS)
    pub qci: u8,
    /// ARP priority level (1..15)
    pub arp_priority_level: u8,
    /// ARP pre-emption capability
    pub arp_pci: bool,
    /// ARP pre-emption vulnerability
    pub arp_pvi: bool,
    /// Maximum bit rate uplink (bps)
    pub mbr_ul: u64,
    /// Maximum bit rate downlink (bps)
    pub mbr_dl: u64,
    /// Guaranteed bit rate uplink (bps)
    pub gbr_ul: u64,
    /// Guaranteed bit rate downlink (bps)
    pub gbr_dl: u64,
    /// Tunnel IDs belonging to this bearer
    pub tunnel_ids: Vec<u64>,
    /// Parent session ID
    pub sess_id: u64,
    /// Parent UE ID
    pub sgwc_ue_id: u64,
}

impl SgwcBearer {
    pub fn new(id: u64, sess_id: u64, sgwc_ue_id: u64) -> Self {
        Self {
            id,
            ebi: 0,
            qci: 0,
            arp_priority_level: 0,
            arp_pci: false,
            arp_pvi: false,
            mbr_ul: 0,
            mbr_dl: 0,
            gbr_ul: 0,
            gbr_dl: 0,
            tunnel_ids: Vec::new(),
            sess_id,
            sgwc_ue_id,
        }
    }
}

impl Default for SgwcBearer {
    fn default() -> Self {
        Self::new(0, 0, 0)
    }
}

// ============================================================================
// SGWC Tunnel Context
// ============================================================================

/// SGWC Tunnel context
/// Port of sgwc_tunnel_t from context.h
#[derive(Debug, Clone)]
pub struct SgwcTunnel {
    pub id: u64,
    /// Interface type (S5/S8, S1-U, etc.)
    pub interface_type: u8,
    /// PDR ID
    pub pdr_id: Option<u16>,
    /// FAR ID
    pub far_id: Option<u32>,
    /// Local TEID
    pub local_teid: u32,
    /// Local IPv4 address
    pub local_addr: Option<Ipv4Addr>,
    /// Local IPv6 address
    pub local_addr6: Option<Ipv6Addr>,
    /// Remote TEID
    pub remote_teid: u32,
    /// Remote IP
    pub remote_ip: IpAddr,
    /// Parent bearer ID
    pub bearer_id: u64,
    /// GTP node ID
    pub gnode_id: Option<u64>,
    /// Bumped by `SgwcContext::tunnel_update` whenever the remote endpoint
    /// (TEID or IP) changes, whoever changes it (#987 review): a pending
    /// Modify Bearer rolls back only the endpoint it wrote itself, even if a
    /// later writer happens to put the same values back.
    pub generation: u64,
}

impl SgwcTunnel {
    pub fn new(id: u64, bearer_id: u64, interface_type: u8) -> Self {
        Self {
            id,
            interface_type,
            pdr_id: None,
            far_id: None,
            local_teid: 0,
            local_addr: None,
            local_addr6: None,
            remote_teid: 0,
            remote_ip: IpAddr::default(),
            bearer_id,
            gnode_id: None,
            generation: 0,
        }
    }

    /// Check if this is a downlink tunnel
    pub fn is_downlink(&self) -> bool {
        self.interface_type == gtp_interface::S5_S8_SGW_GTP_U
    }

    /// Check if this is an uplink tunnel
    pub fn is_uplink(&self) -> bool {
        self.interface_type == gtp_interface::S1_U_SGW_GTP_U
    }
}

impl Default for SgwcTunnel {
    fn default() -> Self {
        Self::new(0, 0, 0)
    }
}

// ============================================================================
// SGWC Context (Main)
// ============================================================================

/// One of the context's pools, for its refusals at the limit (#2418 review R1, MINOR
/// 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pool {
    Ue = 0,
    Sess = 1,
    Bearer = 2,
    Tunnel = 3,
}

impl Pool {
    pub const ALL: [Pool; 4] = [Pool::Ue, Pool::Sess, Pool::Bearer, Pool::Tunnel];

    /// The `pool` label of `sgwc_pool_limit_refused_total`.
    pub fn label(self) -> &'static str {
        match self {
            Pool::Ue => "ue",
            Pool::Sess => "session",
            Pool::Bearer => "bearer",
            Pool::Tunnel => "tunnel",
        }
    }
}

/// At most one warning per pool per this interval for refusals at its limit; the
/// others are logged at debug (as `dedicated_bearer::HOLD_REFUSED_WARN_EVERY`).
const LIMIT_REFUSED_WARN_EVERY: std::time::Duration = std::time::Duration::from_secs(10);

/// The context's pool limits (#2376): how many UEs, sessions, bearers and tunnels it
/// holds at most. An add past one is refused, and a Create Session Request then gets
/// "No resources available" (TS 29.274 §8.4, Table 8.4-1). 0 means no limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PoolLimits {
    pub ue: usize,
    pub sess: usize,
    pub bearer: usize,
    pub tunnel: usize,
}

impl PoolLimits {
    /// What the daemon sets at startup: 1024 UEs, four sessions per UE, four bearers
    /// per session, and the two tunnels (S1-U, S5/S8-U) of each bearer.
    pub const DEFAULT: PoolLimits = PoolLimits::for_ues(1024);

    /// The limits for `ue` UEs, the others derived as [`PoolLimits::DEFAULT`]'s are:
    /// four sessions per UE, four bearers per session, two tunnels per bearer. Used
    /// for `global.max.ue` (#2418 review R1). Saturates rather than overflowing.
    pub const fn for_ues(ue: usize) -> PoolLimits {
        let sess = ue.saturating_mul(4);
        let bearer = sess.saturating_mul(4);
        PoolLimits {
            ue,
            sess,
            bearer,
            tunnel: bearer.saturating_mul(2),
        }
    }
}

/// SGWC Context - main context structure for SGWC
/// Port of sgwc_context_t from context.h
pub struct SgwcContext {
    // Lists
    /// SGWC UE list (by pool ID)
    sgwc_ue_list: RwLock<HashMap<u64, SgwcUe>>,
    /// Session list (by pool ID)
    sess_list: RwLock<HashMap<u64, SgwcSess>>,
    /// Bearer list (by pool ID)
    bearer_list: RwLock<HashMap<u64, SgwcBearer>>,
    /// Tunnel list (by pool ID)
    tunnel_list: RwLock<HashMap<u64, SgwcTunnel>>,
    /// Downlink tunnels by the remote peer (eNodeB) they forward to, kept with
    /// `tunnel_list` (#1014 review): a user plane path failure releases the UEs
    /// toward one eNodeB without a scan of every UE.
    dl_peer_index: RwLock<HashMap<std::net::IpAddr, std::collections::HashSet<u64>>>,

    // Hash tables
    /// IMSI -> UE ID hash
    imsi_hash: RwLock<HashMap<Vec<u8>, u64>>,
    /// SGW-S11-TEID -> UE ID hash
    sgw_s11_teid_hash: RwLock<HashMap<u32, u64>>,
    /// SGWC-SXA-SEID -> Session ID hash
    sgwc_sxa_seid_hash: RwLock<HashMap<u64, u64>>,

    // ID generators
    /// Next UE ID
    next_ue_id: AtomicUsize,
    /// Next session ID
    next_sess_id: AtomicUsize,
    /// Next bearer ID
    next_bearer_id: AtomicUsize,
    /// Next tunnel ID
    next_tunnel_id: AtomicUsize,
    /// S11 TEID generator
    s11_teid_generator: AtomicU64,
    /// SXA SEID generator
    sxa_seid_generator: AtomicU64,
    /// GTP-U TEID generator (for SGW user-plane endpoints)
    gtpu_teid_generator: AtomicU64,
    /// PDR / FAR id allocators (#54): nothing assigned these before, so every tunnel
    /// carried `None` and every Sxa rule was emitted without the id that names it.
    pdr_id_generator: AtomicUsize,
    far_id_generator: AtomicU64,
    /// Local S11/S5-C control-plane IPv4 address
    s11_addr: RwLock<Option<Ipv4Addr>>,
    /// Local S5-C control-plane address (#52 criterion 6). Distinct from `s11_addr`.
    s5c_addr: RwLock<Option<Ipv4Addr>>,
    /// The PGW's S5/S8-C peer (#52).
    pgw_s5c_peer: RwLock<Option<std::net::SocketAddr>>,
    /// Advertised SGW-U GTP-U IPv4 address (user-plane endpoints)
    gtpu_addr: RwLock<Option<Ipv4Addr>>,
    /// The address this SGW-C advertises as its PFCP Node ID on Sxa (#387), from
    /// `sgwc.pfcp.server[0].address`.
    pfcp_node_ip: RwLock<Option<Ipv4Addr>>,
    /// `sgwc.gtpc.server[0].address` (#482): the S11/S5-C address from the config.
    gtpc_server_ip: RwLock<Option<Ipv4Addr>>,
    /// The SGW-U peers from `sgwc.pfcp.client.sgwu` (#387), in file order.
    sgwu_peers: RwLock<Vec<std::net::SocketAddr>>,

    // Pool limits (#2376): atomics, so [`SgwcContext::init`] sets them through the
    // shared `Arc` the process holds. 0 means no limit, as before `init`.
    /// Maximum number of UEs
    max_num_of_ue: AtomicUsize,
    /// Maximum number of sessions
    max_num_of_sess: AtomicUsize,
    /// Maximum number of bearers
    max_num_of_bearer: AtomicUsize,
    /// Maximum number of tunnels
    max_num_of_tunnel: AtomicUsize,
    /// Adds refused at each pool's limit, by [`Pool`] (#2418 review R1, MINOR 3).
    limit_refused: [AtomicU64; 4],
    /// When each pool's refusal was last logged at warn.
    limit_refused_last_warn: std::sync::Mutex<[Option<std::time::Instant>; 4]>,

    /// Context initialized flag
    initialized: AtomicBool,
}

impl SgwcContext {
    /// Create a new SGWC context
    pub fn new() -> Self {
        Self {
            sgwc_ue_list: RwLock::new(HashMap::new()),
            sess_list: RwLock::new(HashMap::new()),
            bearer_list: RwLock::new(HashMap::new()),
            tunnel_list: RwLock::new(HashMap::new()),
            dl_peer_index: RwLock::new(HashMap::new()),
            imsi_hash: RwLock::new(HashMap::new()),
            sgw_s11_teid_hash: RwLock::new(HashMap::new()),
            sgwc_sxa_seid_hash: RwLock::new(HashMap::new()),
            next_ue_id: AtomicUsize::new(1),
            next_sess_id: AtomicUsize::new(1),
            next_bearer_id: AtomicUsize::new(1),
            next_tunnel_id: AtomicUsize::new(1),
            s11_teid_generator: AtomicU64::new(1),
            sxa_seid_generator: AtomicU64::new(1),
            gtpu_teid_generator: AtomicU64::new(1),
            pdr_id_generator: AtomicUsize::new(1),
            far_id_generator: AtomicU64::new(1),
            s11_addr: RwLock::new(None),
            s5c_addr: RwLock::new(None),
            pgw_s5c_peer: RwLock::new(None),
            gtpu_addr: RwLock::new(None),
            pfcp_node_ip: RwLock::new(None),
            gtpc_server_ip: RwLock::new(None),
            sgwu_peers: RwLock::new(Vec::new()),
            max_num_of_ue: AtomicUsize::new(0),
            max_num_of_sess: AtomicUsize::new(0),
            max_num_of_bearer: AtomicUsize::new(0),
            max_num_of_tunnel: AtomicUsize::new(0),
            limit_refused: Default::default(),
            limit_refused_last_warn: std::sync::Mutex::new([None; 4]),
            initialized: AtomicBool::new(false),
        }
    }

    /// Initialize the SGWC context with its pool limits.
    ///
    /// #2376: `&self`, so it runs on the context the process shares. It took `&mut
    /// self`, and `main.rs` reached it through `Arc::try_unwrap`, which always failed
    /// there (the `OnceLock` holds a reference of its own): the limits stayed 0 and
    /// every add ran without one. Only the first call sets them.
    pub fn init(&self, limits: PoolLimits) {
        if self
            .initialized
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return;
        }

        self.max_num_of_ue.store(limits.ue, Ordering::SeqCst);
        self.max_num_of_sess.store(limits.sess, Ordering::SeqCst);
        self.max_num_of_bearer
            .store(limits.bearer, Ordering::SeqCst);
        self.max_num_of_tunnel
            .store(limits.tunnel, Ordering::SeqCst);

        log::info!(
            "SGWC context initialized with max {} UEs, {} sessions, {} bearers, {} tunnels",
            limits.ue,
            limits.sess,
            limits.bearer,
            limits.tunnel
        );
    }

    /// An add refused at `pool`'s limit `max` (#2418 review R1, MINOR 3): counted, and
    /// logged at warn the first time and then at most once per
    /// [`LIMIT_REFUSED_WARN_EVERY`] per pool, at debug otherwise. It was an error line
    /// per refusal, two for a UE, with no count.
    fn refused_at_limit(&self, pool: Pool, max: usize) {
        let total = self.limit_refused[pool as usize].fetch_add(1, Ordering::Relaxed) + 1;
        if self.limit_warning_due(pool, std::time::Instant::now()) {
            log::warn!(
                "{} limit [{max}] reached: refused ({total} so far, \
                 sgwc_pool_limit_refused_total); at most one warning per {} s",
                pool.label(),
                LIMIT_REFUSED_WARN_EVERY.as_secs()
            );
        } else {
            log::debug!(
                "{} limit [{max}] reached: refused ({total} so far)",
                pool.label()
            );
        }
    }

    /// Whether a refusal at `pool`'s limit, at `now`, is logged at warn; if so, `now`
    /// is the last warning.
    fn limit_warning_due(&self, pool: Pool, now: std::time::Instant) -> bool {
        let mut last = self
            .limit_refused_last_warn
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let last = &mut last[pool as usize];
        if last.is_some_and(|at| now.saturating_duration_since(at) < LIMIT_REFUSED_WARN_EVERY) {
            return false;
        }
        *last = Some(now);
        true
    }

    /// How many adds were refused at `pool`'s limit.
    pub fn limit_refusals(&self, pool: Pool) -> u64 {
        self.limit_refused[pool as usize].load(Ordering::Relaxed)
    }

    /// Prometheus lines for the refusals at the pool limits.
    pub fn render_limit_metrics(&self, out: &mut String) {
        use std::fmt::Write;
        out.push_str(
            "# HELP sgwc_pool_limit_refused_total UEs, sessions, bearers and tunnels refused \
             at the context's limits\n# TYPE sgwc_pool_limit_refused_total counter\n",
        );
        for pool in Pool::ALL {
            let _ = writeln!(
                out,
                "sgwc_pool_limit_refused_total{{pool=\"{}\"}} {}",
                pool.label(),
                self.limit_refusals(pool)
            );
        }
    }

    /// The pool limits in force: all 0 (no limit) until [`Self::init`].
    pub fn limits(&self) -> PoolLimits {
        PoolLimits {
            ue: self.max_num_of_ue.load(Ordering::SeqCst),
            sess: self.max_num_of_sess.load(Ordering::SeqCst),
            bearer: self.max_num_of_bearer.load(Ordering::SeqCst),
            tunnel: self.max_num_of_tunnel.load(Ordering::SeqCst),
        }
    }

    /// Finalize the SGWC context: every UE goes, with its sessions, bearers and
    /// tunnels. `&self` for the same reason as [`Self::init`] (#2376).
    pub fn fini(&self) {
        if self
            .initialized
            .compare_exchange(true, false, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return;
        }

        self.ue_remove_all();
        log::info!("SGWC context finalized");
    }

    /// Check if context is initialized
    pub fn is_initialized(&self) -> bool {
        self.initialized.load(Ordering::SeqCst)
    }

    /// Generate next S11 TEID
    fn next_s11_teid(&self) -> u32 {
        self.s11_teid_generator.fetch_add(1, Ordering::SeqCst) as u32
    }

    /// Generate next SXA SEID
    fn next_sxa_seid(&self) -> u64 {
        self.sxa_seid_generator.fetch_add(1, Ordering::SeqCst)
    }

    /// Allocate a GTP-U TEID for an SGW user-plane endpoint
    pub fn next_gtpu_teid(&self) -> u32 {
        self.gtpu_teid_generator.fetch_add(1, Ordering::SeqCst) as u32
    }

    /// Allocate a PDR id (#54).
    ///
    /// TS 29.244 §8.2.36 scopes a PDR ID to its PFCP session and makes it a u16, so a
    /// process-wide counter is wider than it needs to be — and that is deliberate: a
    /// per-session counter would restart at 1 for every session, and a stale rule matched
    /// by id across a re-establishment is the kind of collision that reads as a data-path
    /// bug. Wraps rather than saturating, because saturating would hand out one id forever.
    pub fn next_pdr_id(&self) -> u16 {
        (self.pdr_id_generator.fetch_add(1, Ordering::SeqCst) % (u16::MAX as usize - 1) + 1) as u16
    }

    /// Allocate a FAR id (TS 29.244 §8.2.74, u32, session-scoped for the same reason).
    pub fn next_far_id(&self) -> u32 {
        self.far_id_generator.fetch_add(1, Ordering::SeqCst) as u32
    }

    /// Set the local S11/S5-C control-plane address
    pub fn set_s11_address(&self, addr: Option<Ipv4Addr>) {
        if let Ok(mut a) = self.s11_addr.write() {
            *a = addr;
        }
    }

    /// Local S11 control-plane address
    pub fn s11_address(&self) -> Option<Ipv4Addr> {
        self.s11_addr.read().ok().and_then(|a| *a)
    }

    /// Set the local S5-C control-plane address (#52 criterion 6).
    pub fn set_s5c_address(&self, addr: Option<Ipv4Addr>) {
        if let Ok(mut a) = self.s5c_addr.write() {
            *a = addr;
        }
    }

    /// Local S5-C control-plane address, for the Sender F-TEID of an S5/S8 request.
    ///
    /// `build_s5c_create_session_request` reused `s11_address()` before #52, which its
    /// own comment flagged: the S11 and S5/S8 interfaces are different reference points
    /// and a deployment may well address them separately. Falls back to the S11 address
    /// when none is configured — the single-address deployment the shipped compose file
    /// describes — rather than refusing to build, but the fallback is now a stated
    /// decision instead of a hardcoded reuse.
    pub fn s5c_address(&self) -> Option<Ipv4Addr> {
        self.s5c_addr
            .read()
            .ok()
            .and_then(|a| *a)
            .or_else(|| self.s11_address())
    }

    /// Set the PGW's S5/S8-C peer address (#52).
    pub fn set_pgw_s5c_peer(&self, peer: Option<std::net::SocketAddr>) {
        if let Ok(mut p) = self.pgw_s5c_peer.write() {
            *p = peer;
        }
    }

    /// The PGW this SGW-C relays Create Session Requests to.
    ///
    /// `None` means no PGW is configured, and the SGW-C then refuses the S11 request
    /// rather than answering it locally — which is the defect #52 exists to fix. There
    /// is no PGW SELECTION function here: TS 23.401 §4.3.8.1 selects by APN via DNS,
    /// which this tree does not implement, so one configured peer is the honest model.
    pub fn pgw_s5c_peer(&self) -> Option<std::net::SocketAddr> {
        self.pgw_s5c_peer.read().ok().and_then(|p| *p)
    }

    /// The PGW of `sess`: the configured one, or for a session that moved here (#3703) the one
    /// that the MME named.
    pub fn pgw_peer_of(&self, sess: &SgwcSess) -> Option<std::net::SocketAddr> {
        if sess.moved_here {
            return crate::moved_session::pgw_at(sess.pgw_addr, sess.pgw_addr6);
        }
        self.pgw_s5c_peer()
    }

    /// Set the advertised SGW-U GTP-U address
    pub fn set_gtpu_address(&self, addr: Option<Ipv4Addr>) {
        if let Ok(mut a) = self.gtpu_addr.write() {
            *a = addr;
        }
    }

    /// Advertised SGW-U GTP-U address
    pub fn gtpu_address(&self) -> Option<Ipv4Addr> {
        self.gtpu_addr.read().ok().and_then(|a| *a)
    }

    /// Set the PFCP Node ID this SGW-C advertises on Sxa (#387).
    pub fn set_pfcp_node_ip(&self, addr: Option<Ipv4Addr>) {
        if let Ok(mut a) = self.pfcp_node_ip.write() {
            *a = addr;
        }
    }

    /// The PFCP Node ID this SGW-C advertises on Sxa, if configured.
    ///
    /// `None` means no `sgwc.pfcp.server` address was read, and `pfcp_open` then falls
    /// back to loopback — which is what every deployment had before #387, and what made
    /// the SGW-C advertise `127.0.0.1` as the association identifier a remote SGW-U is
    /// required to store (TS 29.244 §6.2.6.2.2).
    pub fn pfcp_node_ip(&self) -> Option<Ipv4Addr> {
        self.pfcp_node_ip.read().ok().and_then(|a| *a)
    }

    /// Set the S11/S5-C address read from `sgwc.gtpc.server` (#482).
    pub fn set_gtpc_server_ip(&self, addr: Option<Ipv4Addr>) {
        if let Ok(mut a) = self.gtpc_server_ip.write() {
            *a = addr;
        }
    }

    /// The S11/S5-C address from `sgwc.gtpc.server[0]`, if configured.
    pub fn gtpc_server_ip(&self) -> Option<Ipv4Addr> {
        self.gtpc_server_ip.read().ok().and_then(|a| *a)
    }

    /// Set the SGW-U peers read from `sgwc.pfcp.client.sgwu` (#387).
    pub fn set_sgwu_peers(&self, peers: Vec<std::net::SocketAddr>) {
        if let Ok(mut p) = self.sgwu_peers.write() {
            *p = peers;
        }
    }

    /// The SGW-U this SGW-C provisions user planes on, or `None` when none is configured.
    ///
    /// TS 29.244 §6.2.6.2.1 has the CP function retrieve an IP address **of the UP
    /// function** before it can establish a first PFCP session there. Before #387 nothing
    /// read the configured address at all, so `pfcp_path::configured_sgwu_addr` fell back
    /// to `127.0.0.1` and the SGW-C sent its Association Setup to its own socket.
    ///
    /// Only the first configured peer is returned; see `config::SgwcConfig::sgwu_peer` for
    /// why associating with all of them would advertise a capability this SGW-C lacks.
    pub fn sgwu_peer(&self) -> Option<std::net::SocketAddr> {
        self.sgwu_peers.read().ok().and_then(|p| p.first().copied())
    }

    // ========================================================================
    // UE Management
    // ========================================================================

    /// Add a new UE by IMSI
    pub fn ue_add(&self, imsi: &[u8]) -> Option<SgwcUe> {
        let mut sgwc_ue_list = self.sgwc_ue_list.write().ok()?;
        let mut imsi_hash = self.imsi_hash.write().ok()?;
        let mut sgw_s11_teid_hash = self.sgw_s11_teid_hash.write().ok()?;

        let max = self.max_num_of_ue.load(Ordering::SeqCst);
        if max > 0 && sgwc_ue_list.len() >= max {
            self.refused_at_limit(Pool::Ue, max);
            return None;
        }

        let id = self.next_ue_id.fetch_add(1, Ordering::SeqCst) as u64;
        let sgw_s11_teid = self.next_s11_teid();
        let mut ue = SgwcUe::new(id, sgw_s11_teid);
        ue.set_imsi(imsi);

        imsi_hash.insert(imsi.to_vec(), id);
        sgw_s11_teid_hash.insert(sgw_s11_teid, id);
        sgwc_ue_list.insert(id, ue.clone());

        log::info!(
            "[Added] SGWC UE IMSI[{}] (id={}, teid={})",
            ue.imsi_bcd,
            id,
            sgw_s11_teid
        );
        Some(ue)
    }

    /// Remove a UE by ID
    pub fn ue_remove(&self, id: u64) -> Option<SgwcUe> {
        // First, remove all sessions for this UE
        self.sess_remove_all_for_ue(id);

        let mut sgwc_ue_list = self.sgwc_ue_list.write().ok()?;
        let mut imsi_hash = self.imsi_hash.write().ok()?;
        let mut sgw_s11_teid_hash = self.sgw_s11_teid_hash.write().ok()?;

        if let Some(ue) = sgwc_ue_list.remove(&id) {
            if !ue.imsi.is_empty() {
                imsi_hash.remove(&ue.imsi);
            }
            sgw_s11_teid_hash.remove(&ue.sgw_s11_teid);

            log::info!("[Removed] SGWC UE (id={id})");
            return Some(ue);
        }
        None
    }

    /// IDs of every UE whose serving MME is at `ip` (TS 23.007 Section 16.1A.1.1
    /// restart-triggered deletion needs the peer's contexts, and the peer is
    /// identified by address because a restarted MME keeps its address and
    /// loses its state).
    ///
    /// Compares the IP only: an MME that restarts may bind a different source
    /// port, so matching the full socket address would find nothing.
    /// Every session anchored at the PGW whose S5/S8 control address is `ip`
    /// (#1137), cloned.
    /// Either family of the PGW's F-TEID matches (#1208).
    pub fn sess_list_for_pgw_ip(&self, ip: std::net::IpAddr) -> Vec<SgwcSess> {
        match self.sess_list.read() {
            Ok(list) => list
                .values()
                .filter(|s| s.anchored_at(ip))
                .cloned()
                .collect(),
            Err(_) => Vec::new(),
        }
    }

    pub fn ue_ids_for_mme_ip(&self, ip: std::net::IpAddr) -> Vec<u64> {
        match self.sgwc_ue_list.read() {
            Ok(list) => list
                .values()
                .filter(|ue| ue.mme_addr.map(|a| a.ip().to_canonical()) == Some(ip.to_canonical()))
                .map(|ue| ue.id)
                .collect(),
            Err(_) => Vec::new(),
        }
    }

    /// Every session belonging to a UE, cloned.
    ///
    /// Needed because the SGW-U PFCP sessions must be torn down BEFORE
    /// [`SgwcContext::ue_remove`] drops the local records — once the UE is gone
    /// there is nothing left to build a Session Deletion Request from.
    pub fn sess_list_for_ue(&self, sgwc_ue_id: u64) -> Vec<SgwcSess> {
        match self.sess_list.read() {
            Ok(list) => list
                .values()
                .filter(|s| s.sgwc_ue_id == sgwc_ue_id)
                .cloned()
                .collect(),
            Err(_) => Vec::new(),
        }
    }

    /// The sessions that `wanted` picks, by id.
    pub fn sess_ids_where(&self, wanted: impl Fn(&SgwcSess) -> bool) -> Vec<u64> {
        let Ok(list) = self.sess_list.read() else {
            return Vec::new();
        };
        let ids = list.iter().filter(|(_, sess)| wanted(sess));
        ids.map(|(id, _)| *id).collect()
    }

    /// Every session, cloned (#1010 review: restored on a restarted SGW-U).
    pub fn sess_list_all(&self) -> Vec<SgwcSess> {
        match self.sess_list.read() {
            Ok(list) => list.values().cloned().collect(),
            Err(_) => Vec::new(),
        }
    }

    /// Remove all UEs
    pub fn ue_remove_all(&self) {
        let ids: Vec<u64> = {
            if let Ok(list) = self.sgwc_ue_list.read() {
                list.keys().copied().collect()
            } else {
                return;
            }
        };
        for id in ids {
            self.ue_remove(id);
        }
    }

    /// Find UE by ID
    /// Every UE context's id.
    pub fn ue_ids(&self) -> Vec<u64> {
        self.sgwc_ue_list
            .read()
            .map(|l| l.keys().copied().collect())
            .unwrap_or_default()
    }

    pub fn ue_find_by_id(&self, id: u64) -> Option<SgwcUe> {
        self.sgwc_ue_list.read().ok()?.get(&id).cloned()
    }

    /// Find UE by IMSI
    pub fn ue_find_by_imsi(&self, imsi: &[u8]) -> Option<SgwcUe> {
        // Drop the hash guard before locking the UE list: holding it across
        // ue_find_by_id inverts ue_add's lock order and can deadlock.
        let id = *self.imsi_hash.read().ok()?.get(imsi)?;
        self.ue_find_by_id(id)
    }

    /// Find UE by S11 TEID
    pub fn ue_find_by_teid(&self, teid: u32) -> Option<SgwcUe> {
        let id = *self.sgw_s11_teid_hash.read().ok()?.get(&teid)?;
        self.ue_find_by_id(id)
    }

    /// Change UE `id` in place, under the UE list's write lock (#2288).
    ///
    /// Prefer this to [`Self::ue_find_by_id`] + `Self::ue_update`: that pair writes
    /// back a whole copy, so anything another task changed in between is reverted. The
    /// Downlink Data Notification path did exactly that to the MME's Data Notification
    /// Delay, when the acknowledge was handled while it held a copy. `f` must not call
    /// back into the context (the lock is held).
    pub fn ue_modify<R>(&self, id: u64, f: impl FnOnce(&mut SgwcUe) -> R) -> Option<R> {
        let mut list = self.sgwc_ue_list.write().ok()?;
        list.get_mut(&id).map(f)
    }

    /// Update UE in context
    ///
    /// #2288: test-only. It writes back a whole copy, so anything another task changed
    /// since the copy was taken is reverted, and an entry removed meanwhile comes back.
    /// Production code changes an entry in place with the `*_modify` methods.
    #[cfg(test)]
    pub fn ue_update(&self, ue: &SgwcUe) -> bool {
        if let Ok(mut list) = self.sgwc_ue_list.write() {
            list.insert(ue.id, ue.clone());
            return true;
        }
        false
    }

    /// Get UE count
    pub fn ue_count(&self) -> usize {
        self.sgwc_ue_list.read().map(|l| l.len()).unwrap_or(0)
    }

    // ========================================================================
    // Session Management
    // ========================================================================

    /// Add a new session
    pub fn sess_add(&self, sgwc_ue_id: u64, apn: &str) -> Option<SgwcSess> {
        let mut sess_list = self.sess_list.write().ok()?;
        let mut sgwc_sxa_seid_hash = self.sgwc_sxa_seid_hash.write().ok()?;

        let max = self.max_num_of_sess.load(Ordering::SeqCst);
        if max > 0 && sess_list.len() >= max {
            self.refused_at_limit(Pool::Sess, max);
            return None;
        }

        let id = self.next_sess_id.fetch_add(1, Ordering::SeqCst) as u64;
        let seid = self.next_sxa_seid();
        let mut sess = SgwcSess::new(id, sgwc_ue_id);
        sess.sgw_s5c_teid = seid as u32;
        sess.sgwc_sxa_seid = seid;
        sess.set_apn(apn);

        sgwc_sxa_seid_hash.insert(seid, id);
        sess_list.insert(id, sess.clone());

        // Add session to UE's session list
        if let Ok(mut ue_list) = self.sgwc_ue_list.write() {
            if let Some(ue) = ue_list.get_mut(&sgwc_ue_id) {
                ue.sess_ids.push(id);
            }
        }

        log::info!("[Added] SGWC Session APN[{apn}] (id={id}, seid={seid})");
        Some(sess)
    }

    /// Remove a session by ID
    pub fn sess_remove(&self, id: u64) -> Option<SgwcSess> {
        // First, remove all bearers for this session
        self.bearer_remove_all_for_sess(id);

        let mut sess_list = self.sess_list.write().ok()?;
        let mut sgwc_sxa_seid_hash = self.sgwc_sxa_seid_hash.write().ok()?;

        if let Some(sess) = sess_list.remove(&id) {
            sgwc_sxa_seid_hash.remove(&sess.sgwc_sxa_seid);

            // Remove session from UE's session list
            if let Ok(mut ue_list) = self.sgwc_ue_list.write() {
                if let Some(ue) = ue_list.get_mut(&sess.sgwc_ue_id) {
                    ue.sess_ids.retain(|&sid| sid != id);
                }
            }

            log::info!("[Removed] SGWC Session (id={id})");
            return Some(sess);
        }
        None
    }

    /// Remove all sessions for a UE
    fn sess_remove_all_for_ue(&self, sgwc_ue_id: u64) {
        let sess_ids: Vec<u64> = {
            if let Ok(list) = self.sess_list.read() {
                list.values()
                    .filter(|s| s.sgwc_ue_id == sgwc_ue_id)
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
    pub fn sess_find_by_id(&self, id: u64) -> Option<SgwcSess> {
        self.sess_list.read().ok()?.get(&id).cloned()
    }

    /// Whether session `id` exists: [`Self::sess_find_by_id`] without the copy, for
    /// a caller that only asks (#2362).
    pub fn sess_exists(&self, id: u64) -> bool {
        self.sess_list
            .read()
            .is_ok_and(|list| list.contains_key(&id))
    }

    /// Find session by SEID
    pub fn sess_find_by_seid(&self, seid: u64) -> Option<SgwcSess> {
        // Guard dropped before sess_find_by_id locks the session list (lock order).
        let id = *self.sgwc_sxa_seid_hash.read().ok()?.get(&seid)?;
        self.sess_find_by_id(id)
    }

    /// Find session by TEID (same as SEID for SGWC)
    pub fn sess_find_by_teid(&self, teid: u32) -> Option<SgwcSess> {
        self.sess_find_by_seid(teid as u64)
    }

    /// Find session by APN for a UE
    pub fn sess_find_by_apn(&self, sgwc_ue_id: u64, apn: &str) -> Option<SgwcSess> {
        let sess_list = self.sess_list.read().ok()?;
        sess_list
            .values()
            .find(|s| s.sgwc_ue_id == sgwc_ue_id && s.apn() == Some(apn))
            .cloned()
    }

    /// Change session `id` in place, under the session list's write lock (#2288).
    ///
    /// A no-op (`None`) when the session is gone: it never re-inserts one, so a
    /// procedure finishing after a concurrent Delete Session cannot bring the session
    /// back. `f` must not call back into the context (the lock is held).
    pub fn sess_modify<R>(&self, id: u64, f: impl FnOnce(&mut SgwcSess) -> R) -> Option<R> {
        let mut list = self.sess_list.write().ok()?;
        list.get_mut(&id).map(f)
    }

    /// Update session in context
    ///
    /// #2288: test-only. It writes back a whole copy, so anything another task changed
    /// since the copy was taken is reverted, and an entry removed meanwhile comes back.
    /// Production code changes an entry in place with the `*_modify` methods.
    #[cfg(test)]
    pub fn sess_update(&self, sess: &SgwcSess) -> bool {
        if let Ok(mut list) = self.sess_list.write() {
            list.insert(sess.id, sess.clone());
            return true;
        }
        false
    }

    /// Get session count
    pub fn sess_count(&self) -> usize {
        self.sess_list.read().map(|l| l.len()).unwrap_or(0)
    }

    // ========================================================================
    // Bearer Management
    // ========================================================================

    /// Add a new bearer
    pub fn bearer_add(&self, sess_id: u64) -> Option<SgwcBearer> {
        // Get session info first (releases lock immediately)
        let sgwc_ue_id = {
            let sess_list = self.sess_list.read().ok()?;
            sess_list.get(&sess_id)?.sgwc_ue_id
        };

        let id = self.next_bearer_id.fetch_add(1, Ordering::SeqCst) as u64;
        let bearer = SgwcBearer::new(id, sess_id, sgwc_ue_id);

        // Insert bearer
        {
            let mut bearer_list = self.bearer_list.write().ok()?;
            let max = self.max_num_of_bearer.load(Ordering::SeqCst);
            if max > 0 && bearer_list.len() >= max {
                self.refused_at_limit(Pool::Bearer, max);
                return None;
            }
            bearer_list.insert(id, bearer.clone());
        }

        // Add bearer to session's bearer list
        {
            if let Ok(mut sess_list) = self.sess_list.write() {
                if let Some(s) = sess_list.get_mut(&sess_id) {
                    s.bearer_ids.push(id);
                }
            }
        }

        // Add downlink and uplink tunnels. #2376: with the limits in force a tunnel
        // can be refused (the indirect forwarding tunnels count too); a bearer without
        // both has no user plane, so it is not added at all.
        if self
            .tunnel_add(id, gtp_interface::S5_S8_SGW_GTP_U)
            .and_then(|_| self.tunnel_add(id, gtp_interface::S1_U_SGW_GTP_U))
            .is_none()
        {
            self.bearer_remove(id);
            return None;
        }

        log::debug!("[Added] SGWC Bearer (id={id})");
        // Re-fetch so the returned bearer carries the tunnel ids added above
        self.bearer_find_by_id(id).or(Some(bearer))
    }

    /// Remove a bearer by ID
    pub fn bearer_remove(&self, id: u64) -> Option<SgwcBearer> {
        // First, remove all tunnels for this bearer
        self.tunnel_remove_all_for_bearer(id);

        let mut bearer_list = self.bearer_list.write().ok()?;

        if let Some(bearer) = bearer_list.remove(&id) {
            // Remove bearer from session's bearer list
            if let Ok(mut sess_list) = self.sess_list.write() {
                if let Some(sess) = sess_list.get_mut(&bearer.sess_id) {
                    sess.bearer_ids.retain(|&bid| bid != id);
                }
            }

            log::debug!("[Removed] SGWC Bearer (id={id})");
            return Some(bearer);
        }
        None
    }

    /// Remove all bearers for a session
    fn bearer_remove_all_for_sess(&self, sess_id: u64) {
        let bearer_ids: Vec<u64> = {
            if let Ok(list) = self.bearer_list.read() {
                list.values()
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
    pub fn bearer_find_by_id(&self, id: u64) -> Option<SgwcBearer> {
        self.bearer_list.read().ok()?.get(&id).cloned()
    }

    /// Find bearer by session and EBI
    pub fn bearer_find_by_sess_ebi(&self, sess_id: u64, ebi: u8) -> Option<SgwcBearer> {
        let bearer_list = self.bearer_list.read().ok()?;
        bearer_list
            .values()
            .find(|b| b.sess_id == sess_id && b.ebi == ebi)
            .cloned()
    }

    /// Find bearer by UE and EBI
    pub fn bearer_find_by_ue_ebi(&self, sgwc_ue_id: u64, ebi: u8) -> Option<SgwcBearer> {
        let bearer_list = self.bearer_list.read().ok()?;
        bearer_list
            .values()
            .find(|b| b.sgwc_ue_id == sgwc_ue_id && b.ebi == ebi)
            .cloned()
    }

    /// Get default bearer in session
    pub fn default_bearer_in_sess(&self, sess_id: u64) -> Option<SgwcBearer> {
        let sess = self.sess_find_by_id(sess_id)?;
        sess.bearer_ids
            .first()
            .and_then(|&id| self.bearer_find_by_id(id))
    }

    /// Change bearer `id` in place, under the bearer list's write lock (#2288). A no-op
    /// (`None`) when the bearer is gone. `f` must not call back into the context.
    pub fn bearer_modify<R>(&self, id: u64, f: impl FnOnce(&mut SgwcBearer) -> R) -> Option<R> {
        let mut list = self.bearer_list.write().ok()?;
        list.get_mut(&id).map(f)
    }

    /// Update bearer in context
    ///
    /// #2288: test-only. It writes back a whole copy, so anything another task changed
    /// since the copy was taken is reverted, and an entry removed meanwhile comes back.
    /// Production code changes an entry in place with the `*_modify` methods.
    #[cfg(test)]
    pub fn bearer_update(&self, bearer: &SgwcBearer) -> bool {
        if let Ok(mut list) = self.bearer_list.write() {
            list.insert(bearer.id, bearer.clone());
            return true;
        }
        false
    }

    // ========================================================================
    // Tunnel Management
    // ========================================================================

    /// Add a new tunnel
    pub fn tunnel_add(&self, bearer_id: u64, interface_type: u8) -> Option<SgwcTunnel> {
        let id = self.next_tunnel_id.fetch_add(1, Ordering::SeqCst) as u64;
        let tunnel = SgwcTunnel::new(id, bearer_id, interface_type);

        // Insert tunnel
        {
            let mut tunnel_list = self.tunnel_list.write().ok()?;
            let max = self.max_num_of_tunnel.load(Ordering::SeqCst);
            if max > 0 && tunnel_list.len() >= max {
                self.refused_at_limit(Pool::Tunnel, max);
                return None;
            }
            tunnel_list.insert(id, tunnel.clone());
        }

        // Add tunnel to bearer's tunnel list
        {
            if let Ok(mut bearer_list) = self.bearer_list.write() {
                if let Some(bearer) = bearer_list.get_mut(&bearer_id) {
                    bearer.tunnel_ids.push(id);
                }
            }
        }

        log::debug!("[Added] SGWC Tunnel (id={id}, type={interface_type})");
        Some(tunnel)
    }

    /// Remove a tunnel by ID
    pub fn tunnel_remove(&self, id: u64) -> Option<SgwcTunnel> {
        let mut tunnel_list = self.tunnel_list.write().ok()?;

        if let Some(tunnel) = tunnel_list.remove(&id) {
            self.index_dl_peer(Some(&tunnel), None);
            // Remove tunnel from bearer's tunnel list
            if let Ok(mut bearer_list) = self.bearer_list.write() {
                if let Some(bearer) = bearer_list.get_mut(&tunnel.bearer_id) {
                    bearer.tunnel_ids.retain(|&tid| tid != id);
                }
            }

            log::debug!("[Removed] SGWC Tunnel (id={id})");
            return Some(tunnel);
        }
        None
    }

    /// Remove all tunnels for a bearer
    fn tunnel_remove_all_for_bearer(&self, bearer_id: u64) {
        let tunnel_ids: Vec<u64> = {
            if let Ok(list) = self.tunnel_list.read() {
                list.values()
                    .filter(|t| t.bearer_id == bearer_id)
                    .map(|t| t.id)
                    .collect()
            } else {
                return;
            }
        };
        for id in tunnel_ids {
            self.tunnel_remove(id);
        }
    }

    /// Find tunnel by ID
    pub fn tunnel_find_by_id(&self, id: u64) -> Option<SgwcTunnel> {
        self.tunnel_list.read().ok()?.get(&id).cloned()
    }

    /// Find tunnel by bearer and interface type
    pub fn tunnel_find_by_interface_type(
        &self,
        bearer_id: u64,
        interface_type: u8,
    ) -> Option<SgwcTunnel> {
        let tunnel_list = self.tunnel_list.read().ok()?;
        tunnel_list
            .values()
            .find(|t| t.bearer_id == bearer_id && t.interface_type == interface_type)
            .cloned()
    }

    /// Get downlink tunnel in bearer
    pub fn dl_tunnel_in_bearer(&self, bearer_id: u64) -> Option<SgwcTunnel> {
        self.tunnel_find_by_interface_type(bearer_id, gtp_interface::S5_S8_SGW_GTP_U)
    }

    /// Get uplink tunnel in bearer
    pub fn ul_tunnel_in_bearer(&self, bearer_id: u64) -> Option<SgwcTunnel> {
        self.tunnel_find_by_interface_type(bearer_id, gtp_interface::S1_U_SGW_GTP_U)
    }

    /// Change tunnel `id` in place, under the tunnel list's write lock (#2288), keeping
    /// the generation and the downlink peer index as `Self::tunnel_update` does: a
    /// changed remote endpoint, or a generation `f` advanced, is a new generation. A
    /// no-op (`None`) when the tunnel is gone.
    ///
    /// The read, any check on it (the Modify Bearer rollback's generation) and the
    /// write are one step, so no other writer can land in between. `f` must not call
    /// back into the context (the lock is held).
    pub fn tunnel_modify<R>(&self, id: u64, f: impl FnOnce(&mut SgwcTunnel) -> R) -> Option<R> {
        let mut list = self.tunnel_list.write().ok()?;
        let tunnel = list.get_mut(&id)?;
        let old = tunnel.clone();
        let result = f(tunnel);
        let moved = old.remote_teid != tunnel.remote_teid
            || old.remote_ip.ipv4 != tunnel.remote_ip.ipv4
            || old.remote_ip.ipv6 != tunnel.remote_ip.ipv6
            || tunnel.generation != old.generation;
        tunnel.generation = if moved {
            old.generation.wrapping_add(1)
        } else {
            old.generation
        };
        let new = tunnel.clone();
        // Under the tunnel list's lock, so the index never disagrees with it.
        self.index_dl_peer(Some(&old), Some(&new));
        Some(result)
    }

    /// Update tunnel in context.
    ///
    /// A changed remote endpoint, or a generation the writer advanced, is a new
    /// generation (the Modify Bearer rollback compares it, #987/#991). Writers
    /// must therefore re-read the tunnel just before updating it: writing back
    /// an older clone counts as a write and blocks a legitimate rollback (and
    /// would clobber the endpoint anyway).
    ///
    /// #2288: test-only. It writes back a whole copy, so anything another task changed
    /// since the copy was taken is reverted, and an entry removed meanwhile comes back.
    /// Production code changes an entry in place with the `*_modify` methods.
    #[cfg(test)]
    pub fn tunnel_update(&self, tunnel: &SgwcTunnel) -> bool {
        if let Ok(mut list) = self.tunnel_list.write() {
            let mut tunnel = tunnel.clone();
            if let Some(old) = list.get(&tunnel.id) {
                let moved = old.remote_teid != tunnel.remote_teid
                    || old.remote_ip.ipv4 != tunnel.remote_ip.ipv4
                    || old.remote_ip.ipv6 != tunnel.remote_ip.ipv6
                    // A writer that advanced the generation itself marks a
                    // write even when the values are unchanged (#991 review).
                    || tunnel.generation != old.generation;
                tunnel.generation = if moved {
                    old.generation.wrapping_add(1)
                } else {
                    old.generation
                };
            }
            let old = list.insert(tunnel.id, tunnel.clone());
            // Under the tunnel list's lock, so the index never disagrees with it.
            self.index_dl_peer(old.as_ref(), Some(&tunnel));
            return true;
        }
        false
    }

    /// The remote peers a downlink tunnel forwards to: none until it has a remote
    /// TEID (an S1-U released, or not yet set up, forwards nowhere).
    fn dl_peers_of(tunnel: &SgwcTunnel) -> Vec<std::net::IpAddr> {
        if tunnel.interface_type != gtp_interface::S5_S8_SGW_GTP_U || tunnel.remote_teid == 0 {
            return Vec::new();
        }
        tunnel
            .remote_ip
            .ipv4
            .map(std::net::IpAddr::from)
            .into_iter()
            .chain(tunnel.remote_ip.ipv6.map(std::net::IpAddr::from))
            .collect()
    }

    /// Move a tunnel's entry in `dl_peer_index` from `old` to `new`. Called with
    /// the tunnel list's write lock held; the index lock is always taken second.
    fn index_dl_peer(&self, old: Option<&SgwcTunnel>, new: Option<&SgwcTunnel>) {
        let Ok(mut index) = self.dl_peer_index.write() else {
            return;
        };
        if let Some(old) = old {
            for peer in Self::dl_peers_of(old) {
                if let Some(set) = index.get_mut(&peer) {
                    set.remove(&old.id);
                    if set.is_empty() {
                        index.remove(&peer);
                    }
                }
            }
        }
        if let Some(new) = new {
            for peer in Self::dl_peers_of(new) {
                index.entry(peer).or_default().insert(new.id);
            }
        }
    }

    /// The UEs with a downlink tunnel forwarding to `peer` (#1014 review), from the
    /// index rather than a scan of every UE.
    pub fn ue_ids_with_downlink_toward(&self, peer: std::net::IpAddr) -> Vec<u64> {
        let tunnel_ids: Vec<u64> = match self.dl_peer_index.read() {
            Ok(index) => index
                .get(&peer)
                .map(|s| s.iter().copied().collect())
                .unwrap_or_default(),
            Err(_) => return Vec::new(),
        };
        let mut ues: Vec<u64> = tunnel_ids
            .into_iter()
            .filter_map(|t| self.tunnel_find_by_id(t))
            .filter_map(|t| self.bearer_find_by_id(t.bearer_id))
            .map(|b| b.sgwc_ue_id)
            .collect();
        ues.sort_unstable();
        ues.dedup();
        ues
    }
}

impl Default for SgwcContext {
    fn default() -> Self {
        Self::new()
    }
}

// ============================================================================
// Global Context Instance
// ============================================================================

use std::sync::OnceLock;

/// #2288: test-only interleaving points. Each is where a procedure has looked an
/// entry up and is about to write it, which is where the copy-and-write-back code
/// held its copy. A test registers a one-shot hook by name ([`on_race_point`]) to run
/// a competing writer exactly there.
#[cfg(test)]
type RaceHook = (&'static str, Box<dyn FnOnce() + Send>);
#[cfg(test)]
static RACE_HOOKS: std::sync::Mutex<Vec<RaceHook>> = std::sync::Mutex::new(Vec::new());

/// Test-only: run `hook` once, the next time the race point `name` is reached.
#[cfg(test)]
pub(crate) fn on_race_point(name: &'static str, hook: impl FnOnce() + Send + 'static) {
    RACE_HOOKS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .push((name, Box::new(hook)));
}

/// Test-only: how many registered hooks have not run yet. A test asserts 0, so a
/// race point that was never reached (a renamed one) cannot pass vacuously.
#[cfg(test)]
pub(crate) fn race_points_pending() -> usize {
    RACE_HOOKS.lock().unwrap_or_else(|e| e.into_inner()).len()
}

/// Test-only: forget every hook not yet run.
#[cfg(test)]
pub(crate) fn clear_race_points() {
    RACE_HOOKS.lock().unwrap_or_else(|e| e.into_inner()).clear();
}

/// A race point (#2288): in tests, runs the hook registered for `name`, if any. A
/// no-op otherwise.
#[inline]
pub(crate) fn race_point(_name: &'static str) {
    #[cfg(test)]
    {
        let hook = {
            let mut hooks = RACE_HOOKS.lock().unwrap_or_else(|e| e.into_inner());
            hooks
                .iter()
                .position(|(n, _)| *n == _name)
                .map(|i| hooks.remove(i).1)
        };
        // Run outside the lock: the hook writes the context.
        let Some(hook) = hook else { return };
        // A hook may wait for the test, and the thread may be a worker of the test's runtime.
        // Its other tasks and its timers go on elsewhere then: the test's own sleeps stood
        // still until the hook gave up.
        use tokio::runtime::{Handle, RuntimeFlavor};
        if Handle::try_current().is_ok_and(|h| h.runtime_flavor() == RuntimeFlavor::MultiThread) {
            tokio::task::block_in_place(hook);
        } else {
            hook();
        }
    }
}

static SGWC_CONTEXT: OnceLock<Arc<SgwcContext>> = OnceLock::new();

/// Get the global SGWC context
pub fn sgwc_self() -> Arc<SgwcContext> {
    SGWC_CONTEXT
        .get_or_init(|| Arc::new(SgwcContext::new()))
        .clone()
}

/// The ONE agreement about this process's ambient SGW-C state, for tests (#368).
///
/// Declared beside the largest of the globals it guards rather than inside any
/// `mod tests`, so every module reaches this same static instead of declaring its
/// own. It guards, together:
///
/// - the **scalar address slots** on [`SGWC_CONTEXT`] — `s11_addr`, `gtpu_addr`,
///   `s5c_addr`, `pgw_s5c_peer`, (since #387) `pfcp_node_ip` and `sgwu_peers`, and
///   (since #482) `gtpc_server_ip`.
///   Unlike the UE/session/bearer maps (which tests keep apart with unique IMSIs)
///   these hold exactly one value for the whole process, so whoever wrote one last
///   owns every sibling's answer. `sgwu_peers` is read by EVERY Sxa send — the
///   startup association and `pfcp_path::enqueue` alike — so a test that sets it is
///   choosing the destination of any concurrent test's PFCP request;
/// - [`crate::pfcp_path::SXA_NODE`] and its outbound queue, installed and
///   uninstalled together by the Sxa tests;
/// - [`crate::gtp_path::S11_SERVER`], installed by the same tests for the same
///   reason (the gated answer goes through the process-global one);
/// - the `SGWC_SGWU_ADDR` / `SGWC_PFCP_NODE_IP` environment the stand-in SGW-U sets.
///
/// # The failure that widened its remit
///
/// This was `pfcp_path::SXA_TEST_LOCK`, covering only the last three. The scalar
/// addresses were unguarded, and `s11_build::tests::test_create_session_response_round_trip`
/// failed about 1 whole-workspace run in 8 while being clean in 10 isolation runs:
/// `s11_build::tests::provision` sets `s11_addr` to `10.11.0.5` and asserts the
/// Sender F-TEID carries it, but `build_create_session_response` re-reads the global
/// at `s11_build.rs:183` *after* `provision` returned — so when
/// `gtp_path::tests::test_server` set the same slot to `10.99.0.2` in the window
/// between, the F-TEID carried `10.99.0.2` and the assertion failed. A pure codec
/// round trip that flakes is not pure; the impurity was this slot.
///
/// Widened rather than joined by a second lock: #276 showed that a second lock over
/// shared state HANGS the suite rather than merely flaking it, and one agreement
/// means there is no lock order to get wrong.
///
/// # One acquisition point per test
///
/// Take it **once**, at the top of the test, and pass `&ProcessStateGuard` to
/// [`crate::gtp_path::tests::test_server`], `stand_in_sgwu` and
/// [`crate::s11_build::tests::provision`]. Those helpers require the reference
/// rather than taking the lock themselves, because twelve `gtp_path` tests call two
/// of them in the same test and a helper-side acquisition would deadlock against
/// itself — the compiler now proves the caller holds it instead.
///
/// Sync `#[test]` functions take it with
/// [`crate::pfcp_path::process_state_test_guard_blocking`], which is sound precisely
/// because they have no runtime to block.
#[cfg(test)]
pub(crate) static PROCESS_STATE_TEST_LOCK: tokio::sync::Mutex<()> =
    tokio::sync::Mutex::const_new(());

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    /// A race-point hook that waits on the only worker of a runtime does not stop its timers.
    #[test]
    fn a_waiting_hook_leaves_the_worker_to_the_runtime() {
        use std::time::Duration;
        let _ambient = crate::pfcp_path::process_state_test_guard_blocking();
        let (reached_tx, reached) = std::sync::mpsc::channel();
        let (release, released) = std::sync::mpsc::channel::<()>();
        let (ended_tx, ended) = std::sync::mpsc::channel();
        on_race_point("worker_is_free", move || {
            let _ = reached_tx.send(());
            let _ = ended_tx.send(released.recv_timeout(Duration::from_secs(10)).is_ok());
        });
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .expect("a runtime");
        runtime.block_on(async {
            tokio::spawn(async { race_point("worker_is_free") });
            reached.recv().expect("the hook runs");
            tokio::time::sleep(Duration::from_millis(20)).await;
        });
        let _ = release.send(());
        assert_eq!(ended.recv(), Ok(true), "the timer ended before the hook");
    }

    #[test]
    fn test_ue_add_remove() {
        let ctx = SgwcContext::new();
        let imsi = vec![0x09, 0x10, 0x10, 0x00, 0x00, 0x00, 0x01];

        let ue = ctx.ue_add(&imsi).unwrap();
        assert!(!ue.imsi_bcd.is_empty());
        assert_eq!(ctx.ue_count(), 1);

        let found = ctx.ue_find_by_imsi(&imsi).unwrap();
        assert_eq!(found.id, ue.id);

        let found = ctx.ue_find_by_teid(ue.sgw_s11_teid).unwrap();
        assert_eq!(found.id, ue.id);

        ctx.ue_remove(ue.id);
        assert_eq!(ctx.ue_count(), 0);
    }

    #[test]
    fn test_sess_add_remove() {
        let ctx = SgwcContext::new();
        let imsi = vec![0x09, 0x10, 0x10, 0x00, 0x00, 0x00, 0x02];

        let ue = ctx.ue_add(&imsi).unwrap();
        let sess = ctx.sess_add(ue.id, "internet").unwrap();
        assert_eq!(sess.apn(), Some("internet"));
        assert_eq!(ctx.sess_count(), 1);

        let found = ctx.sess_find_by_seid(sess.sgwc_sxa_seid).unwrap();
        assert_eq!(found.id, sess.id);

        let found = ctx.sess_find_by_apn(ue.id, "internet").unwrap();
        assert_eq!(found.id, sess.id);

        ctx.sess_remove(sess.id);
        assert_eq!(ctx.sess_count(), 0);
    }

    #[test]
    fn test_bearer_add_remove() {
        let ctx = SgwcContext::new();
        let imsi = vec![0x09, 0x10, 0x10, 0x00, 0x00, 0x00, 0x03];

        let ue = ctx.ue_add(&imsi).unwrap();
        let sess = ctx.sess_add(ue.id, "internet").unwrap();
        let bearer = ctx.bearer_add(sess.id).unwrap();

        // Bearer should have DL and UL tunnels
        let dl = ctx.dl_tunnel_in_bearer(bearer.id);
        let ul = ctx.ul_tunnel_in_bearer(bearer.id);
        assert!(dl.is_some());
        assert!(ul.is_some());

        ctx.bearer_remove(bearer.id);
        assert!(ctx.dl_tunnel_in_bearer(bearer.id).is_none());
    }

    /// #2376: a bearer whose two tunnels cannot both be added (the tunnel limit) is
    /// not added: no bearer without a user plane is left in the session.
    #[test]
    fn a_bearer_without_room_for_its_tunnels_is_not_added() {
        let ctx = SgwcContext::new();
        ctx.init(PoolLimits {
            ue: 0,
            sess: 0,
            bearer: 0,
            tunnel: 3,
        });
        let ue = ctx
            .ue_add(&[0x09, 0x10, 0x10, 0x00, 0x00, 0x23, 0x21])
            .unwrap();
        let sess = ctx.sess_add(ue.id, "internet").unwrap();
        let first = ctx.bearer_add(sess.id).expect("room for both tunnels");
        assert!(
            ctx.bearer_add(sess.id).is_none(),
            "room for one tunnel only"
        );
        assert_eq!(
            ctx.sess_find_by_id(sess.id).unwrap().bearer_ids,
            vec![first.id]
        );
        assert_eq!(ctx.bearer_list.read().unwrap().len(), 1);
        assert_eq!(ctx.tunnel_list.read().unwrap().len(), 2);
    }

    /// #2418 review R1, MINOR 3: each refusal at a pool's limit is counted under that
    /// pool and rendered; a warning is due the first time, then at most once per
    /// interval, per pool.
    #[test]
    fn refusals_at_the_limits_are_counted_and_warned_of_at_most_once_per_interval() {
        let ctx = SgwcContext::new();
        ctx.init(PoolLimits {
            ue: 1,
            sess: 1,
            bearer: 0,
            tunnel: 0,
        });
        let ue = ctx
            .ue_add(&[0x09, 0x10, 0x10, 0x00, 0x00, 0x24, 0x18])
            .unwrap();
        for n in 0..3u8 {
            assert!(ctx
                .ue_add(&[0x09, 0x10, 0x10, 0x00, 0x00, 0x24, 0x20 + n])
                .is_none());
        }
        assert!(ctx.sess_add(ue.id, "internet").is_some());
        assert!(ctx.sess_add(ue.id, "ims").is_none());
        assert_eq!(ctx.limit_refusals(Pool::Ue), 3);
        assert_eq!(ctx.limit_refusals(Pool::Sess), 1);
        assert_eq!(ctx.limit_refusals(Pool::Bearer), 0);
        let mut out = String::new();
        ctx.render_limit_metrics(&mut out);
        assert!(
            out.contains("sgwc_pool_limit_refused_total{pool=\"ue\"} 3\n"),
            "{out}"
        );
        assert!(
            out.contains("sgwc_pool_limit_refused_total{pool=\"session\"} 1\n"),
            "{out}"
        );
        assert!(
            out.contains("sgwc_pool_limit_refused_total{pool=\"tunnel\"} 0\n"),
            "{out}"
        );

        // The process's metrics carry the shared context's counts.
        let rendered = crate::main_render_metrics_for_test();
        for pool in Pool::ALL {
            let line = format!(
                "sgwc_pool_limit_refused_total{{pool=\"{}\"}} ",
                pool.label()
            );
            assert!(rendered.contains(&line), "{line} in {rendered}");
        }

        // The refusals above took the UE and session pools' warnings just now.
        let now = std::time::Instant::now();
        assert!(!ctx.limit_warning_due(Pool::Ue, now));
        assert!(
            ctx.limit_warning_due(Pool::Bearer, now),
            "another pool's first"
        );
        assert!(!ctx.limit_warning_due(Pool::Bearer, now + std::time::Duration::from_secs(9)));
        assert!(ctx.limit_warning_due(Pool::Bearer, now + LIMIT_REFUSED_WARN_EVERY));
    }

    /// #2376: only the first `init` sets the limits, and `fini` empties the context.
    #[test]
    fn init_sets_the_limits_once_and_fini_empties_the_context() {
        let ctx = SgwcContext::new();
        assert_eq!(ctx.limits().ue, 0, "no limit before init");
        ctx.init(PoolLimits::DEFAULT);
        ctx.init(PoolLimits {
            ue: 1,
            sess: 1,
            bearer: 1,
            tunnel: 1,
        });
        assert_eq!(ctx.limits(), PoolLimits::DEFAULT);
        ctx.ue_add(&[0x09, 0x10, 0x10, 0x00, 0x00, 0x23, 0x22])
            .unwrap();
        ctx.fini();
        assert_eq!(ctx.ue_count(), 0);
        assert!(!ctx.is_initialized());
    }

    #[test]
    fn test_cascade_remove() {
        let ctx = SgwcContext::new();
        let imsi = vec![0x09, 0x10, 0x10, 0x00, 0x00, 0x00, 0x04];

        let ue = ctx.ue_add(&imsi).unwrap();
        let sess = ctx.sess_add(ue.id, "internet").unwrap();
        let _bearer = ctx.bearer_add(sess.id).unwrap();

        // Removing UE should cascade to sessions, bearers, tunnels
        ctx.ue_remove(ue.id);
        assert_eq!(ctx.ue_count(), 0);
        assert_eq!(ctx.sess_count(), 0);
    }
}
