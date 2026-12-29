//! MME Context Management
//!
//! Port of src/mme/mme-context.c, src/mme/mme-context.h - MME context with eNB list, UE list, session list, and hash tables

use nextgcore_core::plmn::PlmnDigits;
use nextgcore_gtp::v2::ProtocolOptions;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::RwLock;

// ============================================================================
// Constants
// ============================================================================

/// Maximum number of served GUMMEI
pub const NEXTGCORE_MAX_NUM_OF_SERVED_GUMMEI: usize = 8;
/// Maximum number of supported TA
pub const NEXTGCORE_MAX_NUM_OF_SUPPORTED_TA: usize = 16;
/// Maximum number of PLMN per MME
pub const NEXTGCORE_MAX_NUM_OF_PLMN_PER_MME: usize = 6;
/// Maximum number of algorithms
pub const NEXTGCORE_MAX_NUM_OF_ALGORITHM: usize = 8;
/// Maximum number of sessions
pub const NEXTGCORE_MAX_NUM_OF_SESS: usize = 4;
/// Maximum number of bearers
pub const NEXTGCORE_MAX_NUM_OF_BEARER: usize = 8;
/// Maximum number of APN
pub const NEXTGCORE_MAX_NUM_OF_APN: usize = 8;
/// Maximum number of TAI
pub const NEXTGCORE_MAX_NUM_OF_TAI: usize = 16;
/// Maximum number of cell ID
pub const NEXTGCORE_MAX_NUM_OF_CELL_ID: usize = 8;

/// Groups per MME (spec says 65535, using 256 for practical purposes)
pub const GRP_PER_MME: usize = 256;
/// Codes per MME (spec says 256)
pub const CODE_PER_MME: usize = 256;

/// Key length
pub const NEXTGCORE_KEY_LEN: usize = 16;
/// RAND length
pub const NEXTGCORE_RAND_LEN: usize = 16;
/// AUTN length
pub const NEXTGCORE_AUTN_LEN: usize = 16;

/// AUTS length in bytes (TS 33.102 §6.3.3: CONC(SQN_MS) ‖ MAC-S)
pub const NEXTGCORE_AUTS_LEN: usize = 14;
/// MAX RES length
pub const NEXTGCORE_MAX_RES_LEN: usize = 16;
/// SHA256 digest size
pub const NEXTGCORE_SHA256_DIGEST_SIZE: usize = 32;
/// MAX IMSI length
pub const NEXTGCORE_MAX_IMSI_LEN: usize = 15;
/// MAX IMSI BCD length
pub const NEXTGCORE_MAX_IMSI_BCD_LEN: usize = 15;
/// MAX IMEISV length
pub const NEXTGCORE_MAX_IMEISV_LEN: usize = 16;
/// MAX IMEISV BCD length
pub const NEXTGCORE_MAX_IMEISV_BCD_LEN: usize = 16;
/// MAX MSISDN length
pub const NEXTGCORE_MAX_MSISDN_LEN: usize = 15;
/// MAX MSISDN BCD length
pub const NEXTGCORE_MAX_MSISDN_BCD_LEN: usize = 15;
/// Hash MME length
pub const NEXTGCORE_HASH_MME_LEN: usize = 8;
/// Charging characteristics length
pub const NEXTGCORE_CHRGCHARS_LEN: usize = 2;

/// Invalid UE S1AP ID
pub const INVALID_UE_S1AP_ID: u32 = 0xffffffff;
/// Invalid pool ID
pub const NEXTGCORE_INVALID_POOL_ID: u64 = 0;
/// Minimum pool ID
pub const NEXTGCORE_MIN_POOL_ID: u64 = 1;
/// Maximum pool ID
pub const NEXTGCORE_MAX_POOL_ID: u64 = u64::MAX - 1;

/// NAS KSI no key available
pub const NEXTGCORE_NAS_KSI_NO_KEY_IS_AVAILABLE: u8 = 7;

/// Minimum EPS bearer ID
pub const MIN_EPS_BEARER_ID: u8 = 5;
/// Maximum EPS bearer ID
pub const MAX_EPS_BEARER_ID: u8 = 15;

// ============================================================================
// Basic Types
// ============================================================================

/// PLMN ID
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct PlmnId {
    /// MCC digit 1
    pub mcc1: u8,
    /// MCC digit 2
    pub mcc2: u8,
    /// MCC digit 3
    pub mcc3: u8,
    /// MNC digit 1
    pub mnc1: u8,
    /// MNC digit 2
    pub mnc2: u8,
    /// MNC digit 3 (0xf if 2-digit MNC)
    pub mnc3: u8,
}

impl PlmnId {
    /// Create a new PLMN ID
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

    fn digits(&self) -> PlmnDigits {
        PlmnDigits {
            mcc: [self.mcc1, self.mcc2, self.mcc3],
            mnc: [self.mnc1, self.mnc2, self.mnc3],
        }
    }

    /// The PLMN Identity of S1AP and SBc-AP. See [`PlmnDigits`] for the two orders.
    pub fn to_ran_octets(&self) -> [u8; 3] {
        self.digits().to_ran_octets()
    }

    /// The PLMN of a PLMN Identity of S1AP or SBc-AP. Octets that hold none give digits that no
    /// PLMN has.
    pub fn from_ran_octets(octets: [u8; 3]) -> Self {
        PlmnDigits::from_ran_octets(octets).into()
    }

    /// The PLMN of NAS, GTP-C and Diameter.
    pub fn to_nas_octets(&self) -> [u8; 3] {
        self.digits().to_nas_octets()
    }

    /// The PLMN of NAS or GTP-C octets. Octets that hold none give digits that no PLMN has.
    pub fn from_nas_octets(octets: [u8; 3]) -> Self {
        PlmnDigits::from_nas_octets(octets).into()
    }

    /// Convert to BCD string
    pub fn to_bcd(&self) -> String {
        if self.mnc3 == 0xf {
            format!(
                "{}{}{}{}{}",
                self.mcc1, self.mcc2, self.mcc3, self.mnc1, self.mnc2
            )
        } else {
            format!(
                "{}{}{}{}{}{}",
                self.mcc1, self.mcc2, self.mcc3, self.mnc1, self.mnc2, self.mnc3
            )
        }
    }
}

impl From<PlmnDigits> for PlmnId {
    fn from(PlmnDigits { mcc, mnc }: PlmnDigits) -> Self {
        let ([mcc1, mcc2, mcc3], [mnc1, mnc2, mnc3]) = (mcc, mnc);
        Self {
            mcc1,
            mcc2,
            mcc3,
            mnc1,
            mnc2,
            mnc3,
        }
    }
}

/// EPS TAI (Tracking Area Identity)
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct EpsTai {
    /// PLMN ID
    pub plmn_id: PlmnId,
    /// TAC (16 bits for EPS)
    pub tac: u16,
}

/// E-CGI (E-UTRAN Cell Global Identity)
#[derive(Debug, Clone, Default)]
pub struct ECgi {
    /// PLMN ID
    pub plmn_id: PlmnId,
    /// E-UTRAN Cell ID (28 bits)
    pub cell_id: u32,
}

/// RAI (Routing Area Identity)
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct Rai {
    /// PLMN ID
    pub plmn_id: PlmnId,
    /// LAC (Location Area Code)
    pub lac: u16,
    /// RAC (Routing Area Code)
    pub rac: u8,
}

/// LAI (Location Area Identity)
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct Lai {
    /// PLMN ID
    pub plmn_id: PlmnId,
    /// LAC (Location Area Code)
    pub lac: u16,
}

/// EPS GUTI
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct EpsGuti {
    /// PLMN ID
    pub plmn_id: PlmnId,
    /// MME Group ID
    pub mme_gid: u16,
    /// MME Code
    pub mme_code: u8,
    /// M-TMSI
    pub m_tmsi: u32,
}

/// IP address
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IpAddr {
    /// IPv4 address
    pub ipv4: Option<[u8; 4]>,
    /// IPv6 address
    pub ipv6: Option<[u8; 16]>,
}

/// Bitrate
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Bitrate {
    /// Downlink bitrate (bps)
    pub downlink: u64,
    /// Uplink bitrate (bps)
    pub uplink: u64,
}

/// QoS parameters
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Qos {
    /// QCI (QoS Class Identifier)
    pub qci: u8,
    /// ARP (Allocation and Retention Priority)
    pub arp: Arp,
    /// MBR (Maximum Bit Rate)
    pub mbr: Bitrate,
    /// GBR (Guaranteed Bit Rate)
    pub gbr: Bitrate,
}

/// ARP (Allocation and Retention Priority)
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Arp {
    /// Priority level (1-15)
    pub priority_level: u8,
    /// Pre-emption capability
    pub pre_emption_capability: u8,
    /// Pre-emption vulnerability
    pub pre_emption_vulnerability: u8,
}

/// PAA (PDN Address Allocation)
#[derive(Debug, Clone, Default)]
pub struct Paa {
    /// PDN type (use esm_build::PdnType)
    pub pdn_type: crate::esm_build::PdnType,
    /// IPv4 address
    pub addr: [u8; 4],
    /// IPv6 address
    pub addr6: [u8; 16],
}

/// Network name
#[derive(Debug, Clone, Default)]
pub struct NetworkName {
    /// Name string
    pub name: String,
    /// Coding scheme
    pub coding_scheme: u8,
    /// Add CI
    pub add_ci: bool,
}

/// UE network capability
#[derive(Debug, Clone, Default)]
pub struct UeNetworkCapability {
    /// EEA algorithms (bitmap)
    pub eea: u8,
    /// EIA algorithms (bitmap)
    pub eia: u8,
    /// UEA algorithms (bitmap)
    pub uea: u8,
    /// UIA algorithms (bitmap)
    pub uia: u8,
    /// The extended protocol configuration options IE is supported (octet 8, bit 8)
    pub epco: bool,
    /// Length
    pub length: u8,
}

/// MS network capability
#[derive(Debug, Clone, Default)]
pub struct MsNetworkCapability {
    /// GEA algorithms (bitmap)
    pub gea: u8,
    /// Length
    pub length: u8,
}

/// UE additional security capability
#[derive(Debug, Clone, Default)]
pub struct UeAdditionalSecurityCapability {
    /// 5G-EA algorithms (bitmap)
    pub nea: u8,
    /// 5G-IA algorithms (bitmap)
    pub nia: u8,
}

/// Session data
#[derive(Debug, Clone, Default)]
pub struct SessionData {
    /// APN name
    pub name: String,
    /// PDN type
    pub pdn_type: u8,
    /// QoS
    pub qos: Qos,
    /// AMBR
    pub ambr: Bitrate,
}

// ============================================================================
// TAI List Types (for served TAI)
// ============================================================================

/// TAI0 list (type 0 - list of TACs with same PLMN)
#[derive(Debug, Clone, Default)]
pub struct EpsTai0List {
    /// Type (0)
    pub type_: u8,
    /// Number of TACs
    pub num: u8,
    /// PLMN ID
    pub plmn_id: PlmnId,
    /// TAC list
    pub tac: Vec<u16>,
}

/// TAI1 list (type 1 - contiguous TACs)
#[derive(Debug, Clone, Default)]
pub struct EpsTai1List {
    /// Type (1)
    pub type_: u8,
    /// Number of TAIs
    pub num: u8,
    /// TAI list
    pub tai: Vec<EpsTai>,
}

/// TAI2 list (type 2 - list of TAIs)
#[derive(Debug, Clone, Default)]
pub struct EpsTai2List {
    /// Type (2)
    pub type_: u8,
    /// Number of TAIs
    pub num: u8,
    /// TAI list
    pub tai: Vec<EpsTai>,
}

/// Served TAI configuration
#[derive(Debug, Clone, Default)]
pub struct ServedTai {
    /// TAI0 list
    pub list0: EpsTai0List,
    /// TAI1 list
    pub list1: EpsTai1List,
    /// TAI2 list
    pub list2: EpsTai2List,
}

/// Served GUMMEI configuration
#[derive(Debug, Clone, Default)]
pub struct ServedGummei {
    /// Number of PLMN IDs
    pub num_of_plmn_id: usize,
    /// PLMN ID list
    pub plmn_id: Vec<PlmnId>,
    /// Number of MME GIDs
    pub num_of_mme_gid: usize,
    /// MME GID list
    pub mme_gid: Vec<u16>,
    /// Number of MME codes
    pub num_of_mme_code: usize,
    /// MME code list
    pub mme_code: Vec<u8>,
}

/// Access control entry
#[derive(Debug, Clone, Default)]
pub struct AccessControl {
    /// Reject cause
    pub reject_cause: i32,
    /// PLMN ID
    pub plmn_id: PlmnId,
}

// ============================================================================
// eNB Supported TA
// ============================================================================

/// Supported TA entry for eNB
#[derive(Debug, Clone, Default)]
pub struct SupportedTa {
    /// TAI
    pub tai: EpsTai,
}

// ============================================================================
// S1AP Cause
// ============================================================================

/// S1AP Cause group
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum S1apCauseGroup {
    #[default]
    Nothing,
    RadioNetwork,
    Transport,
    Nas,
    Protocol,
    Misc,
}

/// S1AP Cause
#[derive(Debug, Clone, Default)]
pub struct S1apCause {
    /// Cause group
    pub group: S1apCauseGroup,
    /// Cause value
    pub cause: i64,
}

// ============================================================================
// Handover Type
// ============================================================================

/// S1AP Handover Type
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HandoverType {
    #[default]
    IntraLte,
    LteToUtran,
    LteToGeran,
    UtranToLte,
    GeranToLte,
    EpsTo5gs,
    FiveGsToEps,
}

// ============================================================================
// UE Context Release Action
// ============================================================================

/// UE context release action
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UeCtxRelAction {
    #[default]
    Invalid,
    S1ContextRemove,
    S1RemoveAndUnlink,
    UeContextRemove,
    S1HandoverComplete,
    S1HandoverCancel,
    S1HandoverFailure,
    S1Paging,
}

// ============================================================================
// EPS Type
// ============================================================================

/// MME EPS type
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MmeEpsType {
    #[default]
    None,
    AttachRequest,
    TauRequest,
    ServiceRequest,
    ExtendedServiceRequest,
    DetachRequestFromUe,
    DetachRequestToUe,
}

/// Detach type
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DetachType {
    #[default]
    None,
    RequestFromUe,
    MmeExplicit,
    HssExplicit,
    MmeImplicit,
    HssImplicit,
}

// ============================================================================
// Paging Type
// ============================================================================

/// Paging type
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PagingType {
    #[default]
    None,
    DownlinkDataNotification,
    CreateBearer,
    UpdateBearer,
    DeleteBearer,
    CsCallService,
    SmsService,
    DetachToUe,
}

// ============================================================================
// GTP Counter Type
// ============================================================================

/// GTP counter type
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum GtpCounterType {
    #[default]
    None,
    CreateSessionByPathSwitch,
    DeleteSessionByPathSwitch,
    DeleteSessionByTau,
}

// ============================================================================
// SGW Relocation
// ============================================================================

/// SGW relocation status
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SgwRelocation {
    #[default]
    WithoutRelocation,
    WithRelocation,
    HasAlreadyBeenRelocated,
}

// ============================================================================
// SGSN Route
// ============================================================================

/// SGSN route entry
#[derive(Debug, Clone, Default)]
pub struct MmeSgsnRoute {
    /// RAI (Routing Area Identity)
    pub rai: Rai,
    /// Cell ID
    pub cell_id: u16,
}

/// SGSN context
#[derive(Debug, Clone, Default)]
pub struct MmeSgsn {
    /// Pool ID
    pub id: u64,
    /// Route list
    pub route_list: Vec<MmeSgsnRoute>,
    /// Default route flag
    pub default_route: bool,
    /// GTP node address
    pub addr: Option<std::net::SocketAddr>,
}

// ============================================================================
// SGW Context
// ============================================================================

/// SGW context
#[derive(Debug, Clone, Default)]
pub struct MmeSgw {
    /// Pool ID
    pub id: u64,
    /// TAC list
    pub tac: Vec<u16>,
    /// E-Cell ID list
    pub e_cell_id: Vec<u32>,
    /// SGW UE list (pool IDs)
    pub sgw_ue_list: Vec<u64>,
    /// GTP node address
    pub addr: Option<std::net::SocketAddr>,
}

// ============================================================================
// PGW Context
// ============================================================================

/// PGW context
#[derive(Debug, Clone, Default)]
pub struct MmePgw {
    /// Pool ID
    pub id: u64,
    /// Socket address list
    pub sa_list: Vec<std::net::SocketAddr>,
    /// APN list
    pub apn: Vec<String>,
    /// TAC list
    pub tac: Vec<u16>,
    /// E-Cell ID list
    pub e_cell_id: Vec<u32>,
}

// ============================================================================
// VLR Context
// ============================================================================

/// VLR state
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum VlrState {
    #[default]
    Disconnected,
    Connecting,
    Connected,
}

/// VLR context
#[derive(Debug, Clone, Default)]
pub struct MmeVlr {
    /// Pool ID
    pub id: u64,
    /// State
    pub state: VlrState,
    /// Max number of outbound streams
    pub max_num_of_ostreams: i32,
    /// Output stream ID generator
    pub ostream_id: u16,
    /// Socket address list
    pub sa_list: Vec<std::net::SocketAddr>,
    /// Local socket address list
    pub local_sa_list: Vec<std::net::SocketAddr>,
}

// ============================================================================
// CS Map Context
// ============================================================================

/// CS Map (TAI-LAI mapping)
#[derive(Debug, Clone, Default)]
pub struct MmeCsmap {
    /// Pool ID
    pub id: u64,
    /// TAI
    pub tai: EpsTai,
    /// LAI
    pub lai: Lai,
    /// VLR pool ID
    pub vlr_id: u64,
}

// ============================================================================
// HSS Map Context
// ============================================================================

/// HSS Map (PLMN to HSS mapping)
#[derive(Debug, Clone, Default)]
pub struct MmeHssmap {
    /// Pool ID
    pub id: u64,
    /// PLMN ID
    pub plmn_id: PlmnId,
    /// Realm
    pub realm: String,
    /// Host
    pub host: String,
}

// ============================================================================
// Emergency Number
// ============================================================================

/// Emergency number entry
#[derive(Debug, Clone, Default)]
pub struct MmeEmerg {
    /// Pool ID
    pub id: u64,
    /// Service categories
    pub categories: u8,
    /// Emergency number digits
    pub digits: String,
}

// ============================================================================
// eNB Context
// ============================================================================

/// eNB state
#[derive(Debug, Clone, Default)]
pub struct EnbState {
    /// S1 setup success flag
    pub s1_setup_success: bool,
}

/// eNB context
#[derive(Debug, Clone, Default)]
pub struct MmeEnb {
    /// Pool ID
    pub id: u64,
    /// eNB ID presence flag
    pub enb_id_presence: bool,
    /// eNB ID (received from eNB)
    pub enb_id: u32,
    /// The length of `enb_id` in bits, i.e. which S1AP ENB-ID alternative the eNB sent
    /// (TS 36.413 §9.2.1.37): 20 for a macro eNB, 28 for a home eNB; 0 before S1 Setup.
    /// Two eNBs of different kinds can have equal id values, so a lookup by id that
    /// ignores this can pick the wrong one (#741).
    pub enb_id_bits: u8,
    /// PLMN ID (received from eNB)
    pub plmn_id: PlmnId,
    /// State
    pub state: EnbState,
    /// Max number of outbound streams
    pub max_num_of_ostreams: i32,
    /// Output stream ID generator
    pub ostream_id: u16,
    /// Supported TA list
    pub supported_ta_list: Vec<EpsTai>,
    /// eNB UE list (pool IDs)
    pub enb_ue_list: Vec<u64>,
    /// Socket address
    pub addr: Option<std::net::SocketAddr>,
}

// ============================================================================
// eNB UE Context
// ============================================================================

/// Saved TAI and E-CGI for eNB UE
#[derive(Debug, Clone, Default)]
pub struct EnbUeSaved {
    /// TAI
    pub tai: EpsTai,
    /// E-CGI
    pub e_cgi: ECgi,
}

/// Release cause for eNB UE
#[derive(Debug, Clone, Default)]
pub struct EnbUeRelCause {
    /// Cause group
    pub group: S1apCauseGroup,
    /// Cause value
    pub cause: i64,
}

/// The parts of a Handover Request Acknowledge a deferred Handover Command still needs.
///
/// Only the pieces that cannot be recovered from context: the forwarding list is
/// rebuilt from the bearers at send time, but the target-to-source container is an
/// opaque blob the target produced once, and the failed-E-RAB list is the target's
/// verdict on bearers it declined.
#[derive(Debug, Clone)]
pub struct PendingHandoverCommand {
    /// Handover type, as it will be echoed in the command
    pub handover_type: nextgcore_s1ap::HandoverType,
    /// E-RABs the target declined, to be released by the source
    pub erab_to_release_list: Vec<nextgcore_s1ap::ErabItem>,
    /// The target's opaque container for the source
    pub target_to_source_container: Vec<u8>,
}

/// eNB UE context
#[derive(Debug, Clone, Default)]
pub struct EnbUe {
    /// Pool ID
    pub id: u64,
    /// Index
    pub index: u32,
    /// eNB UE S1AP ID (received from eNB)
    pub enb_ue_s1ap_id: u32,
    /// MME UE S1AP ID (assigned by MME)
    pub mme_ue_s1ap_id: u32,
    /// SCTP output stream ID for eNB
    pub enb_ostream_id: u16,
    /// Handover type
    pub handover_type: HandoverType,
    /// Source UE pool ID (for handover)
    pub source_ue_id: u64,
    /// Target UE pool ID (for handover)
    pub target_ue_id: u64,
    /// Saved TAI and E-CGI
    pub saved: EnbUeSaved,
    /// Release cause
    pub relcause: EnbUeRelCause,
    /// UE context release action
    pub ue_ctx_rel_action: UeCtxRelAction,
    /// Part of S1 reset requested
    pub part_of_s1_reset_requested: bool,
    /// Related eNB pool ID
    pub enb_id: u64,
    /// Related MME UE pool ID
    pub mme_ue_id: u64,
    /// The UE is to be authenticated on this connection before it is handed over to 5GS.
    pub authentication_due: bool,

    /// Whether the source eNB reported a DIRECT forwarding path to the target
    /// (TS 36.413 §8.4.1.2), recorded on the SOURCE context from the Handover
    /// Required.
    ///
    /// Set on the source rather than the target because it is the source's statement
    /// about its own transport, and because the Handover Request Acknowledge -- where
    /// the decision is acted on -- resolves the source through `target.source_ue_id`
    /// anyway. `false` (the `Default`) means indirect forwarding through the Serving
    /// GW, which is the correct reading of an ABSENT IE (#48).
    pub direct_forwarding_available: bool,

    /// The Handover Command deferred while indirect forwarding tunnels are set up.
    ///
    /// Indirect forwarding needs the Serving GW's endpoints, which only the CIDFT
    /// Response carries, so the command cannot be built when the Handover Request
    /// Acknowledge arrives -- but the ack is the only carrier of the failed-E-RAB list
    /// and the target-to-source container. Rather than re-derive those (which is not
    /// possible: the container is opaque), the ack's contribution is parked here and
    /// replayed when the response lands (#48). `None` on the direct-forwarding path,
    /// where the command goes out immediately.
    pub pending_handover_command: Option<PendingHandoverCommand>,

    /// Unknown ignore-and-notify IEs of this (source) context's last HANDOVER
    /// REQUIRED, to be reported in the HANDOVER COMMAND's Criticality
    /// Diagnostics (TS 36.413 §10.3.4.2, #514 stage 8b). The command may be
    /// built later than the request is decoded (indirect forwarding waits for
    /// the CIDFT response), so they are kept here rather than passed along.
    pub handover_required_notify: Vec<crate::s1ap_gen::DiagnosedIe>,

    /// Deadline for a handover preparation this context is the TARGET of.
    ///
    /// Set when `handle_handover_required` allocates the target context; cleared on
    /// Handover Notify, Handover Cancel and Handover Failure. On expiry the target
    /// eNB is told to release and the context is freed -- without it a UE that never
    /// arrives leaks an `enb_ue` per attempt (#48). `Option` rather than a sentinel
    /// `Instant` so "no preparation outstanding" is unrepresentable as a time.
    pub handover_prep_deadline: Option<std::time::Instant>,
}

impl EnbUe {
    /// The UE came, or is to come, with a handover from 5GS.
    pub fn came_from_5gs(&self) -> bool {
        self.handover_type == HandoverType::FiveGsToEps
    }
}

// ============================================================================
// SGW UE Context
// ============================================================================

/// SGW UE context
#[derive(Debug, Clone, Default)]
pub struct SgwUe {
    /// Pool ID
    pub id: u64,
    /// Source UE pool ID (for handover)
    pub source_ue_id: u64,
    /// Target UE pool ID (for handover)
    pub target_ue_id: u64,
    /// SGW S11 TEID (received from SGW)
    pub sgw_s11_teid: u32,
    /// Related SGW pool ID
    pub sgw_id: u64,
    /// Related MME UE pool ID
    pub mme_ue_id: u64,
}

// ============================================================================
// MME UE Memento (for context backup/restore)
// ============================================================================

/// MME UE memento for context backup/restore
#[derive(Clone, Default)]
pub struct MmeUeMemento {
    /// UE network capability
    pub ue_network_capability: UeNetworkCapability,
    /// MS network capability
    pub ms_network_capability: MsNetworkCapability,
    /// UE additional security capability
    pub ue_additional_security_capability: UeAdditionalSecurityCapability,
    /// Expected response (XRES)
    pub xres: [u8; NEXTGCORE_MAX_RES_LEN],
    /// XRES length
    pub xres_len: u8,
    /// KASME (derived key from HSS)
    pub kasme: [u8; NEXTGCORE_SHA256_DIGEST_SIZE],
    /// RAND (random challenge)
    pub rand: [u8; NEXTGCORE_RAND_LEN],
    /// AUTN (authentication token)
    pub autn: [u8; NEXTGCORE_AUTN_LEN],
    /// NAS integrity key
    pub knas_int: [u8; NEXTGCORE_SHA256_DIGEST_SIZE / 2],
    /// NAS encryption key
    pub knas_enc: [u8; NEXTGCORE_SHA256_DIGEST_SIZE / 2],
    /// Downlink NAS count
    pub dl_count: u32,
    /// Uplink NAS count
    pub ul_count: u32,
    /// KeNB (eNB key)
    pub kenb: [u8; NEXTGCORE_SHA256_DIGEST_SIZE],
    /// Hash for MME
    pub hash_mme: [u8; NEXTGCORE_HASH_MME_LEN],
    /// Nonce from UE
    pub nonceue: u32,
    /// Nonce from MME
    pub noncemme: u32,
    /// GPRS ciphering key sequence number
    pub gprs_ciphering_key_sequence_number: u8,
    /// Next hop key
    pub nh: [u8; NEXTGCORE_SHA256_DIGEST_SIZE],
    /// Selected encryption algorithm
    pub selected_enc_algorithm: u8,
    /// Selected integrity algorithm
    pub selected_int_algorithm: u8,
}

/// Manual `Debug` (no-auth-material-in-logs): the authentication material in
/// this type (xres, kasme, rand, autn, knas_int, knas_enc, kenb, nh) prints as `<redacted>`, so a future
/// `{:?}` in a log line cannot leak it.
impl std::fmt::Debug for MmeUeMemento {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut d = f.debug_struct("MmeUeMemento");
        d.field("ue_network_capability", &self.ue_network_capability);
        d.field("ms_network_capability", &self.ms_network_capability);
        d.field(
            "ue_additional_security_capability",
            &self.ue_additional_security_capability,
        );
        d.field("xres", &"<redacted>");
        d.field("xres_len", &self.xres_len);
        d.field("kasme", &"<redacted>");
        d.field("rand", &"<redacted>");
        d.field("autn", &"<redacted>");
        d.field("knas_int", &"<redacted>");
        d.field("knas_enc", &"<redacted>");
        d.field("dl_count", &self.dl_count);
        d.field("ul_count", &self.ul_count);
        d.field("kenb", &"<redacted>");
        d.field("hash_mme", &self.hash_mme);
        d.field("nonceue", &self.nonceue);
        d.field("noncemme", &self.noncemme);
        d.field(
            "gprs_ciphering_key_sequence_number",
            &self.gprs_ciphering_key_sequence_number,
        );
        d.field("nh", &"<redacted>");
        d.field("selected_enc_algorithm", &self.selected_enc_algorithm);
        d.field("selected_int_algorithm", &self.selected_int_algorithm);
        d.finish()
    }
}

// ============================================================================
// NAS EPS Info
// ============================================================================

/// NAS EPS KSI info
#[derive(Debug, Clone, Default)]
pub struct NasEpsKsi {
    /// TSC (Type of Security Context)
    pub tsc: u8,
    /// KSI (Key Set Identifier)
    pub ksi: u8,
}

/// NAS EPS info
#[derive(Debug, Clone, Default)]
pub struct NasEpsInfo {
    /// EPS type
    pub type_: MmeEpsType,
    /// MME KSI
    pub mme_ksi: NasEpsKsi,
    /// UE KSI
    pub ue_ksi: NasEpsKsi,
    /// Attach type
    pub attach_type: u8,
    /// Update type
    pub update_type: u8,
    /// Service type
    pub service_type: u8,
    /// Detach type
    pub detach_type: u8,
}

// ============================================================================
// Gn Interface Info
// ============================================================================

/// Gn interface info (for 2G/3G interworking)
#[derive(Debug, Clone, Default)]
pub struct GnInfo {
    /// MME Gn TEID
    pub mme_gn_teid: u32,
    /// SGSN Gn TEID
    pub sgsn_gn_teid: u32,
    /// SGSN Gn IP
    pub sgsn_gn_ip: IpAddr,
    /// SGSN Gn IP alternate
    pub sgsn_gn_ip_alt: IpAddr,
    /// GTP transaction ID
    pub gtp_xact_id: u64,
}

// ============================================================================
// GUTI/P-TMSI Info
// ============================================================================

/// GUTI/P-TMSI allocation info
#[derive(Debug, Clone, Default)]
pub struct TmsiInfo {
    /// M-TMSI value
    pub m_tmsi: Option<u32>,
    /// GUTI
    pub guti: EpsGuti,
    /// P-TMSI value
    pub p_tmsi: u32,
}

// ============================================================================
// Paging Info
// ============================================================================

/// Paging info
#[derive(Debug, Clone, Default)]
pub struct PagingInfo {
    /// Paging type
    pub type_: PagingType,
    /// Paging data (context-dependent)
    pub data: u64,
    /// Paging failed flag
    pub failed: bool,
}

// ============================================================================
// Timer Info
// ============================================================================

/// A NAS procedure timer: its deadline, the message to retransmit, and how many
/// retransmissions have already gone out.
///
/// The deadline lives beside the retransmission buffer so a procedure has one
/// owner: arming, retransmitting and discarding are all operations on the same
/// value, and [`TimerWithRetry::stop`] on the completing message cannot forget
/// half of it.
#[derive(Debug, Clone, Default)]
pub struct TimerWithRetry {
    /// Number of retransmissions already sent (0 = the original transmission)
    pub retry_count: u32,
    /// Packet buffer (stored message)
    pub pkbuf: Option<Vec<u8>>,
    /// When the timer expires; `None` means it is not running
    pub expires_at: Option<std::time::Instant>,
}

impl TimerWithRetry {
    /// Arm (or re-arm) the timer for `duration` from now.
    pub fn start(&mut self, duration: std::time::Duration) {
        self.expires_at = std::time::Instant::now().checked_add(duration);
    }

    /// Stop the timer and discard what it was holding.
    ///
    /// Called when the procedure completes: TS 24.301 has the network stop the
    /// timer on the matching response, and the stored retransmission must go
    /// with it or a later expiry would resend a message the UE already answered.
    pub fn stop(&mut self) {
        self.expires_at = None;
        self.pkbuf = None;
        self.retry_count = 0;
    }

    /// Whether the timer is running and its deadline has passed.
    pub fn is_expired(&self, now: std::time::Instant) -> bool {
        self.expires_at.is_some_and(|deadline| now >= deadline)
    }

    /// Whether the timer is running.
    pub fn is_running(&self) -> bool {
        self.expires_at.is_some()
    }

    /// Count a retransmission and re-arm.
    pub fn record_retransmission(&mut self, duration: std::time::Duration) {
        self.retry_count += 1;
        self.start(duration);
    }
}

// ============================================================================
// GTP Counter
// ============================================================================

/// GTP request/response counter
#[derive(Debug, Clone, Default)]
pub struct GtpCounter {
    /// Request count
    pub request: u8,
    /// Response count
    pub response: u8,
}

/// Maximum number of GTP counters
pub const MAX_NUM_OF_GTP_COUNTER: usize = 16;

// ============================================================================
// MME UE Context
// ============================================================================

/// MME UE context
#[derive(Clone, Default)]
pub struct MmeUe {
    /// Pool ID
    pub id: u64,
    /// NAS EPS info
    pub nas_eps: NasEpsInfo,
    /// TAU request presence mask
    pub tracking_area_update_request_presencemask: u64,
    /// TAU request EBCS value
    pub tracking_area_update_request_ebcs_value: u16,
    /// TAU accept procedure code
    pub tracking_area_update_accept_proc: i64,
    /// Detach type
    pub detach_type: DetachType,
    /// The detach type of the network-initiated detach in progress (TS 24.301
    /// §5.5.2.3), set with `nas_eps.type_ = DetachRequestToUe`. It decides how an
    /// ATTACH, TAU or SERVICE REQUEST colliding with it is treated
    /// (§5.5.2.3.5 d-f, #732).
    pub network_detach_type: Option<crate::emm_build::DetachTypeToUe>,
    /// An INITIAL CONTEXT SETUP REQUEST answering a SERVICE REQUEST is
    /// outstanding: its response continues with the Modify Bearer Request of
    /// TS 23.401 §5.3.4.1 step 8 (#956).
    pub service_request_ics_pending: bool,
    /// A Downlink Data Notification arrived while the S1 release was still
    /// running (the eNB UE context not yet released): the UE is paged once the
    /// release completes (#961 review).
    pub ddn_pending_after_release: bool,
    /// When this UE's recent S1 releases for a Serving-GW-released S1-U started
    /// (#1023 review): bounded per window, so a path that stays failed does not
    /// cycle the UE through release and paging.
    pub stale_s1u_releases: Vec<std::time::Instant>,
    /// The eNB UE context an INITIAL CONTEXT SETUP REQUEST was sent on and not
    /// yet answered (0: none). Keyed by the S1 connection so a later connection
    /// is not mistaken for one still being set up (#869 review).
    pub ics_pending_on: u64,
    /// A UE-AMBR change (TS 23.401 §5.4.2.2) waits for the Initial Context Setup
    /// or S1 handover in progress, which carries a value computed earlier; it is
    /// signalled when that procedure ends (#869 review).
    pub ue_ambr_deferred: bool,
    /// A UE CONTEXT MODIFICATION REQUEST carrying a UE-AMBR is outstanding.
    pub ue_ambr_modification_pending: bool,
    /// The network-initiated detach in progress was started by an HSS Cancel Location
    /// (subscription withdrawal). Only then is a further CLR a retransmission of the one
    /// being served; a CLR during any other detach is the HSS's own instruction (#828).
    pub network_detach_by_clr: bool,

    // UE Identity
    /// IMSI
    pub imsi: [u8; NEXTGCORE_MAX_IMSI_LEN],
    /// IMSI length
    pub imsi_len: usize,
    /// IMSI BCD string
    pub imsi_bcd: String,
    /// The UE authenticated as `imsi_bcd`, here or at the AMF it came from.
    pub imsi_authenticated: bool,
    /// The IEs of the ATTACH REQUEST that this context is for. Another attach has its own context.
    pub attach_request: Option<Vec<u8>>,
    /// The ATTACH REQUEST says that the UE is registered in 5GS (UE status IE, `N1 mode reg`).
    pub registered_in_5gs: bool,
    /// The number of the last S6a request. The answer to an older one is not used.
    pub s6a_request: u64,
    /// IMEISV
    pub imeisv: [u8; NEXTGCORE_MAX_IMEISV_LEN],
    /// IMEISV length
    pub imeisv_len: usize,
    /// Masked IMEISV
    pub masked_imeisv: [u8; NEXTGCORE_MAX_IMEISV_LEN],
    /// Masked IMEISV length
    pub masked_imeisv_len: usize,
    /// IMEISV BCD string
    pub imeisv_bcd: String,
    /// MSISDN
    pub msisdn: [u8; NEXTGCORE_MAX_MSISDN_LEN],
    /// MSISDN length
    pub msisdn_len: usize,
    /// MSISDN BCD string
    pub msisdn_bcd: String,
    /// Additional MSISDN
    pub a_msisdn: [u8; NEXTGCORE_MAX_MSISDN_LEN],
    /// Additional MSISDN length
    pub a_msisdn_len: usize,
    /// Additional MSISDN BCD string
    pub a_msisdn_bcd: String,

    /// Gn interface info
    pub gn: GnInfo,
    /// Current TMSI info
    pub current: TmsiInfo,
    /// Next TMSI info
    pub next: TmsiInfo,

    /// MME S11 TEID
    pub mme_s11_teid: u32,
    /// VLR output stream ID
    pub vlr_ostream_id: u16,

    // UE Info
    /// eNB output stream ID
    pub enb_ostream_id: u16,
    /// TAI
    pub tai: EpsTai,
    /// E-CGI
    pub e_cgi: ECgi,
    /// UE location timestamp
    pub ue_location_timestamp: u64,
    /// The MME has asked the serving eNB to report every change of serving
    /// cell (LOCATION REPORTING CONTROL, change-of-serve-cell, #584), because
    /// the PDN GW asked for ECGI change reporting (TS 29.274 §8.61).
    pub location_reporting_active: bool,
    /// Last visited PLMN ID
    pub last_visited_plmn_id: PlmnId,

    // Security Context
    /// Security context available flag
    pub security_context_available: bool,
    /// MAC failed flag
    pub mac_failed: bool,
    /// AUTS from an AUTHENTICATION FAILURE with cause #21 (synch failure).
    ///
    /// TS 33.401 §6.1.1: the MME forwards it to the HSS as
    /// Re-synchronization-Info in the next Authentication-Information-Request,
    /// which `fd_path::mme_s6a_send_air` already accepts.
    pub resync_auts: Option<[u8; NEXTGCORE_AUTS_LEN]>,
    /// The last answer of the UE to a challenge was a synch failure.
    pub synch_failure: bool,
    /// Can restore context flag
    pub can_restore_context: bool,
    /// Memento for context backup
    pub memento: MmeUeMemento,

    /// UE network capability
    pub ue_network_capability: UeNetworkCapability,
    /// MS network capability
    pub ms_network_capability: MsNetworkCapability,
    /// UE additional security capability
    pub ue_additional_security_capability: UeAdditionalSecurityCapability,
    /// Expected response (XRES)
    pub xres: [u8; NEXTGCORE_MAX_RES_LEN],
    /// XRES length
    pub xres_len: u8,
    /// KASME
    pub kasme: [u8; NEXTGCORE_SHA256_DIGEST_SIZE],
    /// RAND
    pub rand: [u8; NEXTGCORE_RAND_LEN],
    /// AUTN
    pub autn: [u8; NEXTGCORE_AUTN_LEN],
    /// NAS integrity key
    pub knas_int: [u8; NEXTGCORE_SHA256_DIGEST_SIZE / 2],
    /// NAS encryption key
    pub knas_enc: [u8; NEXTGCORE_SHA256_DIGEST_SIZE / 2],
    /// Downlink NAS count
    pub dl_count: u32,
    /// The largest uplink NAS COUNT of a verified message (TS 24.301 §4.4.3.1), 0 before the first.
    pub ul_count: u32,
    /// `ul_count` is the one of a message, with the security context in use.
    pub ul_count_established: bool,
    /// KeNB
    pub kenb: [u8; NEXTGCORE_SHA256_DIGEST_SIZE],
    /// Hash MME
    pub hash_mme: [u8; NEXTGCORE_HASH_MME_LEN],
    /// Nonce UE
    pub nonceue: u32,
    /// Nonce MME
    pub noncemme: u32,
    /// GPRS ciphering key sequence number
    pub gprs_ciphering_key_sequence_number: u8,
    /// Next hop chaining counter
    pub nhcc: u8,
    /// Next hop key
    pub nh: [u8; NEXTGCORE_SHA256_DIGEST_SIZE],
    /// Selected encryption algorithm
    pub selected_enc_algorithm: u8,
    /// Selected integrity algorithm
    pub selected_int_algorithm: u8,

    // HSS Info
    /// UE AMBR
    pub ambr: Bitrate,
    /// Network access mode
    pub network_access_mode: u32,
    /// Charging characteristics
    pub charging_characteristics: [u8; NEXTGCORE_CHRGCHARS_LEN],
    /// Charging characteristics presence
    pub charging_characteristics_presence: bool,
    /// Context identifier (default APN)
    pub context_identifier: u32,
    /// Number of sessions from HSS
    pub num_of_session: usize,
    /// Session data from HSS
    pub session: Vec<SessionData>,

    // ESM Info
    /// Session list (pool IDs)
    pub sess_list: Vec<u64>,

    // Paging Info
    /// eNB UE pool ID
    pub enb_ue_id: u64,
    /// eNB UE holding pool ID
    pub enb_ue_holding_id: u64,
    /// Paging info
    pub paging: PagingInfo,

    /// SGW UE pool ID
    pub sgw_ue_id: u64,

    /// PDN connectivity request
    pub pdn_connectivity_request: Vec<u8>,

    // Timers
    /// T3413 timer
    pub t3413: TimerWithRetry,
    /// T3422 timer
    pub t3422: TimerWithRetry,
    /// T3450 timer
    pub t3450: TimerWithRetry,
    /// T3460 timer
    pub t3460: TimerWithRetry,
    /// T3470 timer
    pub t3470: TimerWithRetry,
    /// Mobile reachable timer
    pub t_mobile_reachable: TimerWithRetry,
    /// Implicit detach timer
    pub t_implicit_detach: TimerWithRetry,

    /// Service indicator
    pub service_indicator: u8,

    /// UE radio capability
    pub ue_radio_capability: Vec<u8>,
    /// S1AP transparent container
    pub container: Vec<u8>,

    /// GTP counters
    pub gtp_counter: [GtpCounter; MAX_NUM_OF_GTP_COUNTER],

    /// Bearer to modify list (pool IDs)
    pub bearer_to_modify_list: Vec<u64>,

    /// The RAT this UE is currently served over (TS 29.274 §8.17), for the RAT Type
    /// IE on S11 (#51).
    ///
    /// A field rather than the literal `6` the builders used, so there is one place
    /// that decides it. It is E-UTRAN for every attach this MME can accept today,
    /// because S1 is the only access it has — nothing sets it otherwise until an
    /// inter-RAT arrival exists (Gn/S3, #62). Defaulted in `MmeUe::new` rather than
    /// left at `Default`'s zero, which is a reserved RAT value a conformant SGW
    /// would reject.
    pub rat_type: u8,

    /// CS map pool ID
    pub csmap_id: u64,
    /// HSS map pool ID
    pub hssmap_id: u64,

    /// Subscribed periodic RAU/TAU timer, in seconds, from the S6a ULA
    /// (TS 29.272 §7.3.134). `0` means the subscription did not state one.
    ///
    /// #46: the shared S6a codec round-tripped this AVP all along and mmed dropped
    /// it on the floor with the comment "would need to be added to MmeUe if needed",
    /// so both accepts signalled a hardcoded 3600 s regardless of the subscriber's
    /// profile. TS 23.401 §4.3.17.3 derives T3412 from this value, so a UE was told
    /// to re-register on a cadence the HSS had not asked for.
    pub subscribed_rau_tau_timer: u32,

    /// Whether the UE asked for EMERGENCY attach (TS 24.301 §9.9.3.11 value 3).
    ///
    /// Recorded so the rest of the stack can distinguish an emergency attach from a
    /// normal one. What it does NOT mean is that emergency bearer services are
    /// implemented — see `emm_handler`'s emergency branch for the boundary.
    pub emergency_attach: bool,

    /// The current attach's ATTACH COMPLETE has arrived (TS 23.401 §5.3.2.1 step 22).
    ///
    /// Step 23 sends the Modify Bearer Request only once BOTH this and the Initial
    /// Context Setup Response (step 20, the eNB's S1-U F-TEID) are in, in whichever
    /// order they arrive (#495). Reset at every ATTACH REQUEST.
    pub attach_completed: bool,

    /// The current attach's step-23 Modify Bearer Request has been sent, so a
    /// duplicate ATTACH COMPLETE or ICS response does not send a second (#495).
    pub attach_modify_bearer_sent: bool,
}

/// Manual `Debug` (no-auth-material-in-logs): the authentication material in
/// this type (resync_auts, xres, xres_len, kasme, rand, autn, knas_int, knas_enc, kenb, nh) prints as `<redacted>`, so a future
/// `{:?}` in a log line cannot leak it.
impl std::fmt::Debug for MmeUe {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut d = f.debug_struct("MmeUe");
        d.field("id", &self.id);
        d.field("nas_eps", &self.nas_eps);
        d.field(
            "tracking_area_update_request_presencemask",
            &self.tracking_area_update_request_presencemask,
        );
        d.field(
            "tracking_area_update_request_ebcs_value",
            &self.tracking_area_update_request_ebcs_value,
        );
        d.field(
            "tracking_area_update_accept_proc",
            &self.tracking_area_update_accept_proc,
        );
        d.field("detach_type", &self.detach_type);
        d.field("imsi", &self.imsi);
        d.field("imsi_len", &self.imsi_len);
        d.field("imsi_bcd", &self.imsi_bcd);
        d.field(
            "attach_request",
            &self.attach_request.as_ref().map(Vec::len),
        );
        d.field("s6a_request", &self.s6a_request);
        d.field("imeisv", &self.imeisv);
        d.field("imeisv_len", &self.imeisv_len);
        d.field("masked_imeisv", &self.masked_imeisv);
        d.field("masked_imeisv_len", &self.masked_imeisv_len);
        d.field("imeisv_bcd", &self.imeisv_bcd);
        d.field("msisdn", &self.msisdn);
        d.field("msisdn_len", &self.msisdn_len);
        d.field("msisdn_bcd", &self.msisdn_bcd);
        d.field("a_msisdn", &self.a_msisdn);
        d.field("a_msisdn_len", &self.a_msisdn_len);
        d.field("a_msisdn_bcd", &self.a_msisdn_bcd);
        d.field("gn", &self.gn);
        d.field("current", &self.current);
        d.field("next", &self.next);
        d.field("mme_s11_teid", &self.mme_s11_teid);
        d.field("vlr_ostream_id", &self.vlr_ostream_id);
        d.field("enb_ostream_id", &self.enb_ostream_id);
        d.field("tai", &self.tai);
        d.field("e_cgi", &self.e_cgi);
        d.field("ue_location_timestamp", &self.ue_location_timestamp);
        d.field("location_reporting_active", &self.location_reporting_active);
        d.field("last_visited_plmn_id", &self.last_visited_plmn_id);
        d.field(
            "security_context_available",
            &self.security_context_available,
        );
        d.field("mac_failed", &self.mac_failed);
        d.field("resync_auts", &"<redacted>");
        d.field("synch_failure", &self.synch_failure);
        d.field("can_restore_context", &self.can_restore_context);
        d.field("memento", &self.memento);
        d.field("ue_network_capability", &self.ue_network_capability);
        d.field("ms_network_capability", &self.ms_network_capability);
        d.field(
            "ue_additional_security_capability",
            &self.ue_additional_security_capability,
        );
        d.field("xres", &"<redacted>");
        d.field("xres_len", &self.xres_len);
        d.field("kasme", &"<redacted>");
        d.field("rand", &"<redacted>");
        d.field("autn", &"<redacted>");
        d.field("knas_int", &"<redacted>");
        d.field("knas_enc", &"<redacted>");
        d.field("dl_count", &self.dl_count);
        d.field("ul_count", &self.ul_count);
        d.field("ul_count_established", &self.ul_count_established);
        d.field("kenb", &"<redacted>");
        d.field("hash_mme", &self.hash_mme);
        d.field("nonceue", &self.nonceue);
        d.field("noncemme", &self.noncemme);
        d.field(
            "gprs_ciphering_key_sequence_number",
            &self.gprs_ciphering_key_sequence_number,
        );
        d.field("nhcc", &self.nhcc);
        d.field("nh", &"<redacted>");
        d.field("selected_enc_algorithm", &self.selected_enc_algorithm);
        d.field("selected_int_algorithm", &self.selected_int_algorithm);
        d.field("ambr", &self.ambr);
        d.field("network_access_mode", &self.network_access_mode);
        d.field("charging_characteristics", &self.charging_characteristics);
        d.field(
            "charging_characteristics_presence",
            &self.charging_characteristics_presence,
        );
        d.field("context_identifier", &self.context_identifier);
        d.field("num_of_session", &self.num_of_session);
        d.field("session", &self.session);
        d.field("sess_list", &self.sess_list);
        d.field("enb_ue_id", &self.enb_ue_id);
        d.field("enb_ue_holding_id", &self.enb_ue_holding_id);
        d.field("paging", &self.paging);
        d.field("sgw_ue_id", &self.sgw_ue_id);
        d.field("pdn_connectivity_request", &self.pdn_connectivity_request);
        d.field("t3413", &self.t3413);
        d.field("t3422", &self.t3422);
        d.field("t3450", &self.t3450);
        d.field("t3460", &self.t3460);
        d.field("t3470", &self.t3470);
        d.field("t_mobile_reachable", &self.t_mobile_reachable);
        d.field("t_implicit_detach", &self.t_implicit_detach);
        d.field("service_indicator", &self.service_indicator);
        d.field("ue_radio_capability", &self.ue_radio_capability);
        d.field("container", &self.container);
        d.field("gtp_counter", &self.gtp_counter);
        d.field("bearer_to_modify_list", &self.bearer_to_modify_list);
        d.field("rat_type", &self.rat_type);
        d.field("csmap_id", &self.csmap_id);
        d.field("hssmap_id", &self.hssmap_id);
        d.field("subscribed_rau_tau_timer", &self.subscribed_rau_tau_timer);
        d.field("emergency_attach", &self.emergency_attach);
        d.field("attach_completed", &self.attach_completed);
        d.field("attach_modify_bearer_sent", &self.attach_modify_bearer_sent);
        d.finish()
    }
}

impl MmeUe {
    /// The UE answered the challenge, or it is given up: whether there was one. A vector is for one
    /// challenge.
    pub fn take_challenge(&mut self) -> bool {
        self.xres = [0; NEXTGCORE_MAX_RES_LEN];
        std::mem::take(&mut self.xres_len) != 0
    }

    /// Record the IMSI in both forms the context carries: `imsi_bcd` (digits, for
    /// logs and indexing) and `imsi`/`imsi_len` (TBCD octets, TS 29.274 §8.3 /
    /// TS 29.002, which is what goes on the wire in S11 and S6a). `imsi_len` is
    /// the OCTET count. Before #479 only the digits were stored and `imsi_len`
    /// was set to the digit count, so the S11 Create Session Request carried
    /// fifteen zero octets as the IMSI.
    pub fn set_imsi(&mut self, imsi_bcd: &str) {
        if self.imsi_bcd != imsi_bcd {
            // A vector and the subscription data are for the IMSI that they were asked for.
            self.imsi_authenticated = false;
            self.take_challenge();
            self.resync_auts = None;
            self.s6a_request += 1;
        }
        self.imsi_bcd = imsi_bcd.to_string();
        let tbcd = crate::n26_build::string_to_bcd(imsi_bcd);
        let len = tbcd.len().min(self.imsi.len());
        self.imsi = [0; NEXTGCORE_MAX_IMSI_LEN];
        self.imsi[..len].copy_from_slice(&tbcd[..len]);
        self.imsi_len = len;
    }
}

// ============================================================================
// MME Session Context
// ============================================================================

/// MME session context
#[derive(Debug, Clone, Default)]
pub struct MmeSess {
    /// Pool ID
    pub id: u64,
    /// APN name
    pub apn: String,
    /// AMBR (Aggregate Maximum Bit Rate)
    pub ambr: Bitrate,
    /// UE requested PDN type
    pub ue_request_pdn_type: crate::esm_build::PdnType,
    /// Procedure Transaction Identity
    pub pti: u8,
    /// PGW S5C TEID
    pub pgw_s5c_teid: u32,
    /// PGW S5C IP
    pub pgw_s5c_ip: IpAddr,
    /// UE request type
    pub ue_request_type: u8,
    /// Bearer list (pool IDs)
    pub bearer_list: Vec<u64>,
    /// The default bearer's EBI, when another node named it (the Linked EPS Bearer ID of a PDN
    /// connection from 5GS, #3703). See [`MmeContext::default_ebi`].
    pub linked_ebi: Option<u8>,
    /// Related MME UE pool ID
    pub mme_ue_id: u64,
    /// Session data
    pub session: Option<SessionData>,
    /// PAA (PDN Address Allocation)
    pub paa: Paa,
    /// The UE's protocol configuration options, until the PGW has answered (#3775).
    pub ue_options: Option<ProtocolOptions>,
    /// Those of the PGW, for the UE.
    pub pgw_options: Option<ProtocolOptions>,
    /// The PDN GW's last Change Reporting Action for this PDN connection
    /// (TS 29.274 §8.61), from the Create Session Response, a Modify Bearer
    /// Response or a Change Notification Response (#593). It says which
    /// location changes this PDN GW is told about with a Change Notification
    /// Request (TS 23.401 §5.9.2).
    pub change_reporting_action: Option<u8>,
}

// ============================================================================
// MME Bearer Context
// ============================================================================

/// Bearer transaction info
#[derive(Debug, Clone, Default)]
pub struct BearerXact {
    /// Transaction ID
    pub xact_id: u64,
}

/// Bearer update transaction list
#[derive(Debug, Clone, Default)]
pub struct BearerUpdateXact {
    /// Transaction list
    pub xact_list: Vec<u64>,
}

/// MME bearer context
#[derive(Debug, Clone, Default)]
pub struct MmeBearer {
    /// Pool ID
    pub id: u64,
    /// EPS Bearer ID
    pub ebi: u8,

    // S1-U tunnel info
    /// eNB S1-U TEID
    pub enb_s1u_teid: u32,
    /// eNB S1-U IP
    pub enb_s1u_ip: IpAddr,
    /// The eNB S1-U F-TEID the Serving GW holds for this bearer: the one an
    /// accepted Modify Bearer Response or an accepted Create Bearer Response
    /// carried (#1015). `None` once a Release Access Bearers Request released
    /// the S1-U bearers. When it equals (`enb_s1u_teid`, `enb_s1u_ip`) the
    /// Serving GW can tunnel downlink to the eNB, so a Downlink Data
    /// Notification for the bearer means the Serving GW released its S1-U.
    pub enb_s1u_at_sgw: Option<(u32, IpAddr)>,
    /// SGW S1-U TEID
    pub sgw_s1u_teid: u32,
    /// SGW S1-U IP
    pub sgw_s1u_ip: IpAddr,
    /// PGW S5-U TEID
    pub pgw_s5u_teid: u32,
    /// PGW S5-U IP
    pub pgw_s5u_ip: IpAddr,

    // Handover tunnel info
    /// Target S1-U TEID
    pub target_s1u_teid: u32,
    /// Target S1-U IP
    pub target_s1u_ip: IpAddr,

    // Indirect tunnel info
    /// eNB DL TEID
    pub enb_dl_teid: u32,
    /// eNB DL IP
    pub enb_dl_ip: IpAddr,
    /// eNB UL TEID
    pub enb_ul_teid: u32,
    /// eNB UL IP
    pub enb_ul_ip: IpAddr,
    /// SGW DL TEID
    pub sgw_dl_teid: u32,
    /// SGW DL IP
    pub sgw_dl_ip: IpAddr,
    /// SGW UL TEID
    pub sgw_ul_teid: u32,
    /// SGW UL IP
    pub sgw_ul_ip: IpAddr,

    /// QoS
    pub qos: Qos,
    /// TFT (Traffic Flow Template)
    pub tft: Vec<u8>,
    /// The eNB released this bearer's E-RAB (E-RAB RELEASE INDICATION, #584)
    /// and the MME has asked the Serving GW to delete it with a Delete Bearer
    /// Command (TS 23.401 §5.4.4.2 step 2). The Delete Bearer Request that
    /// follows (step 6) is then answered without NAS signalling (step 7 is
    /// omitted when the eNB triggered the release).
    pub released_by_enb: bool,

    /// T3489 timer
    pub t3489: TimerWithRetry,

    /// Related MME UE pool ID
    pub mme_ue_id: u64,
    /// Related session pool ID
    pub sess_id: u64,

    /// Create transaction
    pub create: BearerXact,
    /// Delete transaction
    pub delete: BearerXact,
    /// Notify transaction
    pub notify: BearerXact,
    /// Update transactions
    pub update: BearerUpdateXact,
}

// ============================================================================
// Timer Configuration
// ============================================================================

/// Timer configuration
#[derive(Debug, Clone, Default)]
pub struct TimerConfig {
    /// T3402 timer value (seconds)
    pub t3402: u64,
    /// T3412 timer value (seconds)
    pub t3412: u64,
    /// T3423 timer value (seconds)
    pub t3423: u64,
}

// ============================================================================
// MME Context (Main)
// ============================================================================

/// Main MME context
#[derive(Debug, Default)]
pub struct MmeContext {
    /// Diameter configuration path
    pub diam_conf_path: Option<String>,

    /// Local Diameter identity (Origin-Host), from the freeDiameter `.conf`
    pub diam_identity: Option<String>,
    /// Local Diameter realm (Origin-Realm)
    pub diam_realm: Option<String>,
    /// Local Diameter listen address, if the configuration names one
    pub diam_addr: Option<String>,
    /// The HSS peer to dial for S6a: `(Diameter identity, socket address)`
    pub hss_peer: Option<(String, std::net::SocketAddr)>,

    /// S1AP port
    pub s1ap_port: u16,
    /// SGsAP port
    pub sgsap_port: u16,

    /// S1AP IPv4 server addresses
    pub s1ap_list: Vec<std::net::SocketAddr>,
    /// S1AP IPv6 server addresses
    pub s1ap_list6: Vec<std::net::SocketAddr>,

    /// SBc-AP toward the CBC (#1071, `mme.sbcap`). `None`, the default, binds no
    /// socket.
    pub sbcap: Option<crate::sbcap_path::SbcapConfig>,

    /// S11 GTP-C bind port (TS 29.274 §4.1: GTPv2-C uses UDP 2123).
    pub gtpc_port: u16,
    /// S11 GTP-C addresses to bind, from `mme.gtpc.server` (#51).
    ///
    /// `config.rs` deliberately did not read `mme.gtpc` before #51 — its module doc
    /// said so and named this issue — because there was no socket to bind it to.
    pub gtpc_list: Vec<std::net::SocketAddr>,
    /// Serving GW S11 peers, from `mme.gtpc.client.sgwc`.
    ///
    /// The first is the one a Create Session Request is sent to. There is no SGW
    /// selection function here: TS 23.401 §4.3.8.1 selects by TAI/APN via DNS, which
    /// this tree does not implement, so a single configured peer is the honest model
    /// and a second entry is warned about rather than silently ignored.
    pub sgwc_list: Vec<std::net::SocketAddr>,

    /// N26 GTP-C addresses to bind, from `mme.n26.server` (#347).
    ///
    /// Separate from [`Self::gtpc_list`] because N26 and S11 are different interfaces with
    /// different peers: S11 faces the Serving GW, N26 faces an AMF. One socket for both
    /// would land every Context Request on the socket the SGW-C also uses, leaving the MME
    /// to infer a peer's role from the message type.
    ///
    /// Empty unless configured, and populating it does not by itself bind anything — the
    /// `MME_N26_INTERWORKING` runtime switch gates that (see [`crate::n26_path`]).
    pub n26_list: Vec<std::net::SocketAddr>,
    /// AMF N26 peers, from `mme.n26.client.amf` (#347).
    ///
    /// The first is the AMF a Context Request is sent to. There is no AMF selection
    /// function: TS 23.401 §4.3.19 resolves the old CN node from the GUTI's MME Group ID,
    /// and doing that properly needs the DNS-based node resolution this tree does not
    /// implement — so a single configured peer is the honest model, and a second entry is
    /// warned about rather than silently ignored, the same posture [`Self::sgwc_list`]
    /// takes.
    pub amf_n26: nextgcore_gtp::v2::peers::PeerSet,

    /// SGW list
    pub sgw_list: Vec<u64>,
    /// Current SGW for round-robin
    pub sgw_index: usize,

    /// SGSN list
    pub sgsn_list: Vec<u64>,

    /// PGW list
    pub pgw_list: Vec<u64>,
    /// First PGW IPv4 address
    pub pgw_addr: Option<std::net::SocketAddr>,
    /// First PGW IPv6 address
    pub pgw_addr6: Option<std::net::SocketAddr>,

    /// eNB list
    pub enb_list: Vec<u64>,

    /// VLR list
    pub vlr_list: Vec<u64>,
    /// CS map list
    pub csmap_list: Vec<u64>,
    /// HSS map list
    pub hssmap_list: Vec<u64>,

    /// Emergency number list
    pub emerg_list: Vec<u64>,

    /// Served GUMMEI
    pub num_of_served_gummei: usize,
    pub served_gummei: Vec<ServedGummei>,

    /// Served TAI
    pub num_of_served_tai: usize,
    pub served_tai: Vec<ServedTai>,

    /// Access control
    pub default_reject_cause: i32,
    pub access_control: Vec<AccessControl>,

    /// Ciphering algorithm order
    pub ciphering_order: Vec<u8>,
    /// Integrity algorithm order
    pub integrity_order: Vec<u8>,

    /// Network short name
    pub short_name: NetworkName,
    /// Network full name
    pub full_name: NetworkName,

    /// MME name
    pub mme_name: Option<String>,

    /// Relative capacity
    pub relative_capacity: u8,

    /// MME UE S1AP ID generator
    pub mme_ue_s1ap_id: AtomicU32,
    /// M-TMSI allocation counter (#46).
    ///
    /// Starts at 1 because 0 is the "no GUTI allocated" encoding — see
    /// [`MmeContext::allocate_m_tmsi`].
    pub m_tmsi_counter: AtomicU32,

    /// MME UE list
    pub mme_ue_list: Vec<u64>,

    /// Hash tables
    pub enb_addr_hash: RwLock<HashMap<String, u64>>,
    pub imsi_ue_hash: RwLock<HashMap<String, u64>>,
    pub guti_ue_hash: RwLock<HashMap<EpsGuti, u64>>,
    pub mme_s11_teid_hash: RwLock<HashMap<u32, u64>>,
    pub mme_gn_teid_hash: RwLock<HashMap<u32, u64>>,

    /// Timer configuration
    pub time: TimerConfig,

    /// Emergency APN
    pub emergency_dnn: Option<String>,

    // Storage pools (using HashMap for simplicity)
    /// SGSN storage
    pub sgsn_pool: RwLock<HashMap<u64, MmeSgsn>>,
    /// SGW storage
    pub sgw_pool: RwLock<HashMap<u64, MmeSgw>>,
    /// PGW storage
    pub pgw_pool: RwLock<HashMap<u64, MmePgw>>,
    /// VLR storage
    pub vlr_pool: RwLock<HashMap<u64, MmeVlr>>,
    /// CS map storage
    pub csmap_pool: RwLock<HashMap<u64, MmeCsmap>>,
    /// HSS map storage
    pub hssmap_pool: RwLock<HashMap<u64, MmeHssmap>>,
    /// eNB storage
    pub enb_pool: RwLock<HashMap<u64, MmeEnb>>,
    /// Emergency storage
    pub emerg_pool: RwLock<HashMap<u64, MmeEmerg>>,
    /// eNB UE storage
    pub enb_ue_pool: RwLock<HashMap<u64, EnbUe>>,
    /// SGW UE storage
    pub sgw_ue_pool: RwLock<HashMap<u64, SgwUe>>,
    /// MME UE storage
    pub mme_ue_pool: RwLock<HashMap<u64, MmeUe>>,
    /// Session storage
    pub sess_pool: RwLock<HashMap<u64, MmeSess>>,
    /// Bearer storage
    pub bearer_pool: RwLock<HashMap<u64, MmeBearer>>,

    /// Pool ID counter
    pub pool_id_counter: AtomicU64,

    /// Attached-UE count above which the MME signals S1AP overload to every
    /// eNB (TS 36.413 §8.7.6, TS 23.401 §4.3.7.4.1). `0` disables the check,
    /// which is the default: mmed has no other load metric, so overload
    /// signalling is opt-in via `mme.overload.max_ue` rather than a guess about
    /// what this deployment can carry.
    pub overload_max_ue: usize,

    /// Whether OVERLOAD START has been signalled and not yet stopped.
    ///
    /// Held here rather than derived from the UE count on each tick so that
    /// START and STOP are each sent exactly once per crossing.
    pub overload_active: AtomicBool,

    /// Warnings the MME has told eNBs to broadcast and has not yet killed,
    /// keyed by `(message identifier, serial number)` (TS 23.041).
    ///
    /// Kept so a PWS RESTART INDICATION can re-send what a restarted eNB lost:
    /// an eNB that comes back with empty PWS state would otherwise stay silent
    /// on a live emergency alert, and the CBC has already been told the
    /// broadcast succeeded.
    pub active_warnings: RwLock<Vec<crate::sbc_message::SbcPwsData>>,

    /// Initialized flag
    pub initialized: AtomicBool,
}

use std::sync::atomic::AtomicU64;

/// Default NAS integrity algorithm priority, most preferred first.
///
/// Mirrors `security.integrity_order: [EIA2, EIA1, EIA0]` in the shipped
/// `docker/rust/configs/epc/mme.yaml`. It lives here as a default because mmed
/// does not parse its configuration file yet; once it does, the parsed list
/// overwrites this field and behaviour is unchanged for that deployment.
///
/// Note that EIA0 is present for completeness only: TS 33.401 §5.1.4.1 permits
/// null integrity solely for unauthenticated emergency calls, so
/// `nas_security::select_nas_algorithms` never selects it.
pub const DEFAULT_INTEGRITY_ORDER: [u8; 3] = [2, 1, 0];

/// Default NAS ciphering algorithm priority, most preferred first.
///
/// Mirrors `security.ciphering_order: [EEA0, EEA1, EEA2]` in the shipped
/// `docker/rust/configs/epc/mme.yaml`, which asks for null ciphering first. That
/// is a deliberate operator preference rather than a fallback, and unlike null
/// integrity it is permitted for any UE.
pub const DEFAULT_CIPHERING_ORDER: [u8; 3] = [0, 1, 2];

impl MmeContext {
    /// Create a new MME context
    pub fn new() -> Self {
        Self {
            s1ap_port: 36412,
            gtpc_port: 2123,
            sgsap_port: 29118,
            relative_capacity: 255,
            mme_ue_s1ap_id: AtomicU32::new(1),
            m_tmsi_counter: AtomicU32::new(1),
            pool_id_counter: AtomicU64::new(NEXTGCORE_MIN_POOL_ID),
            initialized: AtomicBool::new(false),
            integrity_order: DEFAULT_INTEGRITY_ORDER.to_vec(),
            ciphering_order: DEFAULT_CIPHERING_ORDER.to_vec(),
            ..Default::default()
        }
    }

    /// Initialize the MME context
    pub fn init(&self) {
        self.initialized.store(true, Ordering::SeqCst);
    }

    /// Finalize the MME context
    pub fn final_(&self) {
        self.initialized.store(false, Ordering::SeqCst);
    }

    /// Check if context is initialized
    pub fn is_initialized(&self) -> bool {
        self.initialized.load(Ordering::SeqCst)
    }

    /// Generate a new pool ID
    pub fn next_pool_id(&self) -> u64 {
        // #1295: a test process holds many contexts (`mme_self()` and the tests'
        // own), and `s1ap_path`'s test tap is keyed by eNB pool id. Ids drawn from
        // one process-global counter keep their PDUs apart. One context in
        // production, so this is test-only.
        #[cfg(test)]
        {
            static TEST_POOL_IDS: AtomicU64 = AtomicU64::new(NEXTGCORE_MIN_POOL_ID);
            let _ = &self.pool_id_counter;
            TEST_POOL_IDS.fetch_add(1, Ordering::SeqCst)
        }
        #[cfg(not(test))]
        self.pool_id_counter.fetch_add(1, Ordering::SeqCst)
    }

    /// Generate a new MME UE S1AP ID
    pub fn next_mme_ue_s1ap_id(&self) -> u32 {
        let id = self.mme_ue_s1ap_id.fetch_add(1, Ordering::SeqCst);
        if id == INVALID_UE_S1AP_ID {
            self.mme_ue_s1ap_id.store(1, Ordering::SeqCst);
            1
        } else {
            id
        }
    }

    /// Allocate an M-TMSI that no UE context currently holds (#46).
    ///
    /// From a process-global counter, not a per-UE one: the M-TMSI is the key
    /// `mme_ue_find_by_s_tmsi` looks a UE up by, so two UEs minting the same value
    /// would make one of them unreachable by S-TMSI and the other resolvable to the
    /// wrong context. The counter is then checked against the pool, because a
    /// wrapped counter can collide with a long-lived UE that is still attached.
    ///
    /// `0` is skipped: the encoding treats a zero M-TMSI as "no GUTI allocated"
    /// (`TmsiInfo::m_tmsi` is `None` for exactly that state), so handing one out
    /// would produce a UE that holds a GUTI the accept builder refuses to emit.
    ///
    /// Returns `None` only if 1024 consecutive candidates are all in use, which for
    /// a 32-bit space means the pool is effectively full.
    pub fn allocate_m_tmsi(&self) -> Option<u32> {
        for _ in 0..1024 {
            let candidate = self.m_tmsi_counter.fetch_add(1, Ordering::SeqCst);
            if candidate == 0 {
                continue;
            }
            let taken = self
                .mme_ue_pool
                .read()
                .map(|pool| {
                    pool.values().any(|ue| {
                        ue.current.m_tmsi == Some(candidate) || ue.next.m_tmsi == Some(candidate)
                    })
                })
                .unwrap_or(true);
            if !taken {
                return Some(candidate);
            }
        }
        log::error!("no free M-TMSI after 1024 attempts: the S-TMSI space is exhausted");
        None
    }

    /// Allocate a GUTI for this UE and stage it in `next` (TS 24.301 §5.4.1).
    ///
    /// Staged rather than applied, because the UE does not hold the new GUTI until it
    /// acknowledges the message carrying it. `current` is promoted from `next` by
    /// [`Self::commit_staged_guti`] when the Attach Complete / TAU Complete / GUTI
    /// Reallocation Complete arrives — which is what makes the allocated GUTI
    /// resolvable by `mme_ue_find_by_s_tmsi`. Before #46 nothing wrote either, so the
    /// accept builders' `next.m_tmsi.is_some()` gate was never true outside tests and
    /// the GUTI IE was dead code.
    ///
    /// The GUMMEI comes from the served GUMMEI this MME is configured with; with none
    /// configured there is nothing to build a GUTI from and this returns `false`
    /// rather than inventing an identity that no eNB would route.
    pub fn allocate_guti(&self, mme_ue_id: u64) -> bool {
        let Some(gummei) = self.served_gummei.first() else {
            log::warn!("no served GUMMEI configured: cannot allocate a GUTI");
            return false;
        };
        let (Some(plmn_id), Some(&mme_gid), Some(&mme_code)) = (
            gummei.plmn_id.first().cloned(),
            gummei.mme_gid.first(),
            gummei.mme_code.first(),
        ) else {
            log::warn!("served GUMMEI is incomplete: cannot allocate a GUTI");
            return false;
        };
        let Some(m_tmsi) = self.allocate_m_tmsi() else {
            return false;
        };
        let Ok(mut pool) = self.mme_ue_pool.write() else {
            return false;
        };
        let Some(ue) = pool.get_mut(&mme_ue_id) else {
            return false;
        };
        ue.next.m_tmsi = Some(m_tmsi);
        ue.next.guti = EpsGuti {
            plmn_id,
            mme_gid,
            mme_code,
            m_tmsi,
        };
        log::info!(
            "[{}] GUTI allocated: mme_gid={mme_gid} mme_code={mme_code} m_tmsi=0x{m_tmsi:08x}",
            ue.imsi_bcd
        );
        true
    }

    /// Promote a staged GUTI to `current` once the UE has acknowledged it.
    ///
    /// Without this the allocation is decorative: `mme_ue_find_by_s_tmsi` matches on
    /// `current.m_tmsi`, so a UE that returns with only an S-TMSI would not be found
    /// and would be made to re-identify itself with its IMSI — the confidentiality
    /// the GUTI exists to provide, lost at the first mobility event.
    pub fn commit_staged_guti(&self, mme_ue_id: u64) -> bool {
        let Ok(mut pool) = self.mme_ue_pool.write() else {
            return false;
        };
        let Some(ue) = pool.get_mut(&mme_ue_id) else {
            return false;
        };
        if ue.next.m_tmsi.is_none() {
            return false;
        }
        ue.current.m_tmsi = ue.next.m_tmsi;
        ue.current.guti = ue.next.guti.clone();
        log::debug!(
            "[{}] GUTI committed: m_tmsi=0x{:08x}",
            ue.imsi_bcd,
            ue.current.guti.m_tmsi
        );
        true
    }
}

// ============================================================================
// PWS Active Warning Tracking (TS 23.041)
// ============================================================================

impl MmeContext {
    /// Record a warning as active, replacing any warning with the same message
    /// identifier and serial number.
    ///
    /// The pair is the warning's identity in TS 23.041, and the procedure is
    /// *Write-Replace*: a second request with the same pair supersedes the first
    /// rather than adding a duplicate, so a re-sent alert does not accumulate.
    pub fn pws_record_active_warning(&self, warning: &crate::sbc_message::SbcPwsData) {
        let mut active = self.active_warnings.write().unwrap();
        let key = (warning.message_id, warning.serial_number);
        match active
            .iter()
            .position(|w| (w.message_id, w.serial_number) == key)
        {
            Some(index) => active[index] = warning.clone(),
            None => active.push(warning.clone()),
        }
    }

    /// Drop a warning from the active set, returning whether it was there.
    ///
    /// Called when a Kill is sent, so a later PWS restart does not resurrect a
    /// warning the CBC has cancelled.
    pub fn pws_forget_active_warning(&self, message_id: u16, serial_number: u16) -> bool {
        let mut active = self.active_warnings.write().unwrap();
        let before = active.len();
        active.retain(|w| (w.message_id, w.serial_number) != (message_id, serial_number));
        active.len() != before
    }

    /// Every warning currently believed to be broadcasting.
    pub fn pws_active_warnings(&self) -> Vec<crate::sbc_message::SbcPwsData> {
        self.active_warnings.read().unwrap().clone()
    }
}

// ============================================================================
// Overload Control (TS 36.413 §8.7.6, TS 23.401 §4.3.7.4.1)
// ============================================================================

/// What the overload check on a run-loop tick decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverloadTransition {
    /// The UE count crossed above the threshold: signal OVERLOAD START.
    Start,
    /// The UE count fell back under the low-water mark: signal OVERLOAD STOP.
    Stop,
    /// No change; nothing to send.
    Unchanged,
}

impl MmeContext {
    /// Re-evaluate MME load and report whether an overload transition is due.
    ///
    /// The load metric is the number of attached UE contexts, which is the only
    /// one mmed has. `overload_max_ue == 0` disables the check entirely.
    ///
    /// STOP uses a low-water mark at 90% of the threshold rather than the
    /// threshold itself: with a single trigger point, one UE detaching and
    /// re-attaching around the boundary would flap START/STOP at tick rate.
    pub fn overload_reevaluate(&self) -> OverloadTransition {
        if self.overload_max_ue == 0 {
            return OverloadTransition::Unchanged;
        }
        let attached = self.mme_ue_pool.read().unwrap().len();
        let active = self.overload_active.load(Ordering::SeqCst);

        if !active && attached > self.overload_max_ue {
            self.overload_active.store(true, Ordering::SeqCst);
            return OverloadTransition::Start;
        }
        if active && attached <= self.overload_low_water_mark() {
            self.overload_active.store(false, Ordering::SeqCst);
            return OverloadTransition::Stop;
        }
        OverloadTransition::Unchanged
    }

    /// The UE count at or below which overload is lifted: 90% of the threshold,
    /// and always at least one below it so the two marks cannot coincide.
    ///
    /// `saturating_mul` because the threshold comes from a config file: a typo'd
    /// `max_ue` near `usize::MAX` would otherwise overflow on the first tick,
    /// which is a panic in a debug build.
    fn overload_low_water_mark(&self) -> usize {
        let max = self.overload_max_ue;
        (max.saturating_mul(9) / 10).min(max.saturating_sub(1))
    }

    /// Whether the MME is currently signalling overload.
    pub fn is_overloaded(&self) -> bool {
        self.overload_active.load(Ordering::SeqCst)
    }
}

// ============================================================================
// eNB Management
// ============================================================================

impl MmeContext {
    /// Add a new eNB
    pub fn enb_add(&self, addr: std::net::SocketAddr) -> u64 {
        let id = self.next_pool_id();
        let enb = MmeEnb {
            id,
            addr: Some(addr),
            ..Default::default()
        };
        self.enb_pool.write().unwrap().insert(id, enb);
        id
    }

    /// Remove an eNB
    pub fn enb_remove(&self, id: u64) -> bool {
        self.enb_pool.write().unwrap().remove(&id).is_some()
    }

    /// Find eNB by address
    pub fn enb_find_by_addr(&self, addr: &std::net::SocketAddr) -> Option<u64> {
        let key = addr.to_string();
        self.enb_addr_hash.read().unwrap().get(&key).copied()
    }

    /// The S1-connected eNB with this Global eNB ID (TS 36.413 §9.2.1.37): same PLMN,
    /// same ENB-ID alternative (its length in bits) and same value, S1 Setup complete
    /// (#741, #882). A macro eNB `0x12345` and a home eNB `0x0012345`, or two eNBs of
    /// different PLMNs, are different eNBs. It is the only eNB lookup by identity: the
    /// value-only `enb_find_by_enb_id` could not tell them apart and is gone (#858 review,
    /// MINOR D).
    pub fn enb_find_by_global_enb_id(
        &self,
        plmn_id: &PlmnId,
        enb_id: nextgcore_s1ap::EnbId,
    ) -> Option<u64> {
        let pool = self.enb_pool.read().ok()?;
        pool.iter()
            .find(|(_, enb)| {
                enb.state.s1_setup_success
                    && enb.enb_id_presence
                    && enb.enb_id_bits == enb_id.bit_len()
                    && enb.enb_id == enb_id.value()
                    && enb.plmn_id == *plmn_id
            })
            .map(|(id, _)| *id)
    }

    /// Test-only: an eNB as a completed S1 Setup leaves it, with Global eNB ID
    /// `(plmn, enb_id)`, without driving the S1 Setup handler.
    #[cfg(test)]
    pub fn enb_set_s1_connected_for_test(
        &self,
        id: u64,
        plmn_identity: &[u8; 3],
        enb_id: nextgcore_s1ap::EnbId,
    ) {
        self.enb_set_enb_id(id, enb_id.value());
        if let Some(enb) = self.enb_pool.write().unwrap().get_mut(&id) {
            enb.enb_id_bits = enb_id.bit_len();
            enb.plmn_id = crate::context::PlmnId::from_ran_octets(*plmn_identity);
            enb.state.s1_setup_success = true;
        }
    }

    /// Set eNB ID
    pub fn enb_set_enb_id(&self, id: u64, enb_id: u32) -> bool {
        if let Some(enb) = self.enb_pool.write().unwrap().get_mut(&id) {
            enb.enb_id = enb_id;
            enb.enb_id_presence = true;
            true
        } else {
            false
        }
    }

    /// Get eNB by pool ID
    pub fn enb_find_by_id(&self, id: u64) -> Option<MmeEnb> {
        self.enb_pool.read().unwrap().get(&id).cloned()
    }
}

// ============================================================================
// eNB UE Management
// ============================================================================

impl MmeContext {
    /// Add a new eNB UE
    pub fn enb_ue_add(&self, enb_id: u64, enb_ue_s1ap_id: u32) -> u64 {
        let id = self.next_pool_id();
        let mme_ue_s1ap_id = self.next_mme_ue_s1ap_id();
        let enb_ue = EnbUe {
            id,
            enb_ue_s1ap_id,
            mme_ue_s1ap_id,
            enb_id,
            mme_ue_id: NEXTGCORE_INVALID_POOL_ID,
            ..Default::default()
        };
        self.enb_ue_pool.write().unwrap().insert(id, enb_ue);
        id
    }

    /// Remove an eNB UE
    pub fn enb_ue_remove(&self, id: u64) -> bool {
        self.enb_ue_pool.write().unwrap().remove(&id).is_some()
    }

    /// Find eNB UE by pool ID
    pub fn enb_ue_find_by_id(&self, id: u64) -> Option<EnbUe> {
        self.enb_ue_pool.read().unwrap().get(&id).cloned()
    }

    /// Find eNB UE by MME UE S1AP ID
    pub fn enb_ue_find_by_mme_ue_s1ap_id(&self, mme_ue_s1ap_id: u32) -> Option<u64> {
        self.enb_ue_pool
            .read()
            .unwrap()
            .iter()
            .find(|(_, ue)| ue.mme_ue_s1ap_id == mme_ue_s1ap_id)
            .map(|(id, _)| *id)
    }
}

// ============================================================================
// SGW UE Management
// ============================================================================

impl MmeContext {
    /// Add a new SGW UE
    pub fn sgw_ue_add(&self, sgw_id: u64) -> u64 {
        let id = self.next_pool_id();
        let sgw_ue = SgwUe {
            id,
            sgw_id,
            mme_ue_id: NEXTGCORE_INVALID_POOL_ID,
            ..Default::default()
        };
        self.sgw_ue_pool.write().unwrap().insert(id, sgw_ue);
        id
    }

    /// Remove an SGW UE
    pub fn sgw_ue_remove(&self, id: u64) -> bool {
        self.sgw_ue_pool.write().unwrap().remove(&id).is_some()
    }

    /// Find SGW UE by pool ID
    pub fn sgw_ue_find_by_id(&self, id: u64) -> Option<SgwUe> {
        self.sgw_ue_pool.read().unwrap().get(&id).cloned()
    }
}

// ============================================================================
// MME UE Management
// ============================================================================

impl MmeContext {
    /// Add a new MME UE
    pub fn mme_ue_add(&self, enb_ue_id: u64) -> u64 {
        let id = self.next_pool_id();
        // #329: the UE's own S11 control-plane TEID, allocated HERE and registered in
        // the lookup index in the same breath.
        //
        // Before this it was never assigned at all: `mme_s11_teid` stayed at
        // `Default`'s 0, so every Create Session Request carried a Sender F-TEID of 0,
        // and `mme_s11_teid_hash` had a reader (`mme_ue_find_by_s11_local_teid`) and
        // **no writer anywhere in the crate** — so that lookup always returned `None`
        // and every Create Session Response was dropped as matching no UE. The MME
        // could ask for a session and could not recognise the answer.
        //
        // Derived from the pool id rather than from a second counter: the pool id is
        // already unique per live UE, so the two cannot drift apart, and the index is
        // keyed by exactly the value the Sender F-TEID carries. The low 32 bits are
        // taken because a TEID is 32-bit (TS 29.274 §8.22); `saturating_add(1)` keeps
        // it non-zero, since 0 is what the broken state used and a real peer treats it
        // as "no TEID assigned".
        let mme_s11_teid = (id as u32).saturating_add(1);
        let mme_ue = MmeUe {
            id,
            enb_ue_id,
            enb_ue_holding_id: NEXTGCORE_INVALID_POOL_ID,
            sgw_ue_id: NEXTGCORE_INVALID_POOL_ID,
            // E-UTRAN, because S1 is the only access this MME has (#51). Set here
            // rather than left at `Default`'s 0, which is a reserved RAT value.
            rat_type: crate::s11_build::rat_type::EUTRAN,
            mme_s11_teid,
            ..Default::default()
        };
        self.mme_ue_pool.write().unwrap().insert(id, mme_ue);
        self.mme_s11_teid_hash
            .write()
            .unwrap()
            .insert(mme_s11_teid, id);

        // #329: the UE's SGW-side context, created WITH the UE rather than on the
        // Create Session RESPONSE.
        //
        // `set_sgw_s11_teid_for_ue` creates one if it is missing, and that was the only
        // production creator — but it runs on the response path, while
        // `send_create_session_request` resolves `sgw_ue_find_by_id(mme_ue.sgw_ue_id)`
        // on the REQUEST path and returned `ContextNotFound` for every attach because
        // the id was still `NEXTGCORE_INVALID_POOL_ID`. So the MME could not send the
        // request whose response would have created the context it needed to send it.
        //
        // The SGW node id stays invalid: TS 23.401 §4.3.8.1 selects the SGW by TAI/APN
        // via DNS, which this tree does not implement, so there is no node to point at
        // yet — the peer comes from `sgwc_list` at send time.
        // `set_sgw_s11_teid_for_ue`'s create-if-missing branch survives as a fallback
        // for any UE that predates this.
        let sgw_ue_id = self.sgw_ue_add(NEXTGCORE_INVALID_POOL_ID);
        self.sgw_ue_associate_mme_ue(sgw_ue_id, id);
        id
    }

    /// Remove an MME UE, and its context for the Serving GW with it.
    pub fn mme_ue_remove(&self, id: u64) -> bool {
        let removed = self.mme_ue_pool.write().unwrap().remove(&id);
        if let Some(ue) = removed {
            self.sgw_ue_remove(ue.sgw_ue_id);
            crate::esm_information::stop(self, id);
            // #1103 review: nothing is left waiting on behalf of a context that
            // is gone (a detach to complete, a held Create Session Request). The records are the
            // process context's, so only its removals touch them (a test context's ids overlap).
            if std::ptr::eq(self, mme_self()) {
                crate::gtp_path::forget_ue(id);
            }
            // Remove from hash tables
            let mut by_imsi = self.imsi_ue_hash.write().unwrap();
            if by_imsi.get(&ue.imsi_bcd) == Some(&id) {
                by_imsi.remove(&ue.imsi_bcd);
            }
            drop(by_imsi);
            // #329: keyed by the REMOVED context's TEID, not by anything re-derived —
            // the same discipline the IMSI line above follows, and for the same reason
            // a previous defect here taught (re-deriving the key dropped the surviving
            // mapping instead of the dead one).
            if ue.mme_s11_teid != 0 {
                self.mme_s11_teid_hash
                    .write()
                    .unwrap()
                    .remove(&ue.mme_s11_teid);
            }
            true
        } else {
            false
        }
    }

    /// Whether nothing is left of the UE context `id`, also not for the Serving GW.
    #[cfg(test)]
    pub(crate) fn mme_ue_is_gone(&self, id: u64) -> bool {
        let sgw_ues = self.sgw_ue_pool.read().unwrap();
        self.mme_ue_find_by_id(id).is_none() && sgw_ues.values().all(|ue| ue.mme_ue_id != id)
    }

    /// Find MME UE by pool ID
    pub fn mme_ue_find_by_id(&self, id: u64) -> Option<MmeUe> {
        self.mme_ue_pool.read().unwrap().get(&id).cloned()
    }

    /// Find MME UE by IMSI
    pub fn mme_ue_find_by_imsi(&self, imsi_bcd: &str) -> Option<u64> {
        self.imsi_ue_hash.read().unwrap().get(imsi_bcd).copied()
    }

    /// Find MME UE by GUTI
    pub fn mme_ue_find_by_guti(&self, guti: &EpsGuti) -> Option<u64> {
        self.guti_ue_hash.read().unwrap().get(guti).copied()
    }

    /// Find MME UE by S-TMSI (MME code + M-TMSI).
    ///
    /// The eNB offers the S-TMSI the UE used in `INITIAL UE MESSAGE`
    /// (TS 36.413 §9.2.3.6), which lets the MME recover an existing context for
    /// a Service Request or paging response instead of treating the UE as new.
    /// Matched against the *current* GUTI, since that is the one the UE is
    /// using; `next` holds a GUTI that has been allocated but not yet accepted.
    pub fn mme_ue_find_by_s_tmsi(&self, mme_code: u8, m_tmsi: u32) -> Option<u64> {
        self.mme_ue_pool
            .read()
            .unwrap()
            .iter()
            .find(|(_, ue)| {
                ue.current.m_tmsi == Some(m_tmsi) && ue.current.guti.mme_code == mme_code
            })
            .map(|(id, _)| *id)
    }

    /// Find MME UE by S11 local TEID
    pub fn mme_ue_find_by_s11_local_teid(&self, teid: u32) -> Option<u64> {
        self.mme_s11_teid_hash.read().unwrap().get(&teid).copied()
    }

    /// Set the IMSI of a UE and find the UE by it from now on.
    pub fn mme_ue_set_imsi(&self, id: u64, imsi_bcd: &str) -> bool {
        if let Some(ue) = self.mme_ue_pool.write().unwrap().get_mut(&id) {
            ue.set_imsi(imsi_bcd);
            self.imsi_ue_hash
                .write()
                .unwrap()
                .insert(imsi_bcd.to_string(), id);
            true
        } else {
            false
        }
    }
}

// ============================================================================
// Session Management
// ============================================================================

impl MmeContext {
    /// Add a new session
    pub fn sess_add(&self, mme_ue_id: u64, pti: u8) -> u64 {
        let id = self.next_pool_id();
        let sess = MmeSess {
            id,
            pti,
            mme_ue_id,
            ..Default::default()
        };
        self.sess_pool.write().unwrap().insert(id, sess);
        id
    }

    /// Remove a session
    pub fn sess_remove(&self, id: u64) -> bool {
        self.sess_pool.write().unwrap().remove(&id).is_some()
    }

    /// Find session by pool ID
    pub fn sess_find_by_id(&self, id: u64) -> Option<MmeSess> {
        self.sess_pool.read().unwrap().get(&id).cloned()
    }

    /// The EBI of the default bearer of `sess`: the one another node named as such, else the
    /// lowest, which the MME gives first. `None` without a bearer.
    pub fn default_ebi(&self, sess: &MmeSess) -> Option<u8> {
        let bearers = sess.bearer_list.iter();
        let ebis: Vec<u8> = bearers
            .filter_map(|id| self.bearer_find_by_id(*id))
            .map(|b| b.ebi)
            .collect();
        let named = sess.linked_ebi.filter(|ebi| ebis.contains(ebi));
        named.or_else(|| ebis.into_iter().min())
    }

    /// Find session by PTI
    pub fn sess_find_by_pti(&self, mme_ue_id: u64, pti: u8) -> Option<u64> {
        self.sess_pool
            .read()
            .unwrap()
            .iter()
            .find(|(_, s)| s.mme_ue_id == mme_ue_id && s.pti == pti)
            .map(|(id, _)| *id)
    }
}

// ============================================================================
// Bearer Management
// ============================================================================

impl MmeContext {
    /// Add a new bearer
    pub fn bearer_add(&self, sess_id: u64, mme_ue_id: u64) -> u64 {
        let id = self.next_pool_id();
        let bearer = MmeBearer {
            id,
            sess_id,
            mme_ue_id,
            ..Default::default()
        };
        self.bearer_pool.write().unwrap().insert(id, bearer);
        id
    }

    /// Remove a bearer
    pub fn bearer_remove(&self, id: u64) -> bool {
        self.bearer_pool.write().unwrap().remove(&id).is_some()
    }

    /// Find bearer by pool ID
    pub fn bearer_find_by_id(&self, id: u64) -> Option<MmeBearer> {
        self.bearer_pool.read().unwrap().get(&id).cloned()
    }

    /// The bearer `ebi` of `mme_ue_id`, found through the UE's sessions and their
    /// bearer lists (O(the UE's bearers)) rather than a scan of every bearer of
    /// every UE (#1023 review).
    pub fn bearer_of_ue_by_ebi(&self, mme_ue_id: u64, ebi: u8) -> Option<u64> {
        // One pool lock at a time: no nested acquisition to order against writers.
        let sess_list = self
            .mme_ue_pool
            .read()
            .unwrap()
            .get(&mme_ue_id)?
            .sess_list
            .clone();
        let bearer_ids: Vec<u64> = {
            let sess_pool = self.sess_pool.read().unwrap();
            sess_list
                .iter()
                .filter_map(|s| sess_pool.get(s))
                .flat_map(|s| s.bearer_list.iter().copied())
                .collect()
        };
        let bearer_pool = self.bearer_pool.read().unwrap();
        bearer_ids.into_iter().find(|b| {
            bearer_pool
                .get(b)
                .is_some_and(|b| b.ebi == ebi && b.mme_ue_id == mme_ue_id)
        })
    }

    /// Find bearer by EBI
    pub fn bearer_find_by_ebi(&self, mme_ue_id: u64, ebi: u8) -> Option<u64> {
        self.bearer_pool
            .read()
            .unwrap()
            .iter()
            .find(|(_, b)| b.mme_ue_id == mme_ue_id && b.ebi == ebi)
            .map(|(id, _)| *id)
    }
}

// ============================================================================
// SGW/PGW/VLR Management
// ============================================================================

impl MmeContext {
    /// Add a new SGW
    pub fn sgw_add(&self, addr: std::net::SocketAddr) -> u64 {
        let id = self.next_pool_id();
        let sgw = MmeSgw {
            id,
            addr: Some(addr),
            ..Default::default()
        };
        self.sgw_pool.write().unwrap().insert(id, sgw);
        id
    }

    /// Remove an SGW
    pub fn sgw_remove(&self, id: u64) -> bool {
        self.sgw_pool.write().unwrap().remove(&id).is_some()
    }

    /// Add a new PGW
    pub fn pgw_add(&self, addr: std::net::SocketAddr) -> u64 {
        let id = self.next_pool_id();
        let pgw = MmePgw {
            id,
            sa_list: vec![addr],
            ..Default::default()
        };
        self.pgw_pool.write().unwrap().insert(id, pgw);
        id
    }

    /// Remove a PGW
    pub fn pgw_remove(&self, id: u64) -> bool {
        self.pgw_pool.write().unwrap().remove(&id).is_some()
    }

    /// Add a new VLR
    pub fn vlr_add(&self, addr: std::net::SocketAddr) -> u64 {
        let id = self.next_pool_id();
        let vlr = MmeVlr {
            id,
            sa_list: vec![addr],
            ..Default::default()
        };
        self.vlr_pool.write().unwrap().insert(id, vlr);
        id
    }

    /// Remove a VLR
    pub fn vlr_remove(&self, id: u64) -> bool {
        self.vlr_pool.write().unwrap().remove(&id).is_some()
    }
}

// ============================================================================
// Association Management
// ============================================================================

impl MmeContext {
    /// Associate eNB UE with MME UE
    pub fn enb_ue_associate_mme_ue(&self, enb_ue_id: u64, mme_ue_id: u64) {
        if let Some(enb_ue) = self.enb_ue_pool.write().unwrap().get_mut(&enb_ue_id) {
            enb_ue.mme_ue_id = mme_ue_id;
        }
        if let Some(mme_ue) = self.mme_ue_pool.write().unwrap().get_mut(&mme_ue_id) {
            mme_ue.enb_ue_id = enb_ue_id;
        }
    }

    /// The UE is authenticated on this connection.
    pub fn enb_ue_is_authenticated(&self, enb_ue_id: u64) {
        if let Some(enb_ue) = self.enb_ue_pool.write().unwrap().get_mut(&enb_ue_id) {
            enb_ue.authentication_due = false;
        }
    }

    /// Deassociate eNB UE from MME UE
    pub fn enb_ue_deassociate_mme_ue(&self, enb_ue_id: u64, mme_ue_id: u64) {
        if let Some(enb_ue) = self.enb_ue_pool.write().unwrap().get_mut(&enb_ue_id) {
            enb_ue.mme_ue_id = NEXTGCORE_INVALID_POOL_ID;
        }
        if let Some(mme_ue) = self.mme_ue_pool.write().unwrap().get_mut(&mme_ue_id) {
            mme_ue.enb_ue_id = NEXTGCORE_INVALID_POOL_ID;
        }
    }

    /// Associate SGW UE with MME UE
    pub fn sgw_ue_associate_mme_ue(&self, sgw_ue_id: u64, mme_ue_id: u64) {
        if let Some(sgw_ue) = self.sgw_ue_pool.write().unwrap().get_mut(&sgw_ue_id) {
            sgw_ue.mme_ue_id = mme_ue_id;
        }
        if let Some(mme_ue) = self.mme_ue_pool.write().unwrap().get_mut(&mme_ue_id) {
            mme_ue.sgw_ue_id = sgw_ue_id;
        }
    }

    /// Record the SGW's S11 control-plane TEID for a UE (#51).
    ///
    /// Every later Modify Bearer / Delete Session Request for this session has to be
    /// addressed to it, so a Create Session Response whose TEID is parsed and dropped
    /// leaves the MME able to create a session and unable to modify or delete it.
    ///
    /// Creates the `SgwUe` association when the UE has none, because the Create
    /// Session Response is the first point at which the SGW's identity is known.
    pub fn set_sgw_s11_teid_for_ue(&self, mme_ue_id: u64, sgw_s11_teid: u32) {
        let existing = self
            .mme_ue_pool
            .read()
            .ok()
            .and_then(|pool| pool.get(&mme_ue_id).map(|ue| ue.sgw_ue_id));
        let sgw_ue_id = match existing {
            Some(id) if id != NEXTGCORE_INVALID_POOL_ID => id,
            _ => {
                let id = self.sgw_ue_add(NEXTGCORE_INVALID_POOL_ID);
                self.sgw_ue_associate_mme_ue(id, mme_ue_id);
                id
            }
        };
        if let Ok(mut pool) = self.sgw_ue_pool.write() {
            if let Some(sgw_ue) = pool.get_mut(&sgw_ue_id) {
                sgw_ue.sgw_s11_teid = sgw_s11_teid;
            }
        }
    }

    /// Record the SGW's S1-U user-plane endpoint on the bearer with this EBI (#51).
    ///
    /// This is the downlink tunnel the eNB is told to send to in the Initial Context
    /// Setup Request, so a bearer without it has no user plane however cleanly the
    /// control plane completed. Returns `false` when the UE holds no such EBI, which
    /// the caller reports: a Create Session Response naming an EBI the MME did not
    /// ask for is a disagreement worth surfacing, not a bearer to create silently.
    pub fn set_sgw_s1u_for_bearer(
        &self,
        mme_ue_id: u64,
        ebi: u8,
        sgw_s1u_teid: u32,
        sgw_s1u_ipv4: Option<[u8; 4]>,
    ) -> bool {
        let Ok(mut pool) = self.bearer_pool.write() else {
            return false;
        };
        for bearer in pool.values_mut() {
            if bearer.mme_ue_id == mme_ue_id && bearer.ebi == ebi {
                bearer.sgw_s1u_teid = sgw_s1u_teid;
                if let Some(v4) = sgw_s1u_ipv4 {
                    bearer.sgw_s1u_ip.ipv4 = Some(v4);
                }
                return true;
            }
        }
        false
    }
}

// ============================================================================
// Utility Functions
// ============================================================================

impl MmeContext {
    /// Find served TAI
    pub fn find_served_tai(&self, tai: &EpsTai) -> Option<usize> {
        for (idx, served) in self.served_tai.iter().enumerate() {
            // Check TAI0 list
            if served.list0.plmn_id == tai.plmn_id && served.list0.tac.contains(&tai.tac) {
                return Some(idx);
            }
            // Check TAI2 list
            for t in &served.list2.tai {
                if t == tai {
                    return Some(idx);
                }
            }
        }
        None
    }

    /// Check if UE has indirect tunnel
    pub fn mme_ue_have_indirect_tunnel(&self, mme_ue_id: u64) -> bool {
        if let Some(mme_ue) = self.mme_ue_find_by_id(mme_ue_id) {
            for sess_id in &mme_ue.sess_list {
                if let Some(sess) = self.sess_find_by_id(*sess_id) {
                    for bearer_id in &sess.bearer_list {
                        if let Some(bearer) = self.bearer_find_by_id(*bearer_id) {
                            if bearer.enb_dl_teid != 0
                                || bearer.enb_ul_teid != 0
                                || bearer.sgw_dl_teid != 0
                                || bearer.sgw_ul_teid != 0
                            {
                                return true;
                            }
                        }
                    }
                }
            }
        }
        false
    }

    /// Check if UE has active EPS bearers: established at the Serving GW (an
    /// S1-U SGW TEID). An ECM-IDLE UE has no eNB endpoint, and its bearers are
    /// still active (TS 24.301 §5.6.1.4; #956: keyed on the eNB TEID, every
    /// SERVICE REQUEST of an idle UE was rejected with #40).
    pub fn mme_ue_have_active_eps_bearers(&self, mme_ue_id: u64) -> bool {
        if let Some(mme_ue) = self.mme_ue_find_by_id(mme_ue_id) {
            for sess_id in &mme_ue.sess_list {
                if let Some(sess) = self.sess_find_by_id(*sess_id) {
                    for bearer_id in &sess.bearer_list {
                        if let Some(bearer) = self.bearer_find_by_id(*bearer_id) {
                            if bearer.sgw_s1u_teid != 0 {
                                return true;
                            }
                        }
                    }
                }
            }
        }
        false
    }

    /// Get session count for UE
    pub fn mme_sess_count(&self, mme_ue_id: u64) -> usize {
        if let Some(mme_ue) = self.mme_ue_find_by_id(mme_ue_id) {
            mme_ue.sess_list.len()
        } else {
            0
        }
    }
}

// ============================================================================
// Global Context Instance
// ============================================================================

use std::sync::OnceLock;

static MME_CONTEXT: OnceLock<MmeContext> = OnceLock::new();

/// Get the global MME context
pub fn mme_self() -> &'static MmeContext {
    MME_CONTEXT.get_or_init(|| {
        #[allow(unused_mut)]
        let mut ctx = MmeContext::new();
        // #1249: the process context of the unit tests serves a GUMMEI, as every
        // deployment does. Without one `allocate_guti` returned before taking
        // any lock, and a TAU that called it under the UE pool's guard
        // deadlocked only in production.
        #[cfg(test)]
        {
            ctx.served_gummei = vec![ServedGummei {
                num_of_plmn_id: 1,
                plmn_id: vec![PlmnId::new("999", "70")],
                num_of_mme_gid: 1,
                mme_gid: vec![2],
                num_of_mme_code: 1,
                mme_code: vec![1],
            }];
            ctx.num_of_served_gummei = 1;
        }
        ctx
    })
}

/// Initialize the global MME context
pub fn mme_context_init() {
    mme_self().init();
}

/// Install the process-global context with `config_path` already applied.
///
/// The context keeps its configuration in plain fields rather than behind a lock,
/// so it has to be *built* configured: once `mme_self()` has run, the `OnceLock`
/// holds an immutable `&'static MmeContext` and there is no way to write
/// `served_gummei` into it. This must therefore be the first thing that touches
/// the context (issue #157).
///
/// Returns `Ok(false)` when a context was already installed, in which case the
/// configuration was not applied, and `Err` when the configuration must not be
/// started on (#2115: [`crate::config::load_config_checked`]).
pub fn mme_context_init_with_config(config_path: &str) -> Result<bool, String> {
    let mut ctx = MmeContext::new();
    crate::config::load_config_checked(&mut ctx, config_path)?;

    if MME_CONTEXT.set(ctx).is_err() {
        return Ok(false);
    }
    mme_self().init();
    Ok(true)
}

/// Finalize the global MME context
pub fn mme_context_final() {
    mme_self().final_();
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    /// **#858 review, MINOR B.** `enb_find_by_global_enb_id` matches the PLMN: with only
    /// another PLMN's eNB of the same kind and value S1-connected, nothing is found, and
    /// the right PLMN finds it. (The S1 HO test's twins cannot pin this: the pool is a
    /// HashMap, so which twin `find` meets first is arbitrary.)
    ///
    /// REVERT-VERIFIED: without the PLMN comparison the other PLMN's eNB is returned.
    #[test]
    fn the_global_enb_lookup_matches_the_plmn() {
        let ctx = MmeContext::new();
        ctx.init();
        let twin = ctx.enb_add("127.0.0.1:36413".parse().unwrap());
        ctx.enb_set_s1_connected_for_test(
            twin,
            &[0x13, 0x40, 0x01],
            nextgcore_s1ap::EnbId::Macro(0x858),
        );
        let wanted = crate::context::PlmnId::from_ran_octets([0x00, 0xF1, 0x10]);
        assert_eq!(
            ctx.enb_find_by_global_enb_id(&wanted, nextgcore_s1ap::EnbId::Macro(0x858)),
            None,
            "another PLMN's eNB of the same id is not it"
        );
        let twins_plmn = crate::context::PlmnId::from_ran_octets([0x13, 0x40, 0x01]);
        assert_eq!(
            ctx.enb_find_by_global_enb_id(&twins_plmn, nextgcore_s1ap::EnbId::Macro(0x858)),
            Some(twin)
        );
    }

    /// #479: the IMSI is stored as TBCD octets (TS 29.274 §8.3) with `imsi_len`
    /// the octet count, so S11 carries the subscriber rather than zeros.
    #[test]
    fn set_imsi_stores_tbcd_octets() {
        let mut ue = MmeUe::default();
        ue.set_imsi("999700000000001");
        assert_eq!(ue.imsi_bcd, "999700000000001");
        assert_eq!(ue.imsi_len, 8);
        assert_eq!(
            &ue.imsi[..8],
            &[0x99, 0x79, 0x00, 0x00, 0x00, 0x00, 0x00, 0xF1]
        );
    }

    /// A context with one served GUMMEI, built the way configuration builds it —
    /// `served_gummei` is set at construction rather than mutated afterwards, which is
    /// why this test owns its context instead of using `mme_self()`.
    fn ctx_with_gummei() -> MmeContext {
        let mut ctx = MmeContext::new();
        ctx.init();
        ctx.served_gummei = vec![ServedGummei {
            num_of_plmn_id: 1,
            plmn_id: vec![PlmnId::new("999", "70")],
            num_of_mme_gid: 1,
            mme_gid: vec![2],
            num_of_mme_code: 1,
            mme_code: vec![1],
        }];
        ctx.num_of_served_gummei = 1;
        ctx
    }

    /// #46 criterion 4: the M-TMSI comes from a PROCESS-GLOBAL counter, so two UEs
    /// never mint the same one.
    ///
    /// It is the key `mme_ue_find_by_s_tmsi` looks a UE up by: a duplicate makes one UE
    /// unreachable by S-TMSI and resolves the other to the wrong context. Per-instance
    /// numbering would be invisible in production, where there is one instance.
    #[test]
    fn allocated_m_tmsis_are_unique_and_never_zero() {
        let ctx = ctx_with_gummei();
        let mut seen = std::collections::HashSet::new();
        for _ in 0..500 {
            let m = ctx.allocate_m_tmsi().expect("the space is not exhausted");
            assert_ne!(
                m, 0,
                "0 encodes \"no GUTI allocated\" and must never be issued"
            );
            assert!(seen.insert(m), "M-TMSI {m} was issued twice");
        }
    }

    /// With no served GUMMEI there is nothing to build a GUTI from, and inventing one
    /// would produce an identity no eNB could route.
    #[test]
    fn allocate_guti_refuses_without_a_served_gummei() {
        let ctx = MmeContext::new();
        ctx.init();
        let enb_id = ctx.enb_add("127.0.0.1:36412".parse().unwrap());
        let enb_ue_id = ctx.enb_ue_add(enb_id, 46);
        let mme_ue_id = ctx.mme_ue_add(enb_ue_id);
        assert!(
            !ctx.allocate_guti(mme_ue_id),
            "it must refuse rather than invent a GUMMEI"
        );
        assert!(ctx
            .mme_ue_find_by_id(mme_ue_id)
            .unwrap()
            .next
            .m_tmsi
            .is_none());
    }

    /// A GUTI is STAGED in `next` and only becomes `current` when the UE acknowledges.
    ///
    /// Promoting early would make `mme_ue_find_by_s_tmsi` match a UE on an identity it
    /// has not been told about; never promoting at all — which is what happened before
    /// #46, because nothing allocated or committed one — leaves that lookup permanently
    /// dormant and forces every returning UE to re-identify by IMSI.
    #[test]
    fn a_guti_is_staged_then_committed_and_becomes_resolvable() {
        let ctx = ctx_with_gummei();
        let enb_id = ctx.enb_add("127.0.0.1:36412".parse().unwrap());
        let enb_ue_id = ctx.enb_ue_add(enb_id, 46);
        let mme_ue_id = ctx.mme_ue_add(enb_ue_id);

        assert!(ctx.allocate_guti(mme_ue_id));
        let staged = ctx.mme_ue_find_by_id(mme_ue_id).unwrap();
        let m_tmsi = staged.next.m_tmsi.expect("staged in next");
        assert_eq!(staged.next.guti.mme_gid, 2);
        assert_eq!(staged.next.guti.mme_code, 1);
        assert!(
            staged.current.m_tmsi.is_none(),
            "the UE has not acknowledged it yet, so current must be untouched"
        );
        assert_eq!(
            ctx.mme_ue_find_by_s_tmsi(1, m_tmsi),
            None,
            "a staged GUTI must not resolve: the UE still answers to the old identity"
        );

        assert!(ctx.commit_staged_guti(mme_ue_id));
        assert_eq!(
            ctx.mme_ue_find_by_s_tmsi(1, m_tmsi),
            Some(mme_ue_id),
            "once acknowledged, the GUTI must resolve the UE by S-TMSI"
        );
    }

    /// Committing with nothing staged is a disagreement worth reporting, not a no-op to
    /// swallow: it means the UE acknowledged an identity this MME never allocated.
    #[test]
    fn committing_with_nothing_staged_reports_false() {
        let ctx = ctx_with_gummei();
        let enb_id = ctx.enb_add("127.0.0.1:36412".parse().unwrap());
        let enb_ue_id = ctx.enb_ue_add(enb_id, 46);
        let mme_ue_id = ctx.mme_ue_add(enb_ue_id);
        assert!(!ctx.commit_staged_guti(mme_ue_id));
    }

    /// The RAT Type defaults to E-UTRAN, not to `Default`'s 0 — which is a reserved
    /// value a conformant SGW would reject on the S11 Create Session Request.
    #[test]
    fn a_new_ue_defaults_to_the_eutran_rat_type() {
        let ctx = ctx_with_gummei();
        let enb_id = ctx.enb_add("127.0.0.1:36412".parse().unwrap());
        let enb_ue_id = ctx.enb_ue_add(enb_id, 46);
        let mme_ue_id = ctx.mme_ue_add(enb_ue_id);
        assert_eq!(
            ctx.mme_ue_find_by_id(mme_ue_id).unwrap().rat_type,
            crate::s11_build::rat_type::EUTRAN
        );
    }
}
