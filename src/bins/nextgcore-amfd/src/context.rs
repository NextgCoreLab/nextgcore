//! AMF Context Management
//!
//! Port of src/amf/context.c, src/amf/context.h - AMF context with gNB list, UE list, session list, and hash tables

use crate::event_targets::EventUe;
use nextgcore_core::plmn::PlmnDigits;
use nextgcore_sbi::log_redact::log_ue;
use nextgcore_sbi::moved_consumer::Consumer;
use std::collections::HashMap;
// #341: the derived resolvers read the UE identity off a live-store record.
use crate::ue_store::UeIdentity;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};

// ============================================================================
// Constants
// ============================================================================

/// The Relative AMF Capacity without a setting: the most there is (TS 38.413 §9.3.1.32).
pub const DEFAULT_RELATIVE_CAPACITY: u8 = 255;

/// Maximum number of served GUAMI
pub const NEXTGCORE_MAX_NUM_OF_SERVED_GUAMI: usize = 8;
/// Maximum number of supported TA
pub const NEXTGCORE_MAX_NUM_OF_SUPPORTED_TA: usize = 16;
/// Maximum number of PLMN
pub const NEXTGCORE_MAX_NUM_OF_PLMN: usize = 6;
/// Maximum number of slice support
pub const NEXTGCORE_MAX_NUM_OF_SLICE_SUPPORT: usize = 8;
/// Maximum number of BPLMN
pub const NEXTGCORE_MAX_NUM_OF_BPLMN: usize = 12;
/// Maximum number of algorithms
pub const NEXTGCORE_MAX_NUM_OF_ALGORITHM: usize = 8;
/// Maximum number of slices
pub const NEXTGCORE_MAX_NUM_OF_SLICE: usize = 8;
/// Maximum number of MSISDN
pub const NEXTGCORE_MAX_NUM_OF_MSISDN: usize = 2;

/// Key length
pub const NEXTGCORE_KEY_LEN: usize = 16;
/// RAND length
pub const NEXTGCORE_RAND_LEN: usize = 16;
/// AUTN length
pub const NEXTGCORE_AUTN_LEN: usize = 16;
/// MAX RES length
pub const NEXTGCORE_MAX_RES_LEN: usize = 16;
/// SHA256 digest size
pub const NEXTGCORE_SHA256_DIGEST_SIZE: usize = 32;
/// NAS MAX ABBA length
pub const NEXTGCORE_NAS_MAX_ABBA_LEN: usize = 2;
/// MAX IMEISV length
pub const NEXTGCORE_MAX_IMEISV_LEN: usize = 8;
/// MAX IMEISV BCD length
pub const NEXTGCORE_MAX_IMEISV_BCD_LEN: usize = 16;

/// Invalid UE NGAP ID
pub const INVALID_UE_NGAP_ID: u64 = 0xffffffffffffffff;
/// Invalid pool ID
pub const NEXTGCORE_INVALID_POOL_ID: u64 = 0;
/// Minimum pool ID
pub const NEXTGCORE_MIN_POOL_ID: u64 = 1;
/// Maximum pool ID
pub const NEXTGCORE_MAX_POOL_ID: u64 = u64::MAX - 1;

/// NAS KSI no key available
pub const NEXTGCORE_NAS_KSI_NO_KEY_IS_AVAILABLE: u8 = 7;

// ============================================================================
// Basic Types
// ============================================================================

/// PLMN ID
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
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

    /// The MCC as its three decimal digits (TS 29.571 `Mcc`, `\d{3}`).
    ///
    /// Issue #73: the inverse of [`PlmnId::new`] was missing, which is part of why
    /// the N11 `servingNetwork` was hardcoded to `001/01` -- there was no way to
    /// render a real PLMN back to the wire form.
    pub fn mcc(&self) -> String {
        format!("{}{}{}", self.mcc1, self.mcc2, self.mcc3)
    }

    /// The MNC as its two or three decimal digits (TS 29.571 `Mnc`,
    /// `\d{2,3}`).
    ///
    /// `mnc3 == 0xf` is the TS 24.008 filler marking a TWO-digit MNC, so it is
    /// dropped rather than rendered -- emitting `15` for a 2-digit MNC would
    /// silently claim a different network.
    pub fn mnc(&self) -> String {
        if self.mnc3 == 0xf {
            format!("{}{}", self.mnc1, self.mnc2)
        } else {
            format!("{}{}{}", self.mnc1, self.mnc2, self.mnc3)
        }
    }

    fn digits(&self) -> PlmnDigits {
        PlmnDigits {
            mcc: [self.mcc1, self.mcc2, self.mcc3],
            mnc: [self.mnc1, self.mnc2, self.mnc3],
        }
    }

    /// The PLMN Identity of NGAP. See [`PlmnDigits`] for the two orders.
    pub fn to_ran_octets(&self) -> [u8; 3] {
        self.digits().to_ran_octets()
    }

    /// The PLMN of a PLMN Identity of NGAP. Octets that hold none give digits that no PLMN has.
    pub fn from_ran_octets(octets: [u8; 3]) -> Self {
        PlmnDigits::from_ran_octets(octets).into()
    }

    /// The PLMN of NAS and GTP-C.
    pub fn to_nas_octets(&self) -> [u8; 3] {
        self.digits().to_nas_octets()
    }

    /// The PLMN of NAS or GTP-C octets. Octets that hold none give digits that no PLMN has.
    pub fn from_nas_octets(octets: [u8; 3]) -> Self {
        PlmnDigits::from_nas_octets(octets).into()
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

/// AMF ID (Region + Set + Pointer)
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AmfId {
    /// AMF Region ID (8 bits)
    pub region: u8,
    /// AMF Set ID (10 bits)
    pub set: u16,
    /// AMF Pointer (6 bits)
    pub pointer: u8,
}

/// GUAMI (Globally Unique AMF Identifier)
#[derive(Debug, Clone, Default)]
pub struct Guami {
    /// PLMN ID
    pub plmn_id: PlmnId,
    /// AMF ID
    pub amf_id: AmfId,
}

/// 5GS TAI (Tracking Area Identity)
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Tai5gs {
    /// PLMN ID
    pub plmn_id: PlmnId,
    /// TAC (24 bits)
    pub tac: u32,
}

/// A cell of the NG-RAN (`NGRAN-CGI`, TS 38.413 §9.3.1.73): an NR one of a gNB, or an E-UTRA
/// one of an ng-eNB.
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct NgranCgi {
    /// PLMN ID
    pub plmn_id: PlmnId,
    /// The NR (36 bits) or E-UTRA (28 bits) cell identity. 0 is no cell.
    pub cell_id: u64,
    /// It is an E-UTRA cell.
    #[serde(default)]
    pub eutra: bool,
}

/// S-NSSAI (Single Network Slice Selection Assistance Information)
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct SNssai {
    /// SST (Slice/Service Type)
    pub sst: u8,
    /// SD (Slice Differentiator) - optional
    pub sd: Option<u32>,
}

/// Bitrate
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Bitrate {
    /// Downlink bitrate (bps)
    pub downlink: u64,
    /// Uplink bitrate (bps)
    pub uplink: u64,
}

/// Slice data
#[derive(Debug, Clone, Default)]
pub struct SliceData {
    /// S-NSSAI
    pub s_nssai: SNssai,
    /// Default indicator
    pub default_indicator: bool,
}

/// Network name
#[derive(Debug, Clone, Default)]
pub struct NetworkName {
    /// Name string
    pub name: String,
}

/// UE security capability
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct UeSecurityCapability {
    /// 5G-EA algorithms (bitmap)
    pub ea: u8,
    /// 5G-IA algorithms (bitmap)
    pub ia: u8,
    /// EEA algorithms (bitmap)
    pub eea: u8,
    /// EIA algorithms (bitmap)
    pub eia: u8,
}

/// UE network capability
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct UeNetworkCapability {
    /// EEA algorithms (bitmap)
    pub eea: u8,
    /// EIA algorithms (bitmap)
    pub eia: u8,
    /// UEA algorithms (bitmap)
    #[serde(default)]
    pub uea: u8,
    /// UIA algorithms (bitmap, without the UCS2 bit)
    #[serde(default)]
    pub uia: u8,
}

impl UeNetworkCapability {
    /// The value part of a UE network capability IE (TS 24.301 §9.9.3.34), `None` when it has not
    /// the two octets of the EPS algorithms.
    pub fn read(value: &[u8]) -> Option<Self> {
        let octet = |i: usize| value.get(i).copied().unwrap_or(0);
        (value.len() >= 2).then(|| Self {
            eea: octet(0),
            eia: octet(1),
            uea: octet(2),
            uia: octet(3) & 0x7f,
        })
    }
}

/// The NAS algorithms that the UE uses after a move to EPS (TS 33.501 §6.7.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct EpsNasAlgorithms {
    /// The number of the EIA
    pub integrity: u8,
    /// The number of the EEA
    pub ciphering: u8,
}

/// 5GS GUTI
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct Guti5gs {
    /// PLMN ID
    pub plmn_id: PlmnId,
    /// AMF Region ID
    pub amf_region_id: u8,
    /// AMF Set ID
    pub amf_set_id: u16,
    /// AMF Pointer
    pub amf_pointer: u8,
    /// 5G-TMSI
    pub tmsi: u32,
}

impl Guti5gs {
    /// The `5g-guti-…` form a 5G-GUTI takes as a Namf `ueContextId` path
    /// component (#352).
    ///
    /// TS 29.518 Table 6.1.3.2.2-1 (`29518-k00.txt:7675`) and the OpenAPI
    /// (`TS29518_Namf_Communication.yaml:48`) both fix the pattern to
    /// `5g-guti-[0-9]{5,6}[0-9a-fA-F]{14}`: the MCC+MNC digits, then 14 hex
    /// digits. TS 23.003 §2.10 (`23003-k00.txt:2479`) is what makes 14 the right
    /// number — `<5G-GUTI> = <GUAMI><5G-TMSI>` with `<AMF Identifier>` = Region 8
    /// bits + Set 10 + Pointer 6 = 24 bits = 6 hex digits, and the 5G-TMSI 32
    /// bits = 8 hex digits.
    ///
    /// The AMF Identifier is packed by `crate::sbi_path::amf_id_hex` rather
    /// than by a local `format!`, so this rendering and the `amfInfo.guamiList`
    /// this AMF registers with the NRF cannot disagree about what its own AMF ID
    /// is — the #92 defect, which was two independent packings of one value.
    pub fn to_context_id(&self) -> String {
        format!(
            "5g-guti-{}{}{}{:08x}",
            self.plmn_id.mcc(),
            self.plmn_id.mnc(),
            crate::sbi_path::amf_id_hex(&AmfId {
                region: self.amf_region_id,
                set: self.amf_set_id,
                pointer: self.amf_pointer,
            }),
            self.tmsi,
        )
    }

    /// The inverse of [`Guti5gs::to_context_id`]: parse a `5g-guti-…` Namf
    /// `ueContextId` path component (#352, TS 29.518 §6.1.3.2.2).
    ///
    /// Returns `None` for anything that is not exactly the specified shape. Fails
    /// closed on purpose: a `ueContextId` this AMF cannot parse must become a
    /// `404 CONTEXT_NOT_FOUND`, never a partially-parsed GUTI that resolves to
    /// some *other* subscriber's context. The MNC length is what the 5-vs-6 digit
    /// split encodes (TS 29.571 `Mnc` is `\d{2,3}`), so a 5-digit run is a
    /// 2-digit MNC and a 6-digit run a 3-digit one — there is no ambiguity to
    /// guess at.
    pub fn from_context_id(ue_context_id: &str) -> Option<Self> {
        let rest = ue_context_id.strip_prefix("5g-guti-")?;
        // The ueContextId arrives raw in the URI path. A non-ASCII character is
        // never valid here, and `split_at` below would panic if its cut landed
        // inside one (#765 review).
        if !rest.is_ascii() {
            return None;
        }
        // 14 trailing hex digits, so the leading decimal run is everything else.
        if rest.len() < 5 + 14 {
            return None;
        }
        let (digits, hex) = rest.split_at(rest.len() - 14);
        if !(5..=6).contains(&digits.len()) || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }

        let (mcc, mnc) = digits.split_at(3);
        let plmn_id = PlmnId::new(mcc, mnc);
        // Round-trip the PLMN through its own renderer: `PlmnId::new` silently
        // substitutes 0 for a non-digit, so without this a malformed MCC would
        // yield a *different* PLMN rather than a rejection. The digits were
        // already range-checked above, so this can only fail if the two
        // representations disagree — which would itself be the bug.
        if plmn_id.mcc() != mcc || plmn_id.mnc() != mnc {
            return None;
        }

        let amf_id = u32::from_str_radix(&hex[..6], 16).ok()?;
        let tmsi = u32::from_str_radix(&hex[6..], 16).ok()?;
        Some(Self {
            plmn_id,
            // The inverse of `amf_id_hex`'s packing, kept adjacent to the
            // forward direction so the two shifts are read together.
            amf_region_id: ((amf_id >> 16) & 0xff) as u8,
            amf_set_id: ((amf_id >> 6) & 0x3ff) as u16,
            amf_pointer: (amf_id & 0x3f) as u8,
            tmsi,
        })
    }
}

/// RAT type
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RatType {
    #[default]
    Nr,
    Eutra,
    Wlan,
    Virtual,
}

/// Auth result
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AuthResult {
    #[default]
    Success,
    Failure,
    Synch,
}

/// UE context transfer state
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UeContextTransferState {
    #[default]
    Initial,
    TransferOldAmf,
    TransferNewAmf,
    RegistrationStatusUpdateOldAmf,
    RegistrationStatusUpdateNewAmf,
}

/// NGAP UE context release action
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NgapUeCtxRelAction {
    #[default]
    Invalid,
    NgContextRemove,
    NgRemoveAndUnlink,
    UeContextRemove,
    NgHandoverComplete,
    NgHandoverCancel,
    NgHandoverFailure,
}

/// NGAP Cause
#[derive(Debug, Clone, Default)]
pub struct NgapCause {
    /// Cause group
    pub group: u8,
    /// Cause value
    pub cause: i64,
}

// ============================================================================
// TAI List Types (for served TAI)
// ============================================================================

/// TAI0 list (type 0 - list of TACs with same PLMN)
#[derive(Debug, Clone, Default)]
pub struct Tai0List {
    /// PLMN ID
    pub plmn_id: PlmnId,
    /// TAC list
    pub tac: Vec<u32>,
}

/// TAI1 list (type 1 - contiguous TACs)
#[derive(Debug, Clone, Default)]
pub struct Tai1List {
    /// PLMN ID
    pub plmn_id: PlmnId,
    /// Start TAC
    pub start_tac: u32,
    /// Number of TACs
    pub num_of_tac: u8,
}

/// TAI2 list (type 2 - list of TAIs)
#[derive(Debug, Clone, Default)]
pub struct Tai2List {
    /// List of TAIs
    pub tai: Vec<Tai5gs>,
}

/// Served TAI configuration
#[derive(Debug, Clone, Default)]
pub struct ServedTai {
    /// TAI0 list
    pub list0: Tai0List,
    /// TAI1 list
    pub list1: Tai1List,
    /// TAI2 list
    pub list2: Tai2List,
}

/// PLMN support configuration
#[derive(Debug, Clone, Default)]
pub struct PlmnSupport {
    /// PLMN ID
    pub plmn_id: PlmnId,
    /// Number of S-NSSAIs
    pub num_of_s_nssai: usize,
    /// S-NSSAI list
    pub s_nssai: Vec<SNssai>,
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
// gNB Supported TA
// ============================================================================

/// BPLMN (Broadcast PLMN) entry
#[derive(Debug, Clone, Default)]
pub struct BplmnEntry {
    /// PLMN ID
    pub plmn_id: PlmnId,
    /// Number of S-NSSAIs
    pub num_of_s_nssai: usize,
    /// S-NSSAI list
    pub s_nssai: Vec<SNssai>,
    /// TAI NSAG Support List (TS 38.413 §9.3.1.238): the slice groups and the slices of each.
    pub slice_groups: Vec<(u8, Vec<SNssai>)>,
}

/// A tracking area of the connected gNBs, and what both they and this AMF support there.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ServedArea {
    pub area: Tai5gs,
    pub slices: Vec<SNssai>,
    /// The slice groups of the gNBs with a slice of `slices`.
    pub groups: std::collections::BTreeMap<u8, Vec<SNssai>>,
}

/// Supported TA entry for gNB
#[derive(Debug, Clone, Default)]
pub struct SupportedTa {
    /// TAC (24 bits)
    pub tac: u32,
    /// Number of BPLMN entries
    pub num_of_bplmn_list: usize,
    /// BPLMN list
    pub bplmn_list: Vec<BplmnEntry>,
}

// ============================================================================
// AMF Context (Main)
// ============================================================================

/// AMF Context - main context structure for AMF
pub struct AmfContext {
    // Served GUAMI
    /// Number of served GUAMI
    pub num_of_served_guami: usize,
    /// Served GUAMI list
    pub served_guami: Vec<Guami>,

    // Served TAI
    /// Number of served TAI
    pub num_of_served_tai: usize,
    /// Served TAI list
    pub served_tai: Vec<ServedTai>,

    // PLMN Support
    /// Number of PLMN support entries
    pub num_of_plmn_support: usize,
    /// PLMN support list
    pub plmn_support: Vec<PlmnSupport>,
    /// `amf.plmn_support[].equivalent_plmns`: the equivalent PLMNs of a served one.
    pub equivalent_plmns: HashMap<PlmnId, Vec<PlmnId>>,
    /// `amf.allow_all_subscribed_nssai` (#2794): local policy adds every Subscribed S-NSSAI
    /// served here to the Allowed NSSAI (TS 23.501 §5.15.5.2.1).
    pub allow_all_subscribed_nssai: bool,
    /// `amf.inter_amf_handover`: N2 handovers between this AMF and others.
    pub inter_amf_handover: bool,
    /// `amf.security.horizontal_derivation_at_handover`: a handover to another AMF gives it a K_AMF
    /// derived from the one in use (TS 33.501 §6.9.2.3.3).
    pub horizontal_derivation_at_handover: bool,
    /// `amf.default_dnn`: the DNN of a slice whose subscription has no default DNN.
    pub default_dnn: Vec<crate::smf_selection::ConfiguredDnn>,
    /// `amf.ask_nssf` is `always`: the NSSF is asked at each initial registration and in each
    /// new tracking area, and not only for a slice that is not served here.
    pub always_ask_nssf: bool,
    /// `amf.report_slices`: the NSSF is told the slices of the tracking areas (#3716).
    pub report_slices: bool,
    /// `amf.nsac_service_area`: the NSAC service area of this AMF (#3008).
    pub nsac_service_area: Option<String>,
    /// `amf.nsac_home_plmns` (#4020).
    pub nsac_home_plmns: Vec<PlmnId>,
    /// `amf.ims_voice_over_ps`: the UEs are told that voice over IMS works here (#3866).
    pub ims_voice_over_ps: bool,
    /// `amf.mico`.
    pub mico: crate::power_saving::Settings,
    /// `amf.extended_drx`.
    pub extended_drx: crate::extended_drx::Settings,
    /// `amf.slice_group_priority`.
    pub slice_group_priority: crate::slice_information::Priorities,
    /// #2033: the S-NSSAI of the AMF's Emergency Configuration Data (TS 23.501
    /// §5.16.4.1: it "contains the S-NSSAI and Emergency DNN"), `amf.emergency.s_nssai`.
    /// `None`: the [default S-NSSAI](Self::default_s_nssai).
    pub emergency_s_nssai: Option<SNssai>,

    // Access Control
    /// Default reject cause
    pub default_reject_cause: i32,
    /// Number of access control entries
    pub num_of_access_control: usize,
    /// Access control list
    pub access_control: Vec<AccessControl>,

    // Security algorithms
    /// Number of ciphering algorithms
    pub num_of_ciphering_order: usize,
    /// Ciphering algorithm order
    pub ciphering_order: Vec<u8>,
    /// Number of integrity algorithms
    pub num_of_integrity_order: usize,
    /// Integrity algorithm order
    pub integrity_order: Vec<u8>,

    // Network Name
    /// Short network name
    pub short_name: NetworkName,
    /// Full network name
    pub full_name: NetworkName,

    // AMF Name
    /// AMF name
    pub amf_name: Option<String>,

    // NGSetupResponse
    /// `amf.relative_capacity`
    pub relative_capacity: u8,

    // Generator for unique identification
    /// AMF UE NGAP ID generator
    amf_ue_ngap_id_generator: AtomicU64,

    // Lists
    /// gNB list (by pool ID)
    gnb_list: RwLock<HashMap<u64, AmfGnb>>,
    /// AMF UE list (by pool ID)
    amf_ue_list: RwLock<HashMap<u64, AmfUe>>,
    /// RAN UE list (by pool ID)
    ran_ue_list: RwLock<HashMap<u64, RanUe>>,
    /// The one authoritative live-UE store (#341), shared with `NgapServer`.
    ///
    /// `Arc` because the NGAP receive loop holds the same store rather than a
    /// copy: before this, the NGAP path wrote a private `HashMap` on `NgapServer`
    /// and every Namf handler resolved against `amf_ue_list`/`supi_hash` here,
    /// which only tests ever wrote -- so the SBI surface 404'd on every UE that
    /// had actually registered. The type is erased through
    /// [`crate::ue_store::UeStore`]'s generic parameter so `ngap_path`'s
    /// `UeNasContext`, which holds types private to that module, does not become
    /// part of this struct's public surface.
    ue_store: Arc<crate::ue_store::UeStore<crate::ngap_path::UeNasContext>>,
    /// The UEs whose data the UDM needs again after a data loss (#3567).
    pub udm_restoration: Arc<crate::ngap_path::udm_restoration::UdmRestoration>,
    /// Session list (by pool ID)
    sess_list: RwLock<HashMap<u64, AmfSess>>,

    // Hash tables
    /// gNB address hash (addr string -> pool ID)
    gnb_addr_hash: RwLock<HashMap<String, u64>>,
    /// gNB ID hash (gnb_id -> pool ID)
    gnb_id_hash: RwLock<HashMap<u32, u64>>,
    /// SUCI hash (SUCI -> pool ID)
    suci_hash: RwLock<HashMap<String, u64>>,

    // NGAP port
    /// Default NGAP port
    pub ngap_port: u16,

    // Timers
    /// The T3502 value of every Registration Accept (IEI 0x16), from `amf.time.t3502`. `None`:
    /// the IE is not sent, and the UE uses its default of 12 minutes (TS 24.501 §5.3.8).
    pub t3502_value: Option<nextgcore_nas::common::types::GprsTimer2>,
    /// T3512 periodic registration update timer, in **seconds**.
    ///
    /// Encoded into every Registration Accept as GPRS Timer 3 (IEI 0x5E) by
    /// `gmm_build::encode_gprs_timer3_seconds`, which requires the value to be
    /// exactly representable as `n x unit` with `n <= 31`.
    pub t3512_value: u64,
    /// Which (R)AN nodes a CM-IDLE UE is paged on (`amf.paging.strategy`, #1442).
    /// TS 23.501 §5.4.3.1 leaves the paging strategy to local configuration.
    ///
    /// Read when a page is queued (`namf_handler::initiate_paging_for_idle_ue`) and
    /// sent (`NgapServer::send_paging`), at a UE Context Release Complete (whether to
    /// keep the RAN's Recommended Cells for Paging), and when `/metrics` renders.
    /// Every test that sets it or reads it holds `test_support::PAGING_STRATEGY_LOCK`
    /// (#1588). The readers enforce this in test builds
    /// (`test_support::assert_paging_strategy_lock_held`).
    pub paging_strategy: PagingStrategy,

    // ID generators
    /// Next gNB ID
    next_gnb_id: AtomicUsize,
    /// Next RAN UE ID
    next_ran_ue_id: AtomicUsize,
    /// Next session ID
    next_sess_id: AtomicUsize,
    /// RAN UE index counter
    ran_ue_index: AtomicU64,

    // Pool limits
    /// Maximum number of gNBs
    max_num_of_gnb: usize,
    /// Maximum number of UEs
    max_num_of_ue: usize,
    /// Maximum number of RAN UEs
    max_num_of_ran_ue: usize,
    /// Maximum number of sessions
    max_num_of_sess: usize,

    /// Context initialized flag
    initialized: AtomicBool,

    /// Paging context map: AMF-UE-NGAP-ID -> PagingContext (TS 23.502 4.2.3.3)
    paging_map: RwLock<HashMap<u64, PagingContext>>,

    /// Namf_EventExposure subscriptions: subscriptionId -> EventSubscription
    /// (TS 29.518 §5.3). Persisted across requests; expiry-aware.
    event_subscriptions: RwLock<HashMap<String, EventSubscription>>,
    /// Goes up with each change of what `event_subscriptions` asks for.
    event_subscriptions_version: std::sync::atomic::AtomicU64,

    /// LCS positioning downlink queue (TS 23.273): positioning payloads the LMF
    /// asked the AMF to relay (NRPPa→gNB / LPP→UE), enqueued by the Namf SBI
    /// handler and drained + delivered by the NGAP server task. Wave-6 E5 also
    /// carries UPDP UE-policy downlinks (TS 29.518 n1MessageClass "UPDP" →
    /// DL NAS Transport, payload container type 0x05) on this queue. Empty on
    /// the reg/PDU/ping path — only populated by positioning/UPDP N1N2
    /// transfers.
    positioning_dl_queue: RwLock<Vec<PendingPositioningDl>>,

    /// Namf_Communication N1N2 message subscriptions (TS 29.518 §5.2.2.6):
    /// ueContextId -> the consumer-registered uplink notify callbacks
    /// (n1NotifyCallbackUri / n2NotifyCallbackUri per message class). This is
    /// the registry the uplink NRPPa/LPP notify producers key off. Empty on
    /// the reg/PDU/ping path — only populated by N1N2MessageSubscribe.
    n1n2_subscriptions: RwLock<HashMap<String, Vec<UeN1N2InfoSubscription>>>,

    /// Fallback LCS correlation records (TS 29.518 N1N2MessageTransferReqData
    /// lcsCorrelationId / servingLMFIdentification): ueContextId -> the most
    /// recent correlation captured from an incoming positioning
    /// N1N2MessageTransfer, so the uplink leg can route back to the
    /// originating LMF even without an explicit subscription. Last writer wins,
    /// so it is only the fallback for an uplink that names no correlation of
    /// [`Self::lcs_uplink_routes`] (#2256).
    lcs_correlations: RwLock<HashMap<String, LcsCorrelationRecord>>,

    /// #2256, TS 24.501 §5.4.5.2.5 cases c/c1: ueContextId -> every LCS
    /// correlation a positioning downlink carried to the UE in Additional
    /// information, each with the LMF that sent it, least recently used first,
    /// at most [`MAX_LCS_UPLINK_ROUTES_PER_LMF`] per LMF and
    /// [`MAX_LCS_UPLINK_ROUTES_PER_UE`] in all. An uplink LPP/SLPP's Additional
    /// information names one of them, and so the LMF it goes to.
    lcs_uplink_routes: RwLock<HashMap<String, Vec<LcsUplinkRoute>>>,

    /// The deferred location requests that are not active yet (#3386).
    pub(crate) deferred_locations: crate::deferred_location::Pending,

    /// AMFStatusChange subscriptions (TS 29.518 §5.2.2.5.1): subscriptionId ->
    /// the consumer's `amfStatusUri` + GUAMI interest. Drained by
    /// `sbi_path::notify_amf_status_change` on planned removal.
    ///
    /// Separate from `event_subscriptions` because the resource, the lifecycle and
    /// the notification body are all different: this collection is
    /// `/namf-comm/v1/subscriptions` and is about the AMF, not about a UE.
    amf_status_subscriptions: RwLock<HashMap<String, AmfStatusSubscription>>,

    /// Network-initiated deregistration queue (WSB-4, TS 23.502 §4.2.2.3.3 /
    /// TS 24.501 §5.5.2.3): deregistrations the Namf_Callback dereg-notify
    /// handler (Nudm_UECM DeregistrationNotification, TS 29.503 §5.3.2.3.2)
    /// asked the NGAP server task to execute. Enqueued by the Namf SBI handler
    /// task and drained + sent (protected DEREGISTRATION REQUEST 0x47 + T3522)
    /// by the NGAP server task, mirroring `positioning_dl_queue`. Empty on the
    /// reg/PDU/ping path — only populated when the serving AMF changes.
    network_dereg_queue: RwLock<Vec<PendingNetworkDereg>>,

    /// N1N2MessageTransfers for CM-CONNECTED UEs awaiting NGAP egress (#666).
    /// Same shape and reason as `network_dereg_queue`.
    connected_downlink_queue: RwLock<Vec<PendingConnectedDownlink>>,
    /// #1776: the UEs (AMF-UE-NGAP-IDs) whose held subscribed UE-AMBR a Nudm_SDM
    /// data change notification changed, for the NGAP task to send each a UE
    /// CONTEXT MODIFICATION REQUEST (TS 23.502 §4.5.1, TS 38.413 §8.3.4) if it is
    /// CM-CONNECTED when the pump drains them. Same reason as
    /// `connected_downlink_queue`: the SBI handler cannot reach SCTP.
    ///
    /// A set, so a UE is queued once however many notifications change its UE-AMBR
    /// before the drain: the request carries the UE-AMBR held at send time, the
    /// latest. Bounded by the UE contexts: one entry per UE, and only a UE in the
    /// store is ever added.
    ue_ambr_modification_queue: RwLock<std::collections::BTreeSet<u64>>,
    /// The UEs whose service area restriction in use changed, for the NGAP task.
    service_area_update_queue: RwLock<std::collections::BTreeSet<u64>>,
    /// The UEs that are to be told whether SMS is available, for the NGAP task.
    sms_update_queue: RwLock<std::collections::BTreeSet<u64>>,
    /// The tracking areas whose slice groups changed, for the NGAP task (#3716).
    slice_groups_changed: RwLock<Vec<Tai5gs>>,
    subscribed_slices_changed: RwLock<std::collections::BTreeSet<u64>>,
    /// The tracking areas of the connected gNBs, as the NGAP task has them.
    served_areas: RwLock<Vec<ServedArea>>,
    /// UEs that a notification of the UDM has information for (#3494), for the NGAP task.
    ue_information_queue: RwLock<std::collections::BTreeSet<u64>>,
    /// The UEs whose SMFs are to be told that this AMF serves them still, each with the bits
    /// of its PDU sessions (#3301).
    smf_correction_queue: RwLock<std::collections::BTreeMap<u64, u16>>,
    /// The RAT of each NG-RAN node's association, as its NG Setup established it
    /// (#997 review m2): an ng-eNB is E-UTRA. Read with a UE's live association to
    /// tell the LMF selection what serves the UE.
    association_rat: RwLock<HashMap<u64, RatType>>,

    /// PWS N2 relay queue (#396, TS 29.518 §5.2.2.4.1.3 / TS 38.413 §8.12):
    /// warning containers a CBCF/PWS-IWF handed the AMF over
    /// `POST /namf-comm/v1/non-ue-n2-messages/transfer`, for egress to the
    /// served NG-RAN nodes.
    ///
    /// Same shape and the same reason as `positioning_dl_queue` and
    /// `network_dereg_queue`: the SCTP associations live in the NGAP server
    /// task's private `sessions` map, so the SBI handler task cannot send. It
    /// enqueues here and the NGAP task's per-iteration pump drains and sends.
    ///
    /// Targeting is deliberately NOT resolved here. `gnb_list` above has no
    /// production writer (the NGAP path keeps gNB identity on its own
    /// `GnbSession.gnb`), so an SBI handler that resolved
    /// `globalRanNodeList`/`taiList` against it would target an always-empty
    /// map — the "production reader, test-only writer" defect #341 and #398
    /// both hit. The selectors are carried verbatim and resolved by the pump
    /// against the live session map.
    pws_n2_queue: RwLock<Vec<PendingPwsN2Transfer>>,

    /// Non-UE-associated NRPPa an LMF handed the AMF over
    /// `POST /namf-comm/v1/non-ue-n2-messages/transfer` (#807, TS 29.518
    /// §5.2.2.4.1.2), for egress as DOWNLINK NON UE ASSOCIATED NRPPA TRANSPORT
    /// (TS 38.413 §8.15.4) to the named NG-RAN nodes. Same shape and reason as
    /// `pws_n2_queue`: the NGAP task owns the SCTP associations and resolves the
    /// targets against its live sessions.
    non_ue_nrppa_queue: RwLock<Vec<PendingNonUeNrppa>>,

    /// Non-UE N2 information subscriptions (#399, TS 29.518 §5.2.2.4.2), keyed
    /// by the AMF-minted `n2NotifySubscriptionId` — the Document resource's URI
    /// variable (§6.1.3.10.2, `29518-k00.txt:10111`). A CBCF/PWS-IWF creates one
    /// over `POST /namf-comm/v1/non-ue-n2-messages/subscriptions` to be told what
    /// the NG-RAN answered to a warning.
    ///
    /// Keyed by subscription id rather than by class because the DELETE resource
    /// addresses it that way; class lookup is a scan in
    /// [`Self::non_ue_n2_subscription_find_by_class`], which is exact-class and
    /// fail-closed so a class that was never stored is never notified.
    ///
    /// Distinct from `n1n2_subscriptions` above: that collection is per-UE
    /// (`/ue-contexts/{id}/n1-n2-messages/subscriptions`), this one is non-UE and
    /// has no UE to key on. Empty unless a PWS consumer subscribed.
    non_ue_n2_subscriptions: RwLock<HashMap<String, NonUeN2InfoSubscription>>,

    /// Per-warning record of a PWS transfer that asked for the RAN's response
    /// (#399, TS 29.518 §5.2.2.4.4.3 item 1), keyed by
    /// `(messageIdentifier, serialNumber)` — the pair §6.1.6.4.3.3 itself names
    /// as a warning's identity ("for a message identified by its Serial Number
    /// and Message Identifier", `29518-k00.txt:19073`).
    ///
    /// Needed because a response notification is CONDITIONAL on the originating
    /// request having asked for one ("If the Send-Write-Replace-Warning
    /// Indication IE was present ... then the AMF may forward the Broadcast
    /// Completed Area List IE(s)", `:4465-4468`), and the WRITE-REPLACE WARNING
    /// RESPONSE that arrives minutes later on SCTP carries no trace of that
    /// request. Fail-closed: no record means no notification, so the AMF never
    /// invents a consumer for a warning nobody asked to be told about.
    pws_response_requests: RwLock<HashMap<(u16, u16), PwsResponseRequest>>,
}

/// A positioning payload the LMF asked the AMF to relay downlink (TS 23.273),
/// enqueued by the Namf SBI handler task and delivered by the NGAP server task.
#[derive(Debug, Clone)]
pub struct PendingPositioningDl {
    /// Target UE (AMF-UE-NGAP-ID). The NGAP task resolves the serving SCTP
    /// association + RAN-UE-NGAP-ID from its per-UE state at delivery time.
    pub amf_ue_ngap_id: u64,
    /// What to deliver and over which interface.
    pub kind: PositioningDlKind,
}

/// Downlink positioning payload variants (TS 23.273).
#[derive(Debug, Clone)]
pub enum PositioningDlKind {
    /// NRPPa PDU → serving gNB (N2, UE-associated NRPPa transport). `routing_id`
    /// is the LMF's opaque RoutingID, echoed so the gNB's uplink reply routes
    /// back to the originating LMF.
    NrppaToGnb {
        routing_id: Vec<u8>,
        nrppa_pdu: Vec<u8>,
    },
    /// LPP message → UE (N1, DL NAS Transport with payload container type LPP),
    /// with the LMF's LCS correlation id for the Additional information IE
    /// (TS 24.501 §5.4.5.3.2 case c), which the UE's answer routes by (#2256).
    LppToUe {
        lpp_pdu: Vec<u8>,
        lcs_correlation_id: Option<String>,
    },
    /// SLPP message -> UE (N1, DL NAS Transport with payload container type
    /// "SLPP message container" 12 and the LMF's LCS correlation id in
    /// Additional information, TS 24.501 k00 §5.4.5.3.2 c1, #557).
    SlppToUe {
        slpp_pdu: Vec<u8>,
        lcs_correlation_id: Option<String>,
    },
    /// Location services message → UE (N1, DL NAS Transport with payload container type
    /// "Location services message container"), with the LCS correlation id of the LMF as
    /// the routing information (TS 24.501 §5.4.5.3.2 case k, #3328).
    LcsToUe {
        message: Vec<u8>,
        lcs_correlation_id: String,
    },
    /// Location services message of this AMF → UE, without routing information (TS 24.571
    /// §5.2.1.4.1, #3386).
    LcsOfAmfToUe { message: Vec<u8> },
    /// UPDP message (e.g. MANAGE UE POLICY COMMAND, TS 24.501 Annex D) → UE
    /// (N1, DL NAS Transport with payload container type "UE policy
    /// container" 0x05, TS 24.501 §9.11.3.40). Wave-6 E5: the PCF pushes it
    /// via Namf_Communication N1N2MessageTransfer with n1MessageClass "UPDP"
    /// (TS 29.518, TS29518_Namf_Communication.yaml:4453); the payload is
    /// opaque to the AMF and relayed verbatim.
    UePolicyToUe { updp_pdu: Vec<u8> },
    /// SMS of the SMSF → UE (N1, DL NAS Transport with payload container type "SMS", TS
    /// 24.501 §5.4.5.3.2 case b).
    SmsToUe { message: crate::sms::Message },
    /// #2256: an uplink payload the AMF could not forward, echoed back to the UE
    /// in a DL NAS Transport with 5GMM cause #90 "payload was not forwarded"
    /// (TS 24.501 §5.4.5.2.5). Queued once the LMF's NRF default notification
    /// subscription turned out not to exist, after the uplink was handled.
    PayloadNotForwarded {
        payload_container_type: u8,
        payload: Vec<u8>,
    },
}

/// The NGAP procedure an N1N2MessageTransfer's N2 SM information asks for
/// (TS 29.518 §6.1.6.3.x `NgapIeType`), as the NGAP task delivers it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectedN2 {
    /// No N2 SM information: the N1 goes alone in a DOWNLINK NAS TRANSPORT.
    None,
    /// `PDU_RES_REL_CMD`: a PDU SESSION RESOURCE RELEASE COMMAND, then the N1.
    Release,
    /// `PDU_RES_SETUP_REQ` (TS 38.413 §8.2.1): a PDU SESSION RESOURCE SETUP
    /// REQUEST carrying the transfer, with the N1 (if any) as its NAS-PDU. `None`
    /// is smfd's downlink-data request, which names the session but carries no
    /// transfer (#757). The AMF then activates the user plane at the SMF
    /// (upCnxState ACTIVATING, TS 23.502 §4.2.3.3 step 4) and sends the transfer
    /// the SMF answers with.
    Setup(Option<Vec<u8>>),
    /// `PDU_RES_MOD_REQ` (TS 38.413 §8.2.3, TS 23.502 §4.3.3.2 step 3b): a PDU
    /// SESSION RESOURCE MODIFY REQUEST carrying the transfer, with the N1 PDU
    /// SESSION MODIFICATION COMMAND as the item's NAS-PDU.
    Modify(Vec<u8>),
}

impl ConnectedN2 {
    /// The NGAP procedure, for log lines.
    pub fn label(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Release => "PDU Session Resource Release Command",
            Self::Setup(_) => "PDU Session Resource Setup Request",
            Self::Modify(_) => "PDU Session Resource Modify Request",
        }
    }
}

/// A Namf N1N2MessageTransfer for a CM-CONNECTED UE (#666, #757): the N1 and/or
/// the N2 SM information the SMF asked the AMF to deliver now. Enqueued by the
/// Namf SBI handler task and sent by the NGAP server task, which owns the SCTP
/// associations, exactly as a paged transfer is sent after the Service Request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingConnectedDownlink {
    /// Target UE (AMF-UE-NGAP-ID); the NGAP task resolves the association and
    /// RAN-UE-NGAP-ID at send time.
    pub amf_ue_ngap_id: u64,
    /// The PDU session the transfer is about.
    pub pdu_session_id: u8,
    /// The 5GSM message.
    pub n1: Option<Vec<u8>>,
    /// What the N2 SM information asks for.
    pub n2: ConnectedN2,
    /// The consumer's n1n2FailureTxfNotifURI. The NGAP task needs it when the UE
    /// turns out to be CM-IDLE at delivery time and has to be paged instead.
    pub failure_notify_uri: Option<String>,
    /// #1643 review: the N1 answers the UE's own release or modification. If the
    /// UE turns out CM-IDLE, the page this item creates is N1-only
    /// (`PagingContext::pending_n1_only`), so the UE's answer re-activates nothing.
    pub n1_only: bool,
}

/// A network-initiated deregistration the Nudm_UECM DeregistrationNotification
/// callback (TS 29.503 §5.3.2.3.2) asked the AMF to execute (WSB-4), enqueued
/// by the Namf SBI handler task and carried out by the NGAP server task
/// (TS 23.502 §4.2.2.3.3 → DEREGISTRATION REQUEST, TS 24.501 §5.5.2.3).
#[derive(Debug, Clone)]
pub struct PendingNetworkDereg {
    /// Target UE (AMF-UE-NGAP-ID). The NGAP task resolves the serving SCTP
    /// association + RAN-UE-NGAP-ID from its per-UE state at send time.
    pub amf_ue_ngap_id: u64,
    /// Re-registration-required flag for the DEREGISTRATION REQUEST
    /// de-registration type (TS 24.501 §9.11.3.20). Set when the UDM's
    /// `deregReason` is `REREGISTRATION_REQUIRED` (TS 23.502 §4.2.2.3.3), so the
    /// UE is told to register again. Ignored when `local` is set.
    pub reregistration_required: bool,
    /// LOCAL deregistration: no NAS message to the UE (#602). Set when the UDM's
    /// `deregReason` is `UE_INITIAL_REGISTRATION`, i.e. a NEW AMF now serves the
    /// UE after an initial registration (TS 29.503 Table 6.2.6.3.3-1), and this,
    /// the old AMF, removes the UE context (TS 23.502 §4.2.2.2.2 step 14d): it
    /// releases the SM contexts and the policy associations, releases a still-live
    /// N2 context, and drops the UE. Signalling the UE here would reach a UE that
    /// is now registered with the new AMF and make it deregister from it.
    pub local: bool,
    /// The UDM says that the UE is registered in the EPS. `local` is set too.
    pub to_eps: bool,
    /// Optional 5GMM cause (TS 24.501 §9.11.3.2), carried as the raw cause
    /// value to keep this container decoupled from `gmm_build::GmmCause`. The
    /// UDM-triggered path passes `None` per TS 23.502 §4.2.2.3.3.
    pub gmm_cause: Option<u8>,
    /// The UE stays registered, and only its PDU sessions are released, but one for emergency
    /// services.
    pub sessions_only: bool,
    /// The UE moved to another AMF with its context: nothing is deregistered, and only what
    /// this names is ended. The rest of the item is not used then.
    pub moved: Option<MovedAway>,
}

/// What a UE context transfer to another AMF left open (TS 29.518 §5.2.2.2.1).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MovingAway {
    /// The PDU sessions the other AMF was given.
    pub sessions: Vec<u8>,
    /// How many transfers have no RegistrationStatusUpdate yet. Each ends with one.
    pub transfers: u32,
    /// The NAS COUNT of the Registration Request the latest one came with. The same request
    /// again is the same transfer, whose answer was lost.
    pub request: Option<u32>,
    /// When one of several transfers failed. The UE is kept for the others, for a limited
    /// time.
    pub failed: Option<std::time::Instant>,
    /// The UDM has another serving AMF: when it said so. The context is kept for the
    /// other AMF's RegistrationStatusUpdate, for a limited time.
    pub other_amf_registered: Option<std::time::Instant>,
}

/// The UE is registered at another AMF, which has its context (TS 29.518 §5.2.2.2.2.1).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MovedAway {
    /// The PDU sessions that go on there. Every other one is released.
    pub taken_over: Vec<u8>,
    /// The PDU sessions with another I-SMF or V-SMF, or none, there: only the SM context at
    /// the one this AMF used is released.
    pub smf_changed: Vec<u8>,
    /// The other AMF does not go on with the policy associations.
    pub end_policies: bool,
    /// The UE went there by a handover: its gNB here can still have data to forward.
    pub by_handover: bool,
}

/// Which RAT the `ratSelector` IE selected (TS 29.518, `RatSelector` at
/// `TS29518_Namf_Communication.yaml:4613`: `E-UTRA` or `NR`).
///
/// §5.2.2.4.1.3 makes it the filter over which attached nodes receive the
/// container: "the AMF shall forward the N2 Message Container to ng-eNBs or to
/// gNBs, subject to the value of the ratSelector IE"
/// (`6g_docs/specs/29518-k00.txt:4155`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PwsRatSelector {
    /// `NR` — gNBs only
    Nr,
    /// `E-UTRA` — ng-eNBs only
    Eutra,
}

/// A PWS warning container a CBCF/PWS-IWF asked the AMF to relay to the NG-RAN
/// (#396, TS 29.518 §5.2.2.4.1.3, TS 38.413 §8.12), enqueued by the Namf SBI
/// handler task and sent by the NGAP server task.
///
/// The container is carried as **already-encoded NGAP PDU bytes**, not a decoded
/// structure. That is the conformant behaviour, not a shortcut: `pwsContainer`
/// is an `N2InfoContent`, described in the OpenAPI as "Represents a transparent
/// N2 information content to be relayed by AMF"
/// (`TS29518_Namf_Communication.yaml:3251`), and §5.2.2.4.1.3 says three times
/// that the AMF *forwards* it (`29518-k00.txt:4152`, `:4155`, `:4158`). An AMF
/// that decomposed the JSON and re-encoded a fresh PDU would silently drop every
/// IE the CBCF sent that this build does not model — including the extension IEs
/// the `...` in `WriteReplaceWarningRequestIEs` explicitly admits.
#[derive(Debug, Clone)]
pub struct PendingPwsN2Transfer {
    /// The NGAP PDU to forward, verbatim.
    pub ngap_pdu: Vec<u8>,
    /// `messageIdentifier` from `PwsInformation` — retained for logging and for
    /// correlating the gNB's WRITE-REPLACE WARNING RESPONSE.
    pub message_identifier: u16,
    /// `serialNumber` from `PwsInformation`.
    pub serial_number: u16,
    /// `globalRanNodeList`: the NG-RAN nodes the consumer named. `None` means the IE was
    /// absent, which §5.2.2.4.1.3 defines as "fall through to `taiList`/`ratSelector`". A
    /// list that is present names the only targets, also when none of them is attached.
    pub target_ran_nodes: Option<Vec<crate::ngap_types::GlobalRanNodeId>>,
    /// `taiList`, as (PLMN, TAC) pairs; `None` when the IE was absent. Only consulted
    /// without `target_ran_nodes`, per the IE precedence in §5.2.2.4.1.3.
    pub target_tais: Option<Vec<(PlmnId, u32)>>,
    /// `ratSelector`. `None` means the IE was absent, so no RAT filter applies.
    pub rat_selector: Option<PwsRatSelector>,
}

/// The most non-UE NRPPa PDUs awaiting the NGAP pump (#903 review).
pub const MAX_PENDING_NON_UE_NRPPA: usize = 1024;

/// A non-UE-associated NRPPa PDU to relay to NG-RAN nodes (#807, TS 29.518
/// §5.2.2.4.1.2, TS 38.413 §8.15.4).
#[derive(Debug, Clone)]
pub struct PendingNonUeNrppa {
    /// The NRPPa PDU, verbatim.
    pub nrppa_pdu: Vec<u8>,
    /// The NGAP Routing ID: the LMF's `nfId`, so the node's answer (UPLINK NON UE
    /// ASSOCIATED NRPPA TRANSPORT carries the Routing ID back) finds that LMF.
    pub routing_id: Vec<u8>,
    /// The gNB IDs of `globalRanNodeList`.
    pub target_gnb_ids: Vec<u32>,
}

/// A non-UE N2 information subscription a consumer (e.g. CBCF/PWS-IWF) created
/// over `POST /namf-comm/v1/non-ue-n2-messages/subscriptions` (#399, TS 29.518
/// §5.2.2.4.2, `NonUeN2InfoSubscriptionCreateData` at
/// `TS29518_Namf_Communication.yaml:2570-2596`).
///
/// Note the resource URI: §6.1.3.9.2 (`29518-k00.txt:9962`) makes the collection
/// `{apiRoot}/namf-comm/<apiVersion>/non-ue-n2-messages/subscriptions` — a
/// SIBLING of `non-ue-n2-messages/transfer`, not a top-level
/// `non-ue-n2-info-subscriptions` collection. The latter spelling appears nowhere
/// in TS 29.518 or its OpenAPI; serving it would expose an endpoint no conformant
/// consumer ever POSTs to.
#[derive(Debug, Clone)]
pub struct NonUeN2InfoSubscription {
    /// Subscription ID minted by the AMF, returned as `n2NotifySubscriptionId`
    /// and as the last segment of the `Location` header
    pub subscription_id: String,
    /// `n2InformationClass` (mandatory). Stored verbatim; lookups are
    /// exact-class so a class that was never stored is never notified.
    pub n2_information_class: String,
    /// `n2NotifyCallbackUri` (mandatory): where the AMF POSTs the
    /// `N2InformationNotification`.
    pub n2_notify_callback_uri: String,
    /// `nfId` — for a PWS subscription this is "the instance identity of the
    /// network function (e.g. CBCF or PWS-IWF) creating the subscription ...
    /// The AMF may use this IE to identify whether the same CBCF/PWS-IWF
    /// instance has subscribed" (`29518-k00.txt:11876-11886`). When the
    /// transfer named an `nfId`, only that instance's subscription matches.
    pub nf_id: Option<String>,
    /// `notifCorrelationId`: echoed back in the notification so the consumer can
    /// correlate it to this subscription.
    pub notif_correlation_id: Option<String>,
    /// `globalRanNodeList`, as the gNB IDs the consumer restricted itself to.
    /// Empty means the IE was absent, which the NOTE at
    /// `29518-k00.txt:11913-11915` defines as "N2 information from all connected
    /// Access Network node(s)" — NOT "no nodes".
    pub global_ran_node_gnb_ids: Vec<u32>,
    /// `anTypeList` (`AccessType` values), stored verbatim for the same
    /// absent-means-all reason.
    pub an_type_list: Vec<String>,
    /// `supportedFeatures`, echoed in the 201 body when the consumer sent it.
    pub supported_features: Option<String>,
    /// #1865: the verified NF Instance ID of the consumer that created this
    /// subscription (`nextgcore_sbi::owner_binding`), the only one that may
    /// modify or remove it. Never the self-declared `nfId`. `None` when it was
    /// created with no verified identity (the `dev` profile) or internally.
    pub owner: Option<String>,
}

/// A PWS transfer that asked to be told what the RAN answered (#399, TS 29.518
/// §5.2.2.4.4.3 item 1), recorded when the transfer arrives so the asynchronous
/// WRITE-REPLACE WARNING RESPONSE / PWS CANCEL RESPONSE can be matched back to it.
#[derive(Debug, Clone)]
pub struct PwsResponseRequest {
    /// `pwsInfo.sendRanResponse`. Only `true` records are stored; a `false` (or
    /// absent, which defaults to `false` per `yaml:3291-3292`) transfer asked for
    /// nothing and gets nothing.
    pub send_ran_response: bool,
    /// `pwsInfo.nfId` when the transfer named one, so the response goes to the
    /// subscription belonging to the SAME CBCF/PWS-IWF instance
    /// (`29518-k00.txt:14747-14760`).
    pub nf_id: Option<String>,
    /// The NGAP procedure code of the request (51 WriteReplaceWarning or
    /// 32 PWSCancel), so a response can be checked against what was asked.
    /// `u8`, as the generated `ProcedureCode` (`INTEGER (0..255)`, NGAP-CommonDataTypes).
    pub procedure_code: u8,
}

/// Namf_Communication N1N2 message subscription stored per ueContextId
/// (TS 29.518 §5.2.2.6 N1N2MessageSubscribe,
/// UeN1N2InfoSubscriptionCreateData — TS29518_Namf_Communication.yaml:2609).
/// Registers where the AMF must deliver uplink N1 (e.g. LPP) / N2 (e.g.
/// NRPPa) payloads for this UE. Classes are stored verbatim; producers do
/// exact-class lookups so a class that was never stored is never notified
/// (fail-closed).
#[derive(Debug, Clone)]
pub struct UeN1N2InfoSubscription {
    /// Subscription ID minted by the AMF (returned as
    /// `n1n2NotifySubscriptionId` and in the Location header)
    pub subscription_id: String,
    /// N1 message class filter (`n1MessageClass`, e.g. "LPP")
    pub n1_message_class: Option<String>,
    /// Callback URI for N1MessageNotify (`n1NotifyCallbackUri`)
    pub n1_notify_callback_uri: Option<String>,
    /// N2 information class filter (`n2InformationClass`, e.g. "NRPPa")
    pub n2_information_class: Option<String>,
    /// Callback URI for N2InfoNotify (`n2NotifyCallbackUri`)
    pub n2_notify_callback_uri: Option<String>,
    /// LCS correlation identifier supplied by the consumer, echoed back in
    /// notifications (TS 29.572 CorrelationID)
    pub lcs_correlation_id: Option<String>,
    /// #1865: the verified NF Instance ID of the consumer that created this
    /// subscription (`nextgcore_sbi::owner_binding`), the only one that may
    /// modify or remove it. Never the self-declared `nfId`. `None` when it was
    /// created with no verified identity (the `dev` profile) or internally.
    pub owner: Option<String>,
}

/// Fallback LCS correlation captured from an incoming
/// N1N2MessageTransferReqData (`lcsCorrelationId` /
/// `servingLMFIdentification`, TS29518_Namf_Communication.yaml:2771-2774):
/// identifies the LMF that originated the latest positioning downlink for a
/// UE when no explicit N1N2 subscription exists (last-writer-wins).
#[derive(Debug, Clone)]
pub struct LcsCorrelationRecord {
    /// LCS correlation identifier (TS 29.572 CorrelationID, 1..255 chars)
    pub lcs_correlation_id: String,
    /// Serving LMF identification (TS 29.572 LMFIdentification)
    pub serving_lmf_identification: Option<String>,
}

/// #2256: the LMF an LCS correlation id belongs to, for routing the UE's uplink
/// LPP/SLPP that names it in Additional information (TS 24.501 §5.4.5.2.5
/// cases c/c1). Recorded from each positioning N1N2MessageTransfer that carries
/// `lcsCorrelationId` (TS 29.518 §6.1.6.2.3), which is what the AMF puts in the
/// downlink's Additional information (§5.4.5.3.2 case c).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LcsUplinkRoute {
    /// The LCS correlation identifier (TS 29.572 CorrelationID).
    pub lcs_correlation_id: String,
    /// The NF Instance ID of the LMF that sent the downlink: its verified
    /// identity, else the `n1MessageContainer.nfId` it declared (TS 29.518
    /// §6.1.6.2.17, "shall be present when the n1MessageClass IE is set to
    /// LPP"). `None` when it gave neither, so the AMF cannot tell its
    /// subscription from another LMF's.
    pub lmf_id: Option<String>,
    /// Whether `lmf_id` is the caller's verified identity rather than a
    /// declared nfId. A verified LMF takes over a correlation bound only by a
    /// declaration; a declaration never takes over a verified binding.
    pub verified: bool,
    /// The `serviceInstanceId` the transfer named (TS 29.518 §6.1.6.2.17
    /// N1MessageContainer, §6.1.6.2.18 NrppaInformation): the service instance
    /// whose default notification subscription an uplink with no subscription
    /// goes to (§5.2.2.3.5.3 / §5.2.2.3.6.3 step 1).
    pub service_instance_id: Option<String>,
    /// Whether it carried a location services message. Its LMF may be waiting for an
    /// event of the UE, for hours, so these are counted apart from the positioning
    /// sessions, which come and go (#3386).
    pub location_services: bool,
}

/// The most LCS correlations [`AmfContext::lcs_uplink_route_record`] keeps per
/// UE for one LMF and one kind (#2256, #3386); past it that LMF's least recently used one is
/// dropped. Only that LMF's: a fresh correlation never pushes out another LMF's
/// binding, which would send that LMF's answers elsewhere.
pub const MAX_LCS_UPLINK_ROUTES_PER_LMF: usize = 16;

/// The most LCS correlations [`AmfContext::lcs_uplink_route_record`] keeps per
/// UE in all (#2256); past it a correlation of an LMF with no room is refused,
/// never evicting another LMF's. Bounds what LMFs minting fresh correlations,
/// or declaring fresh nfIds, can make the AMF hold for one UE.
pub const MAX_LCS_UPLINK_ROUTES_PER_UE: usize = 64;

/// What [`AmfContext::lcs_uplink_route_record`] did with a binding (#2256).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LcsRouteRecord {
    /// Recorded, or re-recorded by the LMF it belongs to (now the newest).
    Recorded,
    /// The correlation belongs to another LMF (or to one the caller cannot be
    /// shown to be). The UE's answers to it would go there, so the transfer is
    /// refused.
    OwnedByAnotherLmf,
    /// The UE holds [`MAX_LCS_UPLINK_ROUTES_PER_UE`] correlations and none of
    /// them is the caller's to drop.
    Full,
}

/// Which LMF an uplink positioning message names, for the routed subscription
/// lookups (#2256).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UplinkLmf<'a> {
    /// No routing information at all (no Additional information): the
    /// single-session fallback, the most recent subscription of the class.
    Unnamed,
    /// The LMF with this NF Instance ID: its own subscription, else one with no
    /// owner (which may be its), never one another LMF owns.
    Named(&'a str),
    /// A downlink this AMF sent for an LMF that gave no identity: only a
    /// subscription with no owner can be that LMF's.
    Anonymous,
}

/// Which `AmfEventArea` alternative a consumer named that this AMF cannot evaluate
/// the UE against (#400).
///
/// `AmfEventArea` (`TS29518_Namf_EventExposure.yaml:1011-1024`) is a choice of FIVE:
/// `presenceInfo`, `ladnInfo`, `sliceAreaRestrictionInfo`, `sNssai`, `nsiId`. The
/// first is modelled ([`EventArea`]); the other four need state this AMF does not
/// hold, and this enum records WHICH one arrived so the report can answer `UNKNOWN`
/// for that entry — naming the area it could not resolve — rather than silently
/// dropping an area the consumer asked about.
///
/// Stored rather than refused because the subscription is CONFORMANT: refusing it
/// would be a wrong 400, the same reasoning `group_id` records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnsupportedAreaKind {
    /// `ladnInfo` — a LADN DNN naming a LADN service area
    /// (`TS29518_Namf_EventExposure.yaml:1025-1032`). The AMF holds no LADN service
    /// area at all: `gmm_build.rs` sends `ladn_information: None` in every
    /// CONFIGURATION UPDATE COMMAND and nothing ever parses or configures one.
    LadnInfo,
    /// `sNssai` — the "S-NSSAI-named area" of TS 29.518 §5.3.1
    /// (`29518-k00.txt:4872-4877`), which requires the AMF to know *"TAIs of the
    /// Registration Area which support the S-NSSAI (for a partially allowed
    /// S-NSSAI) ... or the NS-AoS"*. Neither Partially-Allowed-NSSAI nor
    /// Network-Slice-Area-of-Service state exists in this tree.
    SNssai,
    /// `nsiId` — a Network Slice Instance ID
    /// (`TS29531_Nnssf_NSSelection.yaml`). The AMF receives no NSI ID from the NSSF
    /// on any path here, so it cannot map one to an area.
    NsiId,
    /// `sliceAreaRestrictionInfo` — slice restriction area, the §5.15.17/§5.15.18
    /// case of TS 23.501. Same missing state as [`Self::SNssai`].
    SliceAreaRestrictionInfo,
}

impl UnsupportedAreaKind {
    /// The `AmfEventArea` member name, for the log line and the report's diagnostic.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::LadnInfo => "ladnInfo",
            Self::SNssai => "sNssai",
            Self::NsiId => "nsiId",
            Self::SliceAreaRestrictionInfo => "sliceAreaRestrictionInfo",
        }
    }
}

/// One subscribed Area of Interest, as an `AmfEventArea` this AMF can hold (#400,
/// TS 29.518 `AmfEventArea` / TS 29.571 `PresenceInfo`).
///
/// # Where the area comes from — the finding that makes #400 implementable
///
/// The AMF needs **no provisioned state** for a subscription that enumerates its own
/// area. `AmfEvent.areaList` is *"array(AmfEventArea)"*, *"Identifies the area to be
/// applied"* (`29518-k00.txt:21391`), and TS 23.501 §5.6.11 says so explicitly for the
/// **UE-dedicated** Presence Reporting Area: *"the subscription for UE location change
/// notification for an 'area of interest' shall contain the PRA Identifier(s) and the
/// list(s) of TAs, or NG-RAN Node identifier and/or cell identifiers composing the
/// Presence Reporting Area(s)"* (`23501-k20.txt:13633-13636`).
///
/// Only the **Core-Network-predefined** form is configuration-borne — *"predefined in
/// the AMF"* (`:13624-13627`), resolved *"based on local configuration"* (`:13630`) —
/// and for that form the subscription *"shall contain the PRA identifier(s)"* and
/// nothing else (`:13637-13639`). This tree has no such configuration, so an area that
/// arrives as a bare `praId` is genuinely unresolvable and is reported `UNKNOWN`.
#[derive(Debug, Clone, Default)]
pub struct EventArea {
    /// `PresenceInfo.praId` (`29571-k00.txt:5178-5197`), echoed back verbatim in the
    /// report.
    ///
    /// *"shall be present if the Area of Interest subscribed or reported is a Presence
    /// Reporting Area or a Set of Core Network predefined Presence Reporting Areas"*.
    /// Retained even when the area also enumerates its elements, because a report that
    /// dropped it would not identify WHICH area the verdict belongs to.
    ///
    /// The value range distinguishes the two PRA kinds: *"0 to 8 388 607 for
    /// UE-dedicated PRA, 8 388 608 to 16 777 215 for Core Network predefined PRA"*
    /// (`:5192-5197`). Held as the string the consumer sent, since the IE is a
    /// `string` and echoing a reparsed integer could change its form.
    pub pra_id: Option<String>,
    /// `PresenceInfo.trackingAreaList` — *"the list of tracking areas that constitutes
    /// the area. This IE shall be present if the subscription or the event report is
    /// for tracking UE presence in the tracking areas"* (`29571-k00.txt:5234-5242`).
    ///
    /// **This is the evaluable form**, because `AmfUe::nr_tai` is written from the
    /// InitialUEMessage's own `UserLocationInformation` — a real TAI from a real gNB.
    pub tracking_area_list: Vec<Tai5gs>,
    /// `PresenceInfo.ncgiList` and `ecgiList` — *"the list of NR cell Ids that constitutes
    /// the area"* (`29571-k00.txt:5253-5259`), and the E-UTRA ones.
    ///
    /// Evaluable, but with a caveat that is load-bearing: `AmfUe::nr_cgi` has exactly
    /// ONE production writer (`ngap_path::handle_handover_notify`) — the registration
    /// path logs the InitialUEMessage's cell identity and drops it. So a DEFAULT
    /// `nr_cgi` means "never learned", not "not in the area", and the evaluator answers
    /// `UNKNOWN` rather than `OUT_OF_AREA` for it.
    pub cells: Vec<NgranCgi>,
    /// Set when the consumer named an `AmfEventArea` alternative this AMF cannot
    /// evaluate. See [`UnsupportedAreaKind`].
    pub unsupported_kind: Option<UnsupportedAreaKind>,
}

impl EventArea {
    /// Whether this area enumerates elements the AMF can compare a UE against.
    ///
    /// False for a bare `praId` (the Core-Network-predefined form, which needs local
    /// configuration this tree does not have) and for every non-`presenceInfo`
    /// alternative. Both report `UNKNOWN`.
    pub fn is_evaluable(&self) -> bool {
        self.unsupported_kind.is_none()
            && (!self.tracking_area_list.is_empty() || !self.cells.is_empty())
    }

    /// A stable identity for this area within one subscription, used as the key for
    /// the last-reported presence state that TS 29.518 §5.3.1's change rule needs
    /// (`29518-k00.txt:4895-4897`).
    ///
    /// The `praId` when there is one — the IE exists precisely to name the area — and
    /// otherwise the ordinal, which is what the `aoiStateList` JSON pointer form does
    /// (`29518-k00.txt:17097-17106`: the key is *"the JSON pointer to an AmfEventArea
    /// element in the areaList IE"*).
    pub fn identity(&self, ordinal: usize) -> String {
        match &self.pra_id {
            Some(id) => format!("pra:{id}"),
            None => format!("areaList/{ordinal}"),
        }
    }
}

/// Namf_EventExposure subscription stored in the AMF context
/// (TS 29.518 §6.2.6.2.2 AmfEventSubscription)
#[derive(Debug, Clone)]
pub struct EventSubscription {
    /// Subscription ID (assigned by AMF, returned in Location header)
    pub subscription_id: String,
    /// #1865: the verified NF Instance ID of the consumer that created this
    /// subscription (`nextgcore_sbi::owner_binding`), the only one that may
    /// modify or remove it. Never the self-declared `nfId`. `None` when it was
    /// created with no verified identity (the `dev` profile) or internally.
    pub owner: Option<String>,
    /// Event notification URI (mandatory `eventNotifyUri`)
    pub notify_uri: String,
    /// Notify correlation ID (mandatory `notifyCorrelationId`)
    pub notify_correlation_id: String,
    /// Subscribing NF instance ID (mandatory `nfId`)
    pub nf_id: String,
    /// Subscribed event types (mandatory `eventList`, at least one entry)
    pub event_types: Vec<String>,
    /// Single-UE subscription filter (`supi`)
    pub supi: Option<String>,
    /// GPSI target (`gpsi`, `TS29518_Namf_EventExposure.yaml:577`).
    ///
    /// A conformant NWDAF/AF may target a UE by its EXTERNAL identity instead of
    /// its SUPI: `AmfEventSubscription` requires only
    /// `eventList`/`eventNotifyUri`/`notifyCorrelationId`/`nfId` (yaml:589-593),
    /// so a GPSI-only subscription is valid and used to be refused
    /// `MANDATORY_IE_MISSING` (#74 criterion 4). Retained even when `supi` was
    /// resolved from it, so the echo returns what the consumer sent.
    pub gpsi: Option<String>,
    /// PEI target (`pei`, `TS29518_Namf_EventExposure.yaml:579`). Same reasoning
    /// as `gpsi`: an equipment identity is a permitted target key.
    pub pei: Option<String>,
    /// Group target (`groupId`, `TS29518_Namf_EventExposure.yaml:555`).
    ///
    /// The UEs whose subscription has it in its `internalGroupIds`
    /// ([`crate::event_targets`]).
    pub group_id: Option<String>,
    /// Any-UE subscription (`anyUE`)
    pub any_ue: bool,
    /// Optional subscription expiry (`expiry`, DateTime)
    pub expiry: Option<std::time::SystemTime>,
    /// Subscription-change notification URI (`subsChangeNotifyUri`,
    /// `TS29518_Namf_EventExposure.yaml:549`), #397.
    ///
    /// A SEPARATE callback from `notify_uri`, and TS 29.518 §6.2.5.2.1
    /// (`29518-k00.txt:20767-20771`) says which one a given notification goes to:
    /// *"If the notification is to inform the change (or addition) of subscription
    /// ID and if the `subsChangeNotifyUri` was provided in the
    /// AmfEventSubscription, then this callback URI shall be the
    /// `subsChangeNotifyUri`... Otherwise, this callback URI shall be the
    /// `eventNotifyUri`"*.
    ///
    /// Stored because `SUBSCRIPTION_ID_CHANGE`/`SUBSCRIPTION_ID_ADDITION` are
    /// delivered to it and nowhere else. Without it the two event types cannot be
    /// emitted conformantly at all — which is why they were silent.
    pub subs_change_notify_uri: Option<String>,
    /// Subscription-change notification correlation ID
    /// (`subsChangeNotifyCorrelationId`, yaml:551), #397.
    ///
    /// Table 6.2.6.2.4-1 (`29518-k00.txt:21820-21833`) makes this the discriminator
    /// on an `AmfEventNotification`: when the notification informs the creation of
    /// a new subscription ID and the subscription carried this member, the
    /// notification carries `subsChangeNotifyCorrelationId`; otherwise it carries
    /// `notifyCorrelationId`. So the two are mutually exclusive on the wire, and
    /// holding both is what lets the emitter pick correctly.
    pub subs_change_notify_correlation_id: Option<String>,
    /// Subscribed Areas of Interest (#400), from `AmfEvent.areaList`
    /// (`29518-k00.txt:21391-21397`) or `AmfEvent.presenceInfoList`
    /// (`:21527-21535`, feature `MPRA` — the same `PresenceInfo` type in a map
    /// container keyed by `praId`).
    ///
    /// Stored on the SUBSCRIPTION rather than per-event because a conformant
    /// consumer may name several areas in one `AmfEvent` (*"More than one instance
    /// of AmfEventArea IE shall be used only when the AmfEventArea is provided
    /// during event subscription for Presence Reporting Area subscription"*,
    /// `:21393-21397`), and `PRESENCE_IN_AOI_REPORT`'s `areaList` must report EVERY
    /// subscribed area's verdict (Table 6.2.6.2.5-1, `:21923-21928`).
    ///
    /// Empty for every subscription that named no area — which is all of the ten
    /// event types #397 wired, none of which is area-scoped.
    pub areas: Vec<EventArea>,
    /// The presence state last REPORTED per area, keyed by [`EventArea::identity`].
    ///
    /// Required by TS 29.518 §5.3.1, which is a **shall**: *"In subsequent
    /// notifications, the AMF shall only report the UE(s) whose presence status has
    /// changed compared to the previous notification sent by the AMF"*
    /// (`29518-k00.txt:4895-4897`). Without this the AMF would notify on every
    /// relocation WITHIN one area — a notification the clause forbids, and exactly
    /// the "plausible-but-wrong moment" failure #400 was filed to avoid.
    ///
    /// Keyed additionally by SUPI, because one any-UE subscription tracks many UEs
    /// independently: the map key is `(supi, area identity)`. A single key per area
    /// would let one UE's transition suppress another's.
    pub reported_presence: std::collections::HashMap<(String, String), String>,
    /// `AmfEvent.reportingThreshold` (`29518-k00.txt:21720-21731`), feature `OBGAD`.
    ///
    /// **Stored and echoed but NOT honoured**, and the emitter logs that it is not —
    /// see `namf_server::fire_ues_in_area_report`. The IE is scoped to *"UEs
    /// subscribed to LCS Broadcast Assistance Type(s)"* (`:21720-21724`), a per-UE
    /// subscription this AMF does not hold, and §5.3.1's OBGAD arm makes the threshold
    /// inseparable from that population (`:5155-5162`). Applying it to a count of ALL
    /// UEs would report threshold crossings for a population the consumer did not ask
    /// about.
    ///
    /// Retained rather than dropped so the subscription echo round-trips what the
    /// consumer sent, for the reason the `gpsi` echo exists.
    pub reporting_threshold: Option<i64>,
    /// `locationFilterList` of the subscription's LOCATION_REPORT event, as
    /// `LocationFilter` tokens (`TAI`, `CELL_ID`, `RAN_NODE`, ...). nextgsim#466.
    ///
    /// TS 29.518 Table 6.2.6.2.3-1 (`29518-k00.txt:21398-21404`): *"If this
    /// attribute is not present in the request, it indicates the change of the TA
    /// used by the UE should be reported"*. So empty means `[TAI]`; see
    /// [`EventSubscription::wants_location_change`].
    pub location_filters: Vec<String>,
    /// `reachabilityFilter` of the subscription's REACHABILITY_REPORT event, as sent
    /// (#1641, TS 29.518 Table 6.2.6.2.3-1, `29518-k00.txt:21454-21482`). Absent
    /// means "UE Reachability Status Change"; see
    /// [`EventSubscription::reachable_for_dl_traffic`].
    pub reachability_filter: Option<ReachabilityFilter>,
    /// The reachability state (`REACHABLE`, `UNREACHABLE`) last REPORTED per UE
    /// (#1641). Under "UE Reachability Status Change" the AMF reports the current
    /// state first, then only changes between the states, so a UE that stays
    /// REACHABLE across an idle period is not reported again. Keyed by the UE
    /// identity reported, because one any-UE subscription tracks many UEs.
    pub reported_reachability: std::collections::HashMap<String, String>,
    /// The CM state (`CONNECTED`, `IDLE`) last REPORTED per UE in a
    /// CONNECTIVITY_STATE_REPORT (#1645 review, MINOR c). TS 29.518 §6.2 reports an
    /// *updated* CM state, so a subscriber that last heard IDLE is not told IDLE again
    /// when a connection whose CONNECTED was never reported ends, and a subscriber that
    /// heard CONNECTED (in its immediate report) is told IDLE. Keyed and bounded as
    /// [`Self::reported_reachability`] is.
    pub reported_connectivity: std::collections::HashMap<String, String>,
    /// The location this subscription was told by a report the UE's own location
    /// baseline did not produce (#1737): its first report, at the subscription
    /// (TS 29.518 §5.3.2.2.2, `29518-k00.txt:5731-5737`), in a notification or in
    /// the subscribe response's `reportList`. The next location evaluation measures
    /// this subscription's change from it rather than from the UE's baseline, and
    /// takes it, so its `locationFilterList` gate starts from what it was told. A
    /// subscription targets one UE when it has one (an any-UE subscription gets no
    /// first report), so one slot is enough.
    pub reported_location: Option<LocationBaseline>,
    /// Created by this AMF from a transferred UE context's `eventSubscriptionList`
    /// (#397, #1699), not by a consumer's subscribe. Only such a subscription is a
    /// candidate for [`AmfContext::event_subscription_add_unless_equivalent`]'s
    /// de-duplication: a consumer's own subscription to this AMF is a different
    /// resource, even when it is the one the transferred copy came from.
    pub taken_over: bool,
    /// The `eventList` as the consumer gave it, one `AmfEvent` each, so that one event
    /// can be added, replaced or removed. The fields above say the same over all events.
    /// Empty on a subscription stored without its request.
    pub events: Vec<serde_json::Value>,
    /// #1819: `options.repPeriod` of a PERIODIC subscription (TS 29.518 Table
    /// 6.2.6.2.6-1 AmfEventMode, `29518-k00.txt:22306-22307`: "shall be present if
    /// the trigger is set to PERIODIC"). Set, its LOCATION_REPORT is made every
    /// period after the first report rather than on a location change (§5.3.2.2.2,
    /// `:5731-5737`: "subsequent event notifications when the user location changes
    /// or according to the requested period respectively"). `None` for ONE_TIME and
    /// CONTINUOUS.
    pub rep_period: Option<std::time::Duration>,
    /// #1832: the maximum number of reports each subscribed event may generate
    /// (TS 29.518 Table 6.2.6.2.6-1 `options.maxReports`, which has precedence over
    /// `AmfEvent.maxReports`, NOTE 2 of Table 6.2.6.2.3-1; `29518-k00.txt:21777-21779`),
    /// per member UE of a group or any-UE subscription. `None`: no maximum.
    pub max_reports: Option<u32>,
    /// #1832: the reports generated so far, per (event type, reported UE identity;
    /// empty for an area-level report). Owned by the store: an update keeps the
    /// stored counts. Bounded as [`Self::reported_reachability`] is.
    pub reports_made: std::collections::HashMap<(String, String), u32>,
    /// The event reporting mode is ONE_TIME (`options.trigger`, TS 29.518
    /// §6.2.6.2.4 AmfEventMode; #1760). Such a subscription is told once: *"the AMF
    /// shall not do any subsequent event notification"* (`29518-k00.txt:5716-5719`).
    /// It is removed when its one report is made (in the create response, in its
    /// first notification, or by the first fire point that claims it).
    pub one_time: bool,
    /// Its first LOCATION_REPORT waits for the UE to answer paging (#1760, TS 29.518
    /// §5.3.2.2.2, `29518-k00.txt:5719-5743`): the UE was CM-IDLE when it was made.
    /// While set, no location change is reported to it; the page's outcome reports
    /// the current location (the UE answered) or the last known one (it did not).
    pub first_location_pending: bool,
}

/// #1832 (R27): the events a PERIODIC timer reports the current state of (its tick
/// builds them, as an immediate report would). Any other event has no state to
/// report on a period, only occurrences, which are notified as they occur.
pub const PERIODIC_STATE_EVENTS: [&str; 6] = [
    "LOCATION_REPORT",
    "REGISTRATION_STATE_REPORT",
    "REACHABILITY_REPORT",
    "CONNECTIVITY_STATE_REPORT",
    "PRESENCE_IN_AOI_REPORT",
    "UES_IN_AREA_REPORT",
];

/// Whether a PERIODIC timer reports `event_type` (see [`PERIODIC_STATE_EVENTS`]).
pub fn periodic_reports_state(event_type: &str) -> bool {
    PERIODIC_STATE_EVENTS.contains(&event_type)
}

/// #1832: what [`AmfContext::event_subscription_claim_report`] decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportClaim {
    /// The report may be sent. `ended`: it was the subscription's last, and the
    /// subscription was removed.
    Granted { ended: bool },
    /// The event has made its maximum number of reports for this UE: not sent.
    Refused,
}

/// A UE location as the LOCATION_REPORT change gate compares it (#1424, #1737): the
/// TAI, the cell, and the NGAP association of the serving RAN node.
pub type LocationBaseline = (Tai5gs, NgranCgi, u64);

/// The most UEs one subscription records a reported reachability for (#1641 review
/// m6). An any-UE subscription is the only one that reaches it.
pub const MAX_REPORTED_REACHABILITY: usize = 65_536;

/// `ReachabilityFilter` (TS 29.518 §6.2.6.3.13, `29518-k00.txt:24355-24369`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReachabilityFilter {
    /// `UE_REACHABILITY_STATUS_CHANGE`: the current state, then each change between
    /// REACHABLE, UNREACHABLE and REGULATORY_ONLY.
    UeReachabilityStatusChange,
    /// `UE_REACHABLE_DL_TRAFFIC`: REACHABLE when the UE is reachable at subscription,
    /// and when it transitions to CM-CONNECTED.
    UeReachableDlTraffic,
}

impl ReachabilityFilter {
    /// The enumeration value.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::UeReachabilityStatusChange => "UE_REACHABILITY_STATUS_CHANGE",
            Self::UeReachableDlTraffic => "UE_REACHABLE_DL_TRAFFIC",
        }
    }
}

/// Which parts of a UE's location a relocation changed, for the
/// `locationFilterList` of LOCATION_REPORT subscriptions (TS 29.518
/// Table 6.2.6.3.5-1, `29518-k00.txt:24227-24245`). nextgsim#466.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LocationChange {
    /// The TAI changed (`TAI`).
    pub tai: bool,
    /// The cell changed (`CELL_ID`).
    pub cell: bool,
    /// The serving RAN node changed (`RAN_NODE`).
    pub ran_node: bool,
}

impl LocationChange {
    /// What changed from `then` to `now`.
    pub fn between(then: &LocationBaseline, now: &LocationBaseline) -> Self {
        Self {
            tai: then.0 != now.0,
            cell: then.1 != now.1,
            ran_node: then.2 != now.2,
        }
    }

    /// Whether anything changed.
    pub fn any(&self) -> bool {
        self.tai || self.cell || self.ran_node
    }
}

impl EventSubscription {
    /// The NF whose callback `notify_uri` is (#4016): the creator, unless it subscribed for
    /// another NF, as the UDM does. It says so with a URI of its own for a change of the
    /// subscription ID (TS 29.518 §6.2.6.2.2). Which NF gets the reports is not known then.
    pub(crate) fn consumer(&self) -> Option<Consumer> {
        use nextgcore_sbi::types::NfType::{Dccf, Gmlc, Lmf, Nef, Nwdaf, Pcf, Smf};
        if self.subs_change_notify_uri.is_some() {
            return None;
        }
        let creator = self.owner.as_deref().or(Some(&self.nf_id));
        Consumer::stated(creator, &[Dccf, Gmlc, Lmf, Nef, Nwdaf, Pcf, Smf])
    }

    /// Whether `restored` is this subscription again: of the same consumer, about the same UEs,
    /// and with the same callback. The SUPI of a GPSI or PEI can be found out since.
    fn is_restored_as(&self, restored: &Self) -> bool {
        let same_supi = match (&self.supi, &restored.supi) {
            (Some(one), Some(other)) => one == other,
            _ => self.gpsi.is_some() || self.pei.is_some() || self.supi == restored.supi,
        };
        self.owner == restored.owner
            && self.notify_uri == restored.notify_uri
            && self.notify_correlation_id == restored.notify_correlation_id
            && same_supi
            && (&self.gpsi, &self.pei) == (&restored.gpsi, &restored.pei)
            && (&self.group_id, self.any_ue) == (&restored.group_id, restored.any_ue)
    }

    /// Whether the events and the way of reporting are those of `other`. The expiry is not
    /// compared.
    fn asks_the_same(&self, other: &Self) -> bool {
        self.events == other.events
            && (self.one_time, self.rep_period, self.max_reports)
                == (other.one_time, other.rep_period, other.max_reports)
            && self.subs_change_notify_uri == other.subs_change_notify_uri
            && self.subs_change_notify_correlation_id == other.subs_change_notify_correlation_id
    }

    /// The types of the events that are in only one of `before` and this event list.
    fn changed_event_types(&self, before: &[serde_json::Value]) -> Vec<String> {
        let gone = before.iter().filter(|e| !self.events.contains(e));
        let new = self.events.iter().filter(|e| !before.contains(e));
        gone.chain(new)
            .filter_map(|e| e.get("type").and_then(serde_json::Value::as_str))
            .map(String::from)
            .collect()
    }

    /// Forget what was reported for the events changed since `before`: an event that is
    /// subscribed anew has told nothing yet.
    pub fn forget_reports_of_changed_events(&mut self, before: &[serde_json::Value]) {
        for event_type in self.changed_event_types(before) {
            match event_type.as_str() {
                "REACHABILITY_REPORT" => self.reported_reachability.clear(),
                "CONNECTIVITY_STATE_REPORT" => self.reported_connectivity.clear(),
                "LOCATION_REPORT" => {
                    self.reported_location = None;
                    self.first_location_pending = false;
                }
                "PRESENCE_IN_AOI_REPORT" => self.reported_presence.clear(),
                _ => {}
            }
        }
    }

    /// Whether this subscription's REACHABILITY_REPORT is for "UE Reachable for DL
    /// Traffic" (#1641). Otherwise, the IE absent included, it is for "UE
    /// Reachability Status Change" (Table 6.2.6.2.3-1, `29518-k00.txt:21480-21482`).
    pub fn reachable_for_dl_traffic(&self) -> bool {
        self.reachability_filter == Some(ReachabilityFilter::UeReachableDlTraffic)
    }

    /// Whether this subscription's `locationFilterList` asks for a report of
    /// `change`: any listed dimension that changed, with an absent list meaning
    /// `[TAI]` (Table 6.2.6.2.3-1). Tokens this AMF cannot observe (`N3IWF`,
    /// `UE_IP`, ...) never match.
    pub fn wants_location_change(&self, change: LocationChange) -> bool {
        if self.location_filters.is_empty() {
            return change.tai;
        }
        self.location_filters.iter().any(|f| match f.as_str() {
            "TAI" => change.tai,
            "CELL_ID" => change.cell,
            "RAN_NODE" => change.ran_node,
            _ => false,
        })
    }
}

/// AMFStatusChange subscription stored in the AMF context (TS 29.518 §5.2.2.5.1,
/// `TS29518_Namf_Communication.yaml:2426-2438` `SubscriptionData`).
///
/// A consumer subscribes so it is told when this AMF's availability or GUAMI
/// service changes — the AMF planned-removal procedure §5.2.2.5.1.1 names as the
/// reason this service exists (TS 23.501 §5.21.2.2). Distinct from
/// [`EventSubscription`], which is per-UE Namf_EventExposure: this one is about
/// the AMF itself and carries no UE identity at all.
#[derive(Debug, Clone)]
pub struct AmfStatusSubscription {
    /// Subscription ID (assigned by the AMF, returned in the Location header)
    pub subscription_id: String,
    /// Callback URI the AMFStatusChangeNotify is POSTed to (`amfStatusUri`, the
    /// only REQUIRED member — yaml:2437-2438)
    pub amf_status_uri: String,
    /// GUAMIs the consumer is interested in (`guamiList`, optional).
    ///
    /// Held as the raw JSON the consumer sent, so the PUT complete-replacement of
    /// §5.2.2.5.1.3 round-trips byte-identically. The AMF does not reinterpret a
    /// `Guami` it only has to echo.
    pub guami_list: Vec<serde_json::Value>,
    /// #1865: the verified NF Instance ID of the consumer that created this
    /// subscription (`nextgcore_sbi::owner_binding`), the only one that may
    /// modify or remove it. Never the self-declared `nfId`. `None` when it was
    /// created with no verified identity (the `dev` profile) or internally.
    pub owner: Option<String>,
}

impl AmfContext {
    /// Create a new AMF context
    pub fn new() -> Self {
        Self {
            num_of_served_guami: 0,
            served_guami: Vec::with_capacity(NEXTGCORE_MAX_NUM_OF_SERVED_GUAMI),
            num_of_served_tai: 0,
            served_tai: Vec::with_capacity(NEXTGCORE_MAX_NUM_OF_SUPPORTED_TA),
            num_of_plmn_support: 0,
            plmn_support: Vec::with_capacity(NEXTGCORE_MAX_NUM_OF_PLMN),
            equivalent_plmns: HashMap::new(),
            allow_all_subscribed_nssai: false,
            inter_amf_handover: true,
            horizontal_derivation_at_handover: false,
            default_dnn: Vec::new(),
            always_ask_nssf: false,
            report_slices: false,
            nsac_service_area: None,
            nsac_home_plmns: Vec::new(),
            ims_voice_over_ps: false,
            mico: Default::default(),
            extended_drx: Default::default(),
            slice_group_priority: Default::default(),
            emergency_s_nssai: None,
            default_reject_cause: 0,
            num_of_access_control: 0,
            access_control: Vec::with_capacity(NEXTGCORE_MAX_NUM_OF_PLMN),
            num_of_ciphering_order: 0,
            ciphering_order: Vec::with_capacity(NEXTGCORE_MAX_NUM_OF_ALGORITHM),
            num_of_integrity_order: 0,
            integrity_order: Vec::with_capacity(NEXTGCORE_MAX_NUM_OF_ALGORITHM),
            short_name: NetworkName::default(),
            full_name: NetworkName::default(),
            amf_name: None,
            relative_capacity: DEFAULT_RELATIVE_CAPACITY,
            amf_ue_ngap_id_generator: AtomicU64::new(FIRST_AMF_UE_NGAP_ID),
            gnb_list: RwLock::new(HashMap::new()),
            amf_ue_list: RwLock::new(HashMap::new()),
            ran_ue_list: RwLock::new(HashMap::new()),
            ue_store: Arc::new(crate::ue_store::UeStore::new()),
            udm_restoration: crate::ngap_path::udm_restoration::UdmRestoration::new(
                Default::default(),
            ),
            sess_list: RwLock::new(HashMap::new()),
            gnb_addr_hash: RwLock::new(HashMap::new()),
            gnb_id_hash: RwLock::new(HashMap::new()),
            suci_hash: RwLock::new(HashMap::new()),
            ngap_port: 38412,
            t3502_value: None,
            // 540 s = 9 minutes, matching both the wire value the AMF has
            // always emitted and `time.t3512.value: 540` in
            // docker/rust/configs/5gc/amf.yaml.
            //
            // Was 3240 (54 minutes) while nothing read the field and
            // gmm_build.rs hardcoded 9 minutes. Now that the field feeds the
            // emitted IE, a stale default would silently change the timer every
            // UE receives, so it is corrected to the value actually in use.
            t3512_value: 540,
            paging_strategy: PagingStrategy::default(),
            next_gnb_id: AtomicUsize::new(1),
            next_ran_ue_id: AtomicUsize::new(1),
            next_sess_id: AtomicUsize::new(1),
            ran_ue_index: AtomicU64::new(1),
            max_num_of_gnb: 0,
            max_num_of_ue: 0,
            max_num_of_ran_ue: 0,
            max_num_of_sess: 0,
            initialized: AtomicBool::new(false),
            paging_map: RwLock::new(HashMap::new()),
            event_subscriptions: RwLock::new(HashMap::new()),
            event_subscriptions_version: std::sync::atomic::AtomicU64::new(0),
            positioning_dl_queue: RwLock::new(Vec::new()),
            n1n2_subscriptions: RwLock::new(HashMap::new()),
            lcs_correlations: RwLock::new(HashMap::new()),
            lcs_uplink_routes: RwLock::new(HashMap::new()),
            deferred_locations: Default::default(),
            amf_status_subscriptions: RwLock::new(HashMap::new()),
            network_dereg_queue: RwLock::new(Vec::new()),
            connected_downlink_queue: RwLock::new(Vec::new()),
            ue_ambr_modification_queue: RwLock::new(std::collections::BTreeSet::new()),
            service_area_update_queue: RwLock::new(std::collections::BTreeSet::new()),
            sms_update_queue: RwLock::default(),
            slice_groups_changed: RwLock::default(),
            subscribed_slices_changed: RwLock::default(),
            served_areas: RwLock::default(),
            ue_information_queue: RwLock::new(std::collections::BTreeSet::new()),
            smf_correction_queue: RwLock::new(std::collections::BTreeMap::new()),
            association_rat: RwLock::new(HashMap::new()),
            pws_n2_queue: RwLock::new(Vec::new()),
            non_ue_nrppa_queue: RwLock::new(Vec::new()),
            non_ue_n2_subscriptions: RwLock::new(HashMap::new()),
            pws_response_requests: RwLock::new(HashMap::new()),
        }
    }

    /// Initialize the AMF context
    pub fn init(&mut self, max_gnb: usize, max_ue: usize, max_sess: usize) {
        if self.initialized.load(Ordering::SeqCst) {
            return;
        }

        self.max_num_of_gnb = max_gnb;
        self.max_num_of_ue = max_ue;
        self.max_num_of_ran_ue = max_ue * 2; // Allow for handover scenarios
        self.max_num_of_sess = max_sess;
        self.initialized.store(true, Ordering::SeqCst);

        log::info!(
            "AMF context initialized with max {} gNBs, {} UEs, {} sessions",
            self.max_num_of_gnb,
            self.max_num_of_ue,
            self.max_num_of_sess
        );
    }

    /// Finalize the AMF context
    pub fn fini(&mut self) {
        if !self.initialized.load(Ordering::SeqCst) {
            return;
        }

        self.gnb_remove_all();
        self.amf_ue_remove_all();
        // #341: the live store too, or `fini` would leave the UEs the Namf surface
        // actually resolves against behind while clearing the list it no longer
        // reads -- a finalize that does not finalize.
        self.ue_store.clear();

        self.initialized.store(false, Ordering::SeqCst);
        log::info!("AMF context finalized");
    }

    /// Check if context is initialized
    pub fn is_initialized(&self) -> bool {
        self.initialized.load(Ordering::SeqCst)
    }

    /// Generate next AMF UE NGAP ID
    pub fn next_amf_ue_ngap_id(&self) -> u64 {
        self.amf_ue_ngap_id_generator.fetch_add(1, Ordering::SeqCst)
    }

    // ========================================================================
    // gNB Management
    // ========================================================================

    /// Add a new gNB
    pub fn gnb_add(&self, addr: &str) -> Option<AmfGnb> {
        let mut gnb_list = self.gnb_list.write().ok()?;
        let mut gnb_addr_hash = self.gnb_addr_hash.write().ok()?;

        if gnb_list.len() >= self.max_num_of_gnb {
            log::error!("Maximum number of gNBs [{}] reached", self.max_num_of_gnb);
            return None;
        }

        let id = self.next_gnb_id.fetch_add(1, Ordering::SeqCst) as u64;
        let gnb = AmfGnb::new(id, addr);

        gnb_addr_hash.insert(addr.to_string(), id);
        gnb_list.insert(id, gnb.clone());

        log::debug!("[{addr}] gNB added (id={id})");
        Some(gnb)
    }

    /// Remove a gNB by ID
    pub fn gnb_remove(&self, id: u64) -> Option<AmfGnb> {
        let mut gnb_list = self.gnb_list.write().ok()?;
        let mut gnb_addr_hash = self.gnb_addr_hash.write().ok()?;
        let mut gnb_id_hash = self.gnb_id_hash.write().ok()?;

        if let Some(gnb) = gnb_list.remove(&id) {
            gnb_addr_hash.remove(&gnb.addr);
            if gnb.gnb_id_presence {
                gnb_id_hash.remove(&gnb.gnb_id);
            }

            // Remove all RAN UEs for this gNB
            self.ran_ue_remove_all_for_gnb(id);

            log::debug!("[{}] gNB removed (id={})", gnb.addr, id);
            return Some(gnb);
        }
        None
    }

    /// Remove all gNBs
    pub fn gnb_remove_all(&self) {
        if let (Ok(mut gnb_list), Ok(mut gnb_addr_hash), Ok(mut gnb_id_hash)) = (
            self.gnb_list.write(),
            self.gnb_addr_hash.write(),
            self.gnb_id_hash.write(),
        ) {
            gnb_list.clear();
            gnb_addr_hash.clear();
            gnb_id_hash.clear();
        }

        // Clear RAN UEs
        if let Ok(mut ran_ue_list) = self.ran_ue_list.write() {
            ran_ue_list.clear();
        }
    }

    // Lock-order note: gnb_set_gnb_id acquires gnb_list BEFORE gnb_id_hash;
    // finders must not hold a hash guard while locking gnb_list (ABBA).
    // Copy the id, drop the hash guard, then lock the list.

    /// Find gNB by address
    pub fn gnb_find_by_addr(&self, addr: &str) -> Option<AmfGnb> {
        let id = {
            let gnb_addr_hash = self.gnb_addr_hash.read().ok()?;
            gnb_addr_hash.get(addr).copied()
        }?;
        let gnb_list = self.gnb_list.read().ok()?;
        gnb_list.get(&id).cloned()
    }

    /// Find gNB by gNB ID
    pub fn gnb_find_by_gnb_id(&self, gnb_id: u32) -> Option<AmfGnb> {
        let id = {
            let gnb_id_hash = self.gnb_id_hash.read().ok()?;
            gnb_id_hash.get(&gnb_id).copied()
        }?;
        let gnb_list = self.gnb_list.read().ok()?;
        gnb_list.get(&id).cloned()
    }

    /// Find gNB by pool ID
    pub fn gnb_find_by_id(&self, id: u64) -> Option<AmfGnb> {
        let gnb_list = self.gnb_list.read().ok()?;
        gnb_list.get(&id).cloned()
    }

    /// Set gNB ID for a gNB
    pub fn gnb_set_gnb_id(&self, id: u64, gnb_id: u32) -> bool {
        let mut gnb_list = self.gnb_list.write().unwrap();
        let mut gnb_id_hash = self.gnb_id_hash.write().unwrap();

        if let Some(gnb) = gnb_list.get_mut(&id) {
            // Remove old gNB ID from hash if present
            if gnb.gnb_id_presence {
                gnb_id_hash.remove(&gnb.gnb_id);
            }
            // Set new gNB ID
            gnb.gnb_id = gnb_id;
            gnb.gnb_id_presence = true;
            gnb_id_hash.insert(gnb_id, id);
            return true;
        }
        false
    }

    /// Update gNB in the context
    pub fn gnb_update(&self, gnb: &AmfGnb) -> bool {
        let mut gnb_list = self.gnb_list.write().unwrap();
        if let Some(existing) = gnb_list.get_mut(&gnb.id) {
            *existing = gnb.clone();
            return true;
        }
        false
    }

    /// Get number of gNBs
    pub fn gnb_count(&self) -> usize {
        self.gnb_list.read().map(|l| l.len()).unwrap_or(0)
    }

    // ========================================================================
    // RAN UE Management
    // ========================================================================

    /// Add a new RAN UE
    pub fn ran_ue_add(&self, gnb_id: u64, ran_ue_ngap_id: u64) -> Option<RanUe> {
        let mut ran_ue_list = self.ran_ue_list.write().ok()?;

        if ran_ue_list.len() >= self.max_num_of_ran_ue {
            log::error!(
                "Maximum number of RAN UEs [{}] reached",
                self.max_num_of_ran_ue
            );
            return None;
        }

        let id = self.next_ran_ue_id.fetch_add(1, Ordering::SeqCst) as u64;
        let index = self.ran_ue_index.fetch_add(1, Ordering::SeqCst) as u32;
        let amf_ue_ngap_id = self.next_amf_ue_ngap_id();

        let ran_ue = RanUe::new(id, index, gnb_id, ran_ue_ngap_id, amf_ue_ngap_id);
        ran_ue_list.insert(id, ran_ue.clone());

        log::debug!(
            "RAN UE added (id={id}, ran_ue_ngap_id={ran_ue_ngap_id}, amf_ue_ngap_id={amf_ue_ngap_id})"
        );
        Some(ran_ue)
    }

    /// Remove a RAN UE by ID
    pub fn ran_ue_remove(&self, id: u64) -> Option<RanUe> {
        let mut ran_ue_list = self.ran_ue_list.write().ok()?;

        if let Some(ran_ue) = ran_ue_list.remove(&id) {
            log::debug!(
                "RAN UE removed (id={}, ran_ue_ngap_id={}, amf_ue_ngap_id={})",
                id,
                ran_ue.ran_ue_ngap_id,
                ran_ue.amf_ue_ngap_id
            );
            return Some(ran_ue);
        }
        None
    }

    /// Remove all RAN UEs for a gNB
    pub fn ran_ue_remove_all_for_gnb(&self, gnb_id: u64) {
        if let Ok(mut ran_ue_list) = self.ran_ue_list.write() {
            ran_ue_list.retain(|_, ran_ue| ran_ue.gnb_id != gnb_id);
        }
    }

    /// List all RAN UEs attached to a gNB
    pub fn ran_ue_list_for_gnb(&self, gnb_id: u64) -> Vec<RanUe> {
        self.ran_ue_list
            .read()
            .map(|list| {
                list.values()
                    .filter(|ran_ue| ran_ue.gnb_id == gnb_id)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Find RAN UE by pool ID
    pub fn ran_ue_find_by_id(&self, id: u64) -> Option<RanUe> {
        let ran_ue_list = self.ran_ue_list.read().ok()?;
        ran_ue_list.get(&id).cloned()
    }

    /// Find RAN UE by RAN UE NGAP ID within a gNB
    pub fn ran_ue_find_by_ran_ue_ngap_id(&self, gnb_id: u64, ran_ue_ngap_id: u64) -> Option<RanUe> {
        let ran_ue_list = self.ran_ue_list.read().ok()?;
        for ran_ue in ran_ue_list.values() {
            if ran_ue.gnb_id == gnb_id && ran_ue.ran_ue_ngap_id == ran_ue_ngap_id {
                return Some(ran_ue.clone());
            }
        }
        None
    }

    /// Find RAN UE by AMF UE NGAP ID
    pub fn ran_ue_find_by_amf_ue_ngap_id(&self, amf_ue_ngap_id: u64) -> Option<RanUe> {
        let ran_ue_list = self.ran_ue_list.read().ok()?;
        for ran_ue in ran_ue_list.values() {
            if ran_ue.amf_ue_ngap_id == amf_ue_ngap_id {
                return Some(ran_ue.clone());
            }
        }
        None
    }

    /// Find RAN UE by index
    pub fn ran_ue_find_by_index(&self, index: u32) -> Option<RanUe> {
        let ran_ue_list = self.ran_ue_list.read().ok()?;
        for ran_ue in ran_ue_list.values() {
            if ran_ue.index == index {
                return Some(ran_ue.clone());
            }
        }
        None
    }

    /// Update RAN UE in the context
    pub fn ran_ue_update(&self, ran_ue: &RanUe) -> bool {
        let mut ran_ue_list = self.ran_ue_list.write().unwrap();
        if let Some(existing) = ran_ue_list.get_mut(&ran_ue.id) {
            *existing = ran_ue.clone();
            return true;
        }
        false
    }

    /// Switch RAN UE to a new gNB (for handover)
    pub fn ran_ue_switch_to_gnb(&self, ran_ue_id: u64, new_gnb_id: u64) -> bool {
        let mut ran_ue_list = self.ran_ue_list.write().unwrap();
        if let Some(ran_ue) = ran_ue_list.get_mut(&ran_ue_id) {
            ran_ue.gnb_id = new_gnb_id;
            return true;
        }
        false
    }

    /// Get number of RAN UEs
    pub fn ran_ue_count(&self) -> usize {
        self.ran_ue_list.read().map(|l| l.len()).unwrap_or(0)
    }

    // ========================================================================
    // AMF UE Management
    // ========================================================================

    /// Add a new AMF UE
    pub fn amf_ue_add(&self, ran_ue_id: u64) -> Option<AmfUe> {
        let mut amf_ue_list = self.amf_ue_list.write().ok()?;

        if amf_ue_list.len() >= self.max_num_of_ue {
            log::error!("Maximum number of UEs [{}] reached", self.max_num_of_ue);
            return None;
        }

        // ONE id space for every UE this AMF holds (#600). An NGAP-created UE is keyed by
        // its AMF UE NGAP ID, in `ue_store` and in the session list alike, and that id comes
        // from `next_amf_ue_ngap_id`. A UE created here -- an inter-AMF relocation
        // (`/relocate`, CreateUEContext), a context transfer -- is published into the SAME
        // `ue_store` under `amf_ue.id` and its sessions are recorded under it. A second
        // counter also starting at 1 handed out ids the NGAP side had already used: the
        // relocated UE overwrote a live NGAP UE's context and inherited its PDU sessions.
        // TS 38.413 §9.3.3.1: the AMF UE NGAP ID uniquely identifies the UE association
        // within the AMF, so the AMF has one UE identity space, and this draws from it.
        let id = self.next_amf_ue_ngap_id();
        let mut amf_ue = AmfUe::new(id, ran_ue_id);
        // Wave-6 H9 runtime canary: newly created UEs adopt the process-wide
        // NAS-security setting (default OFF → legacy byte-for-byte path).
        amf_ue.use_nextgcore_nas_security = nas_security_canary();
        amf_ue_list.insert(id, amf_ue.clone());

        log::debug!("AMF UE added (id={id})");
        Some(amf_ue)
    }

    /// Remove an AMF UE by ID
    pub fn amf_ue_remove(&self, id: u64) -> Option<AmfUe> {
        let removed = {
            let mut amf_ue_list = self.amf_ue_list.write().ok()?;
            let mut suci_hash = self.suci_hash.write().ok()?;

            let amf_ue = amf_ue_list.remove(&id)?;
            if let Some(ref suci) = amf_ue.suci {
                suci_hash.remove(suci);
            }
            amf_ue
        };

        // Remove all sessions for this UE (locks taken after the UE guards
        // above are dropped — never nested)
        self.sess_remove_all_for_ue(id);

        // Drop N1N2 message subscriptions + the fallback LCS correlation for
        // this UE so the uplink notify registry cannot leak across UE-context
        // lifetimes (TS 29.518 §5.2.2.6 — subscription lifetime is bound to
        // the UE context)
        if let Some(ref supi) = removed.supi {
            self.n1n2_subscriptions_remove_for_ue(supi);
            self.lcs_correlation_remove(supi);
            self.lcs_uplink_routes_remove(supi);
        }

        log::debug!("AMF UE removed (id={id})");
        Some(removed)
    }

    /// Remove all AMF UEs
    pub fn amf_ue_remove_all(&self) {
        if let (Ok(mut amf_ue_list), Ok(mut suci_hash)) =
            (self.amf_ue_list.write(), self.suci_hash.write())
        {
            amf_ue_list.clear();
            suci_hash.clear();
        }

        // Clear sessions
        if let Ok(mut sess_list) = self.sess_list.write() {
            sess_list.clear();
        }

        // Clear the N1N2 uplink notify registry + LCS correlation fallbacks
        if let Ok(mut subs) = self.n1n2_subscriptions.write() {
            subs.clear();
        }
        if let Ok(mut corr) = self.lcs_correlations.write() {
            corr.clear();
        }
        if let Ok(mut routes) = self.lcs_uplink_routes.write() {
            routes.clear();
        }
    }

    /// Find AMF UE by pool ID
    pub fn amf_ue_find_by_id(&self, id: u64) -> Option<AmfUe> {
        let amf_ue_list = self.amf_ue_list.read().ok()?;
        amf_ue_list.get(&id).cloned()
    }

    // Lock-order note: the setters (amf_ue_set_suci/set_supi/update_guti)
    // acquire amf_ue_list BEFORE the hash map. The finders below must never
    // hold the hash lock while acquiring amf_ue_list (ABBA deadlock observed
    // under concurrent SBI handlers): copy the id out, drop the hash guard,
    // then lock the list.

    /// Find AMF UE by SUCI
    pub fn amf_ue_find_by_suci(&self, suci: &str) -> Option<AmfUe> {
        let id = {
            let suci_hash = self.suci_hash.read().ok()?;
            suci_hash.get(suci).copied()
        }?;
        let amf_ue_list = self.amf_ue_list.read().ok()?;
        amf_ue_list.get(&id).cloned()
    }

    /// Record the RAT of the node on `association_id` (#997 review m2).
    pub fn association_rat_set(&self, association_id: u64, rat: RatType) {
        if let Ok(mut m) = self.association_rat.write() {
            m.insert(association_id, rat);
        }
    }

    /// Forget a closed association's RAT.
    pub fn association_rat_remove(&self, association_id: u64) {
        if let Ok(mut m) = self.association_rat.write() {
            m.remove(&association_id);
        }
    }

    /// The RAT of the node serving the UE `amf_ue_ngap_id`, from the association its
    /// live record is bound to (NR when either is unknown).
    pub fn serving_rat_of_ue(&self, amf_ue_ngap_id: u64) -> RatType {
        let Some(association_id) = self
            .ue_store
            .get(amf_ue_ngap_id)
            .map(|s| s.association_id())
        else {
            return RatType::default();
        };
        self.rat_of_association(association_id)
    }

    /// The RAT of the node with this association (NR when it is unknown).
    pub fn rat_of_association(&self, association_id: u64) -> RatType {
        self.association_rat
            .read()
            .ok()
            .and_then(|m| m.get(&association_id).copied())
            .unwrap_or_default()
    }

    /// The live-UE store, shared rather than copied (#341).
    ///
    /// `NgapServer` takes this at construction so the NGAP receive loop and every
    /// Namf handler are looking at ONE map. Handing out the `Arc` rather than a
    /// guard is deliberate: the NGAP path is `async`, and a guard on a
    /// `std::sync::RwLock` cannot cross an `.await`.
    pub fn ue_store(&self) -> Arc<crate::ue_store::UeStore<crate::ngap_path::UeNasContext>> {
        Arc::clone(&self.ue_store)
    }

    /// Publish a UE into the live store so the Namf surface can resolve it (#341).
    ///
    /// The counterpart of [`AmfContext::amf_ue_find_by_supi`]: a UE that is only in
    /// `amf_ue_list` is invisible to the derived resolvers, because those read the
    /// live store. Anything that creates a UE outside the NGAP registration path
    /// -- a test fixture, an inter-AMF context transfer -- has to come through
    /// here or it will 404 exactly as the pre-#341 code did.
    pub fn amf_ue_publish(&self, amf_ue: &AmfUe, ran_ue_ngap_id: u32, association_id: u64) {
        self.ue_store.insert(
            amf_ue.id,
            crate::ngap_path::UeNasContext::published(
                amf_ue.clone(),
                ran_ue_ngap_id,
                association_id,
            ),
        );
    }

    /// Withdraw a UE from the live store, the inverse of
    /// [`AmfContext::amf_ue_publish`] (#74).
    ///
    /// Required by the inter-AMF release operations (`/release`,
    /// `/cancel-relocate`): `amf_ue_remove` clears `amf_ue_list`, but the derived
    /// resolvers read `ue_store`, so a release that only removed from the list would
    /// leave the Namf surface still resolving a context the peer had released. That is
    /// the #341 defect in reverse — and worse, because acting on a released context
    /// means acting on a UE another AMF now serves.
    pub fn amf_ue_unpublish(&self, amf_ue_id: u64) {
        self.ue_store.remove(amf_ue_id);
    }

    /// Find AMF UE by SUPI.
    ///
    /// **Resolves against the live store (#341), derived rather than indexed.**
    /// This used to read `supi_hash`, whose only writer was `amf_ue_set_supi`,
    /// whose only callers were tests -- so this returned `None` for every UE that
    /// had actually registered over NGAP, and `find_ue_by_context_id` in
    /// `namf_server` turned that into `404 CONTEXT_NOT_FOUND`. The scan is O(n)
    /// per SBI request against O(1) through an index that could disagree with the
    /// map it indexed; see `ue_store`'s module docs for why that trade is the
    /// right way round here.
    pub fn amf_ue_find_by_supi(&self, supi: &str) -> Option<AmfUe> {
        self.ue_store
            .find_by_supi(supi)
            .map(|(_, ue)| ue.amf_ue().clone())
    }

    /// Find AMF UE by 5G-GUTI.
    ///
    /// Derived from the live store for the same reason as
    /// [`AmfContext::amf_ue_find_by_supi`]. This is the resolver #69's criteria 1
    /// and 2 need: a Service Request from CM-IDLE arrives carrying a 5G-GUTI and
    /// nothing else, so a GUTI index that is never written in production means an
    /// idle UE can never be resolved at all.
    pub fn amf_ue_find_by_guti(&self, guti: &Guti5gs) -> Option<AmfUe> {
        self.ue_store
            .find_by_guti(guti)
            .map(|(_, ue)| ue.amf_ue().clone())
    }

    /// Find an AMF UE by the **4G-GUTI** an MME sends over N26 (#347, criterion 5).
    ///
    /// TS 23.003 §2.10.2.1.3 (`23003-k00.txt:2545-2551`), in full:
    ///
    /// > A new MME attempts to retrieve information regarding the UE, e.g. the IMSI,
    /// > from the old AMF. In order to find the UE context, the AMF needs to map the
    /// > GUTI (sent by the MME) to create the 5G-GUTI and compare it with the stored
    /// > 5G-GUTI.
    ///
    /// # Two lookups, because "the stored 5G-GUTI" is stored two ways
    ///
    /// 1. **The native 5G-GUTI, mapped forward.** Every live UE's `current_guti` is
    ///    mapped *into* the EPS space with
    ///    [`nextgcore_nas::interworking::five_g_guti_to_eps_guti`] and compared. This is
    ///    the lookup §2.10.2.1.3 describes, and it is the one that matters for a 5GS→EPS
    ///    move: a UE that registered natively on 5GS and has now walked into E-UTRAN has
    ///    a native 5G-GUTI and nothing else.
    /// 2. **A recorded [`AmfUe::mapped_eps_guti`].** #116 stores the 4G-GUTI recovered on
    ///    an EPS→5GS registration precisely so that identity survives instead of being
    ///    flattened into `old_guti`. A UE that came *from* EPS and bounces back is found
    ///    here.
    ///
    /// Lookup 1 alone would be incomplete, and **lookup 2 alone would find nothing at
    /// all** in the common case, because `mapped_eps_guti` is `None` for every natively
    /// registered UE. #347's criterion 5 asks for "a reader" of that field, and a reader
    /// that could only ever match a returning UE would satisfy the letter of it while
    /// leaving the procedure non-functional — the "correct but unreachable" defect
    /// reached by satisfying a criterion too literally.
    ///
    /// # Why the comparison happens in the EPS space
    ///
    /// The mapping is a bijection (see
    /// [`nextgcore_nas::interworking::five_g_guti_to_eps_guti`]), so reverse-mapping the
    /// incoming GUTI and comparing 5G-GUTIs would be equally correct. Comparing *forward*
    /// keeps in use the same direction of the mapping the UE itself computed (§2.10.2.1.2,
    /// "Mapping in the UE"), so an asymmetry could not hide behind two functions agreeing
    /// with each other — the self-consistency trap #116's own tests call out.
    ///
    /// A linear scan, like [`AmfContext::amf_ue_find_by_pending_guti`]: the query cannot
    /// be indexed, because the stored key is a 5G-GUTI and the query is its image under a
    /// mapping, so an index would have to be a second copy of every identity kept in step
    /// with the first.
    pub fn amf_ue_find_by_mapped_eps_guti(
        &self,
        guti: &nextgcore_nas::eps::types::EpsGuti,
    ) -> Option<AmfUe> {
        use nextgcore_nas::interworking::five_g_guti_to_eps_guti;

        // A zero M-TMSI never matches: TS 23.003 reserves the all-zeros TMSI, so it is the
        // unset value and matching it would resolve every default-GUTI UE to one query.
        // Same guard and same reason as `amf_ue_find_by_pending_guti`.
        if guti.m_tmsi == 0 {
            return None;
        }

        let holds = |ue: &AmfUe| {
            // 1. The native 5G-GUTI, mapped forward into the EPS space.
            if ue.current_guti.tmsi != 0 {
                let mapped = five_g_guti_to_eps_guti(&nextgcore_nas::fiveg::types::FiveGGuti {
                    plmn_id: crate::gmm_build::to_nextgcore_plmn(&ue.current_guti.plmn_id),
                    amf_region_id: ue.current_guti.amf_region_id,
                    amf_set_id: ue.current_guti.amf_set_id,
                    amf_pointer: ue.current_guti.amf_pointer,
                    tmsi: ue.current_guti.tmsi,
                });
                if &mapped == guti {
                    return true;
                }
            }

            // 2. A 4G-GUTI this UE arrived with, recorded by #116.
            ue.mapped_eps_guti.as_ref() == Some(guti)
        };
        // #2370 review R2 B1: a provisional copy is not the UE (yet).
        self.ue_store
            .find_matching(|record| !record.is_provisional() && holds(record.amf_ue()))
            .map(|(_, record)| record.amf_ue)
    }

    /// Find an AMF UE by a 5G-GUTI this AMF issued but the UE has not yet
    /// acknowledged (#352, TS 24.501 §5.4.4.6 b)-1)).
    ///
    /// After an aborted GUTI reallocation the spec keeps BOTH identities valid —
    /// "the old and the new 5G-GUTI shall be considered as valid until the old
    /// 5G-GUTI can be considered as invalid by the AMF" — because the
    /// CONFIGURATION UPDATE COMPLETE may simply have been lost and the UE may
    /// already have adopted the new one. `next_guti` is where the unacknowledged
    /// identity lives, so this is the resolver for that window.
    ///
    /// **Separate from [`AmfContext::amf_ue_find_by_guti`] on purpose.** A single
    /// resolver accepting either would hide *which* identity matched, and
    /// §5.4.4.6 b)-1) ii) requires knowing: the AMF "shall consider the new
    /// 5G-GUTI as valid if it is used by the UE", i.e. the match determines which
    /// identity survives and which becomes invalid. A caller that cannot tell them
    /// apart cannot perform that commit.
    ///
    /// A zero `next_guti.tmsi` never matches: that is the unset value (TS 23.003
    /// reserves the all-zeros 5G-TMSI), so matching it would resolve every UE with
    /// no reallocation in flight to the same query.
    pub fn amf_ue_find_by_pending_guti(&self, guti: &Guti5gs) -> Option<AmfUe> {
        if guti.tmsi == 0 {
            return None;
        }
        self.ue_store
            .find_matching(|ue| !ue.is_provisional() && ue.amf_ue().next_guti == *guti)
            .map(|(_, ue)| ue.amf_ue)
    }

    /// Set SUCI for an AMF UE
    pub fn amf_ue_set_suci(&self, id: u64, suci: &str) -> bool {
        let mut amf_ue_list = self.amf_ue_list.write().unwrap();
        let mut suci_hash = self.suci_hash.write().unwrap();

        if let Some(amf_ue) = amf_ue_list.get_mut(&id) {
            // Remove old SUCI from hash
            if let Some(ref old_suci) = amf_ue.suci {
                suci_hash.remove(old_suci);
            }
            // Set new SUCI
            amf_ue.suci = Some(suci.to_string());
            suci_hash.insert(suci.to_string(), id);
            return true;
        }
        false
    }

    /// Update AMF UE in the context, writing THROUGH to the live store (#341).
    ///
    /// The write-through is the point, and its absence was a real defect found by
    /// the EBI tests: every Namf handler that mutates a UE reads it back through
    /// `amf_ue_find_by_supi`, which now resolves against the live store. A handler
    /// that wrote only `amf_ue_list` would have its own mutation invisible to its
    /// own next read -- an EBI assignment would be allocated, stored nowhere the
    /// resolver looks, and handed out a second time.
    ///
    /// Only the `AmfUe` is replaced: the live record's NAS/registration fields
    /// (`retx`, `gmm_fsm`, the serving association) belong to the NGAP path and are
    /// not the SBI layer's to overwrite.
    pub fn amf_ue_update(&self, amf_ue: &AmfUe) -> bool {
        let in_list = {
            let mut amf_ue_list = self.amf_ue_list.write().unwrap();
            match amf_ue_list.get_mut(&amf_ue.id) {
                Some(existing) => {
                    *existing = amf_ue.clone();
                    true
                }
                None => false,
            }
        };
        // Taken after the list guard is dropped, never nested -- the same
        // never-nest rule `amf_ue_remove` follows.
        let in_store = self
            .ue_store
            .with_mut(amf_ue.id, |ue| ue.amf_ue = amf_ue.clone())
            .is_some();
        in_list || in_store
    }

    /// Change the fields `f` writes on UE `amf_ue_id`, in place, and return what `f`
    /// returned; `None` when there is no such UE.
    ///
    /// For a UE of the live store `f` runs on the live record under the store's lock, so
    /// it decides on the current state and nothing written meanwhile is lost: not another
    /// request's EBIs, and not a NAS COUNT the NGAP task advanced. [`Self::amf_ue_update`]
    /// writes a whole copy back and is only for a UE nobody else can write yet.
    ///
    /// `f` must not use the store or the UE list again and must not block.
    pub fn amf_ue_with_mut<R>(&self, amf_ue_id: u64, f: impl FnOnce(&mut AmfUe) -> R) -> Option<R> {
        // The list is held across the store access, so its copy is never older than an
        // earlier call's. The order is always list, then store.
        let mut list = self.amf_ue_list.write().unwrap_or_else(|e| e.into_inner());
        let mut f = Some(f);
        let live = self.ue_store.with_mut(amf_ue_id, |ue| {
            let result = f.take().map(|f| f(&mut ue.amf_ue));
            (result, ue.amf_ue.clone())
        });
        if let Some((result, now)) = live {
            if let Some(listed) = list.get_mut(&amf_ue_id) {
                *listed = now;
            }
            return result;
        }
        let listed = list.get_mut(&amf_ue_id)?;
        f.take().map(|f| f(listed))
    }

    /// Associate AMF UE with RAN UE
    pub fn amf_ue_associate_ran_ue(&self, amf_ue_id: u64, ran_ue_id: u64) -> bool {
        let mut amf_ue_list = self.amf_ue_list.write().unwrap();
        let mut ran_ue_list = self.ran_ue_list.write().unwrap();

        if let (Some(amf_ue), Some(ran_ue)) = (
            amf_ue_list.get_mut(&amf_ue_id),
            ran_ue_list.get_mut(&ran_ue_id),
        ) {
            amf_ue.ran_ue_id = ran_ue_id;
            ran_ue.amf_ue_id = amf_ue_id;
            return true;
        }
        false
    }

    /// Deassociate AMF UE from RAN UE
    pub fn amf_ue_deassociate_ran_ue(&self, amf_ue_id: u64, ran_ue_id: u64) -> bool {
        let mut amf_ue_list = self.amf_ue_list.write().unwrap();
        let mut ran_ue_list = self.ran_ue_list.write().unwrap();

        if let Some(amf_ue) = amf_ue_list.get_mut(&amf_ue_id) {
            amf_ue.ran_ue_id = NEXTGCORE_INVALID_POOL_ID;
        }
        if let Some(ran_ue) = ran_ue_list.get_mut(&ran_ue_id) {
            ran_ue.amf_ue_id = NEXTGCORE_INVALID_POOL_ID;
        }
        true
    }

    /// Get number of AMF UEs
    /// #1819: the ids of every AMF UE, for an any-UE PERIODIC LOCATION_REPORT.
    pub fn amf_ue_ids(&self) -> Vec<u64> {
        self.amf_ue_list
            .read()
            .map(|l| l.keys().copied().collect())
            .unwrap_or_default()
    }

    /// The length of the list, which has not the UEs that registered over NGAP.
    #[cfg(test)]
    fn amf_ue_count(&self) -> usize {
        self.amf_ue_list.read().map(|l| l.len()).unwrap_or(0)
    }

    // ========================================================================
    // Session Management
    // ========================================================================

    /// This AMF's default S-NSSAI (#920 follow-up): the first configured S-NSSAI with a
    /// slice, else SST 1 (eMBB, TS 23.501 §5.15.2.2). SST 0 is not a standardised value
    /// -- it is what a record whose writer had no S-NSSAI holds -- so it is never the
    /// default, and an AMF with no `plmn_support` still names a slice a gNB can admit.
    pub fn default_s_nssai(&self) -> SNssai {
        self.plmn_support
            .iter()
            .flat_map(|p| p.s_nssai.iter())
            .find(|s| s.sst != 0)
            .cloned()
            .unwrap_or(SNssai { sst: 1, sd: None })
    }

    /// #2033: the S-NSSAI emergency services use, from the Emergency Configuration Data
    /// (TS 23.501 §5.16.4.1), else this AMF's [default](Self::default_s_nssai).
    pub fn emergency_s_nssai(&self) -> SNssai {
        self.emergency_s_nssai
            .clone()
            .filter(|s| s.sst != 0)
            .unwrap_or_else(|| self.default_s_nssai())
    }

    /// #2033: the Allowed NSSAI an NGAP message for `ue` carries. TS 38.413 makes it
    /// mandatory, SIZE(1..8), in the Initial Context Setup Request and the Handover
    /// Request; an unauthenticated emergency UE has none (TS 23.502 §4.12.2.3: "The AMF
    /// shall not send the Allowed NSSAI in the Registration Accept message"), so NGAP
    /// names the emergency S-NSSAI while the NAS Accept still omits the IE. It used to
    /// be the empty list, which does not encode: the UE never got its Accept. A UE that no
    /// slice is left for (#3912) has none either, until it registers again.
    pub fn ngap_allowed_nssai(&self, ue: &AmfUe) -> Vec<SNssai> {
        let has_none = ue.unauthenticated_emergency || ue.no_slice_left;
        if ue.allowed_nssai.is_empty() && has_none {
            return vec![self.emergency_s_nssai()];
        }
        ue.allowed_nssai.clone()
    }

    /// `candidate`, unless it is missing or names SST 0 (no slice), in which case the
    /// [default](Self::default_s_nssai) (#920 follow-up). Every writer of a session's
    /// S-NSSAI goes through this, so SST 0 never reaches NGAP or NAS from a record.
    pub fn usable_s_nssai(&self, candidate: Option<SNssai>) -> SNssai {
        candidate
            .filter(|s| s.sst != 0)
            .unwrap_or_else(|| self.default_s_nssai())
    }

    /// Add a new session for an AMF UE
    pub fn sess_add(&self, amf_ue_id: u64, psi: u8) -> Option<AmfSess> {
        let mut sess_list = self.sess_list.write().ok()?;

        if sess_list.len() >= self.max_num_of_sess {
            log::error!(
                "Maximum number of sessions [{}] reached",
                self.max_num_of_sess
            );
            return None;
        }

        let id = self.next_sess_id.fetch_add(1, Ordering::SeqCst) as u64;
        let sess = AmfSess::new(id, amf_ue_id, psi);
        sess_list.insert(id, sess.clone());

        log::debug!("[ue_id={amf_ue_id}, psi={psi}] AMF session added (id={id})");
        Some(sess)
    }

    /// Remove a session by ID
    pub fn sess_remove(&self, id: u64) -> Option<AmfSess> {
        let mut sess_list = self.sess_list.write().ok()?;

        if let Some(sess) = sess_list.remove(&id) {
            log::debug!(
                "[ue_id={}, psi={}] AMF session removed (id={})",
                sess.amf_ue_id,
                sess.psi,
                id
            );
            return Some(sess);
        }
        None
    }

    /// Remove all sessions for an AMF UE
    fn sess_remove_all_for_ue(&self, amf_ue_id: u64) {
        if let Ok(mut sess_list) = self.sess_list.write() {
            sess_list.retain(|_, sess| sess.amf_ue_id != amf_ue_id);
        }
    }

    /// Find session by ID
    pub fn sess_find_by_id(&self, id: u64) -> Option<AmfSess> {
        let sess_list = self.sess_list.read().ok()?;
        sess_list.get(&id).cloned()
    }

    /// Find session by PSI for an AMF UE
    pub fn sess_find_by_psi(&self, amf_ue_id: u64, psi: u8) -> Option<AmfSess> {
        let sess_list = self.sess_list.read().ok()?;
        for sess in sess_list.values() {
            if sess.amf_ue_id == amf_ue_id && sess.psi == psi {
                return Some(sess.clone());
            }
        }
        None
    }

    /// Find session by DNN for an AMF UE
    pub fn sess_find_by_dnn(&self, amf_ue_id: u64, dnn: &str) -> Option<AmfSess> {
        let sess_list = self.sess_list.read().ok()?;
        for sess in sess_list.values() {
            if sess.amf_ue_id == amf_ue_id && sess.dnn.as_deref() == Some(dnn) {
                return Some(sess.clone());
            }
        }
        None
    }

    /// Update session in the context
    pub fn sess_update(&self, sess: &AmfSess) -> bool {
        let mut sess_list = self.sess_list.write().unwrap();
        if let Some(existing) = sess_list.get_mut(&sess.id) {
            *existing = sess.clone();
            return true;
        }
        false
    }

    /// Get number of sessions
    pub fn sess_count(&self) -> usize {
        self.sess_list.read().map(|l| l.len()).unwrap_or(0)
    }

    /// Move every session of a UE to a new owning id (#518).
    ///
    /// A CM-IDLE UE returning with a Service Request gets a fresh AMF-UE-NGAP-ID
    /// (TS 38.413 §8.6.1), and the NGAP layer keys its sessions by that id, so
    /// without this the UE's PDU sessions would be orphaned under the old one.
    /// Returns how many sessions moved.
    pub fn sess_rekey_ue(&self, old_amf_ue_id: u64, new_amf_ue_id: u64) -> usize {
        let Ok(mut sess_list) = self.sess_list.write() else {
            return 0;
        };
        let mut moved = 0;
        for sess in sess_list.values_mut() {
            if sess.amf_ue_id == old_amf_ue_id {
                sess.amf_ue_id = new_amf_ue_id;
                moved += 1;
            }
        }
        moved
    }

    /// Run `change` on every session of a UE.
    pub(crate) fn sess_for_ue_with_mut(&self, amf_ue_id: u64, change: impl FnMut(&mut AmfSess)) {
        let mut sessions = self.sess_list.write().unwrap_or_else(|e| e.into_inner());
        let of_ue = sessions.values_mut().filter(|s| s.amf_ue_id == amf_ue_id);
        of_ue.for_each(change);
    }

    /// Every session in the table (#756's orphan sweep).
    pub fn sess_list_snapshot(&self) -> Vec<AmfSess> {
        match self.sess_list.read() {
            Ok(l) => l.values().cloned().collect(),
            Err(e) => e.into_inner().values().cloned().collect(),
        }
    }

    /// Get sessions for an AMF UE
    pub fn sess_list_for_ue(&self, amf_ue_id: u64) -> Vec<AmfSess> {
        let sess_list = self.sess_list.read().unwrap();
        sess_list
            .values()
            .filter(|sess| sess.amf_ue_id == amf_ue_id)
            .cloned()
            .collect()
    }

    // ========================================================================
    // Paging Management (TS 23.502 4.2.3.3)
    // ========================================================================

    /// Set the payload container type a queued paging context's pending N1 is
    /// delivered in (#540). No-op when no paging is queued for the UE.
    pub fn paging_set_n1_container_type(&self, amf_ue_ngap_id: u64, container_type: u8) {
        if let Ok(mut paging_map) = self.paging_map.write() {
            if let Some(ctx) = paging_map.get_mut(&amf_ue_ngap_id) {
                ctx.pending_n1_container_type = container_type;
            }
        }
    }

    /// Test-only enforcement of [`PAGING_MAP_TEST_LOCK`] (#1709 review, as #1619 does
    /// for the paging strategy): adding to or pumping the GLOBAL context's paging map
    /// panics when nobody holds the lock, so a test that misses it fails on its own,
    /// deterministically when it runs alone. A local `AmfContext::new()` is exempt.
    /// Test-only: whether `self` is the process-global context (not a local
    /// `AmfContext::new()`), identified by the address of its paging map (#1974).
    #[cfg(test)]
    fn is_global_context(&self) -> bool {
        GLOBAL_PAGING_MAP_ADDR.get().copied() == Some(std::ptr::addr_of!(self.paging_map) as usize)
    }

    /// Test-only enforcement of the lock declared for one of the GLOBAL context's
    /// NGAP-task queues (#1974, as [`Self::assert_paging_map_lock_held`] does for the
    /// paging map): enqueuing on or draining the queue panics when nobody holds
    /// `lock`. A drain takes EVERY queued item, so a test that enqueues without the
    /// lock has its item taken, and sent on a sibling's server, by a sibling's drain
    /// (seen as `an_unbound_ue_context_is_not_connected`'s "nothing is sent" and
    /// `a_setup_that_does_not_go_out_rolls_the_activation_back`'s injected send
    /// failure spent on a sibling's transfer). With this check such a test fails on
    /// its own, deterministically. A local `AmfContext::new()` is exempt.
    #[cfg(test)]
    #[track_caller]
    fn assert_queue_lock_held(&self, lock: &tokio::sync::Mutex<()>, queue: &str) {
        if self.is_global_context() && lock.try_lock().is_ok() {
            panic!(
                "the global {queue} was used with its test lock free: take the lock \
                 declared for it in this test (#1974)"
            );
        }
    }

    #[cfg(test)]
    #[track_caller]
    fn assert_paging_map_lock_held(&self) {
        let global = GLOBAL_PAGING_MAP_ADDR.get().copied();
        let this = std::ptr::addr_of!(self.paging_map) as usize;
        if global == Some(this) && PAGING_MAP_TEST_LOCK.try_lock().is_ok() {
            panic!(
                "the global paging map was used with PAGING_MAP_TEST_LOCK free: take it in \
                 this test (#1693)"
            );
        }
    }

    /// Queue page `ctx` for its UE, as one check-and-insert under the paging-map
    /// write lock (#1837). Returns `false`, and queues nothing, when a page that
    /// holds a transfer ([`PagingContext::holds_transfer`]) is already queued for
    /// the UE: that page's N1/N2 and failure-notify URI are never overwritten, and
    /// the caller refuses its own transfer (TS 23.502 §4.2.3.3 step 3b, TS 29.518
    /// §5.2.2.3.1: 409 HIGHER_PRIORITY_REQUEST_ONGOING, #749). Before #1837 the
    /// check ran first, outside the lock, and two transfers racing past it both
    /// queued, the second replacing the first.
    ///
    /// A page that holds no transfer of its own, location-only (#1760) or started by
    /// a positioning transfer ([`PagingContext::positioning_only`], #1858), is taken
    /// over, and what it carries is moved to `ctx` under the same lock (#1760
    /// review): its LOCATION_REPORT subscriptions
    /// (`location_report_subs`), so none is left waiting on a page that no longer
    /// exists; its `answered_by`, so a page a REGISTRATION REQUEST already answered
    /// is not sent again and is still taken by its Accept (#1102); and the
    /// positioning transfers that joined or started it (`joined_transfers`, #1837,
    /// #1858), so each is still told if the page fails. The page is replaced in
    /// place under the lock, so the NGAP task's held positioning downlinks, which
    /// wait while a page exists for the UE, keep waiting and go out once the UE
    /// answers the new page.
    pub fn paging_add(&self, mut ctx: PagingContext) -> bool {
        #[cfg(test)]
        self.assert_paging_map_lock_held();
        let mut paging_map = match self.paging_map.write() {
            Ok(m) => m,
            Err(e) => e.into_inner(),
        };
        let id = ctx.amf_ue_ngap_id;
        if paging_map
            .get(&id)
            .is_some_and(PagingContext::holds_transfer)
        {
            log::info!(
                "[UE NGAP ID: {id}] a page holding another transfer is already queued; \
                 this one is not queued"
            );
            return false;
        }
        log::info!(
            "[UE NGAP ID: {}] Paging initiated (TMSI: 0x{:08x}, TAC: {})",
            id,
            ctx.tmsi,
            ctx.tac
        );
        if let Some(old) = paging_map.remove(&id) {
            for sub in old.location_report_subs {
                if !ctx.location_report_subs.contains(&sub) {
                    ctx.location_report_subs.push(sub);
                }
            }
            if ctx.answered_by.is_none() {
                ctx.answered_by = old.answered_by;
            }
            for joined in old.joined_transfers {
                ctx.join_transfer(joined);
            }
            ctx.ended = ctx.ended.or(old.ended);
            log::info!(
                "[UE NGAP ID: {id}] the new page takes over the {} one",
                if old.positioning_only {
                    "positioning-only"
                } else {
                    "location-only"
                }
            );
        }
        paging_map.insert(id, ctx);
        true
    }

    /// #1837: join-or-create for a transfer whose payloads do not live in the
    /// paging context (a positioning transfer: the NGAP task holds its LPP/NRPPa
    /// until the UE is connected), as one operation under the paging-map write lock.
    ///
    /// - A page already queued for the UE (any kind) is joined and not replaced:
    ///   it brings the UE back just the same. `ctx`'s failure-notify URI is kept on
    ///   it as a [`JoinedTransfer`], so a failed page notifies this requester too
    ///   (TS 29.518 §5.2.2.3.1, TS 23.502 §4.2.3.3 step 4c). [`PagingJoin::Joined`].
    /// - With no page, `ctx` is queued, [`PagingContext::positioning_only`], with its
    ///   failure-notify URI kept as its first joined transfer (so an SM transfer that
    ///   takes the page over keeps it, #1858). [`PagingJoin::Started`].
    /// - A page already holding [`MAX_JOINED_TRANSFERS`] joined requesters takes no
    ///   more: [`PagingJoin::Full`], and nothing changes.
    pub fn paging_join_or_add_transfer(&self, mut ctx: PagingContext) -> PagingJoin {
        #[cfg(test)]
        self.assert_paging_map_lock_held();
        let mut paging_map = match self.paging_map.write() {
            Ok(m) => m,
            Err(e) => e.into_inner(),
        };
        let id = ctx.amf_ue_ngap_id;
        if let Some(page) = paging_map.get_mut(&id) {
            let Some(uri) = ctx.failure_notify_uri else {
                return PagingJoin::Joined;
            };
            let joined = JoinedTransfer {
                failure_notify_uri: uri,
                n1n2_msg_data_uri: ctx.n1n2_msg_data_uri,
            };
            if page.join_transfer(joined) {
                log::info!("[UE NGAP ID: {id}] a transfer joined the page already queued");
                return PagingJoin::Joined;
            }
            return PagingJoin::Full;
        }
        log::info!(
            "[UE NGAP ID: {}] Paging initiated (TMSI: 0x{:08x}, TAC: {})",
            id,
            ctx.tmsi,
            ctx.tac
        );
        ctx.positioning_only = true;
        if let Some(uri) = ctx.failure_notify_uri.take() {
            ctx.joined_transfers.push(JoinedTransfer {
                failure_notify_uri: uri,
                n1n2_msg_data_uri: ctx.n1n2_msg_data_uri.clone(),
            });
        }
        paging_map.insert(id, ctx);
        PagingJoin::Started
    }

    /// #1760 review: join-or-create, as one operation under the paging-map write
    /// lock. `subscription_id`'s first LOCATION_REPORT waits on the page queued for
    /// `ctx`'s UE when there is one (`true`, `ctx` is dropped). Otherwise `ctx`,
    /// which must be a [`PagingContext::location_only`] page, is queued with it
    /// (`false`). No page another task queues meanwhile is overwritten.
    pub fn paging_join_or_add_location(
        &self,
        mut ctx: PagingContext,
        subscription_id: &str,
    ) -> bool {
        #[cfg(test)]
        self.assert_paging_map_lock_held();
        let mut paging_map = match self.paging_map.write() {
            Ok(m) => m,
            Err(e) => e.into_inner(),
        };
        if let Some(page) = paging_map.get_mut(&ctx.amf_ue_ngap_id) {
            if !page
                .location_report_subs
                .iter()
                .any(|s| s == subscription_id)
            {
                page.location_report_subs.push(subscription_id.to_string());
            }
            return true;
        }
        log::info!(
            "[UE NGAP ID: {}] Paging initiated for a first LOCATION_REPORT (TMSI: 0x{:08x}, \
             TAC: {})",
            ctx.amf_ue_ngap_id,
            ctx.tmsi,
            ctx.tac
        );
        ctx.location_only = true;
        ctx.location_report_subs = vec![subscription_id.to_string()];
        paging_map.insert(ctx.amf_ue_ngap_id, ctx);
        false
    }

    /// Wait for the end of the page queued for `ctx`'s UE (#2827, #2828), or of `ctx`,
    /// which is queued when there is none: the second value is whether it was.
    pub fn paging_join_or_add_waiter(
        &self,
        mut ctx: PagingContext,
    ) -> (tokio::sync::watch::Receiver<PageEnd>, bool) {
        #[cfg(test)]
        self.assert_paging_map_lock_held();
        let mut paging_map = self.paging_map.write().unwrap_or_else(|e| e.into_inner());
        let started = !paging_map.contains_key(&ctx.amf_ue_ngap_id);
        // It holds no transfer, so it never makes one be refused.
        ctx.location_only = true;
        let end = paging_map
            .entry(ctx.amf_ue_ngap_id)
            .or_insert(ctx)
            .ended
            .get_or_insert_with(|| tokio::sync::watch::channel(PageEnd::Running))
            .1
            .clone();
        (end, started)
    }

    /// #749, #1760 review: whether a page queued for the UE holds a transfer, which
    /// a second transfer must not overwrite. A [`PagingContext::location_only`] page
    /// does not.
    pub fn paging_holds_transfer(&self, amf_ue_ngap_id: u64) -> bool {
        self.paging_map
            .read()
            .ok()
            .and_then(|m| m.get(&amf_ue_ngap_id).map(PagingContext::holds_transfer))
            .unwrap_or(false)
    }

    /// Cancel paging for a UE (e.g., Service Request received)
    pub fn paging_remove(&self, amf_ue_ngap_id: u64) -> Option<PagingContext> {
        if let Ok(mut paging_map) = self.paging_map.write() {
            if let Some(ctx) = paging_map.remove(&amf_ue_ngap_id) {
                log::info!(
                    "[UE NGAP ID: {}] Paging cancelled (retransmit_count: {})",
                    amf_ue_ngap_id,
                    ctx.retransmit_count
                );
                return Some(ctx);
            }
        }
        None
    }

    /// #1650: take every paging context of a UE that is being deregistered or
    /// forgotten: the one keyed by `amf_ue_ngap_id`, and any that a REGISTRATION
    /// REQUEST on this UE's connection answered (`answered_by`, #1102), which stays
    /// keyed by the idle record's ID while the UE registers on its new connection.
    pub fn paging_take_for_ue(&self, amf_ue_ngap_id: u64) -> Vec<PagingContext> {
        let Ok(mut paging_map) = self.paging_map.write() else {
            return Vec::new();
        };
        let ids: Vec<u64> = paging_map
            .iter()
            .filter(|(id, c)| **id == amf_ue_ngap_id || c.answered_by == Some(amf_ue_ngap_id))
            .map(|(id, _)| *id)
            .collect();
        ids.into_iter()
            .filter_map(|id| paging_map.remove(&id))
            .collect()
    }

    /// #1650: take the queued connected-UE transfers of these UEs.
    pub fn connected_downlink_remove_for(
        &self,
        amf_ue_ngap_ids: &[u64],
    ) -> Vec<PendingConnectedDownlink> {
        let Ok(mut q) = self.connected_downlink_queue.write() else {
            return Vec::new();
        };
        let (taken, kept) = std::mem::take(&mut *q)
            .into_iter()
            .partition(|item| amf_ue_ngap_ids.contains(&item.amf_ue_ngap_id));
        *q = kept;
        taken
    }

    /// Get paging context for a UE
    pub fn paging_find(&self, amf_ue_ngap_id: u64) -> Option<PagingContext> {
        if let Ok(paging_map) = self.paging_map.read() {
            return paging_map.get(&amf_ue_ngap_id).cloned();
        }
        None
    }

    /// Enqueue a positioning downlink for NGAP-task egress (TS 23.273).
    #[cfg_attr(test, track_caller)]
    pub fn positioning_dl_add(&self, item: PendingPositioningDl) {
        #[cfg(test)]
        self.assert_queue_lock_held(
            &crate::test_support::POSITIONING_DL_LOCK,
            "positioning downlink queue",
        );
        if let Ok(mut q) = self.positioning_dl_queue.write() {
            q.push(item);
        }
    }

    /// Drain all pending positioning downlinks (called by the NGAP server pump).
    #[cfg_attr(test, track_caller)]
    pub fn positioning_dl_drain(&self) -> Vec<PendingPositioningDl> {
        #[cfg(test)]
        self.assert_queue_lock_held(
            &crate::test_support::POSITIONING_DL_LOCK,
            "positioning downlink queue",
        );
        match self.positioning_dl_queue.write() {
            Ok(mut q) => std::mem::take(&mut *q),
            Err(_) => Vec::new(),
        }
    }

    /// Enqueue a network-initiated deregistration for NGAP-task egress (WSB-4,
    /// TS 23.502 §4.2.2.3.3 / TS 24.501 §5.5.2.3).
    #[cfg_attr(test, track_caller)]
    pub fn network_dereg_add(&self, item: PendingNetworkDereg) {
        #[cfg(test)]
        self.assert_queue_lock_held(&DEREG_QUEUE_TEST_LOCK, "network deregistration queue");
        if let Ok(mut q) = self.network_dereg_queue.write() {
            q.push(item);
        }
    }

    /// Enqueue an N1N2MessageTransfer for a CM-CONNECTED UE (#666).
    #[cfg_attr(test, track_caller)]
    pub fn connected_downlink_add(&self, item: PendingConnectedDownlink) {
        #[cfg(test)]
        self.assert_queue_lock_held(
            &crate::test_support::CONNECTED_DOWNLINK_LOCK,
            "connected-UE downlink queue",
        );
        if let Ok(mut q) = self.connected_downlink_queue.write() {
            q.push(item);
        }
    }

    /// Drain every pending connected-UE transfer (called by the NGAP server pump).
    #[cfg_attr(test, track_caller)]
    pub fn connected_downlink_drain(&self) -> Vec<PendingConnectedDownlink> {
        #[cfg(test)]
        self.assert_queue_lock_held(
            &crate::test_support::CONNECTED_DOWNLINK_LOCK,
            "connected-UE downlink queue",
        );
        match self.connected_downlink_queue.write() {
            Ok(mut q) => std::mem::take(&mut *q),
            Err(_) => Vec::new(),
        }
    }

    /// #1776: queue a UE Context Modification of the UE's UE-AMBR for the NGAP task.
    /// A UE already queued stays queued once.
    #[cfg_attr(test, track_caller)]
    pub fn ue_ambr_modification_add(&self, amf_ue_ngap_id: u64) {
        #[cfg(test)]
        self.assert_queue_lock_held(
            &crate::test_support::UE_AMBR_MODIFICATION_LOCK,
            "UE-AMBR modification queue",
        );
        let mut q = self
            .ue_ambr_modification_queue
            .write()
            .unwrap_or_else(|e| e.into_inner());
        q.insert(amf_ue_ngap_id);
    }

    /// #1776: take every queued UE-AMBR modification (called by the NGAP server pump).
    #[cfg_attr(test, track_caller)]
    pub fn ue_ambr_modification_drain(&self) -> Vec<u64> {
        #[cfg(test)]
        self.assert_queue_lock_held(
            &crate::test_support::UE_AMBR_MODIFICATION_LOCK,
            "UE-AMBR modification queue",
        );
        let mut q = self
            .ue_ambr_modification_queue
            .write()
            .unwrap_or_else(|e| e.into_inner());
        std::mem::take(&mut *q).into_iter().collect()
    }

    /// Have the NGAP task tell the SMFs of these PDU sessions of a UE that this AMF serves it
    /// (#3301).
    pub fn smf_correction_add(&self, amf_ue_ngap_id: u64, sessions: u16) {
        *self
            .smf_correction_queue
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .entry(amf_ue_ngap_id)
            .or_default() |= sessions;
    }

    /// Take what [`Self::smf_correction_add`] queued (called by the NGAP server pump).
    pub fn smf_correction_drain(&self) -> Vec<(u64, u16)> {
        let mut q = self
            .smf_correction_queue
            .write()
            .unwrap_or_else(|e| e.into_inner());
        std::mem::take(&mut *q).into_iter().collect()
    }

    /// Queue the new service area restriction of a UE for the NGAP task.
    pub fn service_area_update_add(&self, amf_ue_ngap_id: u64) {
        self.service_area_update_queue
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(amf_ue_ngap_id);
    }

    /// Take every queued service area update (called by the NGAP server pump).
    pub fn service_area_update_drain(&self) -> Vec<u64> {
        let mut q = self
            .service_area_update_queue
            .write()
            .unwrap_or_else(|e| e.into_inner());
        std::mem::take(&mut *q).into_iter().collect()
    }

    pub(crate) fn sms_update_add(&self, amf_ue_ngap_id: u64) {
        let queue = self.sms_update_queue.write();
        queue
            .unwrap_or_else(|e| e.into_inner())
            .insert(amf_ue_ngap_id);
    }

    pub(crate) fn sms_update_drain(&self) -> std::collections::BTreeSet<u64> {
        let queue = self.sms_update_queue.write();
        std::mem::take(&mut *queue.unwrap_or_else(|e| e.into_inner()))
    }

    /// The tracking areas of the connected gNBs.
    pub fn served_areas(&self) -> Vec<ServedArea> {
        let areas = self.served_areas.read();
        areas.unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub(crate) fn set_served_areas(&self, areas: Vec<ServedArea>) {
        *self.served_areas.write().unwrap_or_else(|e| e.into_inner()) = areas;
    }

    /// Queue the tracking areas whose slice groups changed for the NGAP task.
    pub fn slice_groups_changed_add(&self, areas: Vec<Tai5gs>) {
        let queue = self.slice_groups_changed.write();
        let mut queue = queue.unwrap_or_else(|e| e.into_inner());
        for area in areas {
            if !queue.contains(&area) {
                queue.push(area);
            }
        }
    }

    /// Take what [`Self::slice_groups_changed_add`] queued.
    pub fn slice_groups_changed_drain(&self) -> Vec<Tai5gs> {
        let queue = self.slice_groups_changed.write();
        std::mem::take(&mut *queue.unwrap_or_else(|e| e.into_inner()))
    }

    /// Queue the UE for the NGAP task: its subscribed slices changed.
    pub fn subscribed_slices_changed_add(&self, amf_ue_ngap_id: u64) {
        let queue = self.subscribed_slices_changed.write();
        queue
            .unwrap_or_else(|e| e.into_inner())
            .insert(amf_ue_ngap_id);
    }

    /// Take what [`Self::subscribed_slices_changed_add`] queued.
    pub fn subscribed_slices_changed_drain(&self) -> std::collections::BTreeSet<u64> {
        let queue = self.subscribed_slices_changed.write();
        std::mem::take(&mut *queue.unwrap_or_else(|e| e.into_inner()))
    }

    /// Queue the UE for the NGAP task, to send it what the UDM has for it.
    pub fn ue_information_add(&self, amf_ue_ngap_id: u64) {
        self.ue_information_queue
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(amf_ue_ngap_id);
    }

    /// Take every queued UE of [`Self::ue_information_add`] (the NGAP server pump).
    pub fn ue_information_drain(&self) -> std::collections::BTreeSet<u64> {
        let mut q = self
            .ue_information_queue
            .write()
            .unwrap_or_else(|e| e.into_inner());
        std::mem::take(&mut *q)
    }

    /// #1776: drop the queued UE-AMBR modifications of these UEs (a deregistration).
    pub fn ue_ambr_modification_remove_for(&self, amf_ue_ngap_ids: &[u64]) {
        let mut q = self
            .ue_ambr_modification_queue
            .write()
            .unwrap_or_else(|e| e.into_inner());
        q.retain(|id| !amf_ue_ngap_ids.contains(id));
    }

    /// #1776: whether a UE-AMBR modification is queued for the UE.
    pub fn ue_ambr_modification_queued(&self, amf_ue_ngap_id: u64) -> bool {
        self.ue_ambr_modification_queue
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&amf_ue_ngap_id)
    }

    /// Drain all pending network-initiated deregistrations (called by the NGAP
    /// server pump).
    #[cfg_attr(test, track_caller)]
    pub fn network_dereg_drain(&self) -> Vec<PendingNetworkDereg> {
        #[cfg(test)]
        self.assert_queue_lock_held(&DEREG_QUEUE_TEST_LOCK, "network deregistration queue");
        match self.network_dereg_queue.write() {
            Ok(mut q) => std::mem::take(&mut *q),
            Err(_) => Vec::new(),
        }
    }

    /// Enqueue a PWS warning container for NGAP-task egress (#396,
    /// TS 29.518 §5.2.2.4.1.3).
    pub fn pws_n2_add(&self, item: PendingPwsN2Transfer) {
        if let Ok(mut q) = self.pws_n2_queue.write() {
            q.push(item);
        }
    }

    /// Enqueue a non-UE-associated NRPPa relay (#807). `false` when the queue
    /// already holds [`MAX_PENDING_NON_UE_NRPPA`] PDUs (#903 review): the pump
    /// drains it every loop, so a full queue means the NGAP task is not keeping
    /// up, and the transfer is refused rather than queued without bound.
    pub fn non_ue_nrppa_add(&self, item: PendingNonUeNrppa) -> bool {
        match self.non_ue_nrppa_queue.write() {
            Ok(mut q) if q.len() < MAX_PENDING_NON_UE_NRPPA => {
                q.push(item);
                true
            }
            _ => false,
        }
    }

    /// Drain the pending non-UE-associated NRPPa relays (NGAP server pump).
    pub fn non_ue_nrppa_drain(&self) -> Vec<PendingNonUeNrppa> {
        match self.non_ue_nrppa_queue.write() {
            Ok(mut q) => std::mem::take(&mut *q),
            Err(_) => Vec::new(),
        }
    }

    /// The non-UE N2 subscription for the NRPPa class that an LMF's answer goes to
    /// (#807, TS 29.518 §5.2.2.4.4.2): the one created by the LMF whose nfId is
    /// the NGAP Routing ID. A subscription that named no nfId is used only when
    /// the answer names none either (#903 review): it may belong to another
    /// consumer, and an answer that names its LMF must not go elsewhere. No PWS
    /// fallback.
    pub fn non_ue_nrppa_subscription_find(
        &self,
        nf_id: Option<&str>,
    ) -> Option<NonUeN2InfoSubscription> {
        let subs = self.non_ue_n2_subscriptions.read().ok()?;
        subs.values()
            .filter(|s| s.n2_information_class == "NRPPa" && s.nf_id.as_deref() == nf_id)
            .max_by(|a, b| a.subscription_id.cmp(&b.subscription_id))
            .cloned()
    }

    /// Drain all pending PWS warning relays (called by the NGAP server pump).
    pub fn pws_n2_drain(&self) -> Vec<PendingPwsN2Transfer> {
        match self.pws_n2_queue.write() {
            Ok(mut q) => std::mem::take(&mut *q),
            Err(_) => Vec::new(),
        }
    }

    /// Increment retransmit count, returns false if max reached
    pub fn paging_retransmit(&self, amf_ue_ngap_id: u64) -> bool {
        if let Ok(mut paging_map) = self.paging_map.write() {
            if let Some(ctx) = paging_map.get_mut(&amf_ue_ngap_id) {
                if ctx.retransmit_count >= ctx.max_retransmit {
                    log::warn!(
                        "[UE NGAP ID: {}] Paging max retransmissions ({}) reached",
                        amf_ue_ngap_id,
                        ctx.max_retransmit
                    );
                    return false;
                }
                ctx.retransmit_count += 1;
                log::debug!(
                    "[UE NGAP ID: {}] Paging retransmit {}/{}",
                    amf_ue_ngap_id,
                    ctx.retransmit_count,
                    ctx.max_retransmit
                );
                return true;
            }
        }
        false
    }

    /// Process paging timeout - remove expired entries (> 10s default)
    pub fn paging_expire(&self, timeout_secs: u64) -> Vec<PagingContext> {
        let mut expired = Vec::new();
        if let Ok(mut paging_map) = self.paging_map.write() {
            let now = std::time::Instant::now();
            paging_map.retain(|id, ctx| {
                if now.duration_since(ctx.initiated_at).as_secs() > timeout_secs {
                    log::warn!("[UE NGAP ID: {id}] Paging expired after {timeout_secs}s");
                    expired.push(ctx.clone());
                    false
                } else {
                    true
                }
            });
        }
        expired
    }

    /// One pass of the paging procedure (TS 24.501 §5.6.2.2.1 / §5.6.2.2.2).
    ///
    /// A context never sent is due now. A sent one is due again once T3513 has run
    /// for `t3513`: while `retransmit_count < max_retransmit` the paging is
    /// retransmitted and T3513 restarted; on the expiry after the last attempt the
    /// context is removed and returned as expired. Marks `last_sent` on every
    /// context it returns in `send`, so the caller transmits and nothing else.
    pub fn paging_take_due(&self, t3513: std::time::Duration) -> PagingDue {
        #[cfg(test)]
        self.assert_paging_map_lock_held();
        let mut due = PagingDue::default();
        let now = std::time::Instant::now();
        let Ok(mut paging_map) = self.paging_map.write() else {
            return due;
        };
        let mut expired_ids = Vec::new();
        for (id, ctx) in paging_map.iter_mut() {
            // #1102: an answered page keeps T3513's schedule, so one its registration
            // never takes is abandoned on time, but it is not sent again.
            let send = ctx.answered_by.is_none();
            // Outside its Paging Time Window the UE hears no page (#3632).
            let is_deaf = ctx.extended_drx.is_some_and(|d| d.wait(ctx.tmsi).is_some());
            let attempts = u32::from(ctx.max_retransmit) + 1;
            let least = ctx.extended_drx.map(|d| d.least_t3513(attempts));
            let t3513 = t3513.max(least.unwrap_or_default());
            match ctx.last_sent {
                // nextgsim#464: the first PAGING waits for the NWDAF's answer, at most
                // until the deadline. Only this context is held; every other one in
                // this pass is decided as usual, and nothing here awaits.
                None if ctx.nwdaf_wait_until.is_some_and(|t| now < t) => {}
                // #3632: the UE does not listen now. The page goes out when it does.
                None if send && is_deaf => {}
                None => {
                    if ctx.nwdaf_wait_until.take().is_some() {
                        log::info!(
                            "[UE NGAP ID: {id}] NWDAF UE mobility: no answer within the \
                             deadline; paging the registration area"
                        );
                    }
                    ctx.last_sent = Some(now);
                    if send {
                        due.send.push(ctx.clone());
                    }
                }
                Some(sent) if now.duration_since(sent) >= t3513 => {
                    if ctx.retransmit_count < ctx.max_retransmit {
                        ctx.retransmit_count += 1;
                        ctx.last_sent = Some(now);
                        if send && !is_deaf {
                            due.send.push(ctx.clone());
                        }
                    } else {
                        expired_ids.push(*id);
                    }
                }
                Some(_) => {}
            }
        }
        for id in expired_ids {
            if let Some(ctx) = paging_map.remove(&id) {
                log::warn!(
                    "[UE NGAP ID: {id}] T3513 expired after {} retransmissions: paging abandoned",
                    ctx.retransmit_count
                );
                due.expired.push(ctx);
            }
        }
        due
    }

    /// nextgsim#464: apply the NWDAF's UE mobility answer to a queued page whose
    /// first PAGING has not gone out yet, and release that first PAGING. `None` is
    /// "no prediction" (fail-open). Returns whether it was applied: an answer for a
    /// page already sent, answered or gone is moot, because only the first attempt
    /// is targeted.
    pub fn paging_set_nwdaf_hint(
        &self,
        amf_ue_ngap_id: u64,
        predicted: Option<PredictedCell>,
    ) -> bool {
        let Ok(mut paging_map) = self.paging_map.write() else {
            return false;
        };
        match paging_map.get_mut(&amf_ue_ngap_id) {
            Some(ctx) if ctx.last_sent.is_none() && ctx.nwdaf_wait_until.is_some() => {
                ctx.nwdaf_wait_until = None;
                ctx.nwdaf_predicted = predicted;
                true
            }
            _ => false,
        }
    }

    /// Remove and return the paging context for the UE identified by this
    /// 5G-S-TMSI (AMF Set ID, AMF Pointer, 5G-TMSI) -- how a Service Request
    /// answering the page identifies the UE (TS 24.501 §5.6.1.2).
    pub fn paging_take_by_s_tmsi(
        &self,
        amf_set_id: u16,
        amf_pointer: u8,
        tmsi: u32,
    ) -> Option<PagingContext> {
        let mut paging_map = self.paging_map.write().ok()?;
        let id = paging_map
            .iter()
            .find(|(_, c)| {
                c.tmsi == tmsi && c.amf_set_id == amf_set_id && c.amf_pointer == amf_pointer
            })
            .map(|(id, _)| *id)?;
        paging_map.remove(&id)
    }

    /// #1102: mark the page of the UE with this 5G-S-TMSI as answered by the
    /// REGISTRATION REQUEST on connection `by` (TS 24.501 §5.6.2.2.1), and return a
    /// copy. `None` when no unanswered page is running for it.
    pub fn paging_mark_answered_by_s_tmsi(
        &self,
        amf_set_id: u16,
        amf_pointer: u8,
        tmsi: u32,
        by: u64,
    ) -> Option<PagingContext> {
        let mut paging_map = self.paging_map.write().ok()?;
        let ctx = paging_map.values_mut().find(|c| {
            c.answered_by.is_none()
                && c.tmsi == tmsi
                && c.amf_set_id == amf_set_id
                && c.amf_pointer == amf_pointer
        })?;
        ctx.answered_by = Some(by);
        Some(ctx.clone())
    }

    /// Whether the UE with this 5G-S-TMSI is paged, or a REGISTRATION REQUEST has answered the
    /// page and is still worked on.
    pub fn paging_is_running_for(&self, amf_set_id: u16, amf_pointer: u8, tmsi: u32) -> bool {
        let paging_map = self.paging_map.read().unwrap_or_else(|e| e.into_inner());
        paging_map
            .values()
            .any(|c| c.tmsi == tmsi && c.amf_set_id == amf_set_id && c.amf_pointer == amf_pointer)
    }

    /// #1102: remove and return the page connection `by`'s registration answered.
    pub fn paging_take_answered(&self, by: u64) -> Option<PagingContext> {
        let mut paging_map = self.paging_map.write().ok()?;
        let id = paging_map
            .iter()
            .find(|(_, c)| c.answered_by == Some(by))
            .map(|(id, _)| *id)?;
        paging_map.remove(&id)
    }

    /// Get number of active paging entries
    pub fn paging_count(&self) -> usize {
        self.paging_map.read().map(|m| m.len()).unwrap_or(0)
    }

    // ========================================================================
    // Namf_EventExposure Subscription Management (TS 29.518 §5.3)
    //
    // Subscriptions are persisted in the AMF context so they survive across
    // requests. Lock-order rule: these methods only ever take the
    // `event_subscriptions` lock and never call into other lock-taking
    // methods while holding it.
    // ========================================================================

    /// A number that differs once the subscriptions ask for something else.
    pub(crate) fn event_subscriptions_version(&self) -> u64 {
        self.event_subscriptions_version
            .load(std::sync::atomic::Ordering::Acquire)
    }

    /// Called with the write lock of the subscriptions held, after the change.
    ///
    /// Also when a UE enters or leaves a group: another subscription is about it then.
    pub(crate) fn event_subscriptions_changed(&self) {
        self.event_subscriptions_version
            .fetch_add(1, std::sync::atomic::Ordering::Release);
    }

    /// Which location reports the subscriptions need.
    pub(crate) fn location_needs(
        &self,
        now: std::time::SystemTime,
    ) -> crate::location_reporting::LocationNeeds {
        let subs = self
            .event_subscriptions
            .read()
            .unwrap_or_else(|e| e.into_inner());
        crate::location_reporting::LocationNeeds::from_subscriptions(subs.values(), now)
    }

    /// Store an event-exposure subscription. Returns false if the
    /// subscription ID already exists.
    pub fn event_subscription_add(&self, sub: EventSubscription) -> bool {
        if let Ok(mut subs) = self.event_subscriptions.write() {
            if subs.contains_key(&sub.subscription_id) {
                return false;
            }
            subs.insert(sub.subscription_id.clone(), sub);
            self.event_subscriptions_changed();
            true
        } else {
            false
        }
    }

    /// `sub` is that of a subscribe with `udrRestartInd` (#3628, TS 29.518 §5.3.2.2.2): its
    /// consumer lost what it knew of its subscriptions, and may have it here already. The
    /// stored one, if it asks for the same, with the expiry of `sub`. Any other one of the
    /// consumer about the same UEs with the same callback is what `sub` replaces: those are
    /// removed, and their IDs are the second value.
    pub(crate) fn event_subscription_of_restored(
        &self,
        sub: &EventSubscription,
    ) -> (Option<EventSubscription>, Vec<String>) {
        let mut subs = self
            .event_subscriptions
            .write()
            .unwrap_or_else(|e| e.into_inner());
        let of_it = subs.values().filter(|s| s.is_restored_as(sub));
        let mut ids: Vec<String> = of_it.map(|s| s.subscription_id.clone()).collect();
        let same = |id: &String| subs.get(id).is_some_and(|s| s.asks_the_same(sub));
        let kept = ids.iter().position(same).map(|at| ids.swap_remove(at));
        for id in &ids {
            subs.remove(id);
        }
        let kept = kept.and_then(|id| subs.get_mut(&id));
        let kept = kept.map(|kept| {
            kept.expiry = sub.expiry;
            kept.clone()
        });
        self.event_subscriptions_changed();
        (kept, ids)
    }

    /// #1726 review M1: store a subscription taken over from a transferred UE
    /// context, unless an equivalent one is already stored. Equivalent means the
    /// same consumer (`nfId`, `eventNotifyUri`, `notifyCorrelationId`), the same
    /// target (`supi`, `groupId`) and the same event types, among the subscriptions
    /// that were themselves taken over (`taken_over`). A consumer's own subscription
    /// here is never matched: with source and target AMF sharing one store (the udmd
    /// `amfd_take_over_moves_the_leg` test runs both in one process), matching it
    /// would swallow the takeover and its SUBSCRIPTION_ID_CHANGE. Returns `Ok(())` when
    /// `sub` was stored, `Err(id)` with the stored equivalent's ID when it was not,
    /// and `Err(String::new())` when the store is unusable.
    ///
    /// One write lock covers the check and the insert, so two takeovers of the same
    /// transferred subscription cannot both store it. A registration retried with
    /// the same foreign 5G-GUTI fetches the same context from an old AMF that kept
    /// it (TS 29.518 §5.2.2.2.2), and without this each retry added a second copy.
    pub fn event_subscription_add_unless_equivalent(
        &self,
        sub: EventSubscription,
    ) -> Result<(), String> {
        let Ok(mut subs) = self.event_subscriptions.write() else {
            return Err(String::new());
        };
        let mut types = sub.event_types.clone();
        types.sort();
        // Of a group: its consumer subscribes at each AMF, with the same subsChangeNotifyUri
        // and correlation ID (Table 6.2.6.2.2-1 NOTE 3), and one of them is enough here (TS
        // 29.518 §5.2.2.2.1.1 case b).
        let same_group = |s: &EventSubscription| {
            s.group()
                .zip(sub.group())
                .is_some_and(|(a, b)| a.eq_ignore_ascii_case(b))
                && s.subs_change_notify_uri == sub.subs_change_notify_uri
                && s.subs_change_notify_correlation_id == sub.subs_change_notify_correlation_id
                && (s.subs_change_notify_uri.is_some()
                    || (s.notify_uri == sub.notify_uri
                        && s.notify_correlation_id == sub.notify_correlation_id))
        };
        if let Some(existing) = subs.values().find(|s| same_group(s)) {
            return Err(existing.subscription_id.clone());
        }
        if let Some(existing) = subs.values().find(|s| {
            s.taken_over
                && s.nf_id == sub.nf_id
                && s.notify_uri == sub.notify_uri
                && s.notify_correlation_id == sub.notify_correlation_id
                && s.supi == sub.supi
                && s.group_id == sub.group_id
                && {
                    let mut t = s.event_types.clone();
                    t.sort();
                    t == types
                }
        }) {
            return Err(existing.subscription_id.clone());
        }
        if subs.contains_key(&sub.subscription_id) {
            return Err(String::new());
        }
        subs.insert(sub.subscription_id.clone(), sub);
        self.event_subscriptions_changed();
        Ok(())
    }

    /// Remove an event-exposure subscription by ID
    pub fn event_subscription_remove(&self, subscription_id: &str) -> Option<EventSubscription> {
        let mut subs = self.event_subscriptions.write().ok()?;
        let removed = subs.remove(subscription_id);
        if removed.is_some() {
            self.event_subscriptions_changed();
        }
        removed
    }

    /// Record the presence state just REPORTED for `(supi, area)` on one
    /// subscription, answering whether it was a CHANGE (#400).
    ///
    /// This is the gate TS 29.518 §5.3.1's change rule needs: *"In subsequent
    /// notifications, the AMF shall only report the UE(s) whose presence status has
    /// changed compared to the previous notification sent by the AMF"*
    /// (`29518-k00.txt:4895-4897`).
    ///
    /// **Test-and-set in one lock acquisition**, deliberately. A caller that read the
    /// previous value and then wrote the new one would have a window in which two
    /// concurrent fire points (a registration and a handover for different UEs both
    /// spawn delivery tasks) could each see "changed" for the same key and notify
    /// twice — which is the very duplicate the clause forbids.
    ///
    /// Returns `true` when the state differs from the last reported one (including
    /// the first ever report for this key, which §5.3.1 requires: *"the AMF shall
    /// report the current presence status of the target UE(s)"* for the first
    /// notification, `:4879-4882`).
    pub fn event_subscription_record_presence(
        &self,
        subscription_id: &str,
        supi: &str,
        area_identity: &str,
        state: &str,
    ) -> bool {
        let Ok(mut subs) = self.event_subscriptions.write() else {
            // A poisoned lock must not turn into a SILENT non-report: the honest
            // fallback is to treat it as a change, so the consumer hears about the
            // UE rather than the AMF swallowing the event.
            return true;
        };
        let Some(sub) = subs.get_mut(subscription_id) else {
            // The subscription was deleted between matching and delivering. Report
            // nothing further for it.
            return false;
        };
        let key = (supi.to_string(), area_identity.to_string());
        match sub.reported_presence.get(&key) {
            Some(prev) if prev == state => false,
            _ => {
                sub.reported_presence.insert(key, state.to_string());
                true
            }
        }
    }

    /// Record the reachability state just REPORTED for `ue` on one subscription,
    /// answering whether it was a CHANGE (#1641): `true` for the first report, or
    /// for a state other than the last reported one. Test-and-set under one lock,
    /// as [`Self::event_subscription_record_presence`] is, so two concurrent fire
    /// points cannot both report the same change.
    pub fn event_subscription_record_reachability(
        &self,
        subscription_id: &str,
        ue: &str,
        state: &str,
    ) -> bool {
        self.event_subscription_record(subscription_id, ue, state, |s| &mut s.reported_reachability)
    }

    /// [`Self::event_subscription_record_reachability`] for the CM state a
    /// CONNECTIVITY_STATE_REPORT carries (#1645 review).
    pub fn event_subscription_record_connectivity(
        &self,
        subscription_id: &str,
        ue: &str,
        state: &str,
    ) -> bool {
        self.event_subscription_record(subscription_id, ue, state, |s| &mut s.reported_connectivity)
    }

    fn event_subscription_record(
        &self,
        subscription_id: &str,
        ue: &str,
        state: &str,
        map: impl FnOnce(&mut EventSubscription) -> &mut std::collections::HashMap<String, String>,
    ) -> bool {
        let Ok(mut subs) = self.event_subscriptions.write() else {
            return true;
        };
        let Some(sub) = subs.get_mut(subscription_id) else {
            return false;
        };
        let reported = map(sub);
        match reported.get(ue) {
            Some(prev) if prev == state => false,
            Some(_) => {
                reported.insert(ue.to_string(), state.to_string());
                true
            }
            None => {
                // Review m6: an any-UE subscription records every UE it reports on, so
                // the map is bounded. Past the bound one entry is dropped; at worst that
                // UE's next report repeats its state once.
                if reported.len() >= MAX_REPORTED_REACHABILITY {
                    if let Some(k) = reported.keys().next().cloned() {
                        reported.remove(&k);
                    }
                }
                reported.insert(ue.to_string(), state.to_string());
                true
            }
        }
    }

    /// Take the location a subscription's first report told it (#1737), so the
    /// location evaluation that takes it measures that subscription's change from
    /// it, once. `None` when there is none, or the subscription is gone.
    pub fn event_subscription_take_reported_location(
        &self,
        subscription_id: &str,
    ) -> Option<LocationBaseline> {
        self.event_subscriptions
            .write()
            .ok()?
            .get_mut(subscription_id)?
            .reported_location
            .take()
    }

    /// #1760: the paged first LOCATION_REPORT of `subscription_id` is being made, at
    /// location `told`: it is no longer pending, and `told` is what its next location
    /// change is measured from. A ONE_TIME subscription is removed, as this is its one
    /// report. The subscription as it was, or `None` when it is gone or was not
    /// pending (so each paged first report is made at most once).
    pub fn event_subscription_finish_first_location(
        &self,
        subscription_id: &str,
        told: LocationBaseline,
    ) -> Option<EventSubscription> {
        let mut subs = self.event_subscriptions.write().ok()?;
        let sub = subs.get_mut(subscription_id)?;
        if !sub.first_location_pending {
            return None;
        }
        sub.first_location_pending = false;
        sub.reported_location = Some(told);
        let out = sub.clone();
        if out.one_time {
            subs.remove(subscription_id);
            self.event_subscriptions_changed();
        }
        Some(out)
    }

    /// #1760 review: the page `subscription_id`'s first LOCATION_REPORT waited on
    /// ended with nothing to report (its UE is gone). It is no longer pending, so the
    /// fire points report to it again, from the UE's next registration on (#1716).
    /// Its baseline is left unset. `false` when it is gone or was not pending.
    pub fn event_subscription_abandon_first_location(&self, subscription_id: &str) -> bool {
        let Ok(mut subs) = self.event_subscriptions.write() else {
            return false;
        };
        match subs.get_mut(subscription_id) {
            Some(sub) if sub.first_location_pending => {
                sub.first_location_pending = false;
                true
            }
            _ => false,
        }
    }

    /// #1760: a fire point's claim on ONE_TIME subscription `subscription_id`: it is
    /// removed, so the claimant's notification is its one report. `false` when it is
    /// gone already (another report claimed it).
    pub fn event_subscription_claim_one_time(&self, subscription_id: &str) -> bool {
        self.event_subscription_remove(subscription_id).is_some()
    }

    /// #1832: claim one report of `event_type` about `ue` (its reported identity,
    /// empty for an area-level report) for subscription `subscription_id`, against
    /// its `maxReports`. A subscription that is gone claims what its clone `max`
    /// says: unlimited without a maximum (a ONE_TIME one claimed and removed), else
    /// refused (it ended on its maximum).
    ///
    /// An individual-UE subscription whose every event has made its maximum ends
    /// (*"until the subscription to this event ends, due to ... the maximum number of
    /// reports"*, Table 6.2.6.3.3-1), so it is removed, and the claim says so.
    pub fn event_subscription_claim_report(
        &self,
        subscription_id: &str,
        max: Option<u32>,
        event_type: &str,
        ue: &str,
    ) -> ReportClaim {
        let Ok(mut subs) = self.event_subscriptions.write() else {
            return ReportClaim::Granted { ended: false };
        };
        let Some(sub) = subs.get_mut(subscription_id) else {
            return if max.is_some() {
                ReportClaim::Refused
            } else {
                ReportClaim::Granted { ended: false }
            };
        };
        let Some(max) = sub.max_reports_per_ue() else {
            return ReportClaim::Granted { ended: false };
        };
        let key = (event_type.to_string(), ue.to_string());
        let made = sub.reports_made.get(&key).copied().unwrap_or(0);
        if made >= max {
            return ReportClaim::Refused;
        }
        // R27: at the bound a NEW (event, UE) is refused, rather than evicting a
        // count, which would let that UE exceed its maximum.
        if !sub.reports_made.contains_key(&key)
            && sub.reports_made.len() >= MAX_REPORTED_REACHABILITY
        {
            return ReportClaim::Refused;
        }
        sub.reports_made.insert(key, made + 1);
        let individual = !sub.any_ue && sub.group().is_none();
        let ended = individual
            && sub.event_types.iter().all(|t| {
                sub.reports_made
                    .iter()
                    .any(|((e, _), n)| e == t && *n >= max)
            });
        if ended {
            subs.remove(subscription_id);
            self.event_subscriptions_changed();
        }
        ReportClaim::Granted { ended }
    }

    /// [`EventSubscription::member_came`] for a stored subscription.
    pub(crate) fn event_subscription_member_came(
        &self,
        subscription_id: &str,
        ue: &str,
        left: &[(String, u32)],
    ) {
        if let Ok(mut subs) = self.event_subscriptions.write() {
            if let Some(sub) = subs.get_mut(subscription_id) {
                sub.member_came(ue, left);
            }
        }
    }

    /// Find an event-exposure subscription by ID (clone-out, lock dropped)
    pub fn event_subscription_find(&self, subscription_id: &str) -> Option<EventSubscription> {
        self.event_subscriptions
            .read()
            .ok()
            .and_then(|subs| subs.get(subscription_id).cloned())
    }

    /// Store the modified subscription `sub`, whose event list was `before`. Returns false
    /// when the subscription does not exist.
    ///
    /// What was reported and counted for an event that is not modified is the store's, not
    /// the caller's: a fire point may have recorded a report since the caller read it
    /// (#1641 review m2).
    pub fn event_subscription_update(
        &self,
        mut sub: EventSubscription,
        before: &[serde_json::Value],
    ) -> bool {
        let Ok(mut subs) = self.event_subscriptions.write() else {
            return false;
        };
        let Some(stored) = subs.get_mut(&sub.subscription_id) else {
            return false;
        };
        let changed = sub.changed_event_types(before);
        let kept = |t: &str| !changed.iter().any(|c| c == t);
        if kept("REACHABILITY_REPORT") {
            sub.reported_reachability = std::mem::take(&mut stored.reported_reachability);
        }
        if kept("CONNECTIVITY_STATE_REPORT") {
            sub.reported_connectivity = std::mem::take(&mut stored.reported_connectivity);
        }
        if kept("LOCATION_REPORT") {
            // #1737, #1760
            sub.reported_location = stored.reported_location.take();
            sub.first_location_pending = stored.first_location_pending;
        }
        if kept("PRESENCE_IN_AOI_REPORT") {
            sub.reported_presence = std::mem::take(&mut stored.reported_presence);
        }
        // #1832
        sub.reports_made = std::mem::take(&mut stored.reports_made);
        sub.reports_made.retain(|(t, _), _| kept(t));
        *stored = sub;
        self.event_subscriptions_changed();
        true
    }

    /// Collect subscriptions matching an event type and (optionally) a SUPI.
    /// Expired subscriptions are skipped. Results are cloned out so no lock
    /// is held by the caller.
    pub fn event_subscriptions_matching(
        &self,
        event_type: &str,
        supi: Option<&str>,
    ) -> Vec<EventSubscription> {
        self.event_subscriptions_matching_ue(event_type, EventUe::by_supi(supi))
    }

    /// Collect subscriptions matching an event type and any of the UE's identities
    /// (#74 criterion 4).
    ///
    /// [`event_subscriptions_matching`](Self::event_subscriptions_matching) keys on
    /// the SUPI alone, which is correct only while `supi`/`anyUE` are the only
    /// targeting keys the producer accepts. Now that a subscription may be keyed by
    /// `gpsi` or `pei` (`TS29518_Namf_EventExposure.yaml:577`, `:579`), a
    /// SUPI-only match would store those subscriptions and never fire them —
    /// trading a wrong 400 for silent non-delivery.
    ///
    /// A `gpsi`/`pei` subscription therefore matches on that identity **even when
    /// its `supi` is still unresolved**, which is what lets a subscription created
    /// before the UE registered start delivering once it has.
    ///
    /// One for a group matches a UE that is in the group at this time.
    pub fn event_subscriptions_matching_ue(
        &self,
        event_type: &str,
        ue: EventUe,
    ) -> Vec<EventSubscription> {
        let now = std::time::SystemTime::now();
        self.event_subscriptions
            .read()
            .map(|subs| {
                subs.values()
                    .filter(|s| {
                        if let Some(expiry) = s.expiry {
                            if expiry <= now {
                                return false;
                            }
                        }
                        if !s.event_types.iter().any(|t| t == event_type) {
                            return false;
                        }
                        // #1832: what the fire points report is a change; a
                        // PERIODIC subscription is reported on its period instead
                        // (TS 29.518 §5.3.2.2.2; AmfEventTrigger PERIODIC). R27:
                        // only for an event with a state a period can report; an
                        // occurrence (LOSS_OF_CONNECTIVITY, COMMUNICATION_FAILURE,
                        // ...) has none, so it is reported when it occurs.
                        if s.rep_period.is_some() && periodic_reports_state(event_type) {
                            return false;
                        }
                        // UE filter: any-UE subscriptions match everything; a
                        // targeted subscription matches on ANY identity it was
                        // keyed by that the reported UE also carries.
                        s.any_ue || s.names(ue)
                    })
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    /// The live event subscriptions that target one UE by an identity it carries
    /// (#1727): its `eventSubscriptionList` in a UEContextTransfer answer (TS 29.518
    /// §6.1.6.2.25, "the event subscription(s) targeting the UE or the group the UE
    /// is part of"). Expired ones are left out. Any-UE subscriptions, which name no UE, are
    /// not included: they stay with this AMF, and a copy at the new AMF would report every
    /// UE there.
    ///
    /// Sorted by subscription ID, so the list is stable across calls.
    pub fn event_subscriptions_targeting_ue(&self, ue: EventUe) -> Vec<EventSubscription> {
        let now = std::time::SystemTime::now();
        let mut subs: Vec<EventSubscription> = self
            .event_subscriptions
            .read()
            .map(|subs| {
                subs.values()
                    .filter(|s| s.expiry.is_none_or(|e| e > now))
                    .filter(|s| s.names(ue))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        subs.sort_by(|a, b| a.subscription_id.cmp(&b.subscription_id));
        subs
    }

    /// Find the live UE whose GPSI is `gpsi` (#74 criterion 4).
    ///
    /// `AmfUe.gpsi` is written from the UDM SDM `am-data` at registration
    /// (`ngap_path.rs` `state.amf_ue.gpsi = am_data.gpsi.clone()`), so this is a
    /// lookup against real state and never a synthesised mapping — a SUPI cannot
    /// be converted into a GPSI (see the note on [`AmfUe::gpsi`]).
    ///
    /// #1641 review (m5): the live store first, as [`Self::amf_ue_find_by_supi`]
    /// reads it (#341), then the pool. A UE registered over NGAP is only in the live
    /// store, so a GPSI-keyed subscription missed it and got no first report.
    pub fn amf_ue_find_by_gpsi(&self, gpsi: &str) -> Option<AmfUe> {
        if let Some((_, ue)) = self
            .ue_store
            .find_matching(|ue| !ue.is_provisional() && ue.amf_ue().gpsi.as_deref() == Some(gpsi))
        {
            return Some(ue.amf_ue);
        }
        let amf_ue_list = self.amf_ue_list.read().ok()?;
        amf_ue_list
            .values()
            .find(|ue| ue.gpsi.as_deref() == Some(gpsi))
            .cloned()
    }

    /// Find the live UE whose PEI is `pei` (#74 criterion 4).
    pub fn amf_ue_find_by_pei(&self, pei: &str) -> Option<AmfUe> {
        // #1641 review (m5): the live store first, as for the GPSI.
        // Anyone can claim a PEI in an emergency registration without authentication, so an
        // authenticated UE goes before such a one.
        let find = |unauthenticated: bool| {
            self.ue_store.find_matching(|ue| {
                !ue.is_provisional()
                    && ue.amf_ue().unauthenticated_emergency == unauthenticated
                    && ue.amf_ue().pei.as_deref() == Some(pei)
            })
        };
        if let Some((_, ue)) = find(false).or_else(|| find(true)) {
            return Some(ue.amf_ue);
        }
        let amf_ue_list = self.amf_ue_list.read().ok()?;
        amf_ue_list
            .values()
            .find(|ue| ue.pei.as_deref() == Some(pei))
            .cloned()
    }

    /// Remove expired subscriptions, with what waits to be sent for them (#2638); returns how
    /// many were removed.
    pub fn event_subscriptions_remove_expired(&self) -> usize {
        let now = std::time::SystemTime::now();
        if let Ok(mut subs) = self.event_subscriptions.write() {
            let before = subs.len();
            subs.retain(|id, s| {
                let live = s.expiry.is_none_or(|e| e > now);
                if !live {
                    crate::event_delivery::forget(id);
                }
                live
            });
            let removed = before - subs.len();
            if removed > 0 {
                self.event_subscriptions_changed();
            }
            removed
        } else {
            0
        }
    }

    /// Number of stored event-exposure subscriptions
    pub fn event_subscription_count(&self) -> usize {
        self.event_subscriptions
            .read()
            .map(|m| m.len())
            .unwrap_or(0)
    }

    /// Tests (#2008): how many stored subscriptions notify a URI containing
    /// `notify_uri_part`. The store is process-global, so a test counting every
    /// subscription also counts the ones its siblings create and delete meanwhile.
    #[cfg(test)]
    pub(crate) fn event_subscription_count_notifying(&self, notify_uri_part: &str) -> usize {
        self.event_subscriptions
            .read()
            .map(|m| {
                m.values()
                    .filter(|s| s.notify_uri.contains(notify_uri_part))
                    .count()
            })
            .unwrap_or(0)
    }

    // ========================================================================
    // AMFStatusChange subscription management (TS 29.518 §5.2.2.5.1, #74)
    //
    // Lock-order rule: every method here takes only the single
    // `amf_status_subscriptions` lock and never calls another lock-taking
    // method while holding it. Finders clone out.
    // ========================================================================

    /// Store an AMFStatusChange subscription. Returns false on ID collision.
    pub fn amf_status_subscription_add(&self, sub: AmfStatusSubscription) -> bool {
        if let Ok(mut subs) = self.amf_status_subscriptions.write() {
            if subs.contains_key(&sub.subscription_id) {
                return false;
            }
            subs.insert(sub.subscription_id.clone(), sub);
            true
        } else {
            false
        }
    }

    /// Find an AMFStatusChange subscription by ID (clone-out, lock dropped)
    pub fn amf_status_subscription_find(
        &self,
        subscription_id: &str,
    ) -> Option<AmfStatusSubscription> {
        self.amf_status_subscriptions
            .read()
            .ok()
            .and_then(|subs| subs.get(subscription_id).cloned())
    }

    /// Complete replacement of an existing AMFStatusChange subscription
    /// (§5.2.2.5.1.3 — the PUT "shall apply to the whole subscription data").
    /// Returns false when the subscription does not exist, so the caller answers
    /// 404 rather than silently creating one under a consumer-chosen ID.
    pub fn amf_status_subscription_replace(&self, sub: AmfStatusSubscription) -> bool {
        if let Ok(mut subs) = self.amf_status_subscriptions.write() {
            if let std::collections::hash_map::Entry::Occupied(mut e) =
                subs.entry(sub.subscription_id.clone())
            {
                e.insert(sub);
                return true;
            }
        }
        false
    }

    /// Remove an AMFStatusChange subscription by ID (§5.2.2.5.2.1)
    pub fn amf_status_subscription_remove(
        &self,
        subscription_id: &str,
    ) -> Option<AmfStatusSubscription> {
        self.amf_status_subscriptions
            .write()
            .ok()
            .and_then(|mut subs| subs.remove(subscription_id))
    }

    /// Every stored AMFStatusChange subscription, cloned out.
    ///
    /// Read by the planned-removal notifier (`sbi_path::notify_amf_status_change`),
    /// which is what makes this collection something other than a write-only
    /// registry.
    pub fn amf_status_subscriptions_all(&self) -> Vec<AmfStatusSubscription> {
        self.amf_status_subscriptions
            .read()
            .map(|subs| subs.values().cloned().collect())
            .unwrap_or_default()
    }

    // ========================================================================
    // Namf_Communication N1N2 Message Subscription Management
    // (TS 29.518 §5.2.2.6/§5.2.2.7 — the uplink notify-callback registry)
    //
    // Lock-order rule (nf-context-lock-deadlock sweep): these methods only
    // ever take the single `n1n2_subscriptions` / `lcs_correlations` lock and
    // never call into other lock-taking methods while holding it. Finders
    // clone results out so callers never hold the lock.
    // ========================================================================

    /// Store an N1N2 message subscription for a UE. Returns false when a
    /// subscription with the same ID already exists for that UE.
    pub fn n1n2_subscription_add(&self, ue_context_id: &str, sub: UeN1N2InfoSubscription) -> bool {
        if let Ok(mut subs) = self.n1n2_subscriptions.write() {
            let list = subs.entry(ue_context_id.to_string()).or_default();
            if list
                .iter()
                .any(|s| s.subscription_id == sub.subscription_id)
            {
                return false;
            }
            list.push(sub);
            true
        } else {
            false
        }
    }

    /// Remove an N1N2 message subscription by (ueContextId, subscriptionId).
    /// Returns the removed subscription, or None when it does not exist.
    pub fn n1n2_subscription_remove(
        &self,
        ue_context_id: &str,
        subscription_id: &str,
    ) -> Option<UeN1N2InfoSubscription> {
        let mut subs = self.n1n2_subscriptions.write().ok()?;
        let list = subs.get_mut(ue_context_id)?;
        let idx = list
            .iter()
            .position(|s| s.subscription_id == subscription_id)?;
        let removed = list.remove(idx);
        if list.is_empty() {
            subs.remove(ue_context_id);
        }
        Some(removed)
    }

    /// Find an N1N2 message subscription by (ueContextId, subscriptionId)
    /// (clone-out, lock dropped)
    pub fn n1n2_subscription_find(
        &self,
        ue_context_id: &str,
        subscription_id: &str,
    ) -> Option<UeN1N2InfoSubscription> {
        self.n1n2_subscriptions.read().ok().and_then(|subs| {
            subs.get(ue_context_id)?
                .iter()
                .find(|s| s.subscription_id == subscription_id)
                .cloned()
        })
    }

    /// Find the subscription registered for an N1 message class on a UE
    /// (exact-class match, fail-closed: a class that was never stored is
    /// never returned). When several match, the most recent wins.
    pub fn n1n2_subscription_find_n1(
        &self,
        ue_context_id: &str,
        n1_message_class: &str,
    ) -> Option<UeN1N2InfoSubscription> {
        self.n1n2_subscriptions.read().ok().and_then(|subs| {
            subs.get(ue_context_id)?
                .iter()
                .rev()
                .find(|s| {
                    s.n1_message_class.as_deref() == Some(n1_message_class)
                        && s.n1_notify_callback_uri.is_some()
                })
                .cloned()
        })
    }

    /// The subscription an uplink positioning N1 message of `class` goes to
    /// (#557).
    ///
    /// An exact-class subscription wins. SLPP without one goes to the UE's
    /// "LPP" subscriber, which is the serving LMF: TS 24.501 k00 §5.4.5.2.5 c1
    /// sends SLPP to "the LMF", and TS 29.518 defines no SLPP class an LMF could
    /// subscribe to. LPP itself never falls back to anything.
    pub fn n1n2_subscription_find_positioning(
        &self,
        ue_context_id: &str,
        class: &str,
    ) -> Option<UeN1N2InfoSubscription> {
        self.n1n2_subscription_find_n1(ue_context_id, class)
            .or_else(|| {
                (class == crate::namf_server::N1_MESSAGE_CLASS_SLPP)
                    .then(|| self.n1n2_subscription_find_n1(ue_context_id, "LPP"))
                    .flatten()
            })
    }

    /// #2256 + #557: [`Self::n1n2_subscription_find_positioning`] routed by the
    /// LMF the uplink's routing information names
    /// ([`Self::n1n2_subscription_find_n1_routed`]): that LMF's subscription of
    /// `class`, else (for SLPP) its LPP one; never one another LMF owns.
    pub fn n1n2_subscription_find_positioning_routed(
        &self,
        ue_context_id: &str,
        class: &str,
        lmf: UplinkLmf<'_>,
    ) -> Option<UeN1N2InfoSubscription> {
        self.n1n2_subscription_find_n1_routed(ue_context_id, class, lmf)
            .or_else(|| {
                (class == crate::namf_server::N1_MESSAGE_CLASS_SLPP)
                    .then(|| self.n1n2_subscription_find_n1_routed(ue_context_id, "LPP", lmf))
                    .flatten()
            })
    }

    /// Find the subscription registered for an N2 information class on a UE
    /// (exact-class match, fail-closed). When several match, the most recent
    /// wins.
    pub fn n1n2_subscription_find_n2(
        &self,
        ue_context_id: &str,
        n2_information_class: &str,
    ) -> Option<UeN1N2InfoSubscription> {
        self.n1n2_subscriptions.read().ok().and_then(|subs| {
            subs.get(ue_context_id)?
                .iter()
                .rev()
                .find(|s| {
                    s.n2_information_class.as_deref() == Some(n2_information_class)
                        && s.n2_notify_callback_uri.is_some()
                })
                .cloned()
        })
    }

    /// Find a subscription registered for an N2 information class across ALL
    /// UEs (exact-class match, fail-closed). Used by the uplink
    /// non-UE-associated NRPPa relay (TS 38.413 §8.15.5 / TS 23.273 §6.11):
    /// that procedure carries no UE identity, only an opaque RoutingID, so
    /// the consumer is resolved from the registry alone. When several
    /// subscriptions with distinct callback URIs coexist the choice is
    /// ambiguous: the lexicographically greatest subscriptionId wins
    /// (deterministic tie-break) and a WARN is logged.
    pub fn n1n2_subscription_find_any_n2(
        &self,
        n2_information_class: &str,
    ) -> Option<UeN1N2InfoSubscription> {
        let subs = self.n1n2_subscriptions.read().ok()?;
        let mut matches: Vec<&UeN1N2InfoSubscription> = subs
            .values()
            .flatten()
            .filter(|s| {
                s.n2_information_class.as_deref() == Some(n2_information_class)
                    && s.n2_notify_callback_uri.is_some()
            })
            .collect();
        matches.sort_by(|a, b| a.subscription_id.cmp(&b.subscription_id));
        let distinct_uris = matches
            .iter()
            .filter_map(|s| s.n2_notify_callback_uri.as_deref())
            .collect::<std::collections::HashSet<_>>()
            .len();
        if distinct_uris > 1 {
            log::warn!(
                "n1n2_subscription_find_any_n2({n2_information_class}): {distinct_uris} \
                 distinct callback URIs registered; picking max-subscriptionId \
                 (ambiguous non-UE-associated uplink routing)"
            );
        }
        matches.last().map(|s| (*s).clone())
    }

    /// Drop all N1N2 message subscriptions for a UE (UE-context release path)
    pub fn n1n2_subscriptions_remove_for_ue(&self, ue_context_id: &str) {
        if let Ok(mut subs) = self.n1n2_subscriptions.write() {
            subs.remove(ue_context_id);
        }
    }

    /// Number of N1N2 message subscriptions stored for a UE
    pub fn n1n2_subscription_count(&self, ue_context_id: &str) -> usize {
        self.n1n2_subscriptions
            .read()
            .map(|subs| subs.get(ue_context_id).map(Vec::len).unwrap_or(0))
            .unwrap_or(0)
    }

    // ========================================================================
    // Non-UE N2 information subscriptions (#399, TS 29.518 §5.2.2.4.2/§5.2.2.4.3)
    //
    // Lock-order rule: these methods only ever take the single
    // `non_ue_n2_subscriptions` / `pws_response_requests` lock and never call
    // into other lock-taking methods while holding it. Finders clone out.
    // ========================================================================

    /// Store a non-UE N2 information subscription. Returns false when the id is
    /// already taken.
    pub fn non_ue_n2_subscription_add(&self, sub: NonUeN2InfoSubscription) -> bool {
        if let Ok(mut subs) = self.non_ue_n2_subscriptions.write() {
            if subs.contains_key(&sub.subscription_id) {
                return false;
            }
            subs.insert(sub.subscription_id.clone(), sub);
            true
        } else {
            false
        }
    }

    /// Remove a non-UE N2 information subscription by id (the NonUeN2InfoUnSubscribe
    /// DELETE, TS 29.518 §5.2.2.4.3). Returns the removed record, or None when it
    /// never existed — which the caller answers 404 SUBSCRIPTION_NOT_FOUND for
    /// (§6.1.3.10.3.1, `29518-k00.txt:10170`).
    pub fn non_ue_n2_subscription_remove(
        &self,
        subscription_id: &str,
    ) -> Option<NonUeN2InfoSubscription> {
        self.non_ue_n2_subscriptions
            .write()
            .ok()?
            .remove(subscription_id)
    }

    /// Find a non-UE N2 information subscription by id (clone-out).
    pub fn non_ue_n2_subscription_find(
        &self,
        subscription_id: &str,
    ) -> Option<NonUeN2InfoSubscription> {
        self.non_ue_n2_subscriptions
            .read()
            .ok()?
            .get(subscription_id)
            .cloned()
    }

    /// Find the subscription to notify for a received PWS message, given the
    /// SPECIFIC N2 information class that message belongs to per TS 29.518
    /// §6.1.6.4.3.3 and, when the originating transfer named one, the `nfId` of
    /// the consumer that asked.
    ///
    /// Tries `specific_class` first, then the umbrella `"PWS"`. That fallback is
    /// not a loosening: §5.2.2.4.2.2 (`29518-k00.txt:4334`) offers "PWS",
    /// "PWS-BCAL" and "PWS-RF" as alternatives for the same purpose, and
    /// §5.2.2.4.1.3's `n2PwsSubMissInd` condition speaks of "the corresponding N2
    /// information subscription for PWS information" (`:4176`) without narrowing
    /// to a sub-class. What is deliberately NOT done is crossing the two specific
    /// classes — a `PWS-RF` subscription never receives a response and a
    /// `PWS-BCAL` one never receives an indication, because those are disjoint
    /// message sets and a consumer that asked for one did not ask for the other.
    ///
    /// Fail-closed on `nf_id`: when the transfer named an instance, only that
    /// instance's subscription matches (`:11876-11886`). A subscription that
    /// stored no `nfId` matches any request, since it made no claim about which
    /// instance it is. When several match, the lexicographically greatest
    /// subscription id wins — deterministic, like
    /// [`Self::n1n2_subscription_find_any_n2`].
    pub fn non_ue_n2_subscription_find_by_class(
        &self,
        specific_class: &str,
        nf_id: Option<&str>,
    ) -> Option<NonUeN2InfoSubscription> {
        let subs = self.non_ue_n2_subscriptions.read().ok()?;
        for class in [specific_class, "PWS"] {
            let mut matches: Vec<&NonUeN2InfoSubscription> = subs
                .values()
                .filter(|s| {
                    s.n2_information_class == class
                        // A subscription that named an nfId only serves that
                        // instance; one that named none serves anybody.
                        && match (s.nf_id.as_deref(), nf_id) {
                            (Some(sub_nf), Some(req_nf)) => sub_nf == req_nf,
                            (Some(_), None) => false,
                            (None, _) => true,
                        }
                })
                .collect();
            if matches.is_empty() {
                continue;
            }
            matches.sort_by(|a, b| a.subscription_id.cmp(&b.subscription_id));
            return matches.last().map(|s| (*s).clone());
        }
        None
    }

    /// Every consumer to forward a node-raised PWS indication to (#686, TS 23.527 §7.3:
    /// "If the AMF interfaces with multiple CBCs, the AMF shall forward the PWS Restart
    /// Indication to all CBCs").
    ///
    /// One subscription per consumer:
    /// - a consumer that named its `nfId` gets its `PWS-RF` subscription, else its
    ///   `PWS` one, the latest of either, as
    ///   [`Self::non_ue_n2_subscription_find_by_class`] picks for one consumer;
    /// - an anonymous subscription cannot be told apart from another consumer's, so
    ///   each is a recipient of its own.
    ///
    /// Sorted by subscription id.
    pub fn non_ue_n2_indication_recipients(&self) -> Vec<NonUeN2InfoSubscription> {
        let Ok(subs) = self.non_ue_n2_subscriptions.read() else {
            return Vec::new();
        };
        let mut named: std::collections::BTreeMap<String, NonUeN2InfoSubscription> =
            std::collections::BTreeMap::new();
        let mut anonymous = Vec::new();
        let rank = |s: &NonUeN2InfoSubscription| u8::from(s.n2_information_class == "PWS-RF");
        for s in subs.values() {
            if !matches!(s.n2_information_class.as_str(), "PWS-RF" | "PWS") {
                continue;
            }
            match &s.nf_id {
                None => anonymous.push(s.clone()),
                Some(nf) => {
                    let better = named.get(nf).is_none_or(|cur| {
                        (rank(s), &s.subscription_id) > (rank(cur), &cur.subscription_id)
                    });
                    if better {
                        named.insert(nf.clone(), s.clone());
                    }
                }
            }
        }
        let mut all: Vec<_> = named.into_values().chain(anonymous).collect();
        all.sort_by(|a, b| a.subscription_id.cmp(&b.subscription_id));
        all
    }

    /// Find a subscription for EXACTLY this class and `nf_id`, with no `"PWS"`
    /// fallback and no "a subscription without an nfId matches anybody"
    /// relaxation.
    ///
    /// This is the duplicate-detection lookup for §5.2.2.4.2.2 item 2
    /// (`29518-k00.txt:4351-4356`), which is about "an existing subscription from
    /// the same NF consumer (identified by the NF instance ID) for notification of
    /// the same N2 PWS information class". Deliberately NOT
    /// [`Self::non_ue_n2_subscription_find_by_class`]: that one's fallback and
    /// relaxation are right for choosing whom to notify and wrong here, where they
    /// would delete a DIFFERENT consumer's subscription — a `PWS` subscription
    /// when a `PWS-RF` one was created, or an anonymous subscription when a named
    /// consumer subscribed.
    pub fn non_ue_n2_subscription_find_by_class_exact(
        &self,
        n2_information_class: &str,
        nf_id: Option<&str>,
    ) -> Option<NonUeN2InfoSubscription> {
        let subs = self.non_ue_n2_subscriptions.read().ok()?;
        let mut matches: Vec<&NonUeN2InfoSubscription> = subs
            .values()
            .filter(|s| {
                s.n2_information_class == n2_information_class && s.nf_id.as_deref() == nf_id
            })
            .collect();
        matches.sort_by(|a, b| a.subscription_id.cmp(&b.subscription_id));
        matches.last().map(|s| (*s).clone())
    }

    /// Number of stored non-UE N2 information subscriptions.
    pub fn non_ue_n2_subscription_count(&self) -> usize {
        self.non_ue_n2_subscriptions
            .read()
            .map(|s| s.len())
            .unwrap_or(0)
    }

    /// Record that a PWS transfer asked for the RAN's response (#399, TS 29.518
    /// §5.2.2.4.4.3 item 1), keyed by the warning's
    /// `(messageIdentifier, serialNumber)`. Replaces any earlier record for the
    /// same pair, which is what "write-REPLACE warning" means for that identity.
    pub fn pws_response_request_set(
        &self,
        message_identifier: u16,
        serial_number: u16,
        record: PwsResponseRequest,
    ) {
        if let Ok(mut map) = self.pws_response_requests.write() {
            map.insert((message_identifier, serial_number), record);
        }
    }

    /// The `sendRanResponse` record for a warning, if the consumer asked to be
    /// told. `None` means no notification is owed (clone-out).
    pub fn pws_response_request_get(
        &self,
        message_identifier: u16,
        serial_number: u16,
    ) -> Option<PwsResponseRequest> {
        self.pws_response_requests
            .read()
            .ok()?
            .get(&(message_identifier, serial_number))
            .cloned()
    }

    /// Record the fallback LCS correlation for a UE (last-writer-wins),
    /// captured from an incoming positioning N1N2MessageTransferReqData
    pub fn lcs_correlation_set(&self, ue_context_id: &str, record: LcsCorrelationRecord) {
        if let Ok(mut corr) = self.lcs_correlations.write() {
            corr.insert(ue_context_id.to_string(), record);
        }
    }

    /// Look up the fallback LCS correlation for a UE (clone-out)
    pub fn lcs_correlation_find(&self, ue_context_id: &str) -> Option<LcsCorrelationRecord> {
        self.lcs_correlations
            .read()
            .ok()
            .and_then(|corr| corr.get(ue_context_id).cloned())
    }

    /// Drop the fallback LCS correlation for a UE (UE-context release path)
    pub fn lcs_correlation_remove(&self, ue_context_id: &str) {
        if let Ok(mut corr) = self.lcs_correlations.write() {
            corr.remove(ue_context_id);
        }
    }

    /// #2256: record that `route.lcs_correlation_id` belongs to `route.lmf_id`
    /// for the UE's uplink.
    ///
    /// A correlation already bound stays with its LMF: a re-record by that LMF
    /// makes it the newest (the one [`Self::lcs_uplink_route_latest_for_lmf`]
    /// returns), and another LMF is [`LcsRouteRecord::OwnedByAnotherLmf`], so it
    /// cannot redirect the UE's answers by reusing the id. The ranking is
    /// verified identity > declared nfId > no identity:
    /// - a verified identity takes over a binding made from a declaration or
    ///   none (the declaration could have been anyone's);
    /// - a caller with no identity may re-use a declared binding, which stays
    ///   (its answers go to the declared LMF), but never a verified one;
    /// - a declaration never takes over a binding made with no identity (an
    ///   unverified caller would capture that LMF's session), another
    ///   declaration, or a verified binding.
    ///
    /// A new correlation past [`MAX_LCS_UPLINK_ROUTES_PER_LMF`] drops the same
    /// LMF's least recently used one. Past [`MAX_LCS_UPLINK_ROUTES_PER_UE`] in
    /// all it is [`LcsRouteRecord::Full`]: no other LMF's binding is dropped.
    pub fn lcs_uplink_route_record(
        &self,
        ue_context_id: &str,
        route: LcsUplinkRoute,
    ) -> LcsRouteRecord {
        let Ok(mut routes) = self.lcs_uplink_routes.write() else {
            return LcsRouteRecord::Full;
        };
        let same_lmf = |a: Option<&str>, b: Option<&str>| match (a, b) {
            (Some(a), Some(b)) => nextgcore_sbi::owner_binding::same_nf_instance_id(a, b),
            (None, None) => true,
            _ => false,
        };
        let list = routes.entry(ue_context_id.to_string()).or_default();
        if let Some(i) = list
            .iter()
            .position(|r| r.lcs_correlation_id == route.lcs_correlation_id)
        {
            let known = &list[i];
            let keep = |known: &LcsUplinkRoute, route: LcsUplinkRoute| LcsUplinkRoute {
                verified: known.verified || route.verified,
                service_instance_id: route
                    .service_instance_id
                    .or_else(|| known.service_instance_id.clone()),
                location_services: known.location_services || route.location_services,
                ..known.clone()
            };
            let updated = match (known.lmf_id.as_deref(), route.lmf_id.as_deref()) {
                _ if same_lmf(known.lmf_id.as_deref(), route.lmf_id.as_deref()) => {
                    keep(known, route)
                }
                // A verified identity outranks a declaration or no identity.
                _ if route.verified && !known.verified => route,
                // A caller naming no identity re-uses a declared binding, which
                // stays: its answers go to the LMF the binding names.
                (Some(_), None) if !known.verified => keep(known, route),
                _ => return LcsRouteRecord::OwnedByAnotherLmf,
            };
            list.remove(i);
            list.push(updated);
            return LcsRouteRecord::Recorded;
        }
        let like = |r: &LcsUplinkRoute| {
            same_lmf(r.lmf_id.as_deref(), route.lmf_id.as_deref())
                && r.location_services == route.location_services
        };
        if list.iter().filter(|r| like(r)).count() >= MAX_LCS_UPLINK_ROUTES_PER_LMF {
            if let Some(oldest) = list.iter().position(like) {
                list.remove(oldest);
            }
        } else if list.len() >= MAX_LCS_UPLINK_ROUTES_PER_UE {
            return LcsRouteRecord::Full;
        }
        list.push(route);
        LcsRouteRecord::Recorded
    }

    /// #2256: the route recorded for `lcs_correlation_id` on a UE (clone-out).
    pub fn lcs_uplink_route_find(
        &self,
        ue_context_id: &str,
        lcs_correlation_id: &str,
    ) -> Option<LcsUplinkRoute> {
        self.lcs_uplink_routes.read().ok().and_then(|routes| {
            routes
                .get(ue_context_id)?
                .iter()
                .find(|r| r.lcs_correlation_id == lcs_correlation_id)
                .cloned()
        })
    }

    /// #2256: the route most recently recorded for a UE: the LMF of its latest
    /// positioning transfer, for an uplink that names none.
    pub fn lcs_uplink_route_latest(&self, ue_context_id: &str) -> Option<LcsUplinkRoute> {
        self.lcs_uplink_routes
            .read()
            .ok()
            .and_then(|routes| routes.get(ue_context_id)?.last().cloned())
    }

    /// #2256: drop every uplink route of a UE (UE-context release path).
    pub fn lcs_uplink_routes_remove(&self, ue_context_id: &str) {
        if let Ok(mut routes) = self.lcs_uplink_routes.write() {
            routes.remove(ue_context_id);
        }
    }

    /// #2256, TS 24.501 §5.4.5.2.5 cases c/c1: the subscription an uplink
    /// positioning N1 message of `n1_message_class` goes to when its routing
    /// information names `lmf`.
    ///
    /// - [`UplinkLmf::Named`]: the most recent subscription of that class whose
    ///   verified owner is that LMF; else the most recent one with no owner,
    ///   which may be that LMF's (the AMF cannot tell). Never one another LMF
    ///   owns: that would hand this LMF's session to the wrong LMF.
    /// - [`UplinkLmf::Anonymous`] (the correlation's LMF gave no identity): only
    ///   a subscription with no owner.
    /// - [`UplinkLmf::Unnamed`] (no Additional information): the single-session
    ///   fallback, the most recent subscription of the class
    ///   ([`Self::n1n2_subscription_find_n1`]).
    pub fn n1n2_subscription_find_n1_routed(
        &self,
        ue_context_id: &str,
        n1_message_class: &str,
        lmf: UplinkLmf<'_>,
    ) -> Option<UeN1N2InfoSubscription> {
        if lmf == UplinkLmf::Unnamed {
            return self.n1n2_subscription_find_n1(ue_context_id, n1_message_class);
        }
        self.n1n2_subscription_find_routed(ue_context_id, lmf, |s| {
            s.n1_message_class.as_deref() == Some(n1_message_class)
                && s.n1_notify_callback_uri.is_some()
        })
    }

    /// #2256, TS 38.413 §9.3.3.13 / TS 29.518 §6.1.6.2.18: the subscription an
    /// uplink UE-associated NRPPa transport goes to, by the LMF its Routing ID
    /// names. The same rule as [`Self::n1n2_subscription_find_n1_routed`].
    pub fn n1n2_subscription_find_n2_routed(
        &self,
        ue_context_id: &str,
        n2_information_class: &str,
        lmf: UplinkLmf<'_>,
    ) -> Option<UeN1N2InfoSubscription> {
        if lmf == UplinkLmf::Unnamed {
            return self.n1n2_subscription_find_n2(ue_context_id, n2_information_class);
        }
        self.n1n2_subscription_find_routed(ue_context_id, lmf, |s| {
            s.n2_information_class.as_deref() == Some(n2_information_class)
                && s.n2_notify_callback_uri.is_some()
        })
    }

    /// The most recent subscription matching `class` that the named LMF owns,
    /// else the most recent matching one with no owner. For
    /// [`UplinkLmf::Anonymous`], only one with no owner.
    fn n1n2_subscription_find_routed(
        &self,
        ue_context_id: &str,
        lmf: UplinkLmf<'_>,
        class: impl Fn(&UeN1N2InfoSubscription) -> bool,
    ) -> Option<UeN1N2InfoSubscription> {
        self.n1n2_subscriptions.read().ok().and_then(|subs| {
            let candidates: Vec<&UeN1N2InfoSubscription> = subs
                .get(ue_context_id)?
                .iter()
                .rev()
                .filter(|s| class(s))
                .collect();
            let owned = match lmf {
                UplinkLmf::Named(lmf_id) => candidates.iter().find(|s| {
                    s.owner.as_deref().is_some_and(|o| {
                        nextgcore_sbi::owner_binding::same_nf_instance_id(o, lmf_id)
                    })
                }),
                _ => None,
            };
            owned
                .or_else(|| candidates.iter().find(|s| s.owner.is_none()))
                .map(|s| (*s).clone())
        })
    }

    /// #2256: the route of the LMF `lmf_id` (`None`: of an LMF that gave no
    /// identity) most recently recorded for a UE: its latest correlation and
    /// service instance, for an uplink that names its LMF but not its
    /// correlation (NRPPa).
    pub fn lcs_uplink_route_latest_for_lmf(
        &self,
        ue_context_id: &str,
        lmf_id: Option<&str>,
    ) -> Option<LcsUplinkRoute> {
        self.lcs_uplink_routes.read().ok().and_then(|routes| {
            routes
                .get(ue_context_id)?
                .iter()
                .rev()
                .find(|r| match (r.lmf_id.as_deref(), lmf_id) {
                    (Some(l), Some(want)) => {
                        nextgcore_sbi::owner_binding::same_nf_instance_id(l, want)
                    }
                    (None, None) => true,
                    _ => false,
                })
                .cloned()
        })
    }

    // ========================================================================
    // Utility Methods
    // ========================================================================

    /// Get UE load percentage
    pub fn get_ue_load(&self) -> i32 {
        let amf_ue_list = self.amf_ue_list.read().unwrap();
        let used = amf_ue_list.len();
        let total = self.max_num_of_ue;
        if total == 0 {
            return 0;
        }
        ((used * 100) / total) as i32
    }

    /// Find served TAI
    pub fn find_served_tai(&self, tai: &Tai5gs) -> Option<usize> {
        for (i, served_tai) in self.served_tai.iter().enumerate() {
            // Check TAI0 list
            if served_tai.list0.plmn_id == tai.plmn_id {
                for tac in &served_tai.list0.tac {
                    if *tac == tai.tac {
                        return Some(i);
                    }
                }
            }
            // Check TAI2 list
            for t in &served_tai.list2.tai {
                if t.plmn_id == tai.plmn_id && t.tac == tai.tac {
                    return Some(i);
                }
            }
        }
        None
    }

    /// Find S-NSSAI for a served PLMN
    pub fn find_s_nssai(&self, plmn_id: &PlmnId, s_nssai: &SNssai) -> Option<SNssai> {
        for plmn_support in &self.plmn_support {
            if plmn_support.plmn_id == *plmn_id {
                for supported_nssai in &plmn_support.s_nssai {
                    if supported_nssai.sst == s_nssai.sst && supported_nssai.sd == s_nssai.sd {
                        return Some(supported_nssai.clone());
                    }
                }
            }
        }
        None
    }
}

impl Default for AmfContext {
    fn default() -> Self {
        Self::new()
    }
}

// ============================================================================
// AmfGnb - gNB Context
// ============================================================================

/// gNB state
#[derive(Debug, Clone, Default)]
pub struct GnbState {
    /// NG Setup success flag
    pub ng_setup_success: bool,
}

/// AMF gNB context
#[derive(Debug, Clone)]
pub struct AmfGnb {
    /// Unique pool ID
    pub id: u64,
    /// gNB address string
    pub addr: String,
    /// gNB ID presence flag
    pub gnb_id_presence: bool,
    /// gNB ID (received from gNB)
    pub gnb_id: u32,
    /// Significant bit length of `gnb_id` (`GNbId ::= BIT STRING (SIZE(22..32))`,
    /// TS 38.413 §9.3.1.6).
    ///
    /// #399: carried because TS 29.571's `GNbId` requires BOTH `bitLength` and
    /// `gNBValue` (`TS29571_CommonData.yaml:2911-2913`), so rendering a
    /// conformant `ranNodeId` in an `n2InfoNotify` needs the length. The NG SETUP
    /// REQUEST decoder has always recovered it
    /// (`ngap_asn1.rs` -> `NgSetupRequest.gnb_id_len`) but the handler used to
    /// drop it on the floor, leaving the only alternative to fabricate 22 or 32
    /// and misidentify any node whose real ID is neither.
    ///
    /// 32 until NG Setup completes; a node that never completed NG Setup cannot
    /// be a notification source.
    pub gnb_id_len: u8,
    /// The ngENB-ID, with its length, of a node that set up NG as an ng-eNB
    /// (TS 38.413 §9.3.1.8, #876); `None` for a gNB.
    pub ng_enb_id: Option<crate::ngap_types::NgEnbId>,
    /// PLMN ID (received from gNB)
    pub plmn_id: PlmnId,
    /// gNB state
    pub state: GnbState,
    /// Maximum number of outbound streams
    pub max_num_of_ostreams: i32,
    /// Output stream ID generator
    pub ostream_id: u16,
    /// Number of supported TA entries
    pub num_of_supported_ta_list: usize,
    /// Supported TA list
    pub supported_ta_list: Vec<SupportedTa>,
    /// RAT type
    pub rat_type: RatType,
}

/// A UE context another AMF prepared here ([`AmfUe::prepared_by_peer`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedByPeer {
    /// The verified identity of the NF that prepared it, as
    /// `owner_binding::owner_for_new_resource` returned it.
    pub owner: Option<String>,
}

impl AmfGnb {
    /// Create a new gNB context
    pub fn new(id: u64, addr: &str) -> Self {
        Self {
            id,
            addr: addr.to_string(),
            gnb_id_presence: false,
            gnb_id: 0,
            gnb_id_len: 32,
            ng_enb_id: None,
            plmn_id: PlmnId::default(),
            state: GnbState::default(),
            max_num_of_ostreams: 0,
            ostream_id: 0,
            num_of_supported_ta_list: 0,
            supported_ta_list: Vec::with_capacity(NEXTGCORE_MAX_NUM_OF_SUPPORTED_TA),
            rat_type: RatType::Nr,
        }
    }

    /// Get next output stream ID
    pub fn next_ostream_id(&mut self) -> u16 {
        if self.max_num_of_ostreams <= 1 {
            return 0;
        }
        let id = self.ostream_id;
        self.ostream_id = (self.ostream_id + 1) % (self.max_num_of_ostreams as u16);
        id
    }
}

// ============================================================================
// RanUe - RAN UE Context
// ============================================================================

/// RAN UE context
#[derive(Debug, Clone)]
pub struct RanUe {
    /// Unique pool ID
    pub id: u64,
    /// Index (for finding by index)
    pub index: u32,
    /// RAN UE NGAP ID (received from RAN)
    pub ran_ue_ngap_id: u64,
    /// AMF UE NGAP ID (assigned by AMF)
    pub amf_ue_ngap_id: u64,
    /// gNB output stream ID
    pub gnb_ostream_id: u16,
    /// UE context requested flag
    pub ue_context_requested: bool,
    /// Initial context setup request sent flag
    pub initial_context_setup_request_sent: bool,
    /// Initial context setup response received flag
    pub initial_context_setup_response_received: bool,
    /// UE AMBR sent flag
    pub ue_ambr_sent: bool,
    /// Source UE ID (for handover)
    pub source_ue_id: u64,
    /// Target UE ID (for handover)
    pub target_ue_id: u64,
    /// Saved TAI
    pub saved_nr_tai: Tai5gs,
    /// Saved NR CGI
    pub saved_nr_cgi: NgranCgi,
    /// UE context release action
    pub ue_ctx_rel_action: NgapUeCtxRelAction,
    /// Part of NG reset requested flag
    pub part_of_ng_reset_requested: bool,
    /// Activated PSI mask
    pub psimask_activated: u16,
    /// Deactivation cause
    pub deactivation: NgapCause,
    /// Associated gNB ID
    pub gnb_id: u64,
    /// Associated AMF UE ID
    pub amf_ue_id: u64,
}

impl RanUe {
    /// Create a new RAN UE context
    pub fn new(id: u64, index: u32, gnb_id: u64, ran_ue_ngap_id: u64, amf_ue_ngap_id: u64) -> Self {
        Self {
            id,
            index,
            ran_ue_ngap_id,
            amf_ue_ngap_id,
            gnb_ostream_id: 0,
            ue_context_requested: false,
            initial_context_setup_request_sent: false,
            initial_context_setup_response_received: false,
            ue_ambr_sent: false,
            source_ue_id: NEXTGCORE_INVALID_POOL_ID,
            target_ue_id: NEXTGCORE_INVALID_POOL_ID,
            saved_nr_tai: Tai5gs::default(),
            saved_nr_cgi: NgranCgi::default(),
            ue_ctx_rel_action: NgapUeCtxRelAction::Invalid,
            part_of_ng_reset_requested: false,
            psimask_activated: 0,
            deactivation: NgapCause::default(),
            gnb_id,
            amf_ue_id: NEXTGCORE_INVALID_POOL_ID,
        }
    }
}

impl Default for RanUe {
    fn default() -> Self {
        Self::new(0, 0, 0, 0, 0)
    }
}

// ============================================================================
// AmfUeMemento - Backup of UE Security Context
// ============================================================================

/// AMF UE memento (backup of security context)
#[derive(Clone, Default)]
pub struct AmfUeMemento {
    /// UE security capability
    pub ue_security_capability: UeSecurityCapability,
    /// UE network capability
    pub ue_network_capability: UeNetworkCapability,
    /// Random challenge value
    pub rand: [u8; NEXTGCORE_RAND_LEN],
    /// Authentication token
    pub autn: [u8; NEXTGCORE_AUTN_LEN],
    /// Expected auth response
    pub xres_star: [u8; NEXTGCORE_MAX_RES_LEN],
    /// ABBA value
    pub abba: [u8; NEXTGCORE_NAS_MAX_ABBA_LEN],
    /// ABBA length
    pub abba_len: u8,
    /// Hash of XRES*
    pub hxres_star: [u8; NEXTGCORE_MAX_RES_LEN],
    /// Key for AMF derived from NAS key
    pub kamf: [u8; NEXTGCORE_SHA256_DIGEST_SIZE],
    /// Integrity key
    pub knas_int: [u8; NEXTGCORE_SHA256_DIGEST_SIZE / 2],
    /// Ciphering key
    pub knas_enc: [u8; NEXTGCORE_SHA256_DIGEST_SIZE / 2],
    /// Downlink counter
    pub dl_count: u32,
    /// Uplink counter
    pub ul_count: u32,
    /// nas-06 Phase-6 strict-path replay baseline (persisted with ul_count).
    pub ul_count_established: bool,
    /// gNB key
    pub kgnb: [u8; NEXTGCORE_SHA256_DIGEST_SIZE],
    /// Next hop key
    pub nh: [u8; NEXTGCORE_SHA256_DIGEST_SIZE],
    /// Next Hop Chaining Count.
    ///
    /// `nh` and `nhcc` are ONE VALUE: the NCC names the position of that NH in
    /// the chain, and the target gNB derives KgNB* from the pair. Saving `nh`
    /// without `nhcc` (as this memento did) rolls the key back while leaving the
    /// counter advanced, so the AMF then conveys an NCC that does not describe
    /// the NH beside it and the target derives a key the UE cannot match.
    pub nhcc: u8,
    /// Selected encryption algorithm
    pub selected_enc_algorithm: u8,
    /// Selected integrity algorithm
    pub selected_int_algorithm: u8,
    /// The EPS NAS algorithms that the UE has for a move to EPS: it accepted them from the AMF,
    /// or it came from EPS with them. `None` while it was not told (TS 24.501 §5.4.2.2).
    pub eps_nas_algorithms: Option<EpsNasAlgorithms>,
}

/// Manual `Debug` (no-auth-material-in-logs): the authentication material in
/// this type (rand, autn, xres_star, hxres_star, kamf, knas_int, knas_enc, kgnb, nh) prints as `<redacted>`, so a future
/// `{:?}` in a log line cannot leak it.
impl std::fmt::Debug for AmfUeMemento {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut d = f.debug_struct("AmfUeMemento");
        d.field("ue_security_capability", &self.ue_security_capability);
        d.field("ue_network_capability", &self.ue_network_capability);
        d.field("rand", &"<redacted>");
        d.field("autn", &"<redacted>");
        d.field("xres_star", &"<redacted>");
        d.field("abba", &self.abba);
        d.field("abba_len", &self.abba_len);
        d.field("hxres_star", &"<redacted>");
        d.field("kamf", &"<redacted>");
        d.field("knas_int", &"<redacted>");
        d.field("knas_enc", &"<redacted>");
        d.field("dl_count", &self.dl_count);
        d.field("ul_count", &self.ul_count);
        d.field("ul_count_established", &self.ul_count_established);
        d.field("kgnb", &"<redacted>");
        d.field("nh", &"<redacted>");
        d.field("nhcc", &self.nhcc);
        d.field("selected_enc_algorithm", &self.selected_enc_algorithm);
        d.field("selected_int_algorithm", &self.selected_int_algorithm);
        d.field("eps_nas_algorithms", &self.eps_nas_algorithms);
        d.finish()
    }
}

impl AmfUeMemento {
    /// Clear every piece of long-lived key material this memento holds
    /// (#115, TS 33.501 §5.9).
    ///
    /// A memento is a *copy* of a live UE's security context, taken so a failed
    /// procedure can be rolled back — so it is a second place the same keys live, and
    /// dropping it without clearing leaves them recoverable in freed heap for the rest
    /// of the process's life.
    pub fn zeroize_keys(&mut self) {
        use zeroize::Zeroize;
        self.kamf.zeroize();
        self.knas_int.zeroize();
        self.knas_enc.zeroize();
        self.kgnb.zeroize();
        self.nh.zeroize();
        // Not keys, but they are the authentication challenge and the expected
        // response: retaining them alongside a cleared KAMF would still let an
        // attacker with memory access replay or verify against them.
        self.rand.zeroize();
        self.hxres_star.zeroize();
    }
}

impl Drop for AmfUe {
    fn drop(&mut self) {
        self.zeroize_keys();
    }
}

impl Drop for AmfUeMemento {
    fn drop(&mut self) {
        self.zeroize_keys();
    }
}

// ============================================================================
// NAS State
// ============================================================================

/// NAS state for AMF UE
#[derive(Debug, Clone, Default)]
pub struct NasState {
    /// Type of last specific NAS message received
    pub message_type: u8,
    /// Access type (3GPP or Non-3GPP)
    pub access_type: i32,
    /// UE TSC and KSI
    pub ue_tsc: u8,
    pub ue_ksi: u8,
    /// Registration type
    pub registration_type: u8,
    /// De-registration type
    pub de_registration_type: u8,
    /// Present flags
    pub uplink_data_status: bool,
    pub pdu_session_status: bool,
    pub allowed_pdu_session_status: bool,
}

/// GMM capability
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct GmmCapability {
    /// Whether the UE supports LPP in N1 mode (TS 24.501 §9.11.3.1 octet 3 bit 3).
    /// `None` until a registration carried the 5GMM capability IE (#3089).
    #[serde(default)]
    pub lpp: Option<bool>,
    /// Handover attach
    pub ho_attach: bool,
    /// S1 mode
    pub s1_mode: bool,
    /// Network Slice Simultaneous Registration Groups (TS 24.501 §9.11.3.1 octet 7 bit 1).
    #[serde(default)]
    pub nssrg: bool,
    /// Network Slice AS Groups (NSAG, octet 7 bit 6).
    #[serde(default)]
    pub nsag: bool,
}

/// Policy association
#[derive(Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct PolicyAssociation {
    /// Resource URI
    pub resource_uri: Option<String>,
    /// ID
    pub id: Option<String>,
    /// #1518: the per-association token in the `notificationUri` this AMF gave
    /// the PCF, checked on every notification to that URI. `None` for an
    /// association created before #1518, whose URI carries no token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notify_token: Option<String>,
    /// #2370 review R2 M2: the PCF (host, port) the association was created at, where
    /// it is ended when a new one replaces it. `None` for an association created before
    /// this was recorded: the PCF selected now is taken to hold it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pcf: Option<(String, u16)>,
}

/// Debug without the callback token (#1625 review): a `{:?}` in a log line must
/// not hand out what authenticates a notification.
impl std::fmt::Debug for PolicyAssociation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PolicyAssociation")
            .field("resource_uri", &self.resource_uri)
            .field("id", &self.id)
            .field("notify_token", &redacted(&self.notify_token))
            .field("pcf", &self.pcf)
            .finish()
    }
}

/// `Some(secret)` printed as `Some("<redacted>")`, for the Debug impls of
/// structures carrying callback tokens and keys (#1625 review).
pub(crate) fn redacted(secret: &Option<String>) -> Option<&'static str> {
    secret.as_ref().map(|_| "<redacted>")
}

/// 5G AKA confirmation
#[derive(Debug, Clone, Default)]
pub struct Confirmation5gAka {
    /// Resource URI
    pub resource_uri: Option<String>,
}

/// Data change subscription
#[derive(Debug, Clone, Default)]
pub struct DataChangeSubscription {
    /// Resource URI
    pub resource_uri: Option<String>,
    /// ID
    pub id: Option<String>,
}

/// Handover info
#[derive(Debug, Clone, Default)]
pub struct HandoverInfo {
    /// Handover type
    pub handover_type: i32,
    /// Container
    pub container: Vec<u8>,
    /// Cause group
    pub cause_group: u8,
    /// Cause
    pub cause: i64,
}

/// Explicit de-registration state
#[derive(Debug, Clone, Default)]
pub struct ExplicitDeRegistered {
    /// N1 done flag
    pub n1_done: bool,
    /// SBI done flag
    pub sbi_done: bool,
}

// ============================================================================
// AmfUe - AMF UE Context
// ============================================================================

/// An Allocation and Retention Priority, as `Arp` (TS 29.571) carries it.
///
/// The two enum members are stored as the strings received. `PreemptionCapability`
/// and `PreemptionVulnerability` are `anyOf[enum, string]` in TS 29.571 — an
/// extensible enum — so a value outside the two named ones is permitted by the
/// schema. Presence is therefore enforced (both are `required` in `Arp`) and the
/// value is not, which is the same stance this tree took for other extensible
/// enumerations, and it means an ARP is echoed back exactly as the SMF stated it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct EbiArp {
    /// `priorityLevel`, 1..=15 (1 is highest). Validated on ingest.
    pub priority_level: u8,
    /// `preemptCap`, e.g. `NOT_PREEMPT` / `MAY_PREEMPT`.
    pub preempt_cap: String,
    /// `preemptVuln`, e.g. `NOT_PREEMPTABLE` / `PREEMPTABLE`.
    pub preempt_vuln: String,
}

/// One EPS Bearer Identity this AMF has assigned to a PDU session (#117).
///
/// TS 23.502 §4.11.1.4.1: for a PDU session that may move to EPS, the SMF asks
/// the AMF for an EBI per QoS flow that needs one, supplying that flow's ARP; the
/// AMF owns the identity space and answers with the values it allocated.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AssignedEbi {
    /// The allocated EBI, always in [`EBI_ASSIGNABLE`].
    pub ebi: u8,
    /// The PDU session the EBI belongs to.
    pub pdu_session_id: u8,
    /// The ARP the SMF supplied for the flow this EBI maps.
    pub arp: EbiArp,
    /// The running revocation of this assignment (#3807). A later assignment of the same EBI
    /// has not got it.
    #[serde(skip)]
    pub revocation: Option<u64>,
}

/// EBI values an AMF may assign.
///
/// TS 24.301 §9.3.2 reserves 0 ("no EPS bearer identity assigned") and 1..=4, so
/// the assignable space is 5..=15 — eleven per UE, which is also the ceiling on
/// how many EPS bearers a UE can hold. Exhaustion is therefore a real outcome and
/// not a theoretical one, and `AssignedEbiData.failedArpList` is how it is
/// reported rather than a 5xx.
pub const EBI_ASSIGNABLE: std::ops::RangeInclusive<u8> = 5..=15;

/// A GUAMI as the AMF gave it to the UDM in a Nudm_UECM_Registration.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct UecmGuami {
    pub mcc: String,
    pub mnc: String,
    /// AMF Region ID, AMF Set ID and AMF Pointer as 6 hexadecimal digits.
    pub amf_id: String,
}

/// When a UE's registration was given to the UDM last (TS 23.527 §6.7.2, #3567).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UdmSynchronization {
    /// In UNIX seconds. `None` for a registration made before the time was kept.
    pub at: Option<i64>,
    /// The UDM says that another AMF registered the UE later.
    pub outdated: bool,
}

impl UdmSynchronization {
    pub fn now() -> Self {
        Self {
            at: i64::try_from(nextgcore_sbi::datetime::now_epoch_secs()).ok(),
            outdated: false,
        }
    }
}

/// AMF UE context
#[derive(Clone)]
pub struct AmfUe {
    /// Unique pool ID
    pub id: u64,
    /// The token in the `deregCallbackUri` of this UE's CURRENT Nudm_UECM
    /// registration (#753). A random value per registration, so a
    /// DeregistrationNotification can say which registration it is about. A
    /// notification naming another token concerns a registration this AMF no
    /// longer holds (one made before a restart, under a different
    /// `amfInstanceId`). Acting on it would tear down the UE's new registration.
    pub uecm_dereg_token: Option<String>,
    /// A new Nudm_UECM registration of this UE is on its way to the UDM (#2797). Until its
    /// answer is applied `uecm_dereg_token` acts on nothing: the UDM can be ending the
    /// registration it belongs to because of the new one.
    pub uecm_registration_running: bool,
    /// The GUAMI of that registration, which ends it (TS 29.503 §6.2.6.2.7).
    pub uecm_guami: Option<UecmGuami>,
    pub udm_synchronization: UdmSynchronization,
    /// Not in the UE context store: a restored UE is registered with its first message.
    pub eps_stay: crate::n26_moved::EpsStay,
    /// #1748: the token in the `callbackReference` of this UE's CURRENT Nudm_SDM
    /// subscription (`.../sdmsubscription-notify/{token}`), minted per subscription
    /// and the UE's only once the UDM accepted it (TS 29.503 §5.2.2.3.2). A data
    /// change notification naming another token is for no subscription this AMF
    /// holds. `None` for a context whose subscription carries no token (one
    /// restored from before #1518 serves the token-less URI meanwhile).
    pub sdm_notify_token: Option<String>,
    /// #1748: the UE's whole `AccessAndMobilitySubscriptionData`, as the UDM last
    /// gave it (Nudm_SDM_Get, or a data change notification applied since). A
    /// notification's changes are applied to it and the UE's fields derived from
    /// it again; it is whole so a change of a member this AMF does not act on
    /// (`sbi_path::AM_DATA_APPLIED_MEMBERS`) is seen, and refused, however the UDM
    /// encodes it.
    /// `None` for a context whose am-data was never read here (one restored from
    /// a record without it): it is then rebuilt from those fields.
    pub am_data: Option<serde_json::Value>,
    /// The UE's `SmfSelectionSubscriptionData`, kept as `am_data` is. `None` when the UDM did
    /// not give it, or for a context restored from a record without it.
    pub smf_select_data: Option<Box<serde_json::Value>>,
    /// The SMSF that serves the UE, if it may use SMS over NAS.
    pub sms: crate::sms::SmsOverNas,
    /// The information of the UDM for the UE, on its way to it and back (#3494).
    pub steering: Option<Box<crate::steering::Steering>>,
    /// The policy of the PCF's AM policy association (`policy_association`). `None` without
    /// one, or for a context restored from a record without it.
    pub am_policy: Option<Box<crate::am_policy::AmPolicy>>,
    /// The tracking areas that the AMF assigned to the UE's limited allowed area since its
    /// initial registration (TS 23.501 §5.3.4.1.2).
    pub assigned_tacs: Vec<u32>,
    /// #1518: the secret each PDU session's `smContextStatusUri` token is derived
    /// from ([`crate::sbi_path::sm_context_status_token`]), one token per PSI, so the
    /// SMF of one session cannot notify about another. Minted with the UE context
    /// and kept for its life (persisted, restored on takeover), so a session's URI
    /// survives the UE's re-registrations. `None` only for a context restored from a
    /// record written before #1518 (`pre_1518_callbacks`): its sessions' URIs carry
    /// no token, and it keeps handing out token-less URIs, served only for it.
    pub sm_context_status_key: Option<String>,
    /// #1518: this context was restored from a record written before #1518, whose
    /// peers hold token-less callback URIs. Only then is a token-less URI served,
    /// and only for a callback whose token is still `None`. Kept through every
    /// rewrite of the record (`StoredUeContext.callback_tokens`). `false` for every
    /// context created, transferred or adopted since. Moving such a context to
    /// tokened URIs is #1642.
    pub pre_1518_callbacks: bool,
    /// NAS state
    pub nas: NasState,
    /// SUCI (Subscription Concealed Identifier)
    pub suci: Option<String>,
    /// SUPI (Subscription Permanent Identifier)
    pub supi: Option<String>,
    /// Home PLMN ID
    pub home_plmn_id: PlmnId,
    /// PEI (Permanent Equipment Identifier)
    pub pei: Option<String>,
    /// GPSI — the UE's EXTERNAL identity, taken from the `gpsis` array of the
    /// `am-data` the AMF retrieves from UDM SDM (TS 29.503 §5.2.2.2.1).
    ///
    /// Held as an `Option` and never synthesised: the SUPI is the internal
    /// identity and cannot be converted into a GPSI, so when the subscription
    /// carries no usable `gpsis` entry this stays `None` and every consumer
    /// omits the member rather than conveying a derived one (issue #205).
    pub gpsi: Option<String>,
    /// EBIs assigned to this UE for 5GS↔EPS interworking (#117,
    /// `Namf_Communication_EBIAssignment`, TS 29.518 §6.1.6.2.5).
    ///
    /// Per-UE rather than per-session because the identity space is per-UE: TS
    /// 24.301 gives a UE eleven assignable EBIs across ALL its PDU sessions, so a
    /// per-session pool could hand the same EBI to two sessions of one UE.
    pub assigned_ebis: Vec<AssignedEbi>,
    /// Masked IMEISV
    pub masked_imeisv: [u8; NEXTGCORE_MAX_IMEISV_LEN],
    /// Masked IMEISV length
    pub masked_imeisv_len: usize,
    /// IMEISV BCD
    pub imeisv_bcd: String,
    /// Number of MSISDNs
    pub num_of_msisdn: usize,
    /// MSISDN list
    pub msisdn: Vec<String>,
    /// Current M-TMSI
    pub current_m_tmsi: Option<u32>,
    /// Current GUTI
    pub current_guti: Guti5gs,
    /// Next M-TMSI
    pub next_m_tmsi: Option<u32>,
    /// Next GUTI
    pub next_guti: Guti5gs,
    /// Old GUTI (for context transfer)
    pub old_guti: Guti5gs,
    /// The 4G-GUTI recovered from a 5G-GUTI the UE mapped from EPS (TS 23.003
    /// §2.10.2.1.3 reverse mapping), when this registration arrived from EPS.
    ///
    /// `Some` only when the Registration Request carried an EPS NAS message container
    /// alongside a GUTI, which is the discriminator §5.5.1.3.4 c.2 uses. Kept SEPARATE
    /// from [`AmfUe::old_guti`] on purpose (#116): a mapped 5G-GUTI is structurally
    /// identical to a native one, so storing it in `old_guti` made the AMF look up a
    /// native context that never existed, and lose the one identity an MME could have
    /// been asked about. This is the value a Context Request over N26 would carry when
    /// that leg exists (#62).
    pub mapped_eps_guti: Option<nextgcore_nas::eps::types::EpsGuti>,
    /// UE context transfer state
    pub amf_ue_context_transfer_state: UeContextTransferState,
    /// #1727 review M2: the IDs of the event subscriptions this AMF, as the old AMF,
    /// handed over in its last UEContextTransfer answer (`eventSubscriptionList`).
    /// A RegistrationStatusUpdate of TRANSFERRED releases them, since the new AMF
    /// now serves them; NOT_TRANSFERRED keeps them and clears this list
    /// (TS 29.518 §5.2.2.2.1.1, §5.2.2.2.2).
    pub handed_over_event_subscriptions: Vec<String>,
    /// Another AMF was given this context and has not said yet whether the UE is there.
    pub moving_away: Option<MovingAway>,
    /// The PDU sessions, one bit each (bit n: PSI n), whose SMFs can have an AMF this
    /// context was given to as the serving one, though the UE is here (#3301).
    pub smfs_to_correct: u16,
    /// The UDM has said that another AMF serves the UE, which is about to be dropped.
    pub served_elsewhere: bool,
    /// The handover to another AMF that runs. The keys of the UE are there from its start on.
    pub(crate) handover_away: Option<Box<crate::namf_server::handover_to_amf::HandoverAway>>,
    /// Set on a context another AMF prepared here with RelocateUEContext, and what it
    /// takes to undo that. `None` for every UE that registered here.
    pub prepared_by_peer: Option<PreparedByPeer>,
    /// GUAMI pointer index
    pub guami_index: Option<usize>,
    /// gNB output stream ID
    pub gnb_ostream_id: u16,
    /// The tracking area of the UE, on NR or E-UTRA
    pub nr_tai: Tai5gs,
    /// The cell of the UE, an NR or an E-UTRA one
    pub nr_cgi: NgranCgi,
    /// When `nr_tai`/`nr_cgi` were last learnt from the RAN, in seconds since the
    /// Unix epoch; 0 while unknown. Written by [`AmfUe::stamp_location_now`]; read as
    /// `NrLocation.ueLocationTimestamp` (TS 29.571 §5.4.4.9), `lastActTime` and the
    /// NGAP location age.
    pub ue_location_timestamp: u64,
    /// The Recommended RAN Nodes for Paging the RAN reported in the UE CONTEXT
    /// RELEASE COMPLETE that made this UE CM-IDLE (TS 38.413 §8.3.3.2, #1442), in
    /// the RAN's order. Stored only under [`PagingStrategy::RecommendedFirst`];
    /// empty otherwise, and cleared by every release that carries none, so it
    /// always describes the current idle period.
    pub recommended_paging: Vec<RecommendedPagingTarget>,
    /// Last visited PLMN ID
    pub last_visited_plmn_id: PlmnId,
    /// Requested NSSAI
    pub requested_nssai: Vec<SNssai>,
    /// The home S-NSSAIs of its slices, for a UE of another PLMN.
    pub slice_mapping: crate::slice_mapping::SliceMapping,
    /// Allowed NSSAI
    pub allowed_nssai: Vec<SNssai>,
    /// Rejected NSSAI: not available in the current registration area
    pub rejected_nssai: Vec<SNssai>,
    /// Rejected NSSAI: not available in the current PLMN. Like [`Self::rejected_nssai`] it
    /// belongs to one registration procedure; it is not stored.
    pub rejected_nssai_in_plmn: Vec<SNssai>,
    /// The new Configured NSSAI that the next Registration Accept has. As
    /// [`Self::rejected_nssai_in_plmn`].
    pub configured_nssai: Option<Box<crate::configured_nssai::ConfiguredNssai>>,
    /// The next Registration Accept says that the subscribed slices changed. As
    /// [`Self::configured_nssai`].
    pub slicing_subscription_changed: bool,
    /// The UE made its Requested NSSAI from the default configured NSSAI: it has no Configured
    /// NSSAI for this PLMN (TS 24.501 §9.11.3.36). As [`Self::configured_nssai`].
    pub nssai_from_default: bool,
    /// Its subscription changed, and none of the slices is served here any more.
    pub no_slice_left: bool,
    /// The power saving that the registration request asks for.
    pub power_saving_asked: crate::power_saving::Asked,
    /// MICO mode, as the last Registration Accept gave it.
    pub mico: Option<crate::power_saving::Mico>,
    /// Extended DRX, as the last Registration Accept gave it.
    pub extended_drx: Option<crate::extended_drx::ExtendedDrx>,
    /// What the NSSF said last about the UE's slices.
    pub slice_information: Option<Box<crate::slice_information::SliceInformation>>,
    /// Policy association
    pub policy_association: PolicyAssociation,
    /// UE Policy Association (Npcf_UEPolicyControl, TS 29.525 §4.2.2 —
    /// Wave-6 E7): created at registration alongside the AM policy
    /// association, deleted at deregistration.
    pub ue_policy_association: PolicyAssociation,
    /// GMM capability
    pub gmm_capability: GmmCapability,
    /// Security context available flag
    pub security_context_available: bool,
    /// MAC failed flag
    pub mac_failed: bool,
    /// Can restore context flag
    pub can_restore_context: bool,
    /// Memento (backup of security context)
    pub memento: AmfUeMemento,
    /// UE security capability
    pub ue_security_capability: UeSecurityCapability,
    /// UE network capability
    pub ue_network_capability: UeNetworkCapability,
    /// 5G AKA confirmation
    pub confirmation_for_5g_aka: Confirmation5gAka,
    /// Random challenge value
    pub rand: [u8; NEXTGCORE_RAND_LEN],
    /// Expected auth response
    pub xres_star: [u8; NEXTGCORE_MAX_RES_LEN],
    /// ABBA value
    pub abba: [u8; NEXTGCORE_NAS_MAX_ABBA_LEN],
    /// ABBA length
    pub abba_len: u8,
    /// Hash of XRES*
    pub hxres_star: [u8; NEXTGCORE_MAX_RES_LEN],
    /// Key for AMF
    pub kamf: [u8; NEXTGCORE_SHA256_DIGEST_SIZE],
    /// The K_AMF that `kgnb` and `nh` are of, while it is not `kamf` any more
    /// ([`Self::replace_kamf`]).
    pub as_kamf: Option<[u8; NEXTGCORE_SHA256_DIGEST_SIZE]>,
    /// Auth result
    pub auth_result: AuthResult,
    /// Integrity key
    pub knas_int: [u8; NEXTGCORE_SHA256_DIGEST_SIZE / 2],
    /// Ciphering key
    pub knas_enc: [u8; NEXTGCORE_SHA256_DIGEST_SIZE / 2],
    /// Downlink counter
    pub dl_count: u32,
    /// Uplink counter
    pub ul_count: u32,
    /// nas-06 Phase-6 CANARY (default false): when true, the NAS security
    /// ENCODE/DECODE path delegates to the conformant nextgcore-nas
    /// protect/unprotect adapter (strict MAC + replay) instead of the
    /// hand-rolled lenient path. Default-OFF keeps production behavior
    /// byte-for-byte unchanged. Flipping the default + removing the
    /// hand-rolled path is DEFERRED pending matched-sim + Open5GS E2E
    /// (reg + PDU + ping). See `nas_security.rs`.
    pub use_nextgcore_nas_security: bool,
    /// nas-06 Phase-6 strict-path state: true once an uplink NAS message has
    /// been successfully integrity-verified. Gates replay rejection so the
    /// first (COUNT 0) message is not self-rejected. Only consulted on the
    /// `use_nextgcore_nas_security` path; persisted via the memento.
    pub ul_count_established: bool,
    /// gNB key
    pub kgnb: [u8; NEXTGCORE_SHA256_DIGEST_SIZE],
    /// Next hop chaining counter
    pub nhcc: u8,
    /// Next hop key
    pub nh: [u8; NEXTGCORE_SHA256_DIGEST_SIZE],
    /// Selected encryption algorithm
    pub selected_enc_algorithm: u8,
    /// Selected integrity algorithm
    pub selected_int_algorithm: u8,
    /// The EPS NAS algorithms that the UE has for a move to EPS: it accepted them from the AMF,
    /// or it came from EPS with them. `None` while it was not told (TS 24.501 §5.4.2.2).
    pub eps_nas_algorithms: Option<EpsNasAlgorithms>,
    /// UE AMBR
    pub ue_ambr: Bitrate,
    /// Number of slices
    pub num_of_slice: usize,
    /// Slice data
    pub slice: Vec<SliceData>,
    /// AM policy control features
    pub am_policy_control_features: u64,
    /// Associated RAN UE ID
    pub ran_ue_id: u64,
    /// Holding RAN UE ID
    pub ran_ue_holding_id: u64,
    /// UE Radio Capability
    pub ue_radio_capability: Vec<u8>,
    /// The UE Radio Capability for Paging (TS 38.413 §9.3.1.68) as the NG-RAN sent it, empty
    /// when it sent none. Kept "without needing to understand its contents" (TS 23.501
    /// §5.4.4.3).
    pub ue_radio_capability_for_paging: Vec<u8>,
    /// What the registration under way asks for: carried out when it is accepted.
    pub radio_capability_update: crate::racs::RadioCapabilityUpdate,
    /// RACS (#570): the UE set the RACS bit of its 5GMM capability IE
    /// (TS 24.501 §9.11.3.1 octet 4 bit 8), so the AMF may give it an ID.
    pub racs_supported: bool,
    /// RACS (#570): the UE's UE radio capability ID, in TS 24.501 §9.11.3.68
    /// value-octet form (the bytes NGAP carries), presented by the UE or assigned
    /// by the UCMF.
    pub ue_radio_capability_id: Option<Vec<u8>>,
    /// RACS (#570): the UE already holds `ue_radio_capability_id` (it presented it,
    /// or the AMF sent it), so it need not be sent again.
    pub ue_radio_capability_id_known_to_ue: bool,
    /// RACS (#889): a retired ID was dropped, and the UE has not yet acknowledged
    /// a UE radio capability ID deletion indication (TS 24.501 §9.11.3.69).
    pub ue_radio_capability_id_deletion_owed: bool,
    /// RACS (#889): what the last REGISTRATION ACCEPT or CONFIGURATION UPDATE
    /// COMMAND built carried, committed only by its COMPLETE.
    pub racs_in_flight: Option<crate::racs::RacsInFlight>,
    /// Handover info
    pub handover: HandoverInfo,
    /// Data change subscription
    pub data_change_subscription: DataChangeSubscription,
    /// Explicit de-registration state
    pub explicit_de_registered: ExplicitDeRegistered,

    // ========================================================================
    // GMM Handler Fields (added for gmm_build.rs and gmm_handler.rs)
    // ========================================================================
    /// Access type (1 = 3GPP, 2 = Non-3GPP)
    pub access_type: u8,
    /// Registration type
    pub registration_type: u8,
    /// NAS message type
    pub nas_message_type: u8,
    /// NAS TSC (Type of Security Context)
    pub nas_tsc: u8,
    /// NAS KSI (Key Set Identifier)
    pub nas_ksi: u8,
    /// NAS UE TSC
    pub nas_ue_tsc: u8,
    /// NAS UE KSI
    pub nas_ue_ksi: u8,
    /// Switch off flag (for deregistration)
    pub switch_off: bool,
    /// T3560 timer running flag
    pub t3560_running: bool,
    /// IMEISV
    pub imeisv: Option<String>,
    /// Pending N1 SM message
    pub pending_n1_sm_msg: Option<Vec<u8>>,
    /// Pending PSI
    pub pending_psi: Option<u8>,
    /// AUTN as Vec for variable length
    pub autn: Vec<u8>,

    /// This UE is EMERGENCY REGISTERED without a successful primary authentication run
    /// (#361, TS 33.501 §10.2.2).
    ///
    /// Set only by `ngap_path::continue_unauthenticated_emergency_registration`, and cleared
    /// when 5G-AKA succeeds on the context (#2391). Everything
    /// that must behave differently for such a session reads THIS field: the Registration
    /// Accept sets "Emergency registered" and omits the Allowed NSSAI (TS 23.502 §4.12.2.3),
    /// `complete_registration` skips the UDM/PCF/NSACF calls (same clause: "the AMF shall not
    /// update the UDM"), the NGAP capability egress narrows to the null set (§6.7.3.6), and a
    /// PDU session off the emergency DNN is refused (TS 23.501 §5.16.4.9a).
    ///
    /// Distinct from `registration_type == EMERGENCY`, and the distinction is load-bearing: an
    /// emergency registration that DID authenticate is an ordinary registration with an
    /// emergency-service scope, keeps its real key hierarchy and its UDM subscription, and
    /// must not have any of the above applied to it — §10.2.2.2's NOTE says so directly ("In
    /// case of authentication success the AMF will send a NAS SMC selecting algorithms with a
    /// non-NULL integrity algorithm").
    pub unauthenticated_emergency: bool,

    // ========================================================================
    // Rel-17 Feature Fields
    // ========================================================================
    /// RedCap (Reduced Capability) UE indication (TS 38.101)
    pub redcap_indication: bool,
    /// #1222: the RRC Establishment Cause of the UE's current NAS signalling connection
    /// is associated with priority services: `mps-PriorityAccess`, `mcs-PriorityAccess`
    /// or `highPriorityAccess` (TS 38.413 §9.3.1.111). TS 24.501 Table 4.5.6.1 has a UE
    /// with access identity 1, 2 or 11-15 use exactly these, i.e. a "UE configured for
    /// high priority access". Rewritten by every INITIAL UE MESSAGE.
    pub priority_access_cause: bool,
    /// The same for the cause `emergency` (#3281).
    pub emergency_access_cause: bool,
    /// The RRC Establishment Cause itself (TS 38.413 §9.3.1.111), for the AMF that the
    /// registration can go to.
    pub rrc_establishment_cause: Option<u8>,
    /// The gNB asked for the UE context (UE Context Request, TS 38.413 §9.2.5.1).
    pub ue_context_request: bool,
    /// #1222: the UDM's AM data marks the subscriber for MPS (`mpsPriority`) or MCX
    /// (`mcsPriority`) (TS 29.503 §6.1.6.2.4).
    pub priority_subscription: bool,
    /// The NID of the SNPN that serves the UE, from the gNB and written with `nr_tai`, whose
    /// PLMN belongs to it. `None` in a PLMN.
    pub snpn_nid: Option<String>,
    /// The latest registration request was for disaster roaming (TS 23.501 §5.40). This AMF has
    /// no information about disaster conditions, so it serves such a UE like any other or not
    /// at all, and says so in the Registration Accept (TS 24.501 §5.5.1.2.4).
    pub disaster_roaming: bool,
    /// CAG (Closed Access Group) ID for SNPN
    pub cag_id: Option<u32>,
    /// Slice admission control result (from NSACF)
    pub slice_admission_granted: bool,
    /// UE Route Selection Policy rules (from PCF)
    pub ursp_rules: Vec<UrspPolicyRule>,
    /// ProSe capability
    pub prose_capable: bool,
    /// PIN (Personal IoT Network) role
    pub pin_role: Option<String>,
    /// UAV (aerial UE) flight authorization context (Rel-18, TS 23.256). Set
    /// when the UE registers as an aerial UE (UAV indication IE); drives the
    /// geofence on UAV tracking reports.
    pub uav_auth: Option<Box<UavAuthorizationContext>>,
    /// NTN timing advance for this UE (issue #18, non-normative research).
    /// When valid, GMM retransmission timers are extended by the satellite
    /// round-trip delay it encodes.
    #[cfg(feature = "ntn")]
    pub ntn_timing_advance: Option<nextgcore_proto::TimingAdvance>,
}

/// Manual `Debug` (no-auth-material-in-logs): the authentication material in
/// this type (rand, xres_star, hxres_star, kamf, knas_int, knas_enc, kgnb, nh, autn) prints as `<redacted>`, so a future
/// `{:?}` in a log line cannot leak it.
impl std::fmt::Debug for AmfUe {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut d = f.debug_struct("AmfUe");
        d.field("id", &self.id);
        d.field("uecm_dereg_token", &redacted(&self.uecm_dereg_token));
        d.field("uecm_guami", &self.uecm_guami);
        d.field("eps_stay", &self.eps_stay);
        d.field("udm_synchronization", &self.udm_synchronization);
        d.field("sdm_notify_token", &redacted(&self.sdm_notify_token));
        // The kept am-data carries the GPSIs: only whether it is held.
        d.field("am_data", &self.am_data.is_some());
        d.field("steering", &self.steering);
        d.field("smf_select_data", &self.smf_select_data.is_some());
        d.field("am_policy", &self.am_policy);
        d.field("assigned_tacs", &self.assigned_tacs);
        d.field(
            "sm_context_status_key",
            &redacted(&self.sm_context_status_key),
        );
        d.field("pre_1518_callbacks", &self.pre_1518_callbacks);
        d.field("nas", &self.nas);
        d.field("suci", &self.suci);
        d.field("supi", &self.supi);
        d.field("home_plmn_id", &self.home_plmn_id);
        d.field("pei", &self.pei);
        d.field("gpsi", &self.gpsi);
        d.field("assigned_ebis", &self.assigned_ebis);
        d.field("masked_imeisv", &self.masked_imeisv);
        d.field("masked_imeisv_len", &self.masked_imeisv_len);
        d.field("imeisv_bcd", &self.imeisv_bcd);
        d.field("num_of_msisdn", &self.num_of_msisdn);
        d.field("msisdn", &self.msisdn);
        d.field("current_m_tmsi", &self.current_m_tmsi);
        d.field("current_guti", &self.current_guti);
        d.field("next_m_tmsi", &self.next_m_tmsi);
        d.field("next_guti", &self.next_guti);
        d.field("old_guti", &self.old_guti);
        d.field("mapped_eps_guti", &self.mapped_eps_guti);
        d.field(
            "amf_ue_context_transfer_state",
            &self.amf_ue_context_transfer_state,
        );
        d.field(
            "handed_over_event_subscriptions",
            &self.handed_over_event_subscriptions,
        );
        d.field("moving_away", &self.moving_away);
        d.field("smfs_to_correct", &self.smfs_to_correct);
        d.field("served_elsewhere", &self.served_elsewhere);
        d.field("handover_away", &self.handover_away);
        d.field("prepared_by_peer", &self.prepared_by_peer);
        d.field("guami_index", &self.guami_index);
        d.field("gnb_ostream_id", &self.gnb_ostream_id);
        d.field("nr_tai", &self.nr_tai);
        d.field("nr_cgi", &self.nr_cgi);
        d.field("ue_location_timestamp", &self.ue_location_timestamp);
        d.field("last_visited_plmn_id", &self.last_visited_plmn_id);
        d.field("requested_nssai", &self.requested_nssai);
        d.field("slice_mapping", &self.slice_mapping);
        d.field("allowed_nssai", &self.allowed_nssai);
        d.field("rejected_nssai", &self.rejected_nssai);
        d.field("rejected_nssai_in_plmn", &self.rejected_nssai_in_plmn);
        d.field("configured_nssai", &self.configured_nssai);
        let changed = &self.slicing_subscription_changed;
        d.field("slicing_subscription_changed", changed);
        d.field("nssai_from_default", &self.nssai_from_default);
        d.field("no_slice_left", &self.no_slice_left);
        d.field("power_saving_asked", &self.power_saving_asked);
        d.field("mico", &self.mico);
        d.field("extended_drx", &self.extended_drx);
        d.field("slice_information", &self.slice_information);
        d.field("policy_association", &self.policy_association);
        d.field("ue_policy_association", &self.ue_policy_association);
        d.field("gmm_capability", &self.gmm_capability);
        d.field(
            "security_context_available",
            &self.security_context_available,
        );
        d.field("mac_failed", &self.mac_failed);
        d.field("can_restore_context", &self.can_restore_context);
        d.field("memento", &self.memento);
        d.field("ue_security_capability", &self.ue_security_capability);
        d.field("ue_network_capability", &self.ue_network_capability);
        d.field("confirmation_for_5g_aka", &self.confirmation_for_5g_aka);
        d.field("rand", &"<redacted>");
        d.field("xres_star", &"<redacted>");
        d.field("abba", &self.abba);
        d.field("abba_len", &self.abba_len);
        d.field("hxres_star", &"<redacted>");
        d.field("kamf", &"<redacted>");
        d.field("as_kamf", &self.as_kamf.as_ref().map(|_| "<redacted>"));
        d.field("auth_result", &self.auth_result);
        d.field("knas_int", &"<redacted>");
        d.field("knas_enc", &"<redacted>");
        d.field("dl_count", &self.dl_count);
        d.field("ul_count", &self.ul_count);
        d.field(
            "use_nextgcore_nas_security",
            &self.use_nextgcore_nas_security,
        );
        d.field("ul_count_established", &self.ul_count_established);
        d.field("kgnb", &"<redacted>");
        d.field("nhcc", &self.nhcc);
        d.field("nh", &"<redacted>");
        d.field("selected_enc_algorithm", &self.selected_enc_algorithm);
        d.field("selected_int_algorithm", &self.selected_int_algorithm);
        d.field("eps_nas_algorithms", &self.eps_nas_algorithms);
        d.field("ue_ambr", &self.ue_ambr);
        d.field("num_of_slice", &self.num_of_slice);
        d.field("slice", &self.slice);
        d.field(
            "am_policy_control_features",
            &self.am_policy_control_features,
        );
        d.field("ran_ue_id", &self.ran_ue_id);
        d.field("ran_ue_holding_id", &self.ran_ue_holding_id);
        d.field("ue_radio_capability", &self.ue_radio_capability);
        d.field(
            "ue_radio_capability_for_paging",
            &self.ue_radio_capability_for_paging,
        );
        d.field("racs_supported", &self.racs_supported);
        d.field("ue_radio_capability_id", &self.ue_radio_capability_id);
        d.field(
            "ue_radio_capability_id_known_to_ue",
            &self.ue_radio_capability_id_known_to_ue,
        );
        d.field(
            "ue_radio_capability_id_deletion_owed",
            &self.ue_radio_capability_id_deletion_owed,
        );
        d.field("racs_in_flight", &self.racs_in_flight);
        d.field("handover", &self.handover);
        d.field("data_change_subscription", &self.data_change_subscription);
        d.field("explicit_de_registered", &self.explicit_de_registered);
        d.field("access_type", &self.access_type);
        d.field("registration_type", &self.registration_type);
        d.field("nas_message_type", &self.nas_message_type);
        d.field("nas_tsc", &self.nas_tsc);
        d.field("nas_ksi", &self.nas_ksi);
        d.field("nas_ue_tsc", &self.nas_ue_tsc);
        d.field("nas_ue_ksi", &self.nas_ue_ksi);
        d.field("switch_off", &self.switch_off);
        d.field("t3560_running", &self.t3560_running);
        d.field("imeisv", &self.imeisv);
        d.field("pending_n1_sm_msg", &self.pending_n1_sm_msg);
        d.field("pending_psi", &self.pending_psi);
        d.field("autn", &"<redacted>");
        d.field("unauthenticated_emergency", &self.unauthenticated_emergency);
        d.field("redcap_indication", &self.redcap_indication);
        d.field("priority_access_cause", &self.priority_access_cause);
        d.field("emergency_access_cause", &self.emergency_access_cause);
        d.field("rrc_establishment_cause", &self.rrc_establishment_cause);
        d.field("ue_context_request", &self.ue_context_request);
        d.field("priority_subscription", &self.priority_subscription);
        d.field("snpn_nid", &self.snpn_nid);
        d.field("disaster_roaming", &self.disaster_roaming);
        d.field("cag_id", &self.cag_id);
        d.field("slice_admission_granted", &self.slice_admission_granted);
        d.field("ursp_rules", &self.ursp_rules);
        d.field("prose_capable", &self.prose_capable);
        d.field("pin_role", &self.pin_role);
        d.field("uav_auth", &self.uav_auth);
        #[cfg(feature = "ntn")]
        d.field("ntn_timing_advance", &self.ntn_timing_advance);
        d.finish()
    }
}

/// URSP policy rule for UE policy delivery (TS 24.526)
#[derive(Debug, Clone, Default)]
pub struct UrspPolicyRule {
    /// Rule precedence (lower = higher priority)
    pub precedence: u8,
    /// Traffic descriptor (app ID or IP descriptor)
    pub traffic_descriptor: String,
    /// Preferred S-NSSAI SST
    pub preferred_sst: Option<u8>,
    /// Preferred DNN
    pub preferred_dnn: Option<String>,
}

impl AmfUe {
    /// The bit of PDU session `psi` (TS 24.007 §11.2.3.1b: 1 to 15) in a set of sessions.
    pub(crate) fn psi_bit(psi: u8) -> u16 {
        1u16.checked_shl(psi.into()).unwrap_or(0)
    }

    /// The `RatType` (TS 29.571 §5.4.3.2) that the UE uses, by its cell: E-UTRA at an
    /// ng-eNB, else NR, which is NR RedCap for a UE that said so (TS 23.501 §5.41).
    pub fn rat_type(&self) -> &'static str {
        match (self.nr_cgi.eutra, self.redcap_indication) {
            (true, _) => "EUTRA",
            (false, true) => "NR_REDCAP",
            (false, false) => "NR",
        }
    }

    /// Record that the UE's location (`nr_tai`/`nr_cgi`) was acquired now.
    ///
    /// Called wherever the AMF stores a User Location Information the RAN just
    /// reported (nextgsim#488). TS 29.571 §5.4.4.9: `ueLocationTimestamp` is "the UTC
    /// time when the UeLocation information was acquired". Seconds, the unit every
    /// reader of `ue_location_timestamp` assumes.
    pub fn stamp_location_now(&mut self) {
        self.ue_location_timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
    }

    /// Clear every piece of long-lived key material this UE context holds
    /// (#115, TS 33.501 §5.9 / §6.2).
    ///
    /// # Why `Drop` rather than a call in `amf_ue_remove`
    ///
    /// `AmfContext::amf_ue_remove` RETURNS the removed context, and its own body reads
    /// `removed.supi` afterwards — so zeroizing there would either clear a value the
    /// caller is about to use, or have to be sequenced after every caller's last read,
    /// which is exactly the kind of ordering obligation that goes stale. Doing it in
    /// `Drop` covers every teardown path there is, including the ones a grep for
    /// "remove" would not find: a UE dropped when a procedure aborts, a clone taken for
    /// a memento, and the whole-list clear in `amf_ue_remove_all`.
    ///
    /// `AmfUe` is `Clone`, and each clone clears only its OWN buffers — which is the
    /// wanted behaviour, since each copy is separately recoverable memory.
    ///
    /// # Deviation from the issue's suggested approach
    ///
    /// #115 suggests wrapping the fields in `Zeroizing`. This uses the `Zeroize` trait
    /// on the existing arrays instead, for two reasons: the field types are read at 75
    /// sites across amfd and a wrapper would need `Zeroizing::new` at every write (a
    /// missed one is a silent regression, and the compiler cannot tell a forgotten wrap
    /// from an intentional plain array); and it matches the precedent #115 itself cites
    /// as already-correct, `ausfd`'s `AusfUe::zeroize`. The security property the
    /// criterion asks for — cleared on drop, not elided by the optimiser, test-asserted
    /// — is what `Zeroize` provides; `ausfd`'s plain `= [0u8; 32]` does not, and is
    /// worth converting separately.
    pub fn zeroize_keys(&mut self) {
        use zeroize::Zeroize;
        // The 5G key hierarchy this context holds (TS 33.501 §6.2).
        self.kamf.zeroize();
        self.knas_int.zeroize();
        self.knas_enc.zeroize();
        self.kgnb.zeroize();
        self.nh.zeroize();
        self.as_kamf.zeroize();
        // The authentication challenge and expected-response material. Not keys, but
        // retaining them beside cleared keys still leaves something to verify against.
        self.rand.zeroize();
        self.autn.zeroize();
        self.xres_star.zeroize();
        self.hxres_star.zeroize();
    }
}

// ============================================================================
// Rel-18 UAV Support (TS 23.256)
// ============================================================================

/// UAV Authorization Status
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UavAuthorizationStatus {
    /// Not authorized
    #[default]
    NotAuthorized,
    /// Authorized for flight
    Authorized,
    /// Authorization revoked
    Revoked,
    /// Authorization pending
    Pending,
}

/// UAV Flight Path Point
#[derive(Debug, Clone, Default)]
pub struct UavFlightPathPoint {
    /// Latitude (decimal degrees)
    pub latitude: f64,
    /// Longitude (decimal degrees)
    pub longitude: f64,
    /// Altitude (meters)
    pub altitude: f64,
    /// Timestamp when this point should be reached
    pub timestamp: u64,
}

/// UAV Geofence Violation Type
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UavGeofenceViolation {
    /// Altitude exceeded
    AltitudeExceeded,
    /// Outside permitted area
    OutsidePermittedArea,
    /// Flight path deviation
    FlightPathDeviation,
    /// Time constraint violation
    TimeConstraintViolation,
}

/// UAV Authorization Context (per TS 23.256)
#[derive(Debug, Clone, Default)]
pub struct UavAuthorizationContext {
    /// UAV ID (UAVID from CAA - Civil Aviation Authority)
    pub uav_id: Option<String>,
    /// CAA-level UAV identifier
    pub caa_level_id: Option<String>,
    /// UAV serial number
    pub serial_number: Option<String>,
    /// Authorization status
    pub authorization_status: UavAuthorizationStatus,
    /// Authorized flight path (sequence of waypoints)
    pub flight_path: Vec<UavFlightPathPoint>,
    /// Geofence constraints (min/max altitude, permitted area)
    pub min_altitude: f64,
    pub max_altitude: f64,
    /// Permitted latitude range
    pub min_latitude: f64,
    pub max_latitude: f64,
    /// Permitted longitude range
    pub min_longitude: f64,
    pub max_longitude: f64,
    /// Flight authorization start time
    pub auth_start_time: u64,
    /// Flight authorization end time
    pub auth_end_time: u64,
    /// Last reported position
    pub last_latitude: f64,
    pub last_longitude: f64,
    pub last_altitude: f64,
    pub last_position_time: u64,
    /// Geofence violations detected
    pub violations: Vec<UavGeofenceViolation>,
}

impl UavAuthorizationContext {
    /// Create a new UAV authorization context
    pub fn new(uav_id: &str, serial_number: &str) -> Self {
        Self {
            uav_id: Some(uav_id.to_string()),
            serial_number: Some(serial_number.to_string()),
            authorization_status: UavAuthorizationStatus::NotAuthorized,
            flight_path: Vec::new(),
            min_altitude: 0.0,
            max_altitude: 120.0, // Default 120m per regulations
            min_latitude: -90.0,
            max_latitude: 90.0,
            min_longitude: -180.0,
            max_longitude: 180.0,
            auth_start_time: 0,
            auth_end_time: 0,
            last_latitude: 0.0,
            last_longitude: 0.0,
            last_altitude: 0.0,
            last_position_time: 0,
            violations: Vec::new(),
            caa_level_id: None,
        }
    }

    /// Grant UAV authorization
    pub fn grant_authorization(&mut self, start_time: u64, end_time: u64) {
        self.authorization_status = UavAuthorizationStatus::Authorized;
        self.auth_start_time = start_time;
        self.auth_end_time = end_time;
        log::info!(
            "[UAV Auth] Authorization granted for UAV ID {:?} from {} to {}",
            self.uav_id,
            start_time,
            end_time
        );
    }

    /// Revoke UAV authorization
    pub fn revoke_authorization(&mut self, reason: &str) {
        self.authorization_status = UavAuthorizationStatus::Revoked;
        log::warn!(
            "[UAV Auth] Authorization revoked for UAV ID {:?}: {}",
            self.uav_id,
            reason
        );
    }

    /// Update UAV position and check geofence violations
    pub fn update_position(
        &mut self,
        latitude: f64,
        longitude: f64,
        altitude: f64,
        timestamp: u64,
    ) -> bool {
        self.last_latitude = latitude;
        self.last_longitude = longitude;
        self.last_altitude = altitude;
        self.last_position_time = timestamp;

        let mut violation_detected = false;

        // Check altitude constraints
        if altitude > self.max_altitude {
            log::warn!(
                "[UAV Tracking] Altitude violation: {:.1}m > {:.1}m for UAV {:?}",
                altitude,
                self.max_altitude,
                self.uav_id
            );
            self.violations.push(UavGeofenceViolation::AltitudeExceeded);
            violation_detected = true;
        }

        // Check geographic constraints
        if latitude < self.min_latitude
            || latitude > self.max_latitude
            || longitude < self.min_longitude
            || longitude > self.max_longitude
        {
            log::warn!(
                "[UAV Tracking] Geofence violation: ({:.6}, {:.6}) outside permitted area for UAV {:?}",
                latitude,
                longitude,
                self.uav_id
            );
            self.violations
                .push(UavGeofenceViolation::OutsidePermittedArea);
            violation_detected = true;
        }

        !violation_detected
    }

    /// Set geofence boundaries
    pub fn set_geofence(
        &mut self,
        min_lat: f64,
        max_lat: f64,
        min_lon: f64,
        max_lon: f64,
        min_alt: f64,
        max_alt: f64,
    ) {
        self.min_latitude = min_lat;
        self.max_latitude = max_lat;
        self.min_longitude = min_lon;
        self.max_longitude = max_lon;
        self.min_altitude = min_alt;
        self.max_altitude = max_alt;
    }

    /// Add waypoint to flight path
    pub fn add_flight_waypoint(
        &mut self,
        latitude: f64,
        longitude: f64,
        altitude: f64,
        timestamp: u64,
    ) {
        self.flight_path.push(UavFlightPathPoint {
            latitude,
            longitude,
            altitude,
            timestamp,
        });
    }

    /// Check if currently authorized
    pub fn is_authorized(&self, current_time: u64) -> bool {
        self.authorization_status == UavAuthorizationStatus::Authorized
            && current_time >= self.auth_start_time
            && current_time <= self.auth_end_time
    }
}

/// The UE-AMBR (DL, UL) in bit/s a RedCap UE is held to (Rel-17, TS 38.101): the
/// subscribed UE-AMBR is capped at these at registration, and again whenever the
/// subscription changes it (#1776 review).
pub const REDCAP_UE_AMBR_CAP_BPS: (u64, u64) = (150_000_000, 50_000_000);

/// The name of a UE for a log line at info level or above (#2656), see
/// [`nextgcore_sbi::log_redact::log_ue`]; `id` is its SUPI or SUCI.
pub(crate) fn log_name(id: Option<&str>) -> String {
    let id = id.filter(|id| !id.is_empty());
    id.map_or_else(|| "a UE without a SUPI".to_string(), log_ue)
}

impl AmfUe {
    /// [`log_name`] of this UE: of its SUPI, or of its SUCI as long as there is no SUPI.
    pub(crate) fn log_name(&self) -> String {
        log_name(self.supi.as_deref().or(self.suci.as_deref()))
    }

    /// Cap the held UE-AMBR at [`REDCAP_UE_AMBR_CAP_BPS`] for a RedCap UE; no-op for
    /// any other UE.
    pub fn cap_ue_ambr_for_redcap(&mut self) {
        if self.redcap_indication {
            self.ue_ambr.downlink = self.ue_ambr.downlink.min(REDCAP_UE_AMBR_CAP_BPS.0);
            self.ue_ambr.uplink = self.ue_ambr.uplink.min(REDCAP_UE_AMBR_CAP_BPS.1);
        }
    }

    /// Seed the {NH, NCC} forward-security chain from KgNB when the AS security
    /// context is established (TS 33.501 Annex A.10, Section 6.9.2.3.3).
    ///
    /// KgNB, derived straight from KAMF, is the pair with **NCC = 0**. The
    /// initial NH is `KDF(KAMF, KgNB)` and is the pair with **NCC = 1**. Call
    /// this immediately after storing `kgnb`.
    ///
    /// Skipping this step is the defect behind nextgcore #70: `nh` is
    /// zero-initialised and the only derivation chained it from ITSELF, so a UE
    /// that had never performed an Xn handover shipped 32 ZERO BYTES with
    /// NCC = 0 to the target gNB, and one that had chained from a zero seed.
    /// Either way the target derives an AS root key the source gNB — and anyone
    /// who logged KgNB — can reproduce, which is precisely the forward security
    /// the NH chain exists to provide.
    pub fn init_next_hop_chain(&mut self) {
        use zeroize::Zeroize;
        self.nh = nextgcore_crypt::kdf::nextgcore_kdf_nh_gnb(&self.kamf, &self.kgnb);
        self.nhcc = 1;
        self.as_kamf.zeroize();
    }

    /// A new authentication gave `kamf`. The AS keys at the gNB and the UE are of the K_AMF
    /// of before until the gNB gets a new one, and so is the {NH, NCC} chain (TS 33.501
    /// §6.9.4.4).
    pub fn replace_kamf(&mut self, kamf: [u8; NEXTGCORE_SHA256_DIGEST_SIZE]) {
        let before = std::mem::replace(&mut self.kamf, kamf);
        let of_as_keys = self.as_kamf.unwrap_or(before);
        self.as_kamf = (of_as_keys != kamf).then_some(of_as_keys);
    }

    /// The gNB took `kgnb`, derived from `kamf`: the {NH, NCC} chain starts from it.
    pub fn take_as_key(
        &mut self,
        kamf: &[u8; NEXTGCORE_SHA256_DIGEST_SIZE],
        kgnb: &[u8; NEXTGCORE_SHA256_DIGEST_SIZE],
    ) {
        self.kgnb = *kgnb;
        self.nh = nextgcore_crypt::kdf::nextgcore_kdf_nh_gnb(kamf, kgnb);
        self.nhcc = 1;
        // Another authentication can have replaced K_AMF since the key was sent.
        self.as_kamf = (*kamf != self.kamf).then_some(*kamf);
    }

    /// Advance the {NH, NCC} chain one step and return the pair to convey to the
    /// target gNB (TS 33.501 Section 6.9.2.3.3).
    ///
    /// `NH_next = KDF(KAMF, NH_current)` and `NCC_next = (NCC + 1) mod 8`. Both
    /// the N2 (HandoverRequest) and Xn (PathSwitchRequestAcknowledge) paths go
    /// through here, so the two cannot derive keys differently — they did
    /// before: N2 copied the stored pair without advancing it at all, while Xn
    /// advanced correctly from the wrong seed.
    ///
    /// Returns `(ncc, nh)` in the order the NGAP `SecurityContext` fields are
    /// written, so a caller cannot transpose them.
    /// The `{NCC, NH}` [`Self::advance_next_hop`] would produce, without advancing: for a
    /// procedure that commits the pair only once its outcome is decided (#1009 review,
    /// the Path Switch Acknowledge).
    pub fn next_hop_preview(&self) -> (u8, [u8; NEXTGCORE_SHA256_DIGEST_SIZE]) {
        (
            self.nhcc.wrapping_add(1) & 0x07,
            nextgcore_crypt::kdf::nextgcore_kdf_nh_gnb(
                self.as_kamf.as_ref().unwrap_or(&self.kamf),
                &self.nh,
            ),
        )
    }

    /// The 5G-GUTI to page the UE with: the one that it certainly has, else the first one that
    /// it was sent (TS 24.501 §5.4.4.6 b)). Its 5G-TMSI is 0 when it has none of this AMF.
    pub fn paging_guti(&self) -> &Guti5gs {
        match self.current_guti.tmsi {
            0 => &self.next_guti,
            _ => &self.current_guti,
        }
    }

    pub fn advance_next_hop(&mut self) -> (u8, [u8; NEXTGCORE_SHA256_DIGEST_SIZE]) {
        (self.nhcc, self.nh) = self.next_hop_preview();
        (self.nhcc, self.nh)
    }

    /// Create a new AMF UE context
    pub fn new(id: u64, ran_ue_id: u64) -> Self {
        Self {
            id,
            uecm_dereg_token: None,
            uecm_registration_running: false,
            udm_synchronization: UdmSynchronization::default(),
            uecm_guami: None,
            eps_stay: Default::default(),
            sdm_notify_token: None,
            am_data: None,
            sms: Default::default(),
            steering: None,
            smf_select_data: None,
            am_policy: None,
            assigned_tacs: Vec::new(),
            sm_context_status_key: Some(uuid::Uuid::new_v4().simple().to_string()),
            pre_1518_callbacks: false,
            nas: NasState::default(),
            suci: None,
            supi: None,
            home_plmn_id: PlmnId::default(),
            pei: None,
            gpsi: None,
            assigned_ebis: Vec::new(),
            masked_imeisv: [0u8; NEXTGCORE_MAX_IMEISV_LEN],
            masked_imeisv_len: 0,
            imeisv_bcd: String::new(),
            num_of_msisdn: 0,
            msisdn: Vec::with_capacity(NEXTGCORE_MAX_NUM_OF_MSISDN),
            current_m_tmsi: None,
            current_guti: Guti5gs::default(),
            next_m_tmsi: None,
            next_guti: Guti5gs::default(),
            old_guti: Guti5gs::default(),
            mapped_eps_guti: None,
            amf_ue_context_transfer_state: UeContextTransferState::Initial,
            handed_over_event_subscriptions: Vec::new(),
            moving_away: None,
            smfs_to_correct: 0,
            served_elsewhere: false,
            handover_away: None,
            prepared_by_peer: None,
            guami_index: None,
            gnb_ostream_id: 0,
            nr_tai: Tai5gs::default(),
            recommended_paging: Vec::new(),
            nr_cgi: NgranCgi::default(),
            ue_location_timestamp: 0,
            last_visited_plmn_id: PlmnId::default(),
            requested_nssai: Vec::with_capacity(NEXTGCORE_MAX_NUM_OF_SLICE),
            slice_mapping: Default::default(),
            allowed_nssai: Vec::with_capacity(NEXTGCORE_MAX_NUM_OF_SLICE),
            rejected_nssai: Vec::with_capacity(NEXTGCORE_MAX_NUM_OF_SLICE),
            rejected_nssai_in_plmn: Vec::new(),
            configured_nssai: None,
            slicing_subscription_changed: false,
            nssai_from_default: false,
            no_slice_left: false,
            power_saving_asked: Default::default(),
            mico: None,
            extended_drx: None,
            slice_information: None,
            policy_association: PolicyAssociation::default(),
            ue_policy_association: PolicyAssociation::default(),
            gmm_capability: GmmCapability::default(),
            security_context_available: false,
            mac_failed: false,
            can_restore_context: false,
            memento: AmfUeMemento::default(),
            ue_security_capability: UeSecurityCapability::default(),
            ue_network_capability: UeNetworkCapability::default(),
            confirmation_for_5g_aka: Confirmation5gAka::default(),
            rand: [0u8; NEXTGCORE_RAND_LEN],
            xres_star: [0u8; NEXTGCORE_MAX_RES_LEN],
            abba: [0u8; NEXTGCORE_NAS_MAX_ABBA_LEN],
            abba_len: 0,
            hxres_star: [0u8; NEXTGCORE_MAX_RES_LEN],
            kamf: [0u8; NEXTGCORE_SHA256_DIGEST_SIZE],
            as_kamf: None,
            auth_result: AuthResult::default(),
            knas_int: [0u8; NEXTGCORE_SHA256_DIGEST_SIZE / 2],
            knas_enc: [0u8; NEXTGCORE_SHA256_DIGEST_SIZE / 2],
            dl_count: 0,
            ul_count: 0,
            use_nextgcore_nas_security: false,
            ul_count_established: false,
            kgnb: [0u8; NEXTGCORE_SHA256_DIGEST_SIZE],
            nhcc: 0,
            nh: [0u8; NEXTGCORE_SHA256_DIGEST_SIZE],
            selected_enc_algorithm: 0,
            selected_int_algorithm: 0,
            eps_nas_algorithms: None,
            ue_ambr: Bitrate::default(),
            num_of_slice: 0,
            slice: Vec::with_capacity(NEXTGCORE_MAX_NUM_OF_SLICE),
            am_policy_control_features: 0,
            ran_ue_id,
            ran_ue_holding_id: NEXTGCORE_INVALID_POOL_ID,
            ue_radio_capability: Vec::new(),
            ue_radio_capability_for_paging: Vec::new(),
            radio_capability_update: Default::default(),
            racs_supported: false,
            ue_radio_capability_id: None,
            ue_radio_capability_id_known_to_ue: false,
            ue_radio_capability_id_deletion_owed: false,
            racs_in_flight: None,
            handover: HandoverInfo::default(),
            data_change_subscription: DataChangeSubscription::default(),
            explicit_de_registered: ExplicitDeRegistered::default(),
            // GMM Handler fields
            access_type: 1, // Default to 3GPP
            registration_type: 0,
            nas_message_type: 0,
            nas_tsc: 0,
            nas_ksi: NEXTGCORE_NAS_KSI_NO_KEY_IS_AVAILABLE,
            nas_ue_tsc: 0,
            nas_ue_ksi: NEXTGCORE_NAS_KSI_NO_KEY_IS_AVAILABLE,
            switch_off: false,
            t3560_running: false,
            imeisv: None,
            pending_n1_sm_msg: None,
            pending_psi: None,
            autn: vec![0u8; NEXTGCORE_AUTN_LEN],
            // Default deny, like `slice_admission_granted`: a session is treated as an
            // unauthenticated emergency one only where the AUSF-failure arm says so (#361).
            unauthenticated_emergency: false,
            redcap_indication: false,
            priority_access_cause: false,
            emergency_access_cause: false,
            rrc_establishment_cause: None,
            ue_context_request: false,
            priority_subscription: false,
            snpn_nid: None,
            disaster_roaming: false,
            cag_id: None,
            // Default deny: slice admission is granted only by an explicit
            // Nnsacf_NSAC admittedFlag=true response (TS 29.536), never assumed.
            slice_admission_granted: false,
            ursp_rules: Vec::new(),
            prose_capable: false,
            pin_role: None,
            uav_auth: None,
            #[cfg(feature = "ntn")]
            ntn_timing_advance: None,
        }
    }

    /// Check if security context is valid
    pub fn security_context_is_valid(&self) -> bool {
        self.security_context_available
            && !self.mac_failed
            && self.nas.ue_ksi != NEXTGCORE_NAS_KSI_NO_KEY_IS_AVAILABLE
    }

    /// Clear security context
    pub fn clear_security_context(&mut self) {
        self.security_context_available = false;
        self.mac_failed = false;
    }

    /// Check if UE has SUCI
    pub fn has_suci(&self) -> bool {
        self.suci.is_some()
    }

    /// Check if UE has SUPI
    pub fn has_supi(&self) -> bool {
        self.supi.is_some()
    }

    /// Check if PCF AM policy is associated
    pub fn pcf_am_policy_associated(&self) -> bool {
        self.policy_association.id.is_some()
    }

    /// Clear PCF AM policy
    pub fn pcf_am_policy_clear(&mut self) {
        self.policy_association = PolicyAssociation::default();
        crate::am_policy::forget(self);
    }

    /// Check if a PCF UE Policy Association exists (Npcf_UEPolicyControl,
    /// TS 29.525 — Wave-6 E7)
    pub fn pcf_ue_policy_associated(&self) -> bool {
        self.ue_policy_association.id.is_some()
    }

    /// Clear the PCF UE Policy Association (Wave-6 E7)
    pub fn pcf_ue_policy_clear(&mut self) {
        self.ue_policy_association = PolicyAssociation::default();
    }

    /// Check if 5G AKA confirmation exists
    pub fn check_5g_aka_confirmation(&self) -> bool {
        self.confirmation_for_5g_aka.resource_uri.is_some()
    }

    /// Clear 5G AKA confirmation
    pub fn clear_5g_aka_confirmation(&mut self) {
        self.confirmation_for_5g_aka.resource_uri = None;
    }

    /// Check if UDM SDM is subscribed
    pub fn udm_sdm_subscribed(&self) -> bool {
        self.data_change_subscription.id.is_some()
    }

    /// Clear UDM SDM subscription
    pub fn udm_sdm_clear(&mut self) {
        self.data_change_subscription.resource_uri = None;
        self.data_change_subscription.id = None;
    }

    /// The (EIA, EEA) numbers for the MM context that goes to an MME (TS 33.501 §8.6.1): those
    /// that the UE has. A UE that was not told gets the numbers of its 5G NAS algorithms.
    pub fn nas_algorithms_for_mme(&self) -> (u8, u8) {
        match self.eps_nas_algorithms {
            Some(eps) => (eps.integrity, eps.ciphering),
            None => (self.selected_int_algorithm, self.selected_enc_algorithm),
        }
    }

    /// Save memento (backup security context)
    pub fn save_memento(&mut self) {
        self.memento.ue_security_capability = self.ue_security_capability.clone();
        self.memento.ue_network_capability = self.ue_network_capability.clone();
        self.memento.rand = self.rand;
        // Copy from Vec to fixed-size array
        let len = self.autn.len().min(NEXTGCORE_AUTN_LEN);
        self.memento.autn[..len].copy_from_slice(&self.autn[..len]);
        self.memento.xres_star = self.xres_star;
        self.memento.abba = self.abba;
        self.memento.abba_len = self.abba_len;
        self.memento.hxres_star = self.hxres_star;
        self.memento.kamf = self.kamf;
        self.memento.knas_int = self.knas_int;
        self.memento.knas_enc = self.knas_enc;
        self.memento.dl_count = self.dl_count;
        self.memento.ul_count = self.ul_count;
        self.memento.ul_count_established = self.ul_count_established;
        self.memento.kgnb = self.kgnb;
        self.memento.nh = self.nh;
        self.memento.nhcc = self.nhcc;
        self.memento.selected_enc_algorithm = self.selected_enc_algorithm;
        self.memento.selected_int_algorithm = self.selected_int_algorithm;
        self.memento.eps_nas_algorithms = self.eps_nas_algorithms;
    }

    /// Restore memento (restore security context)
    pub fn restore_memento(&mut self) {
        self.ue_security_capability = self.memento.ue_security_capability.clone();
        self.ue_network_capability = self.memento.ue_network_capability.clone();
        self.rand = self.memento.rand;
        self.autn = self.memento.autn.to_vec();
        self.xres_star = self.memento.xres_star;
        self.abba = self.memento.abba;
        self.abba_len = self.memento.abba_len;
        self.hxres_star = self.memento.hxres_star;
        self.kamf = self.memento.kamf;
        self.knas_int = self.memento.knas_int;
        self.knas_enc = self.memento.knas_enc;
        self.dl_count = self.memento.dl_count;
        self.ul_count = self.memento.ul_count;
        self.ul_count_established = self.memento.ul_count_established;
        self.kgnb = self.memento.kgnb;
        self.nh = self.memento.nh;
        self.nhcc = self.memento.nhcc;
        self.selected_enc_algorithm = self.memento.selected_enc_algorithm;
        self.selected_int_algorithm = self.memento.selected_int_algorithm;
        self.eps_nas_algorithms = self.memento.eps_nas_algorithms;
    }

    // ========================================================================
    // GMM Handler Helper Methods
    // ========================================================================

    /// Clear paging info
    pub fn clear_paging_info(&mut self) {
        // Clear paging-related state
    }

    /// Clear all timers
    pub fn clear_timers(&mut self) {
        self.t3560_running = false;
        // Clear other timers as needed
    }

    /// Generate new GUTI with a cryptographically random 5G-TMSI
    /// (TS 23.003 Section 2.10.1: the M-TMSI must not be predictable —
    /// never an NGAP-ID cast or a timestamp).
    ///
    /// #1692: the 5G-TMSI is unique within this AMF (TS 23.003 §2.10.1: the 5G-TMSI
    /// "uniquely identifies the UE within the AMF(s) that allocated the 5G-GUTI"),
    /// drawn through [`allocate_unique_tmsi`] from the values no live UE holds.
    pub fn generate_new_guti(&mut self) {
        self.next_guti.tmsi = allocate_unique_tmsi();
        self.next_m_tmsi = Some(self.next_guti.tmsi);
    }
}

/// The PLMNs that are equivalent to `serving` for `ue`, for the REGISTRATION ACCEPT and for the
/// NG-RAN node. "The AMF of an SNPN shall not include a list of equivalent PLMNs" (TS 24.501
/// §5.5.1.2.4).
pub(crate) fn equivalent_plmns(ue: &AmfUe, serving: &PlmnId) -> Vec<PlmnId> {
    if ue
        .snpn_nid
        .as_deref()
        .is_some_and(|nid| !nid.trim().is_empty())
    {
        return Vec::new();
    }
    let ctx = amf_self();
    let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
    ctx.equivalent_plmns
        .get(serving)
        .cloned()
        .unwrap_or_default()
}

/// Generate a cryptographically random 5G-TMSI (CSPRNG via the OS RNG).
///
/// Avoids the reserved all-zeros / all-ones values (TS 23.003).
pub fn generate_random_tmsi() -> u32 {
    loop {
        // uuid::Uuid::new_v4 sources its bytes from the OS CSPRNG (getrandom)
        let bytes = uuid::Uuid::new_v4();
        let b = bytes.as_bytes();
        let tmsi = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
        if tmsi != 0 && tmsi != u32::MAX {
            return tmsi;
        }
    }
}

/// The 5G-TMSIs this AMF has allocated or holds, each with the last time it was
/// known to be in use (#1692).
///
/// TS 23.003 §2.10.1 (`23003-k00.txt:2443-2449`): the 5G-TMSI part of the 5G-GUTI
/// "uniquely identifies the UE within the AMF(s) that allocated the 5G-GUTI", and the
/// AMFs sharing an AMF Pointer "need to ensure that the 5G-TMSI value ... is not
/// already in use". With 32 random bits and no check, two UEs share one after about
/// 77 000 allocations at even odds, and a Service Request, a page answer or any
/// 5G-S-TMSI lookup then resolves the other UE's record.
///
/// # Why a registry beside the UE store, not a scan of it
///
/// [`AmfUe::generate_new_guti`] runs inside `ue_auth_state.with_mut`, under the UE
/// store's write lock, or on a record taken out of the store. A scan from there
/// would re-take the store's lock (a deadlock), or miss the record being worked on
/// and every other record out of the store at that moment. So the allocation checks
/// this registry, a leaf lock taken after the store's and never before it.
///
/// # When a 5G-TMSI is released
///
/// A record holds a 5G-TMSI as its `current_guti` or `next_guti`, but records are
/// routinely taken out of the store and put back while a procedure runs, so leaving
/// the store is no release point. A replaced, unacknowledged `next_guti` may still
/// be in the UE's hands (TS 24.501 §5.5.1.2.8: a lost REGISTRATION COMPLETE). So a
/// value is released only after it has been held by no live record for
/// [`TMSI_RELEASE_GRACE`]:
/// - [`tmsi_registry_sweep`], run by the NGAP task with a snapshot of the store,
///   refreshes every value a record holds and drops those unseen for the grace;
/// - [`tmsi_registry_hold`] enters the values of a record restored at start-up or
///   taken over from another AMF of the set, before any allocation can draw them.
///
/// A value no record references is therefore reused at the earliest one grace after
/// its last use, never while a record still holds it.
///
/// # Scope
///
/// Uniqueness is per amfd process: the registry is this process's. The NOTE of TS
/// 23.003 §2.10.1 (several AMFs sharing one AMF Pointer must not reuse a 5G-TMSI the
/// others use) would need a set-wide registry. The shipped deployments give each AMF
/// its own pointer (one AMF per Helm release; one per GUAMI in the manifests), so the
/// per-process namespace is the AMF's. A 5G-GUTI of another AMF (a presented or
/// EPS-mapped one, kept until this AMF reallocates) is in that AMF's namespace; it
/// is held from the next sweep anyway, which only excludes a few values here.
static TMSI_REGISTRY: std::sync::Mutex<Option<HashMap<u32, std::time::Instant>>> =
    std::sync::Mutex::new(None);

/// Serialises the tests that assert on [`TMSI_REGISTRY`]'s contents (#1692). A sweep
/// with a clock moved past [`TMSI_RELEASE_GRACE`] releases every other test's values,
/// so those tests hold this; allocation itself needs no lock.
#[cfg(test)]
pub(crate) static TMSI_REGISTRY_TEST_LOCK: tokio::sync::Mutex<()> =
    tokio::sync::Mutex::const_new(());

/// How long a 5G-TMSI no live record holds stays allocated (#1692): well beyond the
/// longest a record is out of the store during a procedure (bounded by the SBI
/// timeouts, seconds), and beyond the T3550 retransmissions of a GUTI the UE may
/// have received but not acknowledged (5 x 6 s, TS 24.501 §10.2).
pub const TMSI_RELEASE_GRACE: std::time::Duration = std::time::Duration::from_secs(600);

/// Run `f` on the registry. A poisoned lock is read through: the registry holds no
/// invariant a panicking holder can break half-way (each operation is one insert or
/// one retain).
fn with_tmsi_registry<R>(f: impl FnOnce(&mut HashMap<u32, std::time::Instant>) -> R) -> R {
    let mut guard = TMSI_REGISTRY.lock().unwrap_or_else(|e| e.into_inner());
    f(guard.get_or_insert_with(HashMap::new))
}

/// A fresh 5G-TMSI that no live UE of this AMF holds, entered in the registry as
/// allocated now (#1692). Drawn from the OS CSPRNG ([`generate_random_tmsi`]), so it
/// stays unpredictable (TS 33.501 §6.12.3).
pub fn allocate_unique_tmsi() -> u32 {
    allocate_unique_tmsi_from(generate_random_tmsi, std::time::Instant::now())
}

/// [`allocate_unique_tmsi`] with the draw and the clock given: draw until the value
/// is not reserved and not held. The registry holds at most a few values per live
/// UE out of 2^32 - 2, so a draw is free with overwhelming probability; the loop is
/// bounded anyway, and after the bound the last draw is used and logged rather than
/// looping for ever on a broken RNG.
pub(crate) fn allocate_unique_tmsi_from(
    mut draw: impl FnMut() -> u32,
    now: std::time::Instant,
) -> u32 {
    const MAX_DRAWS: usize = 64;
    with_tmsi_registry(|held| {
        let mut tmsi = draw();
        for _ in 1..MAX_DRAWS {
            if tmsi != 0 && tmsi != u32::MAX && !held.contains_key(&tmsi) {
                break;
            }
            tmsi = draw();
        }
        if tmsi == 0 || tmsi == u32::MAX || held.contains_key(&tmsi) {
            log::error!(
                "5G-TMSI allocation: {MAX_DRAWS} draws found no free value; using \
                 0x{tmsi:08x} (TS 23.003 §2.10.1 uniqueness not ensured)"
            );
        }
        held.insert(tmsi, now);
        tmsi
    })
}

/// Enter `tmsis` in the registry as in use at `now` (#1692): the values of a record
/// that arrived without being allocated here (restored at start-up, taken over
/// from another AMF of the set). 0 is no 5G-TMSI and is skipped.
pub fn tmsi_registry_hold(tmsis: impl IntoIterator<Item = u32>, now: std::time::Instant) {
    with_tmsi_registry(|held| {
        for tmsi in tmsis.into_iter().filter(|t| *t != 0) {
            held.insert(tmsi, now);
        }
    });
}

/// The registry sweep (#1692): every value in `live` (the 5G-TMSIs the live records
/// hold) is in use at `now`; a value no record holds that was last in use more than
/// [`TMSI_RELEASE_GRACE`] before `now` is released. Returns how many were released.
pub fn tmsi_registry_sweep(
    live: &std::collections::HashSet<u32>,
    now: std::time::Instant,
) -> usize {
    let (released, size) = with_tmsi_registry(|held| {
        for tmsi in live.iter().filter(|t| **t != 0) {
            held.insert(*tmsi, now);
        }
        let before = held.len();
        held.retain(|tmsi, seen| {
            live.contains(tmsi) || now.saturating_duration_since(*seen) <= TMSI_RELEASE_GRACE
        });
        (before - held.len(), held.len())
    });
    // #1723 review (b): the registry's size, against the live values it must hold
    // (at most two per record) plus what one grace of allocations adds. Logged at
    // debug each sweep; a size far beyond that (an allocation loop) is a warning.
    log::debug!(
        "5G-TMSI registry: {size} held, {} live, {released} released",
        live.len()
    );
    if size > 2 * live.len() + TMSI_REGISTRY_WARN_EXCESS {
        log::warn!(
            "5G-TMSI registry holds {size} values for {} live ones: more than \
             {TMSI_REGISTRY_WARN_EXCESS} allocations within one grace",
            live.len()
        );
    }
    released
}

/// The allocations within one [`TMSI_RELEASE_GRACE`] beyond which the registry's
/// size is logged as a warning (#1723 review (b)).
const TMSI_REGISTRY_WARN_EXCESS: usize = 100_000;

/// Whether `tmsi` is in the registry (tests).
#[cfg(test)]
pub(crate) fn tmsi_registry_holds(tmsi: u32) -> bool {
    with_tmsi_registry(|held| held.contains_key(&tmsi))
}

/// Generate a K_AMF locally, for an unauthenticated emergency session (#361).
///
/// TS 33.501 §10.2.2.3.1: "When there has been no successful run of Primary authentication of
/// the UE, the UE and the AMF **independently generate the K_(AMF) in an implementation
/// defined way** and populate the 5G NAS security context with this K_(AMF) to be used when
/// activating a 5G NAS security context. All key derivations proceed as if they were based on
/// a K_(AMF) generated from a successful Primary authentication run."
///
/// "Independently" is the operative word: the UE generates its own and the two never match.
/// Nothing depends on their matching, because the only algorithms permitted on such a session
/// are NIA0 (computes no MAC to compare) and NEA0 (enciphers nothing) — §6.7.3.6.
///
/// CSPRNG rather than a constant or a zero fill, which would be simpler and would satisfy the
/// letter of "implementation defined". Two reasons not to: this K_AMF is the root from which
/// KgNB is derived (Annex A.9) and handed to the RAN, so a predictable root would let anyone
/// who knows the algorithm reconstruct an AS key the gNB holds; and §5.9.3 requires key
/// material to be unique per context regardless of the algorithms in force. 32 bytes from two
/// v4 UUIDs, the same OS CSPRNG (`getrandom`) source `generate_random_tmsi` draws on, so this
/// introduces no new entropy dependency.
pub fn generate_local_kamf() -> [u8; NEXTGCORE_SHA256_DIGEST_SIZE] {
    let mut kamf = [0u8; NEXTGCORE_SHA256_DIGEST_SIZE];
    let first = uuid::Uuid::new_v4();
    let second = uuid::Uuid::new_v4();
    kamf[..16].copy_from_slice(first.as_bytes());
    kamf[16..].copy_from_slice(second.as_bytes());
    kamf
}

impl Default for AmfUe {
    fn default() -> Self {
        Self::new(0, 0)
    }
}

// ============================================================================
// AmfSess - PDU Session Context
// ============================================================================

/// The paging strategy (`amf.paging.strategy`, #1442).
///
/// TS 23.501 §5.4.3.1 leaves it to local configuration. TS 38.413 §8.3.3.2 makes
/// storing the Information on Recommended Cells and RAN Nodes for Paging optional
/// ("shall, if supported, store it"), so the default stays today's behaviour.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PagingStrategy {
    /// Page every gNB serving the UE's registration area, on every attempt. The
    /// IE is decoded but not stored.
    #[default]
    RegistrationArea,
    /// Store the IE at UE CONTEXT RELEASE COMPLETE. Page the recommended (R)AN
    /// nodes on the first attempt, then the whole registration area on every
    /// T3513 retransmission (TS 23.502 §4.2.3.3: when the information is
    /// available the AMF "shall take that information into account").
    RecommendedFirst,
    /// nextgsim#464: when paging starts, ask the NWDAF for the UE's mobility
    /// prediction (Nnwdaf_AnalyticsInfo UE_MOBILITY, TS 23.288 §6.7.2) and page
    /// the gNB serving the predicted cell on the first attempt, then the whole
    /// registration area on every T3513 retransmission. TS 23.501 §5.4.3.1: "If
    /// NWDAF is deployed, the AMF may also use analytics ... on the UE's mobility
    /// as provided by NWDAF". Fails open: no answer in time, or a prediction that
    /// names no gNB serving the area, pages the area from the first attempt.
    NwdafMobility,
}

impl PagingStrategy {
    /// The configuration spelling, for the startup log.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RegistrationArea => "registration-area",
            Self::RecommendedFirst => "recommended-first",
            Self::NwdafMobility => "nwdaf-mobility",
        }
    }
}

/// The NWDAF's UE mobility prediction for a paged UE (nextgsim#464): the NR cell
/// a TS 29.520 `UeMobility` names with the highest confidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PredictedCell {
    /// The NCGI's PLMN.
    pub plmn_id: PlmnId,
    /// The 36-bit NR Cell Identity.
    pub nci: u64,
    /// `confidence` in percent, when the NWDAF gave one.
    pub confidence: Option<u8>,
}

/// One entry of the Recommended RAN Nodes for Paging (TS 38.413 §9.3.1.101): the
/// CHOICE AMF Paging Target, either an NG-RAN node or a TAI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecommendedPagingTarget {
    /// A Global RAN Node ID (§9.3.1.5), matched against the identity each gNB or
    /// ng-eNB gave at NG Setup.
    RanNode(crate::ngap_types::GlobalRanNodeId),
    /// A TAI (§9.3.3.11): the nodes serving it.
    Tai(PlmnId, u32),
}

/// Paging context for tracking UEs awaiting paging response (TS 23.502 4.2.3.3)
#[derive(Debug, Clone)]
pub struct PagingContext {
    /// UE NGAP ID (AMF-side)
    pub amf_ue_ngap_id: u64,
    /// 5G-S-TMSI for paging
    pub tmsi: u32,
    /// AMF Set ID for paging identity
    pub amf_set_id: u16,
    /// AMF Pointer for paging identity
    pub amf_pointer: u8,
    /// PLMN for paging area
    pub plmn_id: PlmnId,
    /// TAC for paging area
    pub tac: u32,
    /// Timestamp when paging was initiated
    pub initiated_at: std::time::Instant,
    /// Number of paging retransmissions
    pub retransmit_count: u8,
    /// Maximum retransmissions before giving up
    pub max_retransmit: u8,
    /// Pending N1 message to deliver after paging response
    pub pending_n1: Option<Vec<u8>>,
    /// Payload container type `pending_n1` is delivered in (TS 24.501 Table
    /// 9.11.3.40.1): N1 SM information (0x01) for a session's N1, UE policy
    /// container (0x05) for a paged UE-policy delivery (#540).
    pub pending_n1_container_type: u8,
    /// Pending N2 info to deliver after paging response
    pub pending_n2: Option<Vec<u8>>,
    /// Whether `pending_n2` is a PDU Session Resource Release Command transfer
    /// rather than a Setup Request transfer. Only a setup transfer may ride the
    /// Service Request's Initial Context Setup (TS 38.413 §9.2.2.1); a paged
    /// release is answered after it with its own Release Command (#518).
    pub pending_n2_release: bool,
    /// Whether `pending_n2` is a PDU Session Resource Modify Request transfer
    /// (`PDU_RES_MOD_REQ`, #757). Like a release, it does not ride the Initial
    /// Context Setup. It is sent after it as its own PDU SESSION RESOURCE MODIFY
    /// REQUEST, with `pending_n1` as the item's NAS-PDU.
    pub pending_n2_modify: bool,
    /// PDU session ID that triggered paging
    pub pdu_session_id: Option<u8>,
    /// The UE's registration area as (PLMN, TAC) pairs: the TAIs PAGING is sent
    /// for (TS 38.413 §8.5.1). Empty means "the single `plmn_id`/`tac` above".
    pub tai_list: Vec<(PlmnId, u32)>,
    /// When PAGING last went out; `None` until the first transmission. T3513
    /// (TS 24.501 §5.6.2.2.1) runs from this instant.
    pub last_sent: Option<std::time::Instant>,
    /// The consumer's n1n2FailureTxfNotifURI, notified on final T3513 expiry
    /// (TS 23.502 §4.2.3.3 step 4c, TS 29.518 §5.2.2.3.1).
    pub failure_notify_uri: Option<String>,
    /// The N1N2 transfer resource the notification names (n1n2MsgDataUri).
    pub n1n2_msg_data_uri: String,
    /// SUPI of the paged UE, used to clear the session's paging state.
    pub supi: Option<String>,
    /// #1102: the AMF UE NGAP ID of the connection whose verified REGISTRATION
    /// REQUEST answered this page (TS 24.501 §5.6.2.2.1). An answered page is not
    /// sent again. It stays in the map until that registration's Accept takes it
    /// ([`AmfContext::paging_take_answered`]); one never taken runs out on T3513's
    /// schedule and is abandoned, so its requester is still told.
    pub answered_by: Option<u64>,
    /// #1442: the UE's stored Recommended RAN Nodes for Paging, copied when paging
    /// starts. Non-empty only under [`PagingStrategy::RecommendedFirst`]. The first
    /// attempt goes to the recommended nodes that serve the registration area;
    /// every retransmission, and a first attempt none of them resolves, goes to
    /// the whole registration area (TS 23.502 §4.2.3.3).
    pub recommended: Vec<RecommendedPagingTarget>,
    /// nextgsim#464: while `Some` and in the future, the first PAGING is held for
    /// the NWDAF's UE mobility answer ([`PagingStrategy::NwdafMobility`]). The pump
    /// skips only this context's first transmission meanwhile; at the deadline it
    /// goes out to the registration area (fail-open). Cleared when the answer
    /// arrives.
    pub nwdaf_wait_until: Option<std::time::Instant>,
    /// nextgsim#464: the NWDAF's prediction, set before the first transmission.
    /// Read on the first attempt only.
    pub nwdaf_predicted: Option<PredictedCell>,
    /// nextgsim#464: the UE's last known NR cell (PLMN, NCI) when the page was
    /// queued under [`PagingStrategy::NwdafMobility`]. Attempt 1 pages its gNB as
    /// well as the predicted one: the NWDAF predicts the most likely NEXT cell, so
    /// a UE that has not moved since it went idle is still under the gNB it was
    /// last seen on.
    pub nwdaf_last_cell: Option<(PlmnId, u64)>,
    /// #1760: the LOCATION_REPORT subscriptions whose first report waits on this
    /// page (`EventSubscription::first_location_pending`). The page's outcome
    /// reports to them: the current location when the UE answers, the last known
    /// one when it does not.
    pub location_report_subs: Vec<String>,
    /// #1760 review: the page was started only for `location_report_subs`, and
    /// carries no transfer of its own (no N1, no N2, no session, no failure-notify
    /// URI; a positioning transfer may still join it, `joined_transfers`). An
    /// N1N2MessageTransfer, a UE-policy delivery or a queued downlink for the UE is
    /// not refused because of it (TS 23.502 §4.2.3.3: a downlink-data request is
    /// paged for), and takes it over ([`AmfContext::paging_add`]), keeping the
    /// subscriptions that wait on it.
    pub location_only: bool,
    /// #1643 review: the page carries only the SMF's N1 for `pdu_session_id`, an
    /// answer to the UE's own release or modification request. TS 23.502 §4.3.4.2
    /// step 4: the NAS message only. The UE's answer re-activates no user plane
    /// for it (the #540 rule does not apply), and if the UE's PDU session status
    /// shows the session gone, the N1 is not sent.
    pub pending_n1_only: bool,
    /// #1837: the other transfers that joined this page instead of starting their
    /// own (a positioning transfer, [`AmfContext::paging_join_or_add_transfer`]),
    /// each with its own n1n2FailureTxfNotifURI. A page that ends unanswered
    /// notifies every one of them as well as `failure_notify_uri` (TS 29.518
    /// §5.2.2.3.1, TS 23.502 §4.2.3.3 step 4c). At most [`MAX_JOINED_TRANSFERS`].
    pub joined_transfers: Vec<JoinedTransfer>,
    /// #1858: the page was started by a positioning transfer
    /// ([`AmfContext::paging_join_or_add_transfer`]) and holds no N1, N2 or session:
    /// the NGAP task holds the LPP/NRPPa. Its requesters are all in
    /// `joined_transfers`. Like a location-only page, it does not make a later SM
    /// transfer, UE-policy delivery or queued downlink be refused 409
    /// HIGHER_PRIORITY_REQUEST_ONGOING (TS 23.502 §4.2.3.3 step 3b rejects only for
    /// a page triggered by a request of the same or a higher priority, and a
    /// positioning transfer brings no QoS flow priority), which takes it over.
    pub positioning_only: bool,
    /// Extended DRX of the UE (#3632): it hears a page only in its Paging Time Windows.
    pub extended_drx: Option<crate::extended_drx::ExtendedDrx>,
    /// The requests that wait for the page to end (#2827, #2828), if there are any.
    pub ended: Option<(
        tokio::sync::watch::Sender<PageEnd>,
        tokio::sync::watch::Receiver<PageEnd>,
    )>,
}

/// How a page ended.
#[derive(Debug, Clone)]
pub enum PageEnd {
    /// It has not.
    Running,
    /// The UE answered it, from the location in this record.
    Answered(std::sync::Arc<AmfUe>),
    /// The UE did not answer, or was deregistered.
    Unanswered,
}

/// #1837: the most transfers that may join one page ([`PagingContext::joined_transfers`]).
pub const MAX_JOINED_TRANSFERS: usize = 16;

/// #1837: a transfer that rides another's page and is owed a failure notification
/// if the page fails.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinedTransfer {
    /// The requester's n1n2FailureTxfNotifURI.
    pub failure_notify_uri: String,
    /// The transfer resource its notification names (n1n2MsgDataUri).
    pub n1n2_msg_data_uri: String,
}

/// #1837: what [`AmfContext::paging_join_or_add_transfer`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PagingJoin {
    /// No page was queued for the UE; this one was.
    Started,
    /// A page was already queued; the transfer rides it.
    Joined,
    /// The queued page already holds [`MAX_JOINED_TRANSFERS`]; nothing changed.
    Full,
}

/// What one paging pump pass decided (TS 24.501 §5.6.2.2.1 / §5.6.2.2.2).
#[derive(Debug, Default)]
pub struct PagingDue {
    /// Contexts whose PAGING must go out now: first transmissions, and
    /// retransmissions on T3513 expiry while attempts remain.
    pub send: Vec<PagingContext>,
    /// Contexts whose final T3513 expired: paging is abandoned.
    pub expired: Vec<PagingContext>,
}

impl Default for PagingContext {
    fn default() -> Self {
        Self {
            amf_ue_ngap_id: 0,
            tmsi: 0,
            amf_set_id: 0,
            amf_pointer: 0,
            plmn_id: PlmnId::default(),
            tac: 0,
            initiated_at: std::time::Instant::now(),
            retransmit_count: 0,
            max_retransmit: 4,
            pending_n1: None,
            pending_n1_container_type:
                crate::gmm_handler::payload_container_type::N1_SM_INFORMATION,
            pending_n2: None,
            pending_n2_release: false,
            pending_n2_modify: false,
            pending_n1_only: false,
            pdu_session_id: None,
            tai_list: Vec::new(),
            last_sent: None,
            failure_notify_uri: None,
            n1n2_msg_data_uri: String::new(),
            supi: None,
            answered_by: None,
            recommended: Vec::new(),
            nwdaf_wait_until: None,
            nwdaf_predicted: None,
            nwdaf_last_cell: None,
            location_report_subs: Vec::new(),
            location_only: false,
            joined_transfers: Vec::new(),
            positioning_only: false,
            extended_drx: None,
            ended: None,
        }
    }
}

impl PagingContext {
    /// #1837: whether the page holds a transfer of its own (N1, N2 or a session) that
    /// a second transfer must not overwrite. A location-only page (#1760) and a
    /// positioning-only one (#1858) do not.
    pub fn holds_transfer(&self) -> bool {
        !self.location_only && !self.positioning_only
    }

    /// #1837: record `joined` as a requester owed a failure notification. A transfer
    /// is identified by its resource (`n1n2_msg_data_uri`, the Location it was
    /// answered with), not by its callback URI (#1858): two transfers that share one
    /// n1n2FailureTxfNotifURI are each recorded, and each notified. The same
    /// transfer again (the page's own, or an earlier join: a retried request) is
    /// not added twice, and counts as joined. `false` when the page already holds
    /// [`MAX_JOINED_TRANSFERS`] and `joined` is new.
    pub fn join_transfer(&mut self, joined: JoinedTransfer) -> bool {
        let own =
            self.failure_notify_uri.is_some() && self.n1n2_msg_data_uri == joined.n1n2_msg_data_uri;
        if own
            || self
                .joined_transfers
                .iter()
                .any(|j| j.n1n2_msg_data_uri == joined.n1n2_msg_data_uri)
        {
            return true;
        }
        if self.joined_transfers.len() >= MAX_JOINED_TRANSFERS {
            return false;
        }
        self.joined_transfers.push(joined);
        true
    }

    /// #1837: every (n1n2FailureTxfNotifURI, n1n2MsgDataUri) this page owes a
    /// failure notification if it ends unanswered: its own transfer's, then each
    /// joined one's.
    pub fn failure_notify_targets(&self) -> Vec<(String, String)> {
        self.failure_notify_uri
            .iter()
            .map(|u| (u.clone(), self.n1n2_msg_data_uri.clone()))
            .chain(
                self.joined_transfers
                    .iter()
                    .map(|j| (j.failure_notify_uri.clone(), j.n1n2_msg_data_uri.clone())),
            )
            .collect()
    }

    /// The TAIs to page in: the registration area, or the single stored TAI.
    pub fn paging_tais(&self) -> Vec<(PlmnId, u32)> {
        if self.tai_list.is_empty() {
            vec![(self.plmn_id.clone(), self.tac)]
        } else {
            self.tai_list.clone()
        }
    }
}

/// Session paging info
#[derive(Debug, Clone, Default)]
pub struct SessionPaging {
    /// Paging ongoing flag
    pub ongoing: bool,
    /// Location in N1N2MessageTransferRspData
    pub location: Option<String>,
    /// N1N2 failure transfer notification URI
    pub n1n2_failure_txf_notif_uri: Option<String>,
}

/// GSM message info
#[derive(Debug, Clone, Default)]
pub struct GsmMessage {
    /// Message type
    pub message_type: u8,
    /// N1 buffer
    pub n1buf: Option<Vec<u8>>,
    /// N2 buffer
    pub n2buf: Option<Vec<u8>>,
}

/// NSSF info
#[derive(Debug, Clone, Default)]
pub struct NssfInfo {
    /// NSI ID
    pub nsi_id: Option<String>,
    /// NRF URI
    pub nrf_uri: Option<String>,
    /// HNRF URI
    pub hnrf_uri: Option<String>,
}

/// N2 transfer buffers
#[derive(Debug, Clone, Default)]
pub struct N2Transfer {
    /// PDU session resource setup request
    pub pdu_session_resource_setup_request: Option<Vec<u8>>,
    /// PDU session resource modification command
    pub pdu_session_resource_modification_command: Option<Vec<u8>>,
    /// Path switch request ack
    pub path_switch_request_ack: Option<Vec<u8>>,
    /// Handover request
    pub handover_request: Option<Vec<u8>>,
    /// Handover command
    pub handover_command: Option<Vec<u8>>,
}

/// Resource status
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ResourceStatus {
    #[default]
    Null,
    Released,
    Unchanged,
}

/// AMF Session context
#[derive(Debug, Clone)]
pub struct AmfSess {
    /// Unique pool ID
    pub id: u64,
    /// PDU Session Identity
    pub psi: u8,
    /// Procedure Transaction Identity
    pub pti: u8,
    /// Request type
    pub request_type: u8,
    /// SM context resource URI: `{apiRoot}/nsmf-pdusession/v1/sm-contexts/{ref}`, the
    /// `smContextRef` a UE context transfer carries (TS 29.518 Table 6.1.6.2.19-1).
    /// #2385: kept by the NGAP task from the session's SMF, or as a transfer gave it.
    pub sm_context_resource_uri: Option<String>,
    /// #2385: the SMF instance holding the SM context (`hsmfId` in a transfer).
    pub smf_instance_id: Option<String>,
    /// #2385: the SM context's Binding Indication (TS 29.500 §6.12.2;
    /// `smfBindingInfo` in a transfer).
    pub smf_binding: Option<String>,
    /// SM context ref
    pub sm_context_ref: Option<String>,
    /// PDU session release complete received flag
    pub pdu_session_release_complete_received: bool,
    /// PDU session resource release response received flag
    pub pdu_session_resource_release_response_received: bool,
    /// PDU session establishment accept
    pub pdu_session_establishment_accept: Option<Vec<u8>>,
    /// Resource status
    pub resource_status: ResourceStatus,
    /// N1 released flag
    pub n1_released: bool,
    /// N2 released flag
    pub n2_released: bool,
    /// Old GSM type
    pub old_gsm_type: u8,
    /// Current GSM type
    pub current_gsm_type: u8,
    /// N2 transfer buffers
    pub transfer: N2Transfer,
    /// Paging info
    pub paging: SessionPaging,
    /// GSM message
    pub gsm_message: GsmMessage,
    /// NSSF info
    pub nssf: NssfInfo,
    /// Payload container type
    pub payload_container_type: u8,
    /// Payload container
    pub payload_container: Option<Vec<u8>>,
    /// Associated AMF UE ID
    pub amf_ue_id: u64,
    /// Associated RAN UE ID
    pub ran_ue_id: u64,
    /// S-NSSAI
    pub s_nssai: SNssai,
    /// Mapped HPLMN
    pub mapped_hplmn: SNssai,
    /// Mapped HPLMN presence flag
    pub mapped_hplmn_presence: bool,
    /// DNN
    pub dnn: Option<String>,
    /// LBO roaming allowed flag
    pub lbo_roaming_allowed: bool,
    /// SM context in SMF flag (for gmm_build compatibility)
    pub sm_context_in_smf: bool,
    /// #1518: the per-session nonce of this session's `smContextStatusUri` token
    /// ([`crate::sbi_path::sm_context_status_token`]), new for every PDU session
    /// established, so a re-created PSI does not inherit the old session's token.
    /// `None` until the AMF hands this session a tokened URI.
    pub sm_context_status_nonce: Option<String>,
    /// Whether the session went to the EPS with the UE (#3746).
    pub eps_move: crate::n26_moved::EpsMove,
}

impl AmfSess {
    /// Create a new AMF session
    pub fn new(id: u64, amf_ue_id: u64, psi: u8) -> Self {
        Self {
            id,
            psi,
            pti: 0,
            request_type: 0,
            sm_context_resource_uri: None,
            smf_instance_id: None,
            smf_binding: None,
            sm_context_ref: None,
            pdu_session_release_complete_received: false,
            pdu_session_resource_release_response_received: false,
            pdu_session_establishment_accept: None,
            resource_status: ResourceStatus::Null,
            n1_released: false,
            n2_released: false,
            old_gsm_type: 0,
            current_gsm_type: 0,
            transfer: N2Transfer::default(),
            paging: SessionPaging::default(),
            gsm_message: GsmMessage::default(),
            nssf: NssfInfo::default(),
            payload_container_type: 0,
            payload_container: None,
            amf_ue_id,
            ran_ue_id: NEXTGCORE_INVALID_POOL_ID,
            s_nssai: SNssai::default(),
            mapped_hplmn: SNssai::default(),
            mapped_hplmn_presence: false,
            dnn: None,
            lbo_roaming_allowed: false,
            sm_context_in_smf: false,
            sm_context_status_nonce: None,
            eps_move: Default::default(),
        }
    }

    /// Check if session context is in SMF
    pub fn session_context_in_smf(&self) -> bool {
        self.sm_context_ref.is_some()
    }

    /// Store session context
    pub fn store_session_context(&mut self, resource_uri: &str, context_ref: &str) {
        self.clear_session_context();
        self.sm_context_resource_uri = Some(resource_uri.to_string());
        self.sm_context_ref = Some(context_ref.to_string());
    }

    /// Clear session context
    pub fn clear_session_context(&mut self) {
        self.sm_context_ref = None;
        self.sm_context_resource_uri = None;
    }

    /// Store paging info
    pub fn store_paging_info(&mut self, location: &str, uri: Option<&str>) {
        self.clear_paging_info();
        self.paging.ongoing = true;
        self.paging.location = Some(location.to_string());
        if let Some(u) = uri {
            self.paging.n1n2_failure_txf_notif_uri = Some(u.to_string());
        }
    }

    /// Clear paging info
    pub fn clear_paging_info(&mut self) {
        if self.paging.ongoing {
            self.paging.location = None;
            self.paging.n1n2_failure_txf_notif_uri = None;
            self.paging.ongoing = false;
        }
    }

    /// Store 5GSM message
    pub fn store_5gsm_message(
        &mut self,
        msg_type: u8,
        n1buf: Option<Vec<u8>>,
        n2buf: Option<Vec<u8>>,
    ) {
        self.gsm_message.n1buf = n1buf;
        self.gsm_message.n2buf = n2buf;
        self.gsm_message.message_type = msg_type;
    }

    /// Clear 5GSM message
    pub fn clear_5gsm_message(&mut self) {
        self.gsm_message.n1buf = None;
        self.gsm_message.n2buf = None;
        self.gsm_message.message_type = 0;
    }

    /// Store N2 transfer
    pub fn store_n2_transfer_setup_request(&mut self, buf: Vec<u8>) {
        self.transfer.pdu_session_resource_setup_request = Some(buf);
    }

    /// Clear N2 transfer setup request
    pub fn clear_n2_transfer_setup_request(&mut self) {
        self.transfer.pdu_session_resource_setup_request = None;
    }
}

impl Default for AmfSess {
    fn default() -> Self {
        Self::new(0, 0, 0)
    }
}

// ============================================================================
// Global Context Singleton
// ============================================================================

/// Global AMF context (thread-safe singleton)
static GLOBAL_AMF_CONTEXT: std::sync::OnceLock<Arc<RwLock<AmfContext>>> =
    std::sync::OnceLock::new();

/// WSB-4: serialises the tests that DESTRUCTIVELY drain the process-global
/// `AmfContext::network_dereg_queue`: the Namf router-arm tests and the NGAP
/// `process_network_deregs` pump tests. Declared beside the global (#1711).
///
/// Lock order (#1711, an ABBA hang): `sbi_path::nf_cache_test_lock` first, then
/// `SmfEnvGuard` (which takes the cache lock itself), then this one. A test that
/// needs the SMF environment and this lock acquires `SmfEnvGuard` before it.
#[cfg(test)]
pub(crate) static DEREG_QUEUE_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Serialises the tests that add pages to the process-global `AmfContext::paging_map` or
/// pump it (`NgapServer::process_paging*` takes EVERY due page): one test's pump would
/// otherwise send, retransmit or abandon a sibling's page (#1689 review). Declared beside
/// the global it guards. Taken after CONTEXT_GUARD and the queue locks, before
/// `PAGING_STRATEGY_LOCK`.
#[cfg(test)]
pub(crate) static PAGING_MAP_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Serialises the tests that run `NgapServer::process_reachability_timers` (#600 wave,
/// red main on fbedaf4).
///
/// The sweep walks the WHOLE `ue_store` of this global context, not just the UE a test
/// inserted, so two sweeping tests running at once advance, re-arm or deregister each
/// other's UEs: one test's sweep read a sibling's expired mobile-reachable timer and wrote
/// a fresh implicit-deregistration deadline over the expired one the sibling had just set,
/// and the sibling's UE was never deregistered. Declared beside the global it guards, so
/// there is one lock for it rather than one per test module.
///
/// #1974: it is the lock of EVERY whole-store sweep, and the NAS procedure timers
/// (`NgapServer::process_nas_timers`, T3550/T3555/T3560/T3570/T3522) sweep the same
/// store the same way: a sibling's NAS-timer pass retransmitted
/// `t3555_retransmits_then_aborts_keeping_the_current_guti`'s expired T3555 a second
/// time ("expiry 3 must retransmit", `Some(4)`), or aborted it. So the NAS-timer
/// sweep takes this lock too, rather than a second lock over the same store, and
/// [`assert_ue_store_sweep_lock_held`] enforces it at both sweeps. Taken FIRST,
/// before `CONTEXT_GUARD`, `SmfEnvGuard` and every queue lock, as the existing
/// sweeping tests already do.
#[cfg(test)]
pub(crate) static REACHABILITY_SWEEP_TEST_LOCK: tokio::sync::Mutex<()> =
    tokio::sync::Mutex::const_new(());

/// Test-only enforcement of [`REACHABILITY_SWEEP_TEST_LOCK`] (#1974): each sweep of
/// the process-global UE store calls this first, and it panics when nobody holds the
/// lock, so a sweeping test that misses it fails on its own, deterministically.
#[cfg(test)]
#[track_caller]
pub(crate) fn assert_ue_store_sweep_lock_held() {
    if REACHABILITY_SWEEP_TEST_LOCK.try_lock().is_ok() {
        panic!(
            "the process-global UE store was swept with REACHABILITY_SWEEP_TEST_LOCK free: \
             take it in this test (#1974)"
        );
    }
}

/// Get the global AMF context
pub fn amf_self() -> Arc<RwLock<AmfContext>> {
    GLOBAL_AMF_CONTEXT
        .get_or_init(|| {
            let ctx = Arc::new(RwLock::new(AmfContext::new()));
            // Test-only: where the global paging map lives, for
            // `assert_paging_map_lock_held`. The context stays in this allocation.
            #[cfg(test)]
            if let Ok(guard) = ctx.read() {
                let _ = GLOBAL_PAGING_MAP_ADDR.set(std::ptr::addr_of!(guard.paging_map) as usize);
            }
            ctx
        })
        .clone()
}

/// Test-only: the address of the global context's paging map (#1709 review).
#[cfg(test)]
static GLOBAL_PAGING_MAP_ADDR: std::sync::OnceLock<usize> = std::sync::OnceLock::new();

/// Global MBS NGAP context (TS 23.247).
///
/// Held beside [`AmfContext`] rather than as a field of it: the NGAP dispatch
/// and the Namf MBS SBI handlers both reach MBS state, and either may already
/// hold the `AmfContext` lock when it does, so a field would invite a deadlock
/// between the two paths. `NgapMcastContext` carries its own interior locking.
static GLOBAL_AMF_MCAST_CONTEXT: std::sync::OnceLock<Arc<crate::ngap_mcast::NgapMcastContext>> =
    std::sync::OnceLock::new();

/// The ONE lock for tests that create, read, count or delete the process-global
/// broadcast MBS contexts in [`amf_mcast`] (Namf_MBSBroadcast ContextCreate /
/// ContextDelete, the MBS N2 transfer, and the NGAP MBS outcomes), declared beside
/// the global it guards (#1822 item 2). mbsmfd's tests take it too, through
/// `test_support::MBS_CONTEXT_LOCK`, because they drive this crate's real handler
/// (#1758): one counts the contexts while another deletes one.
///
/// A tokio mutex, held across `.await`; sync tests take it with `blocking_lock()`.
/// In this crate's own tests [`amf_mcast`] panics when the lock is free, so a test
/// that reaches MBS state without it fails whenever it runs alone.
pub static MBS_CONTEXT_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Get the global MBS NGAP context.
#[track_caller]
pub fn amf_mcast() -> Arc<crate::ngap_mcast::NgapMcastContext> {
    #[cfg(test)]
    if MBS_CONTEXT_LOCK.try_lock().is_ok() {
        panic!("the MBS contexts were reached with MBS_CONTEXT_LOCK free: take it in this test (#1822)");
    }
    GLOBAL_AMF_MCAST_CONTEXT
        .get_or_init(|| Arc::new(crate::ngap_mcast::NgapMcastContext::new()))
        .clone()
}

/// The first AMF UE NGAP ID the allocator hands out.
#[cfg(not(test))]
const FIRST_AMF_UE_NGAP_ID: u64 = 1;

/// Tests (#2008): the UE store is process-global, and tests key their UEs by
/// literal AMF UE NGAP IDs (1 for the 5GS-to-EPS tests, up to 1_794_000_488).
/// Allocated from 1, the id the allocator handed one test (`setup_ue`, an Initial UE
/// Message) could be the literal another test inserts at the same moment, and one
/// would replace the other's UE. `test_n1n2_subscription_missing_pair_400` resolves
/// its UE by SUPI over this store, so it would then get 404 where it expects 400.
/// Allocated ids start above every literal, so the two ranges cannot meet. Still within u32 and within
/// the AMF UE NGAP ID range (0..2^40-1, TS 38.413 §9.3.3.1).
#[cfg(test)]
const FIRST_AMF_UE_NGAP_ID: u64 = 2_000_000_000;

/// Initialize the global AMF context
pub fn amf_context_init(max_gnb: usize, max_ue: usize, max_sess: usize) {
    let ctx = amf_self();
    // Fast path: already initialized. Never queue a writer in that case —
    // the std queued RwLock gives writers priority, so a steady stream of
    // (no-op) writers blocks every new reader and can wedge concurrent
    // callers (observed as a deadlock under parallel tests).
    if ctx
        .read()
        .map(|context| context.is_initialized())
        .unwrap_or(false)
    {
        return;
    }
    if let Ok(mut context) = ctx.write() {
        context.init(max_gnb, max_ue, max_sess);
    };
}

/// Finalize the global AMF context
pub fn amf_context_final() {
    let ctx = amf_self();
    if let Ok(mut context) = ctx.write() {
        context.fini();
    };
}

// ============================================================================
// NAS-security runtime canary (Wave-6 H9, nas-06 Phase-6)
// ============================================================================

/// Process-wide default applied to `AmfUe::use_nextgcore_nas_security` when a UE
/// context is created.
///
/// Default `false`: every AMF UE keeps the byte-for-byte legacy hand-rolled NAS
/// protect/unprotect path (see `nas_security.rs`), so the plain matched-sim
/// docker E2E is untouched. When `true`, newly created UEs use the conformant
/// nextgcore-nas adapter (strict MAC verify + replay rejection, TS 24.501 §4.4 /
/// TS 33.501 §6.4.3-6.4.4).
///
/// This is the RUNTIME ENABLE KNOB the H9 A/B runbook needs: it is seeded ONCE
/// at AMF startup from the `amf.nas.use_nextgcore_security` yaml key or the
/// `AMF_NAS_SECURITY` env override (docker-friendly), so an operator can run the
/// canary-OFF vs canary-ON A/B in docker WITHOUT a code edit. The DEFAULT-FLIP
/// (making `true` the shipped default + deleting the legacy encoder) is a
/// separate, HOST-gated commit that lands only after the docker A/B signs off —
/// see `.context/remediation/wave6/WS-H-oracle-e2e.md` H9.
static NAS_SECURITY_CANARY: AtomicBool = AtomicBool::new(false);

/// Set the process-wide NAS-security canary default (Wave-6 H9 runtime knob).
///
/// Called once at AMF startup after config load. Newly created `AmfUe`s adopt
/// this value; the AMF holds no UE contexts at startup so there is nothing to
/// migrate. Does NOT change the shipped default — an operator must opt in.
pub fn set_nas_security_canary(enabled: bool) {
    NAS_SECURITY_CANARY.store(enabled, Ordering::SeqCst);
    if enabled {
        log::warn!(
            "[nas-06 H9] NAS-security canary ENABLED (amf.nas.use_nextgcore_security / \
             AMF_NAS_SECURITY): new UEs use the conformant nextgcore-nas strict path"
        );
    } else {
        log::debug!(
            "[nas-06 H9] NAS-security canary disabled (default): new UEs use the legacy path"
        );
    }
}

/// Read the process-wide NAS-security canary default (Wave-6 H9). Consulted by
/// the production `AmfUe` creation sites (`amf_ue_add`, `UeNasContext::new`).
pub fn nas_security_canary() -> bool {
    NAS_SECURITY_CANARY.load(Ordering::SeqCst)
}

/// Resolve the NAS-security canary from configuration (Wave-6 H9), env-first.
///
/// Precedence (fail-safe — default OFF): the `AMF_NAS_SECURITY` env override
/// wins when it is a recognized token, else the yaml
/// `amf.nas.use_nextgcore_security` bool, else `false`. Env tokens
/// (case-insensitive, trimmed): `nextgcore` / `1` / `true` / `yes` / `on`
/// enable; `legacy` / `0` / `false` / `no` / `off` disable; any other value is
/// ignored (falls through to the yaml value). Pure function (no globals) so it
/// is unit-testable in isolation.
pub fn resolve_nas_security_canary(env_val: Option<&str>, yaml_val: Option<bool>) -> bool {
    if let Some(raw) = env_val {
        match raw.trim().to_ascii_lowercase().as_str() {
            "nextgcore" | "1" | "true" | "yes" | "on" => return true,
            "legacy" | "0" | "false" | "no" | "off" => return false,
            _ => {}
        }
    }
    yaml_val.unwrap_or(false)
}

/// Get UE load (for NF instance load reporting)
pub fn amf_instance_get_load() -> i32 {
    let ctx = amf_self();
    if let Ok(context) = ctx.read() {
        return context.get_ue_load();
    }
    0
}

// ============================================================================
// Tests
// ============================================================================

/// #1692: the 5G-TMSI registry.
#[cfg(test)]
mod tmsi_registry_tests_1692 {
    use super::*;
    use std::time::{Duration, Instant};

    /// A forced collision is redrawn: a value the registry holds, and the reserved
    /// all-zeros / all-ones values, are drawn again until a free one comes up, which
    /// is then held.
    ///
    /// REVERT-VERIFIED: with the `held.contains_key` check removed from the draw
    /// loop, the held value is returned.
    #[tokio::test]
    async fn a_forced_collision_is_redrawn_1692() {
        let _lock = TMSI_REGISTRY_TEST_LOCK.lock().await;
        let now = Instant::now();
        let (taken, free) = (0x1692_0001u32, 0x1692_0002u32);
        tmsi_registry_hold([taken], now);
        let mut draws = [taken, 0, u32::MAX, taken, free].into_iter();
        let got = allocate_unique_tmsi_from(|| draws.next().expect("a draw"), now);
        assert_eq!(got, free);
        assert!(tmsi_registry_holds(free), "the allocated value is held");
        // The next allocation cannot hand out `free` again.
        let mut draws = [free, taken, 0x1692_0003].into_iter();
        assert_eq!(
            allocate_unique_tmsi_from(|| draws.next().expect("a draw"), now),
            0x1692_0003
        );
    }

    /// A value is released only once no live record has held it for the grace: a
    /// sweep that finds it live refreshes it, however old its entry.
    ///
    /// REVERT-VERIFIED: with the retain keeping only `live` values, the unheld value
    /// is released at once; with the live values not refreshed, the live one is
    /// released one grace after its allocation.
    #[tokio::test]
    async fn a_tmsi_is_released_one_grace_after_its_last_use_1692() {
        let _lock = TMSI_REGISTRY_TEST_LOCK.lock().await;
        let t0 = Instant::now();
        let (gone, live) = (0x1692_0101u32, 0x1692_0102u32);
        tmsi_registry_hold([gone, live], t0);
        let live_set: std::collections::HashSet<u32> = [live].into();
        let none = std::collections::HashSet::new();

        tmsi_registry_sweep(&live_set, t0 + TMSI_RELEASE_GRACE);
        assert!(tmsi_registry_holds(gone), "within the grace: still held");
        tmsi_registry_sweep(&live_set, t0 + TMSI_RELEASE_GRACE + Duration::from_secs(1));
        assert!(!tmsi_registry_holds(gone), "past the grace: released");
        assert!(tmsi_registry_holds(live), "a live value is never released");

        // `live` was last seen at the sweep one grace + 1 s in; no record holds it
        // from then on.
        let last_seen = t0 + TMSI_RELEASE_GRACE + Duration::from_secs(1);
        tmsi_registry_sweep(&none, last_seen + TMSI_RELEASE_GRACE);
        assert!(tmsi_registry_holds(live), "refreshed by the live sweep");
        tmsi_registry_sweep(
            &none,
            last_seen + TMSI_RELEASE_GRACE + Duration::from_secs(1),
        );
        assert!(!tmsi_registry_holds(live));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #2656: a UE is named by its SUPI, else by its SUCI, and neither is in the name.
    #[test]
    fn the_name_for_the_log_2656() {
        let mut ue = AmfUe::default();
        assert_eq!(ue.log_name(), "a UE without a SUPI");
        assert_eq!(log_name(Some("")), "a UE without a SUPI");
        ue.suci = Some("suci-0-001-01-0000-0-0-0000265602".to_string());
        let concealed = ue.log_name();
        assert_eq!(concealed, log_ue("suci-0-001-01-0000-0-0-0000265602"));
        ue.supi = Some("imsi-001010000265602".to_string());
        assert_eq!(ue.log_name(), log_ue("imsi-001010000265602"));
        assert_ne!(ue.log_name(), concealed);
    }

    /// **#920 follow-up.** The default S-NSSAI is the first configured one that names a
    /// slice, else SST 1; `usable_s_nssai` keeps a usable candidate and replaces a missing
    /// one or SST 0 with the default.
    #[test]
    fn the_default_s_nssai_never_is_sst_0() {
        let mut ctx = AmfContext::default();
        assert_eq!(
            (ctx.default_s_nssai().sst, ctx.default_s_nssai().sd),
            (1, None),
            "no plmn_support: SST 1"
        );
        ctx.plmn_support = vec![PlmnSupport {
            plmn_id: PlmnId::new("001", "01"),
            num_of_s_nssai: 2,
            s_nssai: vec![
                SNssai {
                    sst: 0,
                    sd: Some(1),
                },
                SNssai {
                    sst: 3,
                    sd: Some(0x0920),
                },
            ],
        }];
        let default = ctx.default_s_nssai();
        assert_eq!((default.sst, default.sd), (3, Some(0x0920)));
        let kept = ctx.usable_s_nssai(Some(SNssai { sst: 2, sd: None }));
        assert_eq!((kept.sst, kept.sd), (2, None));
        for candidate in [
            None,
            Some(SNssai {
                sst: 0,
                sd: Some(7),
            }),
        ] {
            let used = ctx.usable_s_nssai(candidate);
            assert_eq!((used.sst, used.sd), (3, Some(0x0920)));
        }
    }

    // ------------------------------------------------------------------
    // 5G-GUTI as a Namf `ueContextId` (#352, TS 29.518 §6.1.3.2.2)
    // ------------------------------------------------------------------

    /// A 5G-GUTI this AMF could have issued renders to the pattern TS 29.518
    /// Table 6.1.3.2.2-1 fixes, and parses back to the same fields.
    ///
    /// The exact literal is asserted rather than only the round trip: a codec that
    /// is self-consistent but disagrees with the spec's pattern would round-trip
    /// perfectly and still be rejected by every conformant peer.
    #[test]
    fn a_5g_guti_renders_to_the_spec_pattern_and_parses_back() {
        let guti = Guti5gs {
            plmn_id: PlmnId::new("001", "01"),
            amf_region_id: 0x02,
            amf_set_id: 0x001,
            amf_pointer: 0x00,
            tmsi: 0xdead_beef,
        };

        // amfId packs Region 8 | Set 10 | Pointer 6 = (0x02 << 16) | (1 << 6) = 0x020040.
        assert_eq!(
            guti.to_context_id(),
            "5g-guti-0010102004 0deadbeef".replace(' ', ""),
            "the rendering must be `5g-guti-<MCC><MNC><6 hex amfId><8 hex 5G-TMSI>`"
        );
        // 5 MCC+MNC digits (2-digit MNC) + 14 hex, exactly as the pattern permits.
        let rendered = guti.to_context_id();
        let body = rendered.strip_prefix("5g-guti-").expect("the prefix");
        assert_eq!(body.len(), 5 + 14);

        assert_eq!(
            Guti5gs::from_context_id(&rendered).expect("the rendering must parse"),
            guti,
            "the codec must be a round trip, field for field"
        );
    }

    /// A 3-digit MNC uses the 6-digit form, and the parser must not mistake the
    /// extra digit for part of the AMF ID. This is the whole reason the pattern is
    /// `[0-9]{5,6}` rather than a fixed width, so both widths are pinned.
    #[test]
    fn a_three_digit_mnc_round_trips_without_stealing_a_hex_digit() {
        let guti = Guti5gs {
            plmn_id: PlmnId::new("310", "260"),
            amf_region_id: 0xff,
            amf_set_id: 0x3ff,
            amf_pointer: 0x3f,
            tmsi: 0x0000_0001,
        };
        let rendered = guti.to_context_id();
        assert_eq!(rendered, "5g-guti-310260ffffff00000001");
        assert_eq!(
            rendered.strip_prefix("5g-guti-").expect("prefix").len(),
            6 + 14
        );
        let parsed = Guti5gs::from_context_id(&rendered).expect("parse");
        assert_eq!(parsed, guti);
        assert_eq!(parsed.plmn_id.mnc(), "260", "the third MNC digit survives");
        // The maximum-width AMF ID fields survive the pack/unpack shifts.
        assert_eq!(parsed.amf_region_id, 0xff);
        assert_eq!(parsed.amf_set_id, 0x3ff);
        assert_eq!(parsed.amf_pointer, 0x3f);
    }

    /// Everything that is not the specified shape is refused. A `ueContextId` the
    /// AMF half-parses would resolve to a DIFFERENT subscriber's context, which is
    /// worse than the 404 a rejection produces.
    #[test]
    fn a_malformed_5g_guti_context_id_is_refused() {
        for bad in [
            "imsi-001010000000001",          // a SUPI, handled by the other branch
            "5g-guti-",                      // prefix only
            "5g-guti-00101deadbeef",         // too short for 14 trailing hex
            "5g-guti-0010102004 0deadbee",   // 4 PLMN digits once 14 hex are taken
            "5g-guti-0010x02004 0deadbeef",  // non-digit in the PLMN run
            "5g-guti-00101020040deadbeez",   // non-hex in the identifier run
            "5g-guti-1234567020040deadbeef", // 7 PLMN digits: no such pattern
            "5g-guti-1010020040deadbeef",    // 4 PLMN digits
            "",
        ] {
            let bad = bad.replace(' ', "");
            assert!(
                Guti5gs::from_context_id(&bad).is_none(),
                "{bad:?} is not a conformant 5g-guti ueContextId and must be refused"
            );
        }
        // #765 review: a multi-byte character where `split_at(len - 14)` cuts
        // used to panic the Namf handler; raw UTF-8 reaches it from the path.
        for bad in [
            "5g-guti-0010\u{e9}0000000000000",
            "5g-guti-\u{e9}\u{e9}\u{e9}0000000000000",
            "5g-guti-00101\u{e9}deadbeef00000",
        ] {
            let bad = bad.replace(' ', "");
            assert!(
                Guti5gs::from_context_id(&bad).is_none(),
                "{bad:?} is not a conformant 5g-guti ueContextId and must be refused"
            );
        }
    }

    /// The renderer shares [`crate::sbi_path::amf_id_hex`] with the NRF profile, so
    /// the `amfId` inside a `ueContextId` and the one in `amfInfo.guamiList` cannot
    /// disagree about the same AMF. Two independent packings of one value is the
    /// #92 defect, and this pins that there is only one.
    #[test]
    fn the_context_id_amf_id_matches_the_nrf_profile_packing() {
        let guti = Guti5gs {
            plmn_id: PlmnId::new("001", "01"),
            amf_region_id: 0xca,
            amf_set_id: 0x2fc,
            amf_pointer: 0x21,
            tmsi: 0x1234_5678,
        };
        let shared = crate::sbi_path::amf_id_hex(&AmfId {
            region: guti.amf_region_id,
            set: guti.amf_set_id,
            pointer: guti.amf_pointer,
        });
        let rendered = guti.to_context_id();
        assert!(
            rendered.contains(&shared),
            "the ueContextId {rendered} must carry the SHARED amfId packing {shared}"
        );
        // ...and the inverse recovers the fields the shared packer consumed.
        let parsed = Guti5gs::from_context_id(&rendered).expect("parse");
        assert_eq!(
            (parsed.amf_region_id, parsed.amf_set_id, parsed.amf_pointer),
            (0xca, 0x2fc, 0x21),
            "the unpacking must be the exact inverse of amf_id_hex's shifts"
        );
    }

    #[test]
    fn test_amf_context_new() {
        let ctx = AmfContext::new();
        assert!(!ctx.is_initialized());
        assert_eq!(ctx.gnb_count(), 0);
        assert_eq!(ctx.amf_ue_count(), 0);
    }

    /// #2008: in a test build the allocator's ids start above every literal AMF UE
    /// NGAP ID a test keys a UE by, so an allocated UE and a literal one never share
    /// a key in the process-global UE store.
    ///
    /// REVERT-VERIFIED: with the test start back at 1, this fails.
    #[test]
    fn allocated_ue_ids_start_above_every_literal_test_id_2008() {
        let ctx = AmfContext::new();
        let first = ctx.next_amf_ue_ngap_id();
        assert!(
            first > 1_794_000_488,
            "allocated id {first} is in the range tests use as literal UE ids"
        );
        assert!(first < (1 << 40), "an AMF UE NGAP ID (TS 38.413 §9.3.3.1)");
    }

    #[test]
    fn test_amf_context_init_fini() {
        let mut ctx = AmfContext::new();
        ctx.init(64, 1024, 4096);
        assert!(ctx.is_initialized());
        assert_eq!(ctx.max_num_of_gnb, 64);
        assert_eq!(ctx.max_num_of_ue, 1024);

        ctx.fini();
        assert!(!ctx.is_initialized());
    }

    #[test]
    fn test_gnb_add_remove() {
        let mut ctx = AmfContext::new();
        ctx.init(64, 1024, 4096);

        let gnb = ctx.gnb_add("192.168.0.1:38412").unwrap();
        assert_eq!(gnb.addr, "192.168.0.1:38412");
        assert_eq!(ctx.gnb_count(), 1);

        let found = ctx.gnb_find_by_addr("192.168.0.1:38412");
        assert!(found.is_some());

        ctx.gnb_remove(gnb.id);
        assert_eq!(ctx.gnb_count(), 0);
    }

    #[test]
    fn test_gnb_set_gnb_id() {
        let mut ctx = AmfContext::new();
        ctx.init(64, 1024, 4096);

        let gnb = ctx.gnb_add("192.168.0.1:38412").unwrap();
        ctx.gnb_set_gnb_id(gnb.id, 12345);

        let found = ctx.gnb_find_by_gnb_id(12345);
        assert!(found.is_some());
        assert_eq!(found.unwrap().gnb_id, 12345);
    }

    #[test]
    fn test_ran_ue_add_remove() {
        let mut ctx = AmfContext::new();
        ctx.init(64, 1024, 4096);

        let gnb = ctx.gnb_add("192.168.0.1:38412").unwrap();
        let ran_ue = ctx.ran_ue_add(gnb.id, 1001).unwrap();
        assert_eq!(ran_ue.ran_ue_ngap_id, 1001);
        assert_eq!(ctx.ran_ue_count(), 1);

        let found = ctx.ran_ue_find_by_ran_ue_ngap_id(gnb.id, 1001);
        assert!(found.is_some());

        ctx.ran_ue_remove(ran_ue.id);
        assert_eq!(ctx.ran_ue_count(), 0);
    }

    #[test]
    fn test_amf_ue_add_remove() {
        let mut ctx = AmfContext::new();
        ctx.init(64, 1024, 4096);

        let gnb = ctx.gnb_add("192.168.0.1:38412").unwrap();
        let ran_ue = ctx.ran_ue_add(gnb.id, 1001).unwrap();
        let amf_ue = ctx.amf_ue_add(ran_ue.id).unwrap();
        assert_eq!(ctx.amf_ue_count(), 1);

        ctx.amf_ue_set_suci(amf_ue.id, "suci-0-001-01-0000-0-0-0000000001");
        let found = ctx.amf_ue_find_by_suci("suci-0-001-01-0000-0-0-0000000001");
        assert!(found.is_some());

        ctx.amf_ue_remove(amf_ue.id);
        assert_eq!(ctx.amf_ue_count(), 0);
    }

    #[test]
    fn test_sess_add_remove() {
        let mut ctx = AmfContext::new();
        ctx.init(64, 1024, 4096);

        let gnb = ctx.gnb_add("192.168.0.1:38412").unwrap();
        let ran_ue = ctx.ran_ue_add(gnb.id, 1001).unwrap();
        let amf_ue = ctx.amf_ue_add(ran_ue.id).unwrap();
        let sess = ctx.sess_add(amf_ue.id, 1).unwrap();
        assert_eq!(sess.psi, 1);
        assert_eq!(ctx.sess_count(), 1);

        let found = ctx.sess_find_by_psi(amf_ue.id, 1);
        assert!(found.is_some());

        ctx.sess_remove(sess.id);
        assert_eq!(ctx.sess_count(), 0);
    }

    #[test]
    fn test_amf_ue_remove_cascades() {
        let mut ctx = AmfContext::new();
        ctx.init(64, 1024, 4096);

        let gnb = ctx.gnb_add("192.168.0.1:38412").unwrap();
        let ran_ue = ctx.ran_ue_add(gnb.id, 1001).unwrap();
        let amf_ue = ctx.amf_ue_add(ran_ue.id).unwrap();
        ctx.sess_add(amf_ue.id, 1);
        ctx.sess_add(amf_ue.id, 2);

        assert_eq!(ctx.sess_count(), 2);

        // Removing AMF UE should cascade to sessions
        ctx.amf_ue_remove(amf_ue.id);
        assert_eq!(ctx.amf_ue_count(), 0);
        assert_eq!(ctx.sess_count(), 0);
    }

    #[test]
    fn test_get_ue_load() {
        let mut ctx = AmfContext::new();
        ctx.init(64, 100, 4096);

        assert_eq!(ctx.get_ue_load(), 0);

        let gnb = ctx.gnb_add("192.168.0.1:38412").unwrap();
        let ran_ue = ctx.ran_ue_add(gnb.id, 1001).unwrap();
        ctx.amf_ue_add(ran_ue.id);
        assert_eq!(ctx.get_ue_load(), 1);
    }

    #[test]
    fn test_plmn_id() {
        let plmn = PlmnId::new("001", "01");
        assert_eq!(plmn.mcc1, 0);
        assert_eq!(plmn.mcc2, 0);
        assert_eq!(plmn.mcc3, 1);
        assert_eq!(plmn.mnc1, 0);
        assert_eq!(plmn.mnc2, 1);
        assert_eq!(plmn.mnc3, 0xf);
    }

    /// A UE with an established AS security context: KAMF and KgNB set, chain
    /// seeded, no handover yet performed.
    fn ue_with_as_context() -> AmfUe {
        let mut ue = AmfUe::new(1, 1);
        ue.kamf = [0x11; NEXTGCORE_SHA256_DIGEST_SIZE];
        ue.kgnb = [0x22; NEXTGCORE_SHA256_DIGEST_SIZE];
        ue.init_next_hop_chain();
        ue
    }

    /// nextgcore #70, the dominant defect: before this, `nh` was zero-initialised
    /// and the only derivation chained it from ITSELF, so a UE that had performed
    /// no prior handover shipped 32 ZERO BYTES with NCC=0 to the target gNB.
    #[test]
    fn next_hop_chain_is_seeded_from_kgnb_never_from_zero() {
        let mut ue = AmfUe::new(1, 1);
        // The pre-fix starting state.
        assert_eq!(ue.nh, [0u8; NEXTGCORE_SHA256_DIGEST_SIZE]);
        assert_eq!(ue.nhcc, 0);

        ue.kamf = [0x11; NEXTGCORE_SHA256_DIGEST_SIZE];
        ue.kgnb = [0x22; NEXTGCORE_SHA256_DIGEST_SIZE];
        ue.init_next_hop_chain();

        // Annex A.10: the initial NH is KDF(KAMF, KgNB) and is the NCC=1 pair.
        assert_eq!(ue.nhcc, 1);
        assert_ne!(ue.nh, [0u8; NEXTGCORE_SHA256_DIGEST_SIZE]);
        assert_eq!(
            ue.nh,
            nextgcore_crypt::kdf::nextgcore_kdf_nh_gnb(&ue.kamf, &ue.kgnb),
            "the initial NH must be bound to KgNB"
        );
        // It must NOT be the degenerate self-chained value the defect produced.
        assert_ne!(
            ue.nh,
            nextgcore_crypt::kdf::nextgcore_kdf_nh_gnb(
                &ue.kamf,
                &[0u8; NEXTGCORE_SHA256_DIGEST_SIZE]
            ),
            "the NH must not be derived from a zero seed"
        );
    }

    /// The pair a first handover conveys: NH non-zero, NCC = previous + 1.
    #[test]
    fn first_handover_conveys_a_non_zero_nh_and_an_incremented_ncc() {
        let mut ue = ue_with_as_context();
        let ncc_before = ue.nhcc;

        let (ncc, nh) = ue.advance_next_hop();

        assert_ne!(nh, [0u8; NEXTGCORE_SHA256_DIGEST_SIZE]);
        assert_eq!(ncc, ncc_before + 1);
        // The conveyed NH is one the SOURCE gNB has never held — that is the
        // forward-security property the chain exists for.
        assert_ne!(nh, ue.kgnb);
        // And the returned pair is the stored pair, so the AMF's view and the
        // target's agree.
        assert_eq!((ncc, nh), (ue.nhcc, ue.nh));
    }

    /// The N2 and Xn paths now share one helper, so equal inputs must give
    /// identical key derivation. Before, N2 copied the stored pair without
    /// advancing it while Xn advanced from a zero seed.
    #[test]
    fn n2_and_xn_derive_identically_for_equal_inputs() {
        let mut n2 = ue_with_as_context();
        let mut xn = ue_with_as_context();

        for _ in 0..3 {
            assert_eq!(
                n2.advance_next_hop(),
                xn.advance_next_hop(),
                "the two mobility paths must not diverge"
            );
        }
    }

    /// NCC is a 3-bit field, so the chain wraps mod 8 while the NH keeps
    /// advancing — the counter repeating must not mean the key repeats.
    #[test]
    fn ncc_wraps_mod_8_while_the_nh_keeps_advancing() {
        let mut ue = ue_with_as_context();
        let mut seen = Vec::new();
        for _ in 0..8 {
            let (ncc, nh) = ue.advance_next_hop();
            assert!(ncc < 8, "NCC must stay within 3 bits, got {ncc}");
            seen.push(nh);
        }
        // Back to the starting NCC after eight steps...
        assert_eq!(ue.nhcc, 1);
        // ...but no NH repeated.
        for (i, a) in seen.iter().enumerate() {
            for b in seen.iter().skip(i + 1) {
                assert_ne!(a, b, "an NH repeated within one NCC cycle");
            }
        }
    }

    /// `nh` and `nhcc` are one value. The memento saved the key without the
    /// counter, so a restore rolled the key back while leaving the counter
    /// advanced and the AMF then conveyed a pair that did not describe itself.
    #[test]
    fn memento_restores_the_nh_and_ncc_together() {
        let mut ue = ue_with_as_context();
        ue.save_memento();
        let saved = (ue.nhcc, ue.nh);

        ue.advance_next_hop();
        ue.advance_next_hop();
        assert_ne!((ue.nhcc, ue.nh), saved, "the chain moved");

        ue.restore_memento();
        assert_eq!(
            (ue.nhcc, ue.nh),
            saved,
            "a restore must recover the NH and its NCC as a pair"
        );
    }

    /// Both mobility paths must route through the shared chain helper, and the
    /// chain must be seeded where the AS context is established.
    ///
    /// The unit tests above cover the DERIVATION; nothing covers the WIRING,
    /// because amfd has no harness that drives `handle_handover_required` or
    /// `handle_path_switch_request` (both are async NGAP handlers needing live
    /// associations). Reverting the N2 site to copy the stored pair therefore
    /// compiled and passed every test — which is what this guard exists to
    /// catch.
    ///
    /// It lives in `context.rs` and reads `ngap_path.rs` deliberately: a guard
    /// that greps the file it lives in matches its own needle, including inside
    /// the comment explaining it. Keeping the two apart makes that impossible
    /// rather than merely avoided. Do not move this test into `ngap_path.rs`.
    #[test]
    fn both_mobility_paths_route_through_the_shared_next_hop_helper() {
        let src = include_str!("ngap_path.rs");

        // Positive: the N2 HandoverRequest site and the Xn
        // PathSwitchRequestAcknowledge site, and nothing else.
        assert_eq!(
            src.matches("advance_next_hop()").count(),
            2,
            "expected exactly the N2 and Xn mobility sites to advance the chain; \
             a new site must either use the helper or this count must be raised \
             deliberately"
        );
        // Positive: the chain is seeded where KgNB is derived -- the two places an
        // AS security context is established: the registration's Initial Context
        // Setup, and (#512) the one answering a CM-IDLE Service Request, which
        // derives a fresh KgNB from that message's uplink NAS COUNT and so restarts
        // the {NH, NCC} chain at NCC 0 (TS 33.501 §6.9.2.1, Annex A.9/A.10).
        // #759 adds the third: a mobility/periodic registration update from CM-IDLE
        // that re-activates sessions sets up AS security in its own Initial Context
        // Setup, from that REGISTRATION REQUEST's uplink NAS COUNT.
        assert_eq!(
            src.matches("init_next_hop_chain()").count(),
            3,
            "the forward-security chain must be seeded exactly at AS-security-context \
             establishment: registration ICS, the CM-IDLE Service Request ICS and the \
             CM-IDLE registration-update ICS (#759)"
        );
        // Negative, and the reason the positives above are not enough on their
        // own: the defective form conveyed the stored pair unchanged.
        assert!(
            !src.contains("next_hop_chaining_count: state.amf_ue.nhcc"),
            "a mobility path is conveying the stored NCC verbatim instead of \
             advancing the chain (nextgcore #70)"
        );
    }

    #[test]
    fn test_amf_ue_security_context() {
        let mut amf_ue = AmfUe::new(1, 1);
        assert!(!amf_ue.security_context_is_valid());

        amf_ue.security_context_available = true;
        amf_ue.nas.ue_ksi = 0;
        assert!(amf_ue.security_context_is_valid());

        amf_ue.mac_failed = true;
        assert!(!amf_ue.security_context_is_valid());

        amf_ue.clear_security_context();
        assert!(!amf_ue.security_context_available);
        assert!(!amf_ue.mac_failed);
    }

    #[test]
    fn test_amf_sess_session_context() {
        let mut sess = AmfSess::new(1, 1, 1);
        assert!(!sess.session_context_in_smf());

        sess.store_session_context("http://smf/context/1", "ref-1");
        assert!(sess.session_context_in_smf());
        assert_eq!(sess.sm_context_ref, Some("ref-1".to_string()));

        sess.clear_session_context();
        assert!(!sess.session_context_in_smf());
    }

    /// nextgsim#464: a first PAGING waiting for the NWDAF is held, alone. Another
    /// UE's page in the same pass goes out. The answer releases the held one with
    /// its prediction; the deadline releases another with none (fail-open). An
    /// answer for a page already sent is not applied.
    #[test]
    fn a_page_waiting_for_the_nwdaf_is_held_alone_until_the_answer_or_the_deadline() {
        let mut ctx = AmfContext::new();
        ctx.init(64, 1024, 4096);
        let far = std::time::Instant::now() + std::time::Duration::from_secs(3600);
        let t3513 = std::time::Duration::from_secs(3600);
        ctx.paging_add(PagingContext {
            amf_ue_ngap_id: 1,
            nwdaf_wait_until: Some(far),
            ..Default::default()
        });
        ctx.paging_add(PagingContext {
            amf_ue_ngap_id: 2,
            ..Default::default()
        });
        ctx.paging_add(PagingContext {
            amf_ue_ngap_id: 3,
            nwdaf_wait_until: Some(std::time::Instant::now()),
            ..Default::default()
        });
        let ids = |due: &PagingDue| {
            let mut v: Vec<u64> = due.send.iter().map(|p| p.amf_ue_ngap_id).collect();
            v.sort_unstable();
            v
        };
        let due = ctx.paging_take_due(t3513);
        assert_eq!(
            ids(&due),
            vec![2, 3],
            "UE 1 is held; UE 2 is not delayed; UE 3's deadline passed, so it pages"
        );
        assert!(due.send.iter().all(|p| p.nwdaf_predicted.is_none()));
        assert!(ctx.paging_take_due(t3513).send.is_empty(), "still held");

        let cell = PredictedCell {
            plmn_id: PlmnId::new("001", "01"),
            nci: 0x8005,
            confidence: Some(67),
        };
        assert!(ctx.paging_set_nwdaf_hint(1, Some(cell.clone())));
        let due = ctx.paging_take_due(t3513);
        assert_eq!(ids(&due), vec![1], "the answer releases it");
        assert_eq!(due.send[0].nwdaf_predicted, Some(cell.clone()));
        assert!(
            !ctx.paging_set_nwdaf_hint(1, Some(cell.clone())),
            "an answer after the first PAGING is not applied"
        );
        assert!(
            !ctx.paging_set_nwdaf_hint(2, Some(cell)),
            "UE 2 never waited"
        );
        assert!(!ctx.paging_set_nwdaf_hint(99, None), "no such page");
    }

    /// #1102 (#1105 review m1): a page a registration answered is not sent again,
    /// but it keeps T3513's schedule. A page no update Accept takes is abandoned on
    /// its last expiry, so the pump notifies its requester as before. Only the
    /// Accept removes it early (`paging_take_answered`).
    #[test]
    fn an_answered_page_is_not_sent_but_still_expires() {
        let mut ctx = AmfContext::new();
        ctx.init(64, 1024, 4096);
        let paging = PagingContext {
            amf_ue_ngap_id: 7,
            tmsi: 0x0110_2001,
            amf_set_id: 1,
            amf_pointer: 2,
            max_retransmit: 1,
            ..Default::default()
        };
        assert!(ctx.paging_add(paging));
        assert!(ctx
            .paging_mark_answered_by_s_tmsi(1, 2, 0x0110_2001, 70)
            .is_some());
        assert!(
            ctx.paging_mark_answered_by_s_tmsi(1, 2, 0x0110_2001, 71)
                .is_none(),
            "answered once"
        );
        let zero = std::time::Duration::ZERO;
        for _ in 0..2 {
            let due = ctx.paging_take_due(zero);
            assert!(due.send.is_empty() && due.expired.is_empty(), "{due:?}");
        }
        let due = ctx.paging_take_due(zero);
        assert!(due.send.is_empty());
        assert_eq!(due.expired.len(), 1, "abandoned on schedule");
        assert_eq!(due.expired[0].answered_by, Some(70));

        // Taken by its Accept, it is gone at once.
        assert!(ctx.paging_add(PagingContext {
            amf_ue_ngap_id: 8,
            tmsi: 0x0110_2002,
            ..Default::default()
        }));
        assert!(ctx.paging_take_answered(80).is_none());
        ctx.paging_mark_answered_by_s_tmsi(0, 0, 0x0110_2002, 80);
        assert_eq!(
            ctx.paging_take_answered(80).map(|p| p.amf_ue_ngap_id),
            Some(8)
        );
        assert_eq!(ctx.paging_count(), 0);
    }

    /// **#1760 review MAJOR-2 (b)**: a page and a LOCATION_REPORT subscription's page
    /// never overwrite each other.
    /// - A location subscription joins the transfer page queued for the UE in one
    ///   operation: that page keeps its N2 and failure-notify URI.
    /// - A transfer page queued over a location-only one takes it over and carries
    ///   its waiting subscriptions and its `answered_by`.
    /// - With no page queued, the location page is queued, `location_only`.
    ///
    /// REVERT-VERIFIED: with `paging_join_or_add_location` inserting unconditionally
    /// (overwriting the transfer page), it fails on "joined"; with the
    /// carry-over cut from `paging_add`, the subscription is dropped ("carried over").
    #[test]
    fn a_location_page_and_a_transfer_page_never_overwrite_each_other_1760() {
        let mut ctx = AmfContext::new();
        ctx.init(64, 1024, 4096);
        let location_page = |id: u64| PagingContext {
            amf_ue_ngap_id: id,
            tmsi: id as u32,
            ..Default::default()
        };

        // A transfer page first, then a location subscription for the same UE.
        ctx.paging_add(PagingContext {
            amf_ue_ngap_id: 1,
            pending_n2: Some(vec![0xAB]),
            pdu_session_id: Some(5),
            failure_notify_uri: Some("http://smf/fail".to_string()),
            ..Default::default()
        });
        assert!(
            ctx.paging_join_or_add_location(location_page(1), "s1"),
            "joined"
        );
        let p = ctx.paging_find(1).expect("paged");
        assert_eq!(
            p.pending_n2,
            Some(vec![0xAB]),
            "the transfer page keeps its N2"
        );
        assert_eq!(p.failure_notify_uri.as_deref(), Some("http://smf/fail"));
        assert!(!p.location_only);
        assert_eq!(p.location_report_subs, vec!["s1".to_string()]);
        assert!(ctx.paging_holds_transfer(1));

        // A location page first, then a transfer page.
        assert!(
            !ctx.paging_join_or_add_location(location_page(2), "s2"),
            "queued"
        );
        let p = ctx.paging_find(2).expect("paged");
        assert!(p.location_only);
        assert!(
            !ctx.paging_holds_transfer(2),
            "a location-only page holds no transfer"
        );
        ctx.paging_mark_answered_by_s_tmsi(p.amf_set_id, p.amf_pointer, p.tmsi, 77);
        assert_eq!(ctx.paging_find(2).and_then(|p| p.answered_by), Some(77));
        ctx.paging_add(PagingContext {
            amf_ue_ngap_id: 2,
            pending_n2: Some(vec![0xCD]),
            pdu_session_id: Some(6),
            ..Default::default()
        });
        let p = ctx.paging_find(2).expect("paged");
        assert_eq!(p.pending_n2, Some(vec![0xCD]));
        assert!(!p.location_only);
        assert_eq!(
            p.location_report_subs,
            vec!["s2".to_string()],
            "carried over"
        );
        assert_eq!(p.answered_by, Some(77), "an answered page stays answered");
        assert!(!ctx.paging_holds_transfer(3));
    }

    /// **#1837**, TS 23.502 §4.2.3.3 step 3b / TS 29.518 §5.2.2.3.1: two
    /// N1N2MessageTransfers that race to page one CM-IDLE UE never overwrite each
    /// other. Exactly one page is queued, it is the winner's (its N2 and its
    /// failure-notify URI), and the loser is told so (`false`), to answer 409
    /// HIGHER_PRIORITY_REQUEST_ONGOING. Before #1837 the "is a page holding a
    /// transfer queued?" check ran outside the paging-map lock, then `paging_add`
    /// replaced whatever was queued: both transfers passed the check, both queued,
    /// and the second's N2 and URI replaced the first's.
    ///
    /// - Interleaved by hand at the check/insert point: both transfers have passed
    ///   the old check before either inserts.
    /// - Raced for real: eight threads released together by a barrier.
    ///
    /// REVERT-VERIFIED: with `paging_add` replacing a transfer page again (its
    /// refusal cut), it fails on "the second transfer is refused".
    #[test]
    fn two_transfers_racing_for_one_idle_ue_never_overwrite_each_other_1837() {
        let mut ctx = AmfContext::new();
        ctx.init(64, 1024, 4096);
        let transfer = |id: u64, psi: u8| PagingContext {
            amf_ue_ngap_id: id,
            pending_n2: Some(vec![0xA0, psi]),
            pdu_session_id: Some(psi),
            failure_notify_uri: Some(format!("http://smf-{psi}/fail")),
            n1n2_msg_data_uri: format!("/n1-n2-messages/{psi}"),
            ..Default::default()
        };

        // Both passed the (old, separate) check: nothing holds a transfer yet.
        assert!(!ctx.paging_holds_transfer(1));
        assert!(!ctx.paging_holds_transfer(1));
        assert!(
            ctx.paging_add(transfer(1, 5)),
            "the first transfer is queued"
        );
        assert!(
            !ctx.paging_add(transfer(1, 6)),
            "the second transfer is refused"
        );
        let p = ctx.paging_find(1).expect("paged");
        assert_eq!(p.pdu_session_id, Some(5));
        assert_eq!(p.pending_n2, Some(vec![0xA0, 5]), "the first N2 is kept");
        assert_eq!(p.failure_notify_uri.as_deref(), Some("http://smf-5/fail"));
        assert_eq!(
            p.failure_notify_targets(),
            vec![(
                "http://smf-5/fail".to_string(),
                "/n1-n2-messages/5".to_string()
            )],
            "only the queued transfer is owed a notification"
        );

        // A real race.
        let barrier = std::sync::Barrier::new(8);
        let won: Vec<(u8, bool)> = std::thread::scope(|s| {
            let handles: Vec<_> = (0..8u8)
                .map(|psi| {
                    let (ctx, barrier) = (&ctx, &barrier);
                    s.spawn(move || {
                        barrier.wait();
                        (psi, ctx.paging_add(transfer(2, psi)))
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().expect("join"))
                .collect()
        });
        let winners: Vec<u8> = won.iter().filter(|(_, w)| *w).map(|(p, _)| *p).collect();
        assert_eq!(winners.len(), 1, "exactly one racer is queued: {won:?}");
        let p = ctx.paging_find(2).expect("paged");
        assert_eq!(
            p.pdu_session_id,
            Some(winners[0]),
            "the page is the winner's"
        );
        assert_eq!(p.pending_n2, Some(vec![0xA0, winners[0]]));
        assert_eq!(
            p.failure_notify_uri,
            Some(format!("http://smf-{}/fail", winners[0]))
        );
    }

    /// **#1858**: a page a positioning transfer started holds no transfer of its own
    /// (`positioning_only`): an SM transfer takes it over, keeping every requester.
    /// - The LMF that started it is a joined transfer, not the page's own, so the
    ///   takeover keeps it; a second LMF transfer sharing its callback URI is its
    ///   own transfer (its own resource) and is kept too; a location subscription
    ///   waiting on it is kept.
    /// - Once taken over, the page holds the SM transfer, and a second one is refused.
    /// - A retry of a joined transfer (same resource) is recorded once.
    ///
    /// REVERT-VERIFIED: with `holds_transfer` ignoring `positioning_only`, "a
    /// positioning page holds no transfer" fails; with the started page keeping
    /// the LMF's URI as its own, "the takeover keeps every requester"; with
    /// `join_transfer` keyed by the URI, "a second transfer with the same callback
    /// URI is recorded".
    #[test]
    fn an_sm_transfer_takes_over_a_positioning_page_keeping_every_requester_1858() {
        let mut ctx = AmfContext::new();
        ctx.init(64, 1024, 4096);
        let lmf = |resource: &str| PagingContext {
            amf_ue_ngap_id: 1,
            failure_notify_uri: Some("http://lmf/fail".to_string()),
            n1n2_msg_data_uri: format!("/n1-n2-messages/{resource}"),
            ..Default::default()
        };
        let target = |uri: &str, resource: &str| (uri.to_string(), resource.to_string());
        assert_eq!(
            ctx.paging_join_or_add_transfer(lmf("lcs-a")),
            PagingJoin::Started
        );
        let p = ctx.paging_find(1).expect("paged");
        assert!(
            p.positioning_only && !p.holds_transfer(),
            "a positioning page holds no transfer"
        );
        assert!(!ctx.paging_holds_transfer(1));
        assert_eq!(
            ctx.paging_join_or_add_transfer(lmf("lcs-b")),
            PagingJoin::Joined
        );
        assert_eq!(
            ctx.paging_join_or_add_transfer(lmf("lcs-b")),
            PagingJoin::Joined
        );
        assert_eq!(
            ctx.paging_find(1).expect("paged").failure_notify_targets(),
            vec![
                target("http://lmf/fail", "/n1-n2-messages/lcs-a"),
                target("http://lmf/fail", "/n1-n2-messages/lcs-b"),
            ],
            "a second transfer with the same callback URI is recorded, a retry once"
        );
        assert!(ctx.paging_join_or_add_location(
            PagingContext {
                amf_ue_ngap_id: 1,
                ..Default::default()
            },
            "s1"
        ));

        let sm = |psi: u8| PagingContext {
            amf_ue_ngap_id: 1,
            pending_n2: Some(vec![0x18, psi]),
            pdu_session_id: Some(psi),
            failure_notify_uri: Some("http://smf/fail".to_string()),
            n1n2_msg_data_uri: format!("/n1-n2-messages/{psi}"),
            ..Default::default()
        };
        assert!(
            ctx.paging_add(sm(5)),
            "the SM transfer takes the positioning page over"
        );
        let p = ctx.paging_find(1).expect("paged");
        assert!(!p.positioning_only && p.holds_transfer());
        assert_eq!(p.pending_n2, Some(vec![0x18, 5]));
        assert_eq!(p.location_report_subs, vec!["s1".to_string()]);
        assert_eq!(
            p.failure_notify_targets(),
            vec![
                target("http://smf/fail", "/n1-n2-messages/5"),
                target("http://lmf/fail", "/n1-n2-messages/lcs-a"),
                target("http://lmf/fail", "/n1-n2-messages/lcs-b"),
            ],
            "the takeover keeps every requester"
        );
        assert!(!ctx.paging_add(sm(6)), "the page holds a transfer now");
        assert_eq!(ctx.paging_find(1).expect("paged").pdu_session_id, Some(5));
    }

    /// **#1837**, TS 29.518 §5.2.2.3.1: a positioning transfer that joins a page
    /// keeps its own failure-notify URI on it, so a failed page notifies it too.
    ///
    /// - It joins a location-only page (which carries no URI of its own): the page
    ///   stays location-only, and owes the LMF a notification.
    /// - A retry of the same transfer joins once: one notification, not two.
    /// - An SM transfer that takes the location-only page over keeps the joined LMF:
    ///   the page owes its own SMF and the LMF, each at its own URI and resource.
    /// - A joined transfer whose URI is the page's own is not added twice.
    /// - A page with [`MAX_JOINED_TRANSFERS`] joined takes no new one (`Full`), and
    ///   is unchanged; a known one still joins (a retry).
    /// - A transfer with no URI joins and is owed nothing.
    ///
    /// REVERT-VERIFIED: with the join not recording the URI, "the LMF is owed a
    /// notification" fails; with `join_transfer` not deduplicating, "a retry joins
    /// once"; with `paging_add` not carrying `joined_transfers` over, "the takeover
    /// keeps the LMF"; with the cap check cut, "full".
    #[test]
    fn a_transfer_joining_a_page_is_owed_its_own_failure_notification_1837() {
        let mut ctx = AmfContext::new();
        ctx.init(64, 1024, 4096);
        let positioning = |uri: &str| PagingContext {
            amf_ue_ngap_id: 1,
            failure_notify_uri: Some(uri.to_string()),
            n1n2_msg_data_uri: "/ue-contexts/imsi-1/n1-n2-messages".to_string(),
            ..Default::default()
        };
        let lmf = (
            "http://lmf/fail".to_string(),
            "/ue-contexts/imsi-1/n1-n2-messages".to_string(),
        );
        assert!(!ctx.paging_join_or_add_location(
            PagingContext {
                amf_ue_ngap_id: 1,
                ..Default::default()
            },
            "s1"
        ));
        assert_eq!(
            ctx.paging_join_or_add_transfer(positioning("http://lmf/fail")),
            PagingJoin::Joined
        );
        let p = ctx.paging_find(1).expect("paged");
        assert!(p.location_only, "still location-only: no SM transfer");
        assert_eq!(
            p.failure_notify_targets(),
            vec![lmf.clone()],
            "the LMF is owed a notification"
        );
        assert_eq!(
            ctx.paging_join_or_add_transfer(positioning("http://lmf/fail")),
            PagingJoin::Joined
        );
        assert_eq!(
            ctx.paging_find(1).expect("paged").joined_transfers.len(),
            1,
            "a retry joins once"
        );

        assert!(ctx.paging_add(PagingContext {
            amf_ue_ngap_id: 1,
            pending_n2: Some(vec![0xAB]),
            pdu_session_id: Some(5),
            failure_notify_uri: Some("http://smf/fail".to_string()),
            n1n2_msg_data_uri: "/ue-contexts/imsi-1/n1-n2-messages/5".to_string(),
            ..Default::default()
        }));
        let p = ctx.paging_find(1).expect("paged");
        assert!(!p.location_only);
        assert_eq!(p.location_report_subs, vec!["s1".to_string()]);
        assert_eq!(
            p.failure_notify_targets(),
            vec![
                (
                    "http://smf/fail".to_string(),
                    "/ue-contexts/imsi-1/n1-n2-messages/5".to_string()
                ),
                lmf.clone()
            ],
            "the takeover keeps the LMF"
        );

        // A page a positioning transfer started: a second one with its URI is its own.
        assert_eq!(
            ctx.paging_join_or_add_transfer(PagingContext {
                amf_ue_ngap_id: 2,
                ..positioning("http://lmf/fail")
            }),
            PagingJoin::Started
        );
        assert_eq!(
            ctx.paging_join_or_add_transfer(PagingContext {
                amf_ue_ngap_id: 2,
                ..positioning("http://lmf/fail")
            }),
            PagingJoin::Joined
        );
        assert_eq!(
            ctx.paging_find(2).expect("paged").failure_notify_targets(),
            vec![lmf]
        );

        // Each a transfer of its own (its own resource).
        let nth = |uri: &str, i: usize| PagingContext {
            n1n2_msg_data_uri: format!("/ue-contexts/imsi-1/n1-n2-messages/lcs-{i}"),
            ..positioning(uri)
        };
        for i in 1..MAX_JOINED_TRANSFERS {
            assert_eq!(
                ctx.paging_join_or_add_transfer(nth(&format!("http://lmf-{i}/fail"), i)),
                PagingJoin::Joined
            );
        }
        let before = ctx.paging_find(1).expect("paged").joined_transfers;
        assert_eq!(before.len(), MAX_JOINED_TRANSFERS);
        assert_eq!(
            ctx.paging_join_or_add_transfer(nth("http://lmf-new/fail", 99)),
            PagingJoin::Full,
            "full"
        );
        assert_eq!(ctx.paging_find(1).expect("paged").joined_transfers, before);
        assert_eq!(
            ctx.paging_join_or_add_transfer(nth("http://lmf-1/fail", 1)),
            PagingJoin::Joined,
            "a known requester still joins"
        );
        assert_eq!(
            ctx.paging_join_or_add_transfer(PagingContext {
                failure_notify_uri: None,
                ..positioning("unused")
            }),
            PagingJoin::Joined
        );
        assert_eq!(ctx.paging_find(1).expect("paged").joined_transfers, before);
    }

    #[test]
    fn test_paging_add_find_remove() {
        let mut ctx = AmfContext::new();
        ctx.init(64, 1024, 4096);

        let paging = PagingContext {
            amf_ue_ngap_id: 42,
            tmsi: 0xDEADBEEF,
            amf_set_id: 1,
            amf_pointer: 0,
            plmn_id: PlmnId::new("001", "01"),
            tac: 7,
            ..Default::default()
        };

        assert!(ctx.paging_add(paging));
        assert_eq!(ctx.paging_count(), 1);

        let found = ctx.paging_find(42);
        assert!(found.is_some());
        assert_eq!(found.unwrap().tmsi, 0xDEADBEEF);

        let removed = ctx.paging_remove(42);
        assert!(removed.is_some());
        assert_eq!(ctx.paging_count(), 0);
    }

    #[test]
    fn test_positioning_dl_queue_add_drain() {
        let ctx = AmfContext::new();

        // Empty queue drains to nothing.
        assert!(ctx.positioning_dl_drain().is_empty());

        ctx.positioning_dl_add(PendingPositioningDl {
            amf_ue_ngap_id: 7,
            kind: PositioningDlKind::NrppaToGnb {
                routing_id: vec![0x00, 0x01],
                nrppa_pdu: vec![0xAA, 0xBB],
            },
        });
        ctx.positioning_dl_add(PendingPositioningDl {
            amf_ue_ngap_id: 9,
            kind: PositioningDlKind::LppToUe {
                lpp_pdu: vec![0x90, 0x01],
                lcs_correlation_id: None,
            },
        });
        // Wave-6 E5: the UPDP UE-policy downlink rides the same queue.
        ctx.positioning_dl_add(PendingPositioningDl {
            amf_ue_ngap_id: 11,
            kind: PositioningDlKind::UePolicyToUe {
                updp_pdu: vec![0x80, 0x01, 0x00],
            },
        });

        // Drain returns all items in FIFO order and leaves the queue empty.
        let drained = ctx.positioning_dl_drain();
        assert_eq!(drained.len(), 3);
        assert_eq!(drained[0].amf_ue_ngap_id, 7);
        assert!(matches!(
            drained[0].kind,
            PositioningDlKind::NrppaToGnb { .. }
        ));
        assert_eq!(drained[1].amf_ue_ngap_id, 9);
        assert!(matches!(drained[1].kind, PositioningDlKind::LppToUe { .. }));
        assert_eq!(drained[2].amf_ue_ngap_id, 11);
        match &drained[2].kind {
            PositioningDlKind::UePolicyToUe { updp_pdu } => {
                assert_eq!(updp_pdu, &vec![0x80, 0x01, 0x00]);
            }
            other => panic!("expected UePolicyToUe, got {other:?}"),
        }
        assert!(ctx.positioning_dl_drain().is_empty());
    }

    /// #557: SLPP goes to the UE's serving LMF. That is an "SLPP" subscriber
    /// when one exists, else the "LPP" one. No other class falls back, and with
    /// no positioning subscriber at all nothing is found.
    #[test]
    fn test_slpp_uplink_goes_to_the_serving_lmf() {
        let ctx = AmfContext::new();
        let supi = "imsi-001010000070557";
        let sub = |id: &str, class: &str, uri: &str| UeN1N2InfoSubscription {
            owner: None,
            subscription_id: id.to_string(),
            n1_message_class: Some(class.to_string()),
            n1_notify_callback_uri: Some(uri.to_string()),
            n2_information_class: None,
            n2_notify_callback_uri: None,
            lcs_correlation_id: None,
        };
        assert!(ctx
            .n1n2_subscription_find_positioning(supi, "SLPP")
            .is_none());
        assert!(ctx.n1n2_subscription_add(supi, sub("lpp", "LPP", "http://lmf/lpp")));
        let found = ctx
            .n1n2_subscription_find_positioning(supi, "SLPP")
            .expect("the LPP subscriber is the serving LMF");
        assert_eq!(found.subscription_id, "lpp");
        assert!(
            ctx.n1n2_subscription_find_positioning(supi, "UPDP")
                .is_none(),
            "only SLPP falls back"
        );
        assert!(ctx.n1n2_subscription_add(supi, sub("slpp", "SLPP", "http://lmf/slpp")));
        assert_eq!(
            ctx.n1n2_subscription_find_positioning(supi, "SLPP")
                .expect("exact")
                .subscription_id,
            "slpp",
            "an exact SLPP subscriber wins"
        );
        assert_eq!(
            ctx.n1n2_subscription_find_positioning(supi, "LPP")
                .expect("exact")
                .subscription_id,
            "lpp"
        );
    }

    /// Two N1N2 subscriptions on one UE coexist; lookup by (ueContextId,
    /// class) returns the right callback URI; unknown classes are never
    /// returned (fail-closed).
    #[test]
    fn test_n1n2_subscription_add_find_by_class_remove() {
        let ctx = AmfContext::new();
        let supi = "imsi-001010000070001";

        assert!(ctx.n1n2_subscription_add(
            supi,
            UeN1N2InfoSubscription {
                owner: None,
                subscription_id: "sub-lpp".to_string(),
                n1_message_class: Some("LPP".to_string()),
                n1_notify_callback_uri: Some("http://lmf:7777/nlmf-loc/v1/notify/n1".to_string()),
                n2_information_class: None,
                n2_notify_callback_uri: None,
                lcs_correlation_id: Some("corr-1".to_string()),
            }
        ));
        assert!(ctx.n1n2_subscription_add(
            supi,
            UeN1N2InfoSubscription {
                owner: None,
                subscription_id: "sub-nrppa".to_string(),
                n1_message_class: None,
                n1_notify_callback_uri: None,
                n2_information_class: Some("NRPPa".to_string()),
                n2_notify_callback_uri: Some("http://lmf:7777/nlmf-loc/v1/notify/n2".to_string()),
                lcs_correlation_id: None,
            }
        ));
        // Duplicate subscription ID on the same UE is rejected
        assert!(!ctx.n1n2_subscription_add(
            supi,
            UeN1N2InfoSubscription {
                owner: None,
                subscription_id: "sub-lpp".to_string(),
                n1_message_class: Some("LPP".to_string()),
                n1_notify_callback_uri: Some("http://other/cb".to_string()),
                n2_information_class: None,
                n2_notify_callback_uri: None,
                lcs_correlation_id: None,
            }
        ));
        assert_eq!(ctx.n1n2_subscription_count(supi), 2);

        // Class-keyed lookups return the right callback URI
        let n1 = ctx.n1n2_subscription_find_n1(supi, "LPP").expect("LPP sub");
        assert_eq!(
            n1.n1_notify_callback_uri.as_deref(),
            Some("http://lmf:7777/nlmf-loc/v1/notify/n1")
        );
        assert_eq!(n1.lcs_correlation_id.as_deref(), Some("corr-1"));
        let n2 = ctx
            .n1n2_subscription_find_n2(supi, "NRPPa")
            .expect("NRPPa sub");
        assert_eq!(
            n2.n2_notify_callback_uri.as_deref(),
            Some("http://lmf:7777/nlmf-loc/v1/notify/n2")
        );
        // Fail-closed: classes never stored are never returned
        assert!(ctx.n1n2_subscription_find_n1(supi, "SMS").is_none());
        assert!(ctx.n1n2_subscription_find_n2(supi, "PWS").is_none());
        assert!(ctx
            .n1n2_subscription_find_n1("imsi-unknown", "LPP")
            .is_none());

        // Remove one — the other coexists
        assert!(ctx.n1n2_subscription_remove(supi, "sub-lpp").is_some());
        assert!(ctx.n1n2_subscription_remove(supi, "sub-lpp").is_none());
        assert_eq!(ctx.n1n2_subscription_count(supi), 1);
        assert!(ctx.n1n2_subscription_find(supi, "sub-nrppa").is_some());
    }

    /// Subscriptions + the fallback LCS correlation are dropped when the UE
    /// context is released (no registry leak across UE lifetimes).
    #[test]
    fn test_n1n2_subscription_dropped_on_ue_release() {
        let mut ctx = AmfContext::new();
        ctx.init(64, 1024, 4096);

        let supi = "imsi-001010000070002";
        let gnb = ctx.gnb_add("192.168.0.9:38412").unwrap();
        let ran_ue = ctx.ran_ue_add(gnb.id, 2001).unwrap();
        let amf_ue = ctx.amf_ue_add(ran_ue.id).unwrap();
        let mut amf_ue = amf_ue;
        amf_ue.supi = Some(supi.to_string());
        ctx.amf_ue_update(&amf_ue);
        ctx.amf_ue_publish(&amf_ue, 2001, 1);

        assert!(ctx.n1n2_subscription_add(
            supi,
            UeN1N2InfoSubscription {
                owner: None,
                subscription_id: "sub-1".to_string(),
                n1_message_class: Some("LPP".to_string()),
                n1_notify_callback_uri: Some("http://lmf:7777/cb".to_string()),
                n2_information_class: None,
                n2_notify_callback_uri: None,
                lcs_correlation_id: None,
            }
        ));
        ctx.lcs_correlation_set(
            supi,
            LcsCorrelationRecord {
                lcs_correlation_id: "corr-42".to_string(),
                serving_lmf_identification: Some("LMF-1".to_string()),
            },
        );
        assert_eq!(
            ctx.lcs_uplink_route_record(
                supi,
                LcsUplinkRoute {
                    lcs_correlation_id: "corr-42".to_string(),
                    lmf_id: Some("LMF-1".to_string()),
                    verified: true,
                    service_instance_id: None,
                    location_services: false,
                },
            ),
            LcsRouteRecord::Recorded
        );
        assert_eq!(ctx.n1n2_subscription_count(supi), 1);
        assert!(ctx.lcs_correlation_find(supi).is_some());
        assert!(ctx.lcs_uplink_route_find(supi, "corr-42").is_some());

        ctx.amf_ue_remove(amf_ue.id);
        assert_eq!(ctx.n1n2_subscription_count(supi), 0);
        assert!(ctx.lcs_correlation_find(supi).is_none());
        assert!(ctx.lcs_uplink_route_find(supi, "corr-42").is_none());
    }

    /// #2256: each LCS correlation keeps the LMF that first used it; another
    /// LMF, or a caller with no identity, cannot take it over, except that a
    /// verified identity outranks a binding made from a declared nfId or from no
    /// identity. A re-record makes a correlation its LMF's newest.
    #[test]
    fn lcs_uplink_routes_keep_their_first_lmf() {
        use LcsRouteRecord::{OwnedByAnotherLmf, Recorded};
        let ctx = AmfContext::new();
        let supi = "imsi-001010000072256";
        let route = |corr: &str, lmf: Option<&str>, verified: bool| LcsUplinkRoute {
            lcs_correlation_id: corr.to_string(),
            lmf_id: lmf.map(str::to_string),
            verified,
            service_instance_id: None,
            location_services: false,
        };
        let rec = |r| ctx.lcs_uplink_route_record(supi, r);
        let lmf_of = |corr: &str| ctx.lcs_uplink_route_find(supi, corr).and_then(|r| r.lmf_id);
        assert_eq!(rec(route("c-a", Some("lmf-a"), true)), Recorded);
        assert_eq!(rec(route("c-b", Some("lmf-b"), true)), Recorded);
        assert_eq!(
            rec(route("c-a", Some("lmf-b"), true)),
            OwnedByAnotherLmf,
            "another verified LMF cannot take a correlation over"
        );
        assert_eq!(rec(route("c-a", Some("lmf-b"), false)), OwnedByAnotherLmf);
        assert_eq!(
            rec(route("c-a", None, false)),
            OwnedByAnotherLmf,
            "nor no identity"
        );
        assert_eq!(
            rec(route("c-a", Some("LMF-A"), false)),
            Recorded,
            "its own LMF"
        );
        assert_eq!(lmf_of("c-a").as_deref(), Some("lmf-a"));
        assert!(ctx
            .lcs_uplink_route_find(supi, "c-a")
            .is_some_and(|r| r.verified));
        assert!(ctx.lcs_uplink_route_find(supi, "c-x").is_none());
        assert!(ctx.lcs_uplink_route_find("imsi-other", "c-a").is_none());

        // A declared nfId never outranks a verified one, but a verified identity
        // outranks a declaration (it could have been anyone's) and no identity.
        assert_eq!(rec(route("c-d", Some("lmf-a"), false)), Recorded);
        assert_eq!(rec(route("c-d", Some("lmf-b"), false)), OwnedByAnotherLmf);
        assert_eq!(rec(route("c-d", Some("lmf-b"), true)), Recorded);
        assert_eq!(lmf_of("c-d").as_deref(), Some("lmf-b"));
        assert_eq!(rec(route("c-d", Some("lmf-a"), true)), OwnedByAnotherLmf);
        // No identity < a declaration < a verified identity. A declaration
        // never captures a binding made with no identity.
        assert_eq!(rec(route("c-n", None, false)), Recorded);
        assert_eq!(
            rec(route("c-n", Some("lmf-n"), false)),
            OwnedByAnotherLmf,
            "a declaration does not capture an anonymous binding"
        );
        assert_eq!(lmf_of("c-n"), None);
        assert_eq!(rec(route("c-n", None, false)), Recorded, "its own, re-used");
        assert_eq!(rec(route("c-e", Some("lmf-n"), false)), Recorded);
        assert_eq!(rec(route("c-e", None, false)), Recorded, "re-used, kept");
        assert_eq!(lmf_of("c-e").as_deref(), Some("lmf-n"));
        assert_eq!(rec(route("c-e", Some("lmf-m"), false)), OwnedByAnotherLmf);
        assert_eq!(rec(route("c-n", Some("lmf-m"), true)), Recorded);
        assert_eq!(lmf_of("c-n").as_deref(), Some("lmf-m"));
        assert_eq!(
            rec(route("c-n", None, false)),
            OwnedByAnotherLmf,
            "not a verified one"
        );

        // The newest correlation of an LMF is the last it (re)used.
        let latest = |lmf: Option<&str>| {
            ctx.lcs_uplink_route_latest_for_lmf(supi, lmf)
                .map(|r| r.lcs_correlation_id)
        };
        assert_eq!(rec(route("c-a2", Some("lmf-a"), true)), Recorded);
        assert_eq!(latest(Some("LMF-A")).as_deref(), Some("c-a2"));
        assert_eq!(rec(route("c-a", Some("lmf-a"), true)), Recorded);
        assert_eq!(latest(Some("lmf-a")).as_deref(), Some("c-a"));
        assert_eq!(latest(Some("lmf-b")).as_deref(), Some("c-d"));
        assert!(latest(Some("lmf-z")).is_none());
        assert_eq!(rec(route("c-anon", None, false)), Recorded);
        assert_eq!(latest(None).as_deref(), Some("c-anon"));
    }

    /// #3386: the route of an event that an LMF waits for is not dropped by the positioning
    /// sessions that come and go meanwhile, and the other way round.
    #[test]
    fn an_event_s_route_outlives_positioning_sessions() {
        let ctx = AmfContext::new();
        let rec = |corr: String, location_services| {
            let route = LcsUplinkRoute {
                lcs_correlation_id: corr,
                lmf_id: Some("lmf".to_string()),
                verified: true,
                service_instance_id: None,
                location_services,
            };
            assert_eq!(
                ctx.lcs_uplink_route_record("ue", route),
                LcsRouteRecord::Recorded
            );
        };
        let held = |corr: &str| ctx.lcs_uplink_route_find("ue", corr).is_some();
        rec("event-0".to_string(), true);
        for n in 0..=MAX_LCS_UPLINK_ROUTES_PER_LMF {
            rec(format!("lpp-{n}"), false);
        }
        assert!(held("event-0") && !held("lpp-0") && held("lpp-1"));
        for n in 1..=MAX_LCS_UPLINK_ROUTES_PER_LMF {
            rec(format!("event-{n}"), true);
        }
        assert!(!held("event-0") && held("event-1") && held("lpp-1"));
    }

    /// #2256 (R47 MAJOR 2): an LMF minting fresh correlations drops only its own
    /// least recently used ones, past MAX_LCS_UPLINK_ROUTES_PER_LMF; another
    /// LMF's binding stays. Past MAX_LCS_UPLINK_ROUTES_PER_UE in all, a new
    /// correlation is refused rather than evicting anyone's.
    ///
    /// Revert-verified: with a per-UE least-recently-used eviction, A's `c-a` is
    /// gone after B's flood.
    #[test]
    fn one_lmfs_fresh_correlations_never_evict_another_lmfs() {
        let ctx = AmfContext::new();
        let supi = "imsi-001010000072258";
        let route = |corr: &str, lmf: &str| LcsUplinkRoute {
            lcs_correlation_id: corr.to_string(),
            lmf_id: Some(lmf.to_string()),
            verified: true,
            service_instance_id: None,
            location_services: false,
        };
        let rec = |r| ctx.lcs_uplink_route_record(supi, r);
        assert_eq!(rec(route("c-a", "lmf-a")), LcsRouteRecord::Recorded);
        for n in 0..=MAX_LCS_UPLINK_ROUTES_PER_LMF {
            assert_eq!(
                rec(route(&format!("c-b{n}"), "lmf-b")),
                LcsRouteRecord::Recorded
            );
        }
        assert!(
            ctx.lcs_uplink_route_find(supi, "c-a").is_some(),
            "B's flood leaves A's binding"
        );
        assert!(
            ctx.lcs_uplink_route_find(supi, "c-b0").is_none(),
            "B's own least recently used goes"
        );
        assert!(ctx
            .lcs_uplink_route_find(supi, &format!("c-b{MAX_LCS_UPLINK_ROUTES_PER_LMF}"))
            .is_some());

        // Many LMFs (say, declared nfIds) fill the UE's table: the next one is
        // refused, and nobody's binding is dropped for it.
        let mut n = 0;
        while ctx
            .lcs_uplink_routes
            .read()
            .map(|r| r[supi].len())
            .unwrap_or_default()
            < MAX_LCS_UPLINK_ROUTES_PER_UE
        {
            assert_eq!(
                rec(route(&format!("c-x{n}"), &format!("lmf-x{n}"))),
                LcsRouteRecord::Recorded
            );
            n += 1;
        }
        assert_eq!(rec(route("c-y", "lmf-y")), LcsRouteRecord::Full);
        assert!(ctx.lcs_uplink_route_find(supi, "c-a").is_some());
        // An LMF with room in its own share still replaces its own oldest.
        for k in 0..MAX_LCS_UPLINK_ROUTES_PER_LMF {
            assert_eq!(
                rec(route(&format!("c-bb{k}"), "lmf-b")),
                LcsRouteRecord::Recorded
            );
        }
        assert!(ctx.lcs_uplink_route_find(supi, "c-a").is_some());
    }

    /// #2256: a routed uplink goes to the subscription the named LMF owns, else
    /// to an ownerless one, never to one another LMF owns; with no LMF named it
    /// is the most recent subscription of the class, as before.
    #[test]
    fn a_routed_uplink_finds_the_named_lmfs_subscription() {
        let ctx = AmfContext::new();
        let supi = "imsi-001010000072257";
        let sub = |id: &str, owner: Option<&str>| UeN1N2InfoSubscription {
            owner: owner.map(str::to_string),
            subscription_id: id.to_string(),
            n1_message_class: Some("LPP".to_string()),
            n1_notify_callback_uri: Some(format!("http://{id}/n1")),
            n2_information_class: None,
            n2_notify_callback_uri: None,
            lcs_correlation_id: None,
        };
        let found = |lmf: Option<&str>| {
            let lmf = lmf.map_or(UplinkLmf::Unnamed, UplinkLmf::Named);
            ctx.n1n2_subscription_find_n1_routed(supi, "LPP", lmf)
                .map(|s| s.subscription_id)
        };
        assert!(ctx.n1n2_subscription_add(supi, sub("a", Some("lmf-a"))));
        assert!(ctx.n1n2_subscription_add(supi, sub("b", Some("lmf-b"))));
        assert_eq!(found(Some("lmf-a")).as_deref(), Some("a"));
        assert_eq!(found(Some("LMF-B")).as_deref(), Some("b"));
        assert_eq!(found(None).as_deref(), Some("b"), "the fallback");
        assert_eq!(
            found(Some("lmf-c")),
            None,
            "never a subscription another LMF owns"
        );
        assert!(
            ctx.n1n2_subscription_find_n1_routed(supi, "LPP", UplinkLmf::Anonymous)
                .is_none(),
            "an LMF with no identity owns nothing"
        );
        assert!(ctx.n1n2_subscription_add(supi, sub("anon", None)));
        assert_eq!(found(Some("lmf-c")).as_deref(), Some("anon"));
        assert_eq!(found(Some("lmf-a")).as_deref(), Some("a"));
        assert_eq!(
            ctx.n1n2_subscription_find_n1_routed(supi, "LPP", UplinkLmf::Anonymous)
                .map(|s| s.subscription_id)
                .as_deref(),
            Some("anon")
        );
        assert!(ctx
            .n1n2_subscription_find_n1_routed(supi, "SMS", UplinkLmf::Named("lmf-a"))
            .is_none());

        // The NRPPa (N2) lookup by Routing ID follows the same rule.
        let n2 = |id: &str, owner: Option<&str>| UeN1N2InfoSubscription {
            n1_message_class: None,
            n1_notify_callback_uri: None,
            n2_information_class: Some("NRPPa".to_string()),
            n2_notify_callback_uri: Some(format!("http://{id}/n2")),
            ..sub(id, owner)
        };
        let found_n2 = |lmf: Option<&str>| {
            let lmf = lmf.map_or(UplinkLmf::Unnamed, UplinkLmf::Named);
            ctx.n1n2_subscription_find_n2_routed(supi, "NRPPa", lmf)
                .map(|s| s.subscription_id)
        };
        assert!(ctx.n1n2_subscription_add(supi, n2("na", Some("lmf-a"))));
        assert!(ctx.n1n2_subscription_add(supi, n2("nb", Some("lmf-b"))));
        assert_eq!(found_n2(Some("lmf-a")).as_deref(), Some("na"));
        assert_eq!(found_n2(Some("lmf-b")).as_deref(), Some("nb"));
        assert_eq!(found_n2(None).as_deref(), Some("nb"), "the fallback");
        assert_eq!(found_n2(Some("lmf-c")), None);
    }

    #[test]
    fn test_paging_retransmit_limit() {
        let mut ctx = AmfContext::new();
        ctx.init(64, 1024, 4096);

        let paging = PagingContext {
            amf_ue_ngap_id: 10,
            tmsi: 0x1234,
            max_retransmit: 2,
            ..Default::default()
        };
        ctx.paging_add(paging);

        assert!(ctx.paging_retransmit(10)); // 1/2
        assert!(ctx.paging_retransmit(10)); // 2/2
        assert!(!ctx.paging_retransmit(10)); // exceeded
    }

    // ========================================================================
    // Wave-6 H9 NAS-security runtime canary
    // ========================================================================

    /// The pure config resolver: `AMF_NAS_SECURITY` env override wins over the
    /// yaml value; absent everywhere is the fail-safe default OFF.
    #[test]
    fn test_resolve_nas_security_canary_precedence() {
        // Absent everywhere / yaml-false -> OFF (fail-safe default).
        assert!(!resolve_nas_security_canary(None, None));
        assert!(!resolve_nas_security_canary(None, Some(false)));
        // yaml true, no env -> ON.
        assert!(resolve_nas_security_canary(None, Some(true)));
        // env enable tokens -> ON regardless of yaml.
        for v in ["nextgcore", "NextGCore", " 1 ", "true", "YES", "on"] {
            assert!(
                resolve_nas_security_canary(Some(v), Some(false)),
                "env {v:?} must enable"
            );
        }
        // env disable tokens -> OFF even when yaml says true.
        for v in ["legacy", "0", "false", "no", "OFF"] {
            assert!(
                !resolve_nas_security_canary(Some(v), Some(true)),
                "env {v:?} must disable"
            );
        }
        // Unrecognized env falls through to the yaml value.
        assert!(resolve_nas_security_canary(Some("maybe"), Some(true)));
        assert!(!resolve_nas_security_canary(Some("maybe"), Some(false)));
    }

    /// Knob plumbing (yaml/env -> AmfUe flag): `set_nas_security_canary(true)`
    /// makes the next `amf_ue_add()` stamp `use_nextgcore_nas_security=true`;
    /// OFF (the default) yields the legacy UE. Serialized on the shared context
    /// guard (the canary is process-wide) and restored to OFF so no other test
    /// bleeds.
    #[test]
    fn test_nas_security_canary_knob_seeds_new_ue() {
        let _guard = crate::test_support::CONTEXT_GUARD.blocking_lock();

        // Default: OFF -> legacy UE.
        set_nas_security_canary(false);
        assert!(!nas_security_canary());
        let mut ctx = AmfContext::new();
        ctx.init(64, 1024, 4096);
        let gnb = ctx.gnb_add("10.0.0.1:38412").unwrap();
        let ran_ue = ctx.ran_ue_add(gnb.id, 5001).unwrap();
        let ue_off = ctx.amf_ue_add(ran_ue.id).unwrap();
        assert!(
            !ue_off.use_nextgcore_nas_security,
            "OFF canary must create a legacy UE"
        );

        // Flip ON at runtime: the NEXT UE picks it up.
        set_nas_security_canary(true);
        assert!(nas_security_canary());
        let ran_ue2 = ctx.ran_ue_add(gnb.id, 5002).unwrap();
        let ue_on = ctx.amf_ue_add(ran_ue2.id).unwrap();
        assert!(
            ue_on.use_nextgcore_nas_security,
            "ON canary must create a nextgcore-security UE"
        );

        // Restore the process-wide default (never leave the canary ON).
        set_nas_security_canary(false);
        assert!(!nas_security_canary());
    }
    // ------------------------------------------------------------------
    // Key zeroization (#115, TS 33.501 §5.9)
    // ------------------------------------------------------------------

    /// Fill every key buffer with a recognisable non-zero pattern.
    fn ue_with_key_material() -> AmfUe {
        let mut ue = AmfUe::default();
        ue.kamf = [0xa1; NEXTGCORE_SHA256_DIGEST_SIZE];
        ue.knas_int = [0xa2; NEXTGCORE_SHA256_DIGEST_SIZE / 2];
        ue.knas_enc = [0xa3; NEXTGCORE_SHA256_DIGEST_SIZE / 2];
        ue.kgnb = [0xa4; NEXTGCORE_SHA256_DIGEST_SIZE];
        ue.nh = [0xa5; NEXTGCORE_SHA256_DIGEST_SIZE];
        ue.rand = [0xa6; NEXTGCORE_RAND_LEN];
        ue.autn = vec![0xa7; NEXTGCORE_AUTN_LEN];
        ue.xres_star = [0xa8; NEXTGCORE_MAX_RES_LEN];
        ue.hxres_star = [0xa9; NEXTGCORE_MAX_RES_LEN];
        ue
    }

    /// Every long-lived key the 5G hierarchy puts in this context must be cleared.
    ///
    /// Enumerated field by field rather than asserted in bulk, so a key added later and
    /// left out of `zeroize_keys` fails HERE with its own name rather than being covered
    /// by a loop that only sees the fields it was written against.
    #[test]
    fn zeroize_keys_clears_every_key_buffer() {
        let mut ue = ue_with_key_material();
        // Precondition: the buffers really are non-zero, so the assertions below cannot
        // pass against a context that never held anything.
        assert!(ue.kamf.iter().any(|b| *b != 0));

        ue.zeroize_keys();

        assert_eq!(ue.kamf, [0u8; NEXTGCORE_SHA256_DIGEST_SIZE], "KAMF");
        assert_eq!(
            ue.knas_int,
            [0u8; NEXTGCORE_SHA256_DIGEST_SIZE / 2],
            "KNASint"
        );
        assert_eq!(
            ue.knas_enc,
            [0u8; NEXTGCORE_SHA256_DIGEST_SIZE / 2],
            "KNASenc"
        );
        assert_eq!(ue.kgnb, [0u8; NEXTGCORE_SHA256_DIGEST_SIZE], "KgNB");
        assert_eq!(ue.nh, [0u8; NEXTGCORE_SHA256_DIGEST_SIZE], "NH");
        assert_eq!(ue.rand, [0u8; NEXTGCORE_RAND_LEN], "RAND");
        // `autn` is a `Vec<u8>`, and `Zeroize for Vec` zeroes the whole capacity and
        // then truncates — so "cleared" here means empty, with the backing bytes wiped
        // before the allocation is released.
        assert!(ue.autn.is_empty(), "AUTN");
        assert_eq!(ue.xres_star, [0u8; NEXTGCORE_MAX_RES_LEN], "XRES*");
        assert_eq!(ue.hxres_star, [0u8; NEXTGCORE_MAX_RES_LEN], "HXRES*");
    }

    /// Dropping the context must clear the keys, because that is the path every teardown
    /// takes — including the ones a grep for "remove" would not find.
    ///
    /// # Why the value is dropped in place in memory this frame still owns
    ///
    /// The obvious formulation — `Box` it, keep a pointer, `drop` it, read the pointer —
    /// reads memory that has been RETURNED TO THE ALLOCATOR, so whether the old bytes are
    /// still there is the allocator's decision, not the code's. An earlier draft of this
    /// test did exactly that and passed and failed on alternate runs against unchanged
    /// code, which makes it worse than no test: it would have reported the zeroization
    /// broken at random, and could equally have reported it working when it was not.
    ///
    /// `MaybeUninit` plus `drop_in_place` runs the same `Drop` over storage **this stack
    /// frame owns for the whole test**, so nothing can reuse it and the read is
    /// deterministic. That is the only difference; the destructor under test is identical.
    #[test]
    fn dropping_a_ue_context_clears_its_key_material() {
        let mut slot = std::mem::MaybeUninit::<AmfUe>::uninit();
        let ptr = slot.as_mut_ptr();
        // SAFETY: `ptr` is a valid, aligned, uninitialised `AmfUe` slot owned by `slot`.
        unsafe { ptr.write(ue_with_key_material()) };

        let size = std::mem::size_of::<AmfUe>();
        // SAFETY: `slot` is initialised by the write above and lives until end of scope.
        let before = unsafe { std::slice::from_raw_parts(ptr as *const u8, size).to_vec() };
        let kamf_pattern = [0xa1u8; NEXTGCORE_SHA256_DIGEST_SIZE];
        assert!(
            before
                .windows(kamf_pattern.len())
                .any(|w| w == kamf_pattern),
            "precondition: the KAMF pattern must be present before the drop, or this test \
             proves nothing"
        );

        // SAFETY: `slot` holds an initialised `AmfUe` and is not read as an `AmfUe`
        // again. The storage itself remains owned by this frame.
        unsafe { std::ptr::drop_in_place(ptr) };

        // SAFETY: reading the DROPPED-but-still-owned storage as raw bytes. Nothing
        // interprets the `String`/`Vec` fields, whose pointers are now dangling.
        let after = unsafe { std::slice::from_raw_parts(ptr as *const u8, size).to_vec() };
        assert!(
            !after.windows(kamf_pattern.len()).any(|w| w == kamf_pattern),
            "KAMF must not survive the drop in recoverable memory"
        );
        for (name, pattern) in [
            ("KNASint", 0xa2u8),
            ("KNASenc", 0xa3),
            ("KgNB", 0xa4),
            ("NH", 0xa5),
        ] {
            let needle = [pattern; 16];
            assert!(
                !after.windows(needle.len()).any(|w| w == needle),
                "{name} must not survive the drop"
            );
        }
    }

    /// A clone clears its OWN buffers and leaves the original's alone, which is what makes
    /// `Drop` safe on a `Clone` type holding keys.
    #[test]
    fn dropping_a_clone_does_not_clear_the_original() {
        let ue = ue_with_key_material();
        let clone = ue.clone();
        assert_eq!(clone.kamf, ue.kamf);
        drop(clone);
        assert!(
            ue.kamf.iter().all(|b| *b == 0xa1),
            "the original must be untouched by a clone's teardown"
        );
    }

    /// The memento is a SECOND copy of the same keys, so it is cleared too.
    #[test]
    fn zeroize_keys_clears_the_memento_copy() {
        // Built then mutated: `AmfUeMemento` implements `Drop`, which forbids the
        // `..Default::default()` functional-update form.
        let mut memento = AmfUeMemento::default();
        memento.kamf = [0xb1; NEXTGCORE_SHA256_DIGEST_SIZE];
        memento.knas_int = [0xb2; NEXTGCORE_SHA256_DIGEST_SIZE / 2];
        memento.knas_enc = [0xb3; NEXTGCORE_SHA256_DIGEST_SIZE / 2];
        memento.kgnb = [0xb4; NEXTGCORE_SHA256_DIGEST_SIZE];
        memento.nh = [0xb5; NEXTGCORE_SHA256_DIGEST_SIZE];
        memento.rand = [0xb6; NEXTGCORE_RAND_LEN];
        memento.hxres_star = [0xb7; NEXTGCORE_MAX_RES_LEN];
        memento.zeroize_keys();
        assert_eq!(memento.kamf, [0u8; NEXTGCORE_SHA256_DIGEST_SIZE]);
        assert_eq!(memento.knas_int, [0u8; NEXTGCORE_SHA256_DIGEST_SIZE / 2]);
        assert_eq!(memento.knas_enc, [0u8; NEXTGCORE_SHA256_DIGEST_SIZE / 2]);
        assert_eq!(memento.kgnb, [0u8; NEXTGCORE_SHA256_DIGEST_SIZE]);
        assert_eq!(memento.nh, [0u8; NEXTGCORE_SHA256_DIGEST_SIZE]);
        assert_eq!(memento.rand, [0u8; NEXTGCORE_RAND_LEN]);
        assert_eq!(memento.hxres_star, [0u8; NEXTGCORE_MAX_RES_LEN]);
    }

    /// #600: `amf_ue_add` and the AMF UE NGAP ID allocator share ONE id space.
    ///
    /// `ue_store` and the session list key NGAP-created UEs by their AMF UE NGAP ID and
    /// Namf-created UEs by `AmfUe.id`. On a freshly started AMF, interleaving the two
    /// creation paths must never yield an id twice. With the two counters this replaced,
    /// both started at 1, so the very first pair collided.
    #[test]
    fn amf_ue_ids_and_amf_ue_ngap_ids_never_coincide() {
        let mut ctx = AmfContext::new();
        ctx.init(4, 64, 64);
        let mut seen = std::collections::HashSet::new();
        for i in 0..16u64 {
            let ran_ue = ctx.ran_ue_add(1, i).expect("ran_ue_add");
            assert!(
                seen.insert(ran_ue.amf_ue_ngap_id),
                "AMF UE NGAP ID {} was already handed out",
                ran_ue.amf_ue_ngap_id
            );
            let amf_ue = ctx.amf_ue_add(ran_ue.id).expect("amf_ue_add");
            assert!(
                seen.insert(amf_ue.id),
                "AmfUe.id {} is also an AMF UE NGAP ID or an earlier AmfUe.id: a \
                 Namf-created UE would share its ue_store and session keys",
                amf_ue.id
            );
        }
    }

    /// A UE removed from the context has its keys cleared when the caller drops it, which
    /// is the per-UE teardown the criterion asks about.
    #[test]
    fn a_ue_removed_from_the_context_has_its_keys_cleared_on_drop() {
        let mut ctx = AmfContext::new();
        // `AmfContext::new()` starts with `max_num_of_ue: 0`, so `amf_ue_add` refuses
        // every UE until the configured limit is applied. Set explicitly here rather than
        // worked around, because a test that silently got `None` and skipped would prove
        // nothing.
        ctx.init(2, 4, 4);
        let ran_ue_id = 1u64;
        let Some(mut ue) = ctx.amf_ue_add(ran_ue_id) else {
            panic!("the context must allocate a UE");
        };
        ue.kamf = [0xc1; NEXTGCORE_SHA256_DIGEST_SIZE];
        let id = ue.id;
        ctx.amf_ue_update(&ue);

        let removed = ctx.amf_ue_remove(id).expect("the UE must be removable");
        assert!(
            removed.kamf.iter().all(|b| *b == 0xc1),
            "amf_ue_remove RETURNS the context, so its keys must still be readable here — \
             zeroizing inside the removal would clear a value the caller is about to use"
        );
        // Dropped in place in storage this frame owns, for the reason spelled out on
        // `dropping_a_ue_context_clears_its_key_material`: reading memory handed back to
        // the allocator makes the assertion the allocator's decision rather than the
        // destructor's.
        let mut slot = std::mem::MaybeUninit::<AmfUe>::uninit();
        let ptr = slot.as_mut_ptr();
        // SAFETY: `ptr` is a valid, aligned, uninitialised `AmfUe` slot.
        unsafe { ptr.write(removed) };
        let size = std::mem::size_of::<AmfUe>();
        // SAFETY: initialised above, and not read as an `AmfUe` afterwards.
        unsafe { std::ptr::drop_in_place(ptr) };
        // SAFETY: dropped-but-owned storage, read as raw bytes only.
        let after = unsafe { std::slice::from_raw_parts(ptr as *const u8, size).to_vec() };
        let needle = [0xc1u8; NEXTGCORE_SHA256_DIGEST_SIZE];
        assert!(
            !after.windows(needle.len()).any(|w| w == needle),
            "the keys must be gone once the caller drops the removed context"
        );
    }
}
