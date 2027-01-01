//! Database Interface Types
//!
//! Common types and constants used throughout the database interface.
//! Ported from lib/dbi/ headers in the C implementation.

use serde::{Deserialize, Serialize};

// Key lengths (from nextgcore-crypt.h)
pub const NEXTGCORE_KEY_LEN: usize = 16;
pub const NEXTGCORE_AMF_LEN: usize = 2;
pub const NEXTGCORE_RAND_LEN: usize = 16;
pub const NEXTGCORE_MAX_SQN: u64 = 0xFFFFFFFFFFFF; // 48-bit max

/// Database used when the connection URI names none.
///
/// Single source of truth: mongoc.rs falls back to this, the WebUI's
/// --db-name defaults to it, and docs/assets/webui/mongo-init.js seeds it.
/// These drifted before -- the standalone WebUI defaulted to "open5gs" -- so
/// provisioning landed in a database the UDR never read.
pub const NEXTGCORE_DEFAULT_DB_NAME: &str = "nextgcore";

// String lengths
pub const NEXTGCORE_MAX_IMSI_LEN: usize = 15;
pub const NEXTGCORE_MAX_IMSI_BCD_LEN: usize = 15;
pub const NEXTGCORE_MAX_MSISDN_LEN: usize = 15;
pub const NEXTGCORE_MAX_MSISDN_BCD_LEN: usize = 15;
pub const NEXTGCORE_MAX_FQDN_LEN: usize = 256;
pub const NEXTGCORE_MAX_IMEISV_LEN: usize = 16;
pub const NEXTGCORE_MAX_IMEISV_BCD_LEN: usize = 16;
pub const NEXTGCORE_IPV6_LEN: usize = 16;

// Array limits
pub const NEXTGCORE_MAX_NUM_OF_MSISDN: usize = 2;
/// External Identifiers kept per subscriber (nextgsim#480). Further entries are
/// ignored, as further MSISDNs are past [`NEXTGCORE_MAX_NUM_OF_MSISDN`].
pub const NEXTGCORE_MAX_NUM_OF_EXTID: usize = 4;
pub const NEXTGCORE_MAX_NUM_OF_SLICE: usize = 8;
pub const NEXTGCORE_MAX_NUM_OF_SESS: usize = 4;
pub const NEXTGCORE_MAX_NUM_OF_PCC_RULE: usize = 8;
pub const NEXTGCORE_MAX_NUM_OF_FLOW_IN_PCC_RULE: usize = 8;
pub const NEXTGCORE_MAX_NUM_OF_FRAMED_ROUTES_IN_PDI: usize = 8;
pub const NEXTGCORE_MAX_NUM_OF_IFC: usize = 16;
pub const NEXTGCORE_MAX_NUM_OF_SPT: usize = 16;

// S-NSSAI constants
pub const NEXTGCORE_S_NSSAI_NO_SD_VALUE: u32 = 0xFFFFFF;

// MongoDB field names (matching C implementation)
pub const NEXTGCORE_IMSI_STRING: &str = "imsi";
pub const NEXTGCORE_MSISDN_STRING: &str = "msisdn";
/// The subscriber's External Identifier(s) (TS 23.003 §19.7.2, `username@realm`),
/// a string or an array of strings on the subscriber document (nextgsim#480).
///
/// Named after the TS 29.571 GPSI prefix (`extid-<value>`), so the identity
/// lookup `{<idType>: <idValue>}` resolves an `extid-` GPSI with no special case,
/// exactly as `msisdn-` resolves through [`NEXTGCORE_MSISDN_STRING`].
pub const NEXTGCORE_EXTID_STRING: &str = "extid";
pub const NEXTGCORE_IMEISV_STRING: &str = "imeisv";
pub const NEXTGCORE_SECURITY_STRING: &str = "security";
pub const NEXTGCORE_K_STRING: &str = "k";
pub const NEXTGCORE_OPC_STRING: &str = "opc";
pub const NEXTGCORE_OP_STRING: &str = "op";
pub const NEXTGCORE_AMF_STRING: &str = "amf";
pub const NEXTGCORE_RAND_STRING: &str = "rand";
pub const NEXTGCORE_SQN_STRING: &str = "sqn";
pub const NEXTGCORE_AUTH_METHOD_STRING: &str = "authenticationMethod";
/// TS 29.505 `AuthenticationSubscription.algorithmId` (#115).
///
/// An OPAQUE, HPLMN-operator-specific handle, not an enum: the spec says it
/// "identifies a parameter set securely stored in the UDM (ARPF) that provides details
/// on the algorithm and parameters used to generate authentication vectors. Values and
/// their meaning are HPLMN-operator specific." So the UDR stores whatever was
/// provisioned and the UDM interprets it — which is why this is a `String` here and a
/// lookup there, rather than an enum in either place.
pub const NEXTGCORE_ALGORITHM_ID_STRING: &str = "algorithmId";
/// TS 29.505 `nswoAllowed` (#2657).
pub const NEXTGCORE_NSWO_ALLOWED_STRING: &str = "nswoAllowed";
/// TS 29.505 `AuthenticationSubscription.encTopcKey` (#115): the TUAK operator-variant
/// field TOPc, the counterpart of MILENAGE's OPc. 256-bit, so 64 hex characters.
pub const NEXTGCORE_TOPC_STRING: &str = "topc";
/// The 256-bit TUAK operator field TOP, from which TOPc is derived (TS 35.231 §6.1).
pub const NEXTGCORE_TOP_STRING: &str = "top";
pub const NEXTGCORE_MME_HOST_STRING: &str = "mme_host";
pub const NEXTGCORE_MME_REALM_STRING: &str = "mme_realm";
pub const NEXTGCORE_MME_TIMESTAMP_STRING: &str = "mme_timestamp";
pub const NEXTGCORE_PURGE_FLAG_STRING: &str = "purge_flag";
pub const NEXTGCORE_ACCESS_RESTRICTION_DATA_STRING: &str = "access_restriction_data";
pub const NEXTGCORE_SUBSCRIBER_STATUS_STRING: &str = "subscriber_status";
pub const NEXTGCORE_OPERATOR_DETERMINED_BARRING_STRING: &str = "operator_determined_barring";
pub const NEXTGCORE_NETWORK_ACCESS_MODE_STRING: &str = "network_access_mode";
pub const NEXTGCORE_SUBSCRIBED_RAU_TAU_TIMER_STRING: &str = "subscribed_rau_tau_timer";
pub const NEXTGCORE_AMBR_STRING: &str = "ambr";
/// Subscribed 3GPP-Charging-Characteristics field, subscriber and per-APN
/// (nextgcore #56).
pub const NEXTGCORE_CHARGING_CHARACTERISTICS_STRING: &str = "charging_characteristics";
/// #2260: the subscriber's Ranging and Sidelink Positioning privacy profile, a
/// TS 29.503 `RangingSlPrivacyData` document (or its JSON text).
pub const NEXTGCORE_RANGING_SL_PRIVACY_STRING: &str = "ranging_sl_privacy";
/// #3355: the subscriber's consent, a document with a TS 29.503 `UserConsent` per
/// `UcPurpose`.
pub const NEXTGCORE_USER_CONSENT_STRING: &str = "user_consent";
/// #3202: the subscriber's Closed Access Groups, a TS 29.503 `CagInfo` per PLMN
/// (`"001-01"`).
pub const NEXTGCORE_CAG_INFOS_STRING: &str = "cag_infos";
/// #3865: the short message service of the subscriber ([`NextgcoreSms`]), a document with the
/// booleans `mo`, `mt`, `mo_barred` and `mt_barred`.
pub const NEXTGCORE_SMS_STRING: &str = "sms";
/// #2833: the groups that the subscriber is in, an array of TS 29.571 `GroupId`.
pub const NEXTGCORE_INTERNAL_GROUP_IDS_STRING: &str = "internal_group_ids";
/// #2790: the steering of roaming information for the subscriber: the `steeringContainer`
/// and the `ackInd` of a TS 29.503 `SorInfo`, a document or its JSON text.
pub const NEXTGCORE_SOR_INFO_STRING: &str = "sor_info";
/// #2790: the UE parameters update for the subscriber: the `upuDataList` and the
/// `upuAckInd` of a TS 29.503 `UpuInfo`, a document or its JSON text.
pub const NEXTGCORE_UPU_INFO_STRING: &str = "upu_info";
/// #3884: more members of the Access and Mobility Subscription data of the subscriber, by
/// their names in TS 29.503 `AccessAndMobilitySubscriptionData`, a document or its JSON text.
pub const NEXTGCORE_AM_DATA_STRING: &str = "am_data";
/// #3909: the slice groups of a slice of the subscriber (NSSRG, TS 23.501 §5.15.12), an array
/// of TS 29.571 `NsSrg`.
pub const NEXTGCORE_NSSRG_STRING: &str = "nssrg";
/// #3909: whether a UE that does not know the slice groups is told of all of its slices all the
/// same, the `suppressNssrgInd` of a TS 29.503 `Nssai`.
pub const NEXTGCORE_SUPPRESS_NSSRG_STRING: &str = "suppress_nssrg";
/// Dynamically allocated PDN-GW identity, per APN (nextgcore #56).
pub const NEXTGCORE_PGW_ID_STRING: &str = "pgw_id";
pub const NEXTGCORE_DOWNLINK_STRING: &str = "downlink";
pub const NEXTGCORE_UPLINK_STRING: &str = "uplink";
pub const NEXTGCORE_VALUE_STRING: &str = "value";
pub const NEXTGCORE_UNIT_STRING: &str = "unit";
pub const NEXTGCORE_SLICE_STRING: &str = "slice";
pub const NEXTGCORE_SST_STRING: &str = "sst";
pub const NEXTGCORE_SD_STRING: &str = "sd";
pub const NEXTGCORE_DEFAULT_INDICATOR_STRING: &str = "default_indicator";
pub const NEXTGCORE_SESSION_STRING: &str = "session";
pub const NEXTGCORE_NAME_STRING: &str = "name";
pub const NEXTGCORE_TYPE_STRING: &str = "type";
pub const NEXTGCORE_LBO_ROAMING_ALLOWED_STRING: &str = "lbo_roaming_allowed";
/// Per-DNN default marker inside one slice's `session` array (nextgcore #264).
///
/// Distinct from [`NEXTGCORE_DEFAULT_INDICATOR_STRING`], which is the SLICE-level
/// default-S-NSSAI flag on `NextgcoreSlice`. The two answer different questions --
/// "which slice does a UE get when it asks for none" versus "which DNN inside this
/// slice does it get when it asks for none" -- and conflating them is why the name
/// is spelled out rather than reusing the shorter one.
pub const NEXTGCORE_DEFAULT_DNN_INDICATOR_STRING: &str = "default_dnn_indicator";
pub const NEXTGCORE_QOS_STRING: &str = "qos";
pub const NEXTGCORE_INDEX_STRING: &str = "index";
pub const NEXTGCORE_ARP_STRING: &str = "arp";
pub const NEXTGCORE_PRIORITY_LEVEL_STRING: &str = "priority_level";
pub const NEXTGCORE_PRE_EMPTION_CAPABILITY_STRING: &str = "pre_emption_capability";
pub const NEXTGCORE_PRE_EMPTION_VULNERABILITY_STRING: &str = "pre_emption_vulnerability";
pub const NEXTGCORE_SMF_STRING: &str = "smf";
pub const NEXTGCORE_UE_STRING: &str = "ue";
pub const NEXTGCORE_IPV4_STRING: &str = "ipv4";
pub const NEXTGCORE_IPV6_STRING: &str = "ipv6";
pub const NEXTGCORE_IPV4_FRAMED_ROUTES_STRING: &str = "ipv4_framed_routes";
pub const NEXTGCORE_IPV6_FRAMED_ROUTES_STRING: &str = "ipv6_framed_routes";
pub const NEXTGCORE_ALLOWED_MAC_ADDRESSES_STRING: &str = "allowed_mac_addresses";
pub const NEXTGCORE_ALLOWED_VLAN_TAGS_STRING: &str = "allowed_vlan_tags";
pub const NEXTGCORE_SECONDARY_AUTH_STRING: &str = "secondary_auth";
/// The usage monitoring key of a PCC rule.
pub const NEXTGCORE_MONITORING_KEY_STRING: &str = "monitoring_key";
pub const NEXTGCORE_PCC_RULE_STRING: &str = "pcc_rule";
pub const NEXTGCORE_MBR_STRING: &str = "mbr";
pub const NEXTGCORE_GBR_STRING: &str = "gbr";
pub const NEXTGCORE_FLOW_STRING: &str = "flow";
pub const NEXTGCORE_DIRECTION_STRING: &str = "direction";
pub const NEXTGCORE_DESCRIPTION_STRING: &str = "description";
pub const NEXTGCORE_ETHERNET_STRING: &str = "ethernet";

// 24-bit unsigned integer (for SD in S-NSSAI)
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NextgcoreUint24 {
    pub v: u32, // Only lower 24 bits used
}

impl NextgcoreUint24 {
    pub fn new(value: u32) -> Self {
        NextgcoreUint24 {
            v: value & 0xFFFFFF,
        }
    }

    pub fn to_be_bytes(&self) -> [u8; 3] {
        let bytes = self.v.to_be_bytes();
        [bytes[1], bytes[2], bytes[3]]
    }

    pub fn from_be_bytes(bytes: [u8; 3]) -> Self {
        NextgcoreUint24 {
            v: ((bytes[0] as u32) << 16) | ((bytes[1] as u32) << 8) | (bytes[2] as u32),
        }
    }

    /// Parse an SD from its TS 29.571 string form (e.g. `"000001"`).
    ///
    /// `Snssai.sd` is a 3-octet string with pattern `^[A-Fa-f0-9]{6}$`
    /// (TS 29.571 Table 5.4.4.2-1, `29571-k00.txt:4388-4441`), so anything else is
    /// `None` (#1547). `u32::from_str_radix` alone also took `"1"` (SD 000001),
    /// `"+1"`, and a 7-digit `"0100001"` (SD 100001 after the 24-bit mask, a
    /// different slice).
    pub fn from_hex_string(s: &str) -> Option<Self> {
        if s.len() != 6 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        u32::from_str_radix(s, 16).ok().map(NextgcoreUint24::new)
    }
}

/// S-NSSAI (Single Network Slice Selection Assistance Information)
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NextgcoreSNssai {
    pub sst: u8,
    pub sd: NextgcoreUint24,
}

impl NextgcoreSNssai {
    pub fn new(sst: u8, sd: Option<u32>) -> Self {
        NextgcoreSNssai {
            sst,
            sd: NextgcoreUint24::new(sd.unwrap_or(NEXTGCORE_S_NSSAI_NO_SD_VALUE)),
        }
    }

    pub fn has_sd(&self) -> bool {
        self.sd.v != NEXTGCORE_S_NSSAI_NO_SD_VALUE
    }
}

/// MSISDN data structure
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NextgcoreMsisdn {
    pub buf: Vec<u8>,
    pub len: usize,
    pub bcd: String,
}

/// AMBR (Aggregate Maximum Bit Rate)
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct NextgcoreAmbr {
    pub downlink: u64,
    pub uplink: u64,
}

/// ARP (Allocation and Retention Priority)
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct NextgcoreArp {
    pub priority_level: u8,
    pub pre_emption_capability: u8,
    pub pre_emption_vulnerability: u8,
}

/// QoS (Quality of Service)
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct NextgcoreQos {
    pub index: u8,
    pub arp: NextgcoreArp,
    pub mbr: NextgcoreAmbr,
    pub gbr: NextgcoreAmbr,
}

/// IP address structure
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NextgcoreIp {
    pub ipv4: bool,
    pub ipv6: bool,
    pub addr: u32,
    pub addr6: [u8; NEXTGCORE_IPV6_LEN],
}

/// The values of [`NextgcoreSession::session_type`]: the PDU session type of TS 24.501
/// §9.11.4.11, which is also what the `type` of a session in a subscriber record has.
pub mod session_type {
    /// The record has no `type`.
    pub const ABSENT: i32 = 0;
    pub const IPV4: i32 = 1;
    pub const IPV6: i32 = 2;
    pub const IPV4V6: i32 = 3;
    pub const UNSTRUCTURED: i32 = 4;
    pub const ETHERNET: i32 = 5;
    /// The `type` is 0 or no whole number.
    pub const UNREADABLE: i32 = -1;
}

/// Whether a DN-AAA server authenticates the UE for the sessions of a DNN (#3947).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum NextgcoreSecondaryAuth {
    /// The record says no, or nothing.
    #[default]
    NotNeeded,
    Needed,
    /// The record has something other than true and false.
    Unreadable,
}

/// Session data
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NextgcoreSession {
    pub name: Option<String>,
    /// One of [`session_type`], or another number that the record has.
    pub session_type: i32,
    pub lbo_roaming_allowed: bool,
    /// Whether this DNN is the subscribed DEFAULT for its slice
    /// (`DnnInfo.defaultDnnIndicator`, TS 29.503; TS 23.501 §5.6.1).
    ///
    /// The SMF selects the subscribed default DNN when the UE provides none.
    /// Before #264 nothing in this tree could mark one, so `smfd`'s
    /// `select_default_dnn` could only resolve the unambiguous single-DNN case and
    /// had to refuse a DNN-less session for a multi-DNN subscriber.
    ///
    /// `false` when the Mongo document omits the field, which is what makes this
    /// additive: an existing subscriber keeps the single-DNN behaviour and nothing
    /// regresses. It is the operator's job to flag one, and flagging none is a
    /// legitimate provisioning state -- not an error to be papered over by picking
    /// the first entry.
    pub default_dnn_indicator: bool,
    pub qos: NextgcoreQos,
    pub ambr: NextgcoreAmbr,
    pub smf_ip: NextgcoreIp,
    pub ue_ip: NextgcoreIp,
    pub ipv4_framed_routes: Vec<String>,
    pub ipv6_framed_routes: Vec<String>,
    /// #3910: the limits of an Ethernet session, as JSON text; `None` when the record has none.
    pub allowed_mac_addresses: Option<String>,
    pub allowed_vlan_tags: Option<String>,
    pub secondary_auth: NextgcoreSecondaryAuth,
    /// Per-APN 3GPP-Charging-Characteristics as provisioned, verbatim
    /// (nextgcore #56). Falls back to the subscriber-level value when absent.
    pub charging_characteristics: Option<String>,
    /// Dynamically allocated PDN-GW identity this APN was last notified for
    /// (nextgcore #56, TS 29.272 §5.2.5.1.1). Written by the NOR handler.
    pub pgw_id: Option<String>,
}

/// Flow direction
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[repr(i32)]
pub enum NextgcoreFlowDirection {
    #[default]
    Unspecified = 0,
    Downlink = 1,
    Uplink = 2,
    Bidirectional = 3,
}

/// Flow data
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NextgcoreFlow {
    pub direction: i32,
    pub description: Option<String>,
    /// An Ethernet flow instead: an `EthFlowDescription` (TS 29.514) as JSON text.
    #[serde(default)]
    pub ethernet: Option<String>,
}

/// PCC Rule (Policy and Charging Control)
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NextgcorePccRule {
    pub id: Option<String>,
    pub name: Option<String>,
    pub precedence: i32,
    /// Its traffic counts for the usage limit of this key.
    #[serde(default)]
    pub monitoring_key: Option<String>,
    pub qos: NextgcoreQos,
    pub flow: Vec<NextgcoreFlow>,
    pub num_of_flow: usize,
}

impl NextgcorePccRule {
    /// Free all allocated resources
    pub fn clear(&mut self) {
        self.id = None;
        self.name = None;
        self.monitoring_key = None;
        self.flow.clear();
        self.num_of_flow = 0;
    }
}

/// Slice data
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NextgcoreSliceData {
    pub s_nssai: NextgcoreSNssai,
    pub default_indicator: bool,
    pub session: Vec<NextgcoreSession>,
    pub num_of_session: usize,
    /// #3909: its groups ([`NEXTGCORE_NSSRG_STRING`]), each once.
    pub nssrg: Vec<String>,
}

/// Subscription data
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NextgcoreSubscriptionData {
    pub imsi: Option<String>,
    pub msisdn: Vec<NextgcoreMsisdn>,
    pub num_of_msisdn: usize,
    /// The subscriber's External Identifiers, `username@realm`, as provisioned
    /// under [`NEXTGCORE_EXTID_STRING`] (nextgsim#480). Each is a GPSI in its
    /// `extid-<value>` form (TS 29.571 `Gpsi`), alongside the MSISDNs.
    pub external_ids: Vec<String>,
    pub access_restriction_data: i32,
    pub subscriber_status: i32,
    /// Read it with [`Self::barring_bit`].
    pub operator_determined_barring: i32,
    pub network_access_mode: i32,
    pub subscribed_rau_tau_timer: i32,
    pub ambr: NextgcoreAmbr,
    /// The slices whose S-NSSAI can be read. EPS has no slices: see [`Self::all_slices`].
    pub slice: Vec<NextgcoreSliceData>,
    pub num_of_slice: usize,
    /// #3974: those whose `sd` cannot be read. No NF serves them in 5GS: without the SD they
    /// would be another slice.
    pub slices_with_wrong_sd: Vec<NextgcoreSliceData>,
    /// #3974: what is wrong with the `sst` and `sd` of the slices, one text for each.
    pub slice_remarks: Vec<String>,
    pub mme_host: Option<String>,
    pub mme_realm: Option<String>,
    pub purge_flag: bool,
    /// Subscribed 3GPP-Charging-Characteristics as provisioned, verbatim
    /// (nextgcore #56).
    ///
    /// Kept as the provisioned string rather than parsed octets so the DB layer
    /// stays free of the S6a wire format: `nextgcore-diameter`'s
    /// `ChargingCharacteristics` owns the encoding, and this layer owns only what
    /// the operator wrote. `None` means the subscriber has none provisioned, which
    /// is what the AVP being absent means.
    pub charging_characteristics: Option<String>,
    /// #2260: the Ranging and Sidelink Positioning privacy profile (TS 29.503
    /// `RangingSlPrivacyData`, TS 23.586 §4.3.4) as provisioned, as JSON text.
    /// `None` when none is provisioned.
    pub ranging_sl_privacy: Option<String>,
    /// #3355: the user consent by purpose (TS 29.503 `UcSubscriptionData`), each
    /// `CONSENT_GIVEN` or `CONSENT_NOT_GIVEN`. Empty when none is provisioned.
    pub user_consent: std::collections::BTreeMap<String, String>,
    /// #3202: the Closed Access Groups by PLMN (TS 29.503 `CagData.cagInfos`). Empty when
    /// none is provisioned.
    pub cag_infos: std::collections::BTreeMap<String, NextgcoreCagInfo>,
    /// #3865: the short message service. None when it is not provisioned.
    pub sms: NextgcoreSms,
    /// #2833: the groups that the subscriber is in (TS 29.503 `internalGroupIds`).
    pub internal_group_ids: Vec<String>,
    /// #2790: the steering of roaming information ([`NEXTGCORE_SOR_INFO_STRING`]) as
    /// provisioned, as JSON text. `None` when none is provisioned.
    pub sor_info: Option<String>,
    /// #2790: the UE parameters update ([`NEXTGCORE_UPU_INFO_STRING`]) as provisioned, as
    /// JSON text. `None` when none is provisioned.
    pub upu_info: Option<String>,
    /// #3884: more members of the am-data ([`NEXTGCORE_AM_DATA_STRING`]) as provisioned, as
    /// JSON text. `None` when none is provisioned.
    pub am_data: Option<String>,
    /// #3909: [`NEXTGCORE_SUPPRESS_NSSRG_STRING`], `None` when it is not provisioned.
    pub suppress_nssrg: Option<bool>,
}

/// The Closed Access Groups of a subscriber in one PLMN (TS 29.503 `CagInfo`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NextgcoreCagInfo {
    /// `allowedCagList`: each CAG ID has 8 hexadecimal digits.
    pub allowed: Vec<String>,
    /// `cagOnlyIndicator`, when it is provisioned.
    pub only: Option<bool>,
}

/// The short message service of a subscriber (TS 29.503 `SmsManagementSubscriptionData`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NextgcoreSms {
    /// The subscriber may send.
    pub mo: bool,
    /// The subscriber may receive.
    pub mt: bool,
    /// Sending is barred for now.
    pub mo_barred: bool,
    /// Receiving is barred for now.
    pub mt_barred: bool,
}

impl NextgcoreSubscriptionData {
    pub fn new() -> Self {
        Self::default()
    }

    /// The slices for EPS, where only their sessions count, and no S-NSSAI does.
    pub fn all_slices(&self) -> impl Iterator<Item = &NextgcoreSliceData> {
        self.slice.iter().chain(&self.slices_with_wrong_sd)
    }

    /// The operator determined barring of the subscriber, as the number of its bit in TS
    /// 29.272 Table 7.3.30/1: 0 is "all packet oriented services barred" (#2973). `None`
    /// when `subscriber_status` is not OPERATOR_DETERMINED_BARRING (1), and for a number
    /// that the table does not have.
    pub fn barring_bit(&self) -> Option<u8> {
        if self.subscriber_status != 1 {
            return None;
        }
        let bit = u8::try_from(self.operator_determined_barring).ok();
        bit.filter(|bit| *bit <= 8).or_else(|| {
            // Not a warning: a data watch reads the record every few seconds.
            log::debug!(
                "operator_determined_barring {} is not one of 0 to 8, not applied",
                self.operator_determined_barring
            );
            None
        })
    }

    /// Clear all allocated resources
    pub fn clear(&mut self) {
        self.imsi = None;
        self.msisdn.clear();
        self.num_of_msisdn = 0;
        self.external_ids.clear();
        for slice in &mut self.slice {
            for session in &mut slice.session {
                session.name = None;
                session.ipv4_framed_routes.clear();
                session.ipv6_framed_routes.clear();
            }
        }
        self.slice.clear();
        self.num_of_slice = 0;
        self.mme_host = None;
        self.mme_realm = None;
    }
}

/// Session data (for session queries)
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NextgcoreSessionData {
    pub session: NextgcoreSession,
    pub pcc_rule: Vec<NextgcorePccRule>,
    pub num_of_pcc_rule: usize,
}

impl NextgcoreSessionData {
    pub fn new() -> Self {
        Self::default()
    }

    /// Clear all allocated resources
    pub fn clear(&mut self) {
        self.session.name = None;
        self.session.ipv4_framed_routes.clear();
        self.session.ipv6_framed_routes.clear();
        for rule in &mut self.pcc_rule {
            rule.clear();
        }
        self.pcc_rule.clear();
        self.num_of_pcc_rule = 0;
    }
}

/// SPT (Service Point Trigger) type
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[repr(i32)]
pub enum NextgcoreSptType {
    #[default]
    None = 0,
    HasMethod = 1,
    HasSessionCase = 2,
    HasSipHeader = 3,
    HasSdpLine = 4,
    HasRequestUri = 5,
}

pub const NEXTGCORE_SPT_HAS_METHOD: i32 = NextgcoreSptType::HasMethod as i32;
pub const NEXTGCORE_SPT_HAS_SESSION_CASE: i32 = NextgcoreSptType::HasSessionCase as i32;
pub const NEXTGCORE_SPT_HAS_SIP_HEADER: i32 = NextgcoreSptType::HasSipHeader as i32;
pub const NEXTGCORE_SPT_HAS_SDP_LINE: i32 = NextgcoreSptType::HasSdpLine as i32;
pub const NEXTGCORE_SPT_HAS_REQUEST_URI: i32 = NextgcoreSptType::HasRequestUri as i32;

/// SPT (Service Point Trigger)
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NextgcoreSpt {
    pub condition_negated: i32,
    pub group: i32,
    pub spt_type: i32,
    pub method: Option<String>,
    pub session_case: i32,
    pub header: Option<String>,
    pub header_content: Option<String>,
    pub sdp_line: Option<String>,
    pub sdp_line_content: Option<String>,
    pub request_uri: Option<String>,
}

/// Trigger Point
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NextgcoreTriggerPoint {
    pub condition_type_cnf: i32,
    pub spt: Vec<NextgcoreSpt>,
    pub num_of_spt: usize,
}

/// Application Server
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NextgcoreApplicationServer {
    pub server_name: Option<String>,
    pub default_handling: i32,
}

/// IFC (Initial Filter Criteria)
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NextgcoreIfc {
    pub priority: i32,
    pub application_server: NextgcoreApplicationServer,
    pub trigger_point: NextgcoreTriggerPoint,
}

/// IMS data
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NextgcoreImsData {
    pub msisdn: Vec<NextgcoreMsisdn>,
    pub num_of_msisdn: usize,
    pub ifc: Vec<NextgcoreIfc>,
    pub num_of_ifc: usize,
}

impl NextgcoreImsData {
    pub fn new() -> Self {
        Self::default()
    }

    /// Clear all allocated resources
    pub fn clear(&mut self) {
        self.msisdn.clear();
        self.num_of_msisdn = 0;
        for ifc in &mut self.ifc {
            ifc.application_server.server_name = None;
            for spt in &mut ifc.trigger_point.spt {
                spt.method = None;
                spt.header = None;
                spt.header_content = None;
                spt.sdp_line = None;
                spt.sdp_line_content = None;
                spt.request_uri = None;
            }
        }
        self.ifc.clear();
        self.num_of_ifc = 0;
    }
}

/// Helper function to convert BCD string to buffer
pub fn nextgcore_bcd_to_buffer(bcd: &str, buf: &mut Vec<u8>) -> usize {
    buf.clear();
    let chars: Vec<char> = bcd.chars().collect();
    let len = chars.len();

    for i in (0..len).step_by(2) {
        let high = chars.get(i).and_then(|c| c.to_digit(16)).unwrap_or(0) as u8;
        let low = chars.get(i + 1).and_then(|c| c.to_digit(16)).unwrap_or(0xF) as u8;
        buf.push((high << 4) | low);
    }

    buf.len()
}

/// Helper function to parse SUPI type (e.g., "imsi" from "imsi-123456789012345")
pub fn nextgcore_id_get_type(supi: &str) -> Option<String> {
    supi.split('-').next().map(|s| s.to_string())
}

/// Helper function to parse SUPI value (e.g., "123456789012345" from "imsi-123456789012345")
pub fn nextgcore_id_get_value(supi: &str) -> Option<String> {
    let parts: Vec<&str> = supi.splitn(2, '-').collect();
    if parts.len() == 2 {
        Some(parts[1].to_string())
    } else {
        None
    }
}

/// TS 29.571 `{ueId}` type prefix for a Network Access Identifier (`nai-<value>`).
pub const NEXTGCORE_NAI_STRING: &str = "nai";

/// The `{ueId}` type prefixes the subscriber store can be queried by.
///
/// Each one names a field of the subscriber document: `imsi` and `nai` for a SUPI,
/// `msisdn` and `extid` for a GPSI (TS 29.571 `Supi`/`Gpsi`). The prefix becomes
/// the field name of the lookup, so only these are accepted.
pub const NEXTGCORE_UE_ID_TYPES: [&str; 4] = [
    NEXTGCORE_IMSI_STRING,
    NEXTGCORE_MSISDN_STRING,
    NEXTGCORE_EXTID_STRING,
    NEXTGCORE_NAI_STRING,
];

/// Split a `{type}-{value}` UE identifier into the subscriber-document field it
/// selects and the value to match.
///
/// Every subscriber lookup and provisioning path resolves its identifier here.
/// The type must be one of [`NEXTGCORE_UE_ID_TYPES`], matched exactly; any other
/// prefix (empty, unknown, or not a plain field name) is
/// `DbiError::UnsupportedUeIdType`. The value is only ever used as a string
/// value of the lookup, never as a field name.
pub fn nextgcore_ue_id_key(id: &str) -> Result<(&'static str, String), crate::mongoc::DbiError> {
    let Some((ty, value)) = id.split_once('-') else {
        return Err(crate::mongoc::DbiError::InvalidSupi(id.to_string()));
    };
    let field = NEXTGCORE_UE_ID_TYPES
        .iter()
        .copied()
        .find(|known| *known == ty)
        .ok_or_else(|| crate::mongoc::DbiError::UnsupportedUeIdType(id.to_string()))?;
    Ok((field, value.to_string()))
}

/// Convert a hex string to bytes, lenient: non-hex pairs are DROPPED and the
/// result is truncated to `buf`.
///
/// This silence is a trap for provisioning -- a mistyped key is written wrong
/// with no diagnostic and authentication just fails later. The lenient
/// behaviour is kept because the callers here parse already-persisted
/// documents, where a hard error would turn one corrupt record into a failed
/// read of the whole subscriber. Validate at the ingress instead (the WebUI
/// does), or use [`nextgcore_ascii_to_hex_checked`] when the input is
/// untrusted.
pub fn nextgcore_ascii_to_hex(ascii: &str, buf: &mut [u8]) -> usize {
    let bytes: Vec<u8> = (0..ascii.len())
        .step_by(2)
        .filter_map(|i| {
            ascii
                .get(i..i + 2)
                .and_then(|s| u8::from_str_radix(s, 16).ok())
        })
        .collect();

    let len = bytes.len().min(buf.len());
    buf[..len].copy_from_slice(&bytes[..len]);
    len
}

/// Convert a hex string to bytes, rejecting anything malformed.
///
/// Errors on an odd length, a non-hex character, or a value that does not fit
/// `buf` -- the three cases [`nextgcore_ascii_to_hex`] hides. On success the
/// two functions agree byte for byte.
pub fn nextgcore_ascii_to_hex_checked(ascii: &str, buf: &mut [u8]) -> Result<usize, String> {
    if !ascii.len().is_multiple_of(2) {
        return Err(format!(
            "hex string has odd length {} (expected an even number of characters)",
            ascii.len()
        ));
    }
    let want = ascii.len() / 2;
    if want > buf.len() {
        return Err(format!(
            "hex string decodes to {want} bytes, which exceeds the {} byte buffer",
            buf.len()
        ));
    }
    for i in (0..ascii.len()).step_by(2) {
        let pair = ascii
            .get(i..i + 2)
            .ok_or_else(|| format!("hex string is not valid UTF-8 at byte {i}"))?;
        buf[i / 2] = u8::from_str_radix(pair, 16)
            .map_err(|_| format!("'{pair}' at position {i} is not hexadecimal"))?;
    }
    Ok(want)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_nextgcore_uint24() {
        let u = NextgcoreUint24::new(0x123456);
        assert_eq!(u.v, 0x123456);

        let bytes = u.to_be_bytes();
        assert_eq!(bytes, [0x12, 0x34, 0x56]);

        let u2 = NextgcoreUint24::from_be_bytes(bytes);
        assert_eq!(u2.v, 0x123456);

        // Test overflow handling
        let u3 = NextgcoreUint24::new(0xFFFFFFFF);
        assert_eq!(u3.v, 0xFFFFFF);
    }

    #[test]
    fn test_nextgcore_id_parsing() {
        let supi = "imsi-123456789012345";
        assert_eq!(nextgcore_id_get_type(supi), Some("imsi".to_string()));
        assert_eq!(
            nextgcore_id_get_value(supi),
            Some("123456789012345".to_string())
        );

        let supi2 = "nai-user@example.com";
        assert_eq!(nextgcore_id_get_type(supi2), Some("nai".to_string()));
        assert_eq!(
            nextgcore_id_get_value(supi2),
            Some("user@example.com".to_string())
        );
    }

    #[test]
    fn each_supported_ue_id_type_is_accepted() {
        for (id, field, value) in [
            ("imsi-001010000000001", "imsi", "001010000000001"),
            ("msisdn-491721074801", "msisdn", "491721074801"),
            ("extid-ue013@fl.nextg", "extid", "ue013@fl.nextg"),
            ("nai-user@example.com", "nai", "user@example.com"),
            // Only the first '-' separates the type; the value keeps the rest.
            ("nai-a-b", "nai", "a-b"),
        ] {
            let (f, v) = nextgcore_ue_id_key(id).expect(id);
            assert_eq!((f, v.as_str()), (field, value), "{id}");
        }
    }

    #[test]
    fn unknown_ue_id_type_is_rejected() {
        for id in [
            "$x-1",
            "a.b-1",
            "-001010000000001",
            "gci-1",
            "gli-1",
            "IMSI-001010000000001",
            "imsi -1",
            "foo-1",
        ] {
            assert!(
                matches!(
                    nextgcore_ue_id_key(id),
                    Err(crate::mongoc::DbiError::UnsupportedUeIdType(_))
                ),
                "{id} must be rejected"
            );
        }
        // No separator at all is a malformed identifier.
        assert!(matches!(
            nextgcore_ue_id_key("imsi001010000000001"),
            Err(crate::mongoc::DbiError::InvalidSupi(_))
        ));
    }

    #[test]
    fn test_nextgcore_ascii_to_hex() {
        let mut buf = [0u8; 16];
        let len = nextgcore_ascii_to_hex("465B5CE8B199B49FAA5F0A2EE238A6BC", &mut buf);
        assert_eq!(len, 16);
        assert_eq!(buf[0], 0x46);
        assert_eq!(buf[1], 0x5B);
        assert_eq!(buf[15], 0xBC);
    }

    /// Pins the lenient function's trap so it cannot be mistaken for safe: a
    /// non-hex pair is DROPPED and the result silently shortens. A key
    /// provisioned this way is wrong with no diagnostic.
    #[test]
    fn test_ascii_to_hex_silently_drops_bad_pairs() {
        let mut buf = [0u8; 16];
        // 'ZZ' in the middle: 32 chars in, only 15 bytes out.
        let len = nextgcore_ascii_to_hex("465B5CE8B199B49FAA5F0A2EE238ZZBC", &mut buf);
        assert_eq!(len, 15, "the bad pair is dropped rather than reported");
    }

    #[test]
    fn test_ascii_to_hex_checked_accepts_valid_input() {
        let mut buf = [0u8; 16];
        let len = nextgcore_ascii_to_hex_checked("465B5CE8B199B49FAA5F0A2EE238A6BC", &mut buf)
            .expect("valid hex must decode");
        assert_eq!(len, 16);
        assert_eq!(buf[0], 0x46);
        assert_eq!(buf[15], 0xBC);

        // Agrees byte for byte with the lenient function on valid input.
        let mut lenient = [0u8; 16];
        let llen = nextgcore_ascii_to_hex("465B5CE8B199B49FAA5F0A2EE238A6BC", &mut lenient);
        assert_eq!((len, buf), (llen, lenient));
    }

    #[test]
    fn test_ascii_to_hex_checked_rejects_malformed_input() {
        let mut buf = [0u8; 16];

        assert!(
            nextgcore_ascii_to_hex_checked("465B5CE8B199B49FAA5F0A2EE238A6B", &mut buf).is_err(),
            "odd length must be rejected"
        );
        assert!(
            nextgcore_ascii_to_hex_checked("465B5CE8B199B49FAA5F0A2EE238ZZBC", &mut buf).is_err(),
            "non-hex characters must be rejected, not dropped"
        );
        assert!(
            nextgcore_ascii_to_hex_checked("465B5CE8B199B49FAA5F0A2EE238A6BCDD", &mut buf).is_err(),
            "input longer than the buffer must be rejected, not truncated"
        );
        assert_eq!(
            nextgcore_ascii_to_hex_checked("", &mut buf),
            Ok(0),
            "empty input decodes to zero bytes"
        );
    }

    /// The WebUI's --db-name default and the mongoc fallback must agree, or
    /// provisioning lands in a database the UDR never reads.
    #[test]
    fn test_default_db_name_is_nextgcore() {
        assert_eq!(NEXTGCORE_DEFAULT_DB_NAME, "nextgcore");
    }

    #[test]
    fn test_s_nssai() {
        let snssai = NextgcoreSNssai::new(1, Some(0x000001));
        assert_eq!(snssai.sst, 1);
        assert_eq!(snssai.sd.v, 0x000001);
        assert!(snssai.has_sd());

        let snssai2 = NextgcoreSNssai::new(1, None);
        assert!(!snssai2.has_sd());
    }
}
