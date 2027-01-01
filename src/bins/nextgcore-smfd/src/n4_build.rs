//! SMF N4 (PFCP) Message Building
//!
//! Port of src/smf/n4-build.c - PFCP message building for SMF
//!
//! Note: Many constants and types in this module are defined for completeness
//! per 3GPP TS 29.244 but may not yet be used in the current implementation.

#![allow(dead_code)]

use bytes::{BufMut, BytesMut};

// ============================================================================
// PFCP Message Types
// ============================================================================

/// PFCP message types
pub mod pfcp_type {
    pub const HEARTBEAT_REQUEST: u8 = 1;
    pub const HEARTBEAT_RESPONSE: u8 = 2;
    pub const PFD_MANAGEMENT_REQUEST: u8 = 3;
    pub const PFD_MANAGEMENT_RESPONSE: u8 = 4;
    pub const ASSOCIATION_SETUP_REQUEST: u8 = 5;
    pub const ASSOCIATION_SETUP_RESPONSE: u8 = 6;
    pub const ASSOCIATION_UPDATE_REQUEST: u8 = 7;
    pub const ASSOCIATION_UPDATE_RESPONSE: u8 = 8;
    pub const ASSOCIATION_RELEASE_REQUEST: u8 = 9;
    pub const ASSOCIATION_RELEASE_RESPONSE: u8 = 10;
    pub const VERSION_NOT_SUPPORTED_RESPONSE: u8 = 11;
    pub const NODE_REPORT_REQUEST: u8 = 12;
    pub const NODE_REPORT_RESPONSE: u8 = 13;
    pub const SESSION_SET_DELETION_REQUEST: u8 = 14;
    pub const SESSION_SET_DELETION_RESPONSE: u8 = 15;
    pub const SESSION_ESTABLISHMENT_REQUEST: u8 = 50;
    pub const SESSION_ESTABLISHMENT_RESPONSE: u8 = 51;
    pub const SESSION_MODIFICATION_REQUEST: u8 = 52;
    pub const SESSION_MODIFICATION_RESPONSE: u8 = 53;
    pub const SESSION_DELETION_REQUEST: u8 = 54;
    pub const SESSION_DELETION_RESPONSE: u8 = 55;
    pub const SESSION_REPORT_REQUEST: u8 = 56;
    pub const SESSION_REPORT_RESPONSE: u8 = 57;
}

// ============================================================================
// PFCP Cause Values
// ============================================================================

/// PFCP cause values (3GPP TS 29.244)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
#[derive(Default)]
pub enum PfcpCause {
    #[default]
    RequestAccepted = 1,
    RequestRejected = 64,
    SessionContextNotFound = 65,
    MandatoryIeMissing = 66,
    ConditionalIeMissing = 67,
    InvalidLength = 68,
    MandatoryIeIncorrect = 69,
    InvalidForwardingPolicy = 70,
    InvalidFTeidAllocationOption = 71,
    NoEstablishedPfcpAssociation = 72,
    RuleCreationModificationFailure = 73,
    PfcpEntityInCongestion = 74,
    NoResourcesAvailable = 75,
    ServiceNotSupported = 76,
    SystemFailure = 77,
    AllDynamicAddressAreOccupied = 78,
}

impl From<u8> for PfcpCause {
    fn from(value: u8) -> Self {
        match value {
            1 => PfcpCause::RequestAccepted,
            64 => PfcpCause::RequestRejected,
            65 => PfcpCause::SessionContextNotFound,
            66 => PfcpCause::MandatoryIeMissing,
            67 => PfcpCause::ConditionalIeMissing,
            68 => PfcpCause::InvalidLength,
            69 => PfcpCause::MandatoryIeIncorrect,
            70 => PfcpCause::InvalidForwardingPolicy,
            71 => PfcpCause::InvalidFTeidAllocationOption,
            72 => PfcpCause::NoEstablishedPfcpAssociation,
            73 => PfcpCause::RuleCreationModificationFailure,
            74 => PfcpCause::PfcpEntityInCongestion,
            75 => PfcpCause::NoResourcesAvailable,
            76 => PfcpCause::ServiceNotSupported,
            77 => PfcpCause::SystemFailure,
            78 => PfcpCause::AllDynamicAddressAreOccupied,
            _ => PfcpCause::SystemFailure,
        }
    }
}

// ============================================================================
// PFCP IE Types
// ============================================================================

/// PFCP IE types (3GPP TS 29.244)
pub mod pfcp_ie {
    pub const CREATE_PDR: u16 = 1;
    pub const PDI: u16 = 2;
    pub const CREATE_FAR: u16 = 3;
    pub const FORWARDING_PARAMETERS: u16 = 4;
    pub const DUPLICATING_PARAMETERS: u16 = 5;
    pub const CREATE_URR: u16 = 6;
    pub const CREATE_QER: u16 = 7;
    pub const CREATED_PDR: u16 = 8;
    pub const UPDATE_PDR: u16 = 9;
    pub const UPDATE_FAR: u16 = 10;
    pub const UPDATE_FORWARDING_PARAMETERS: u16 = 11;
    pub const UPDATE_BAR_RESPONSE: u16 = 12;
    pub const UPDATE_URR: u16 = 13;
    pub const UPDATE_QER: u16 = 14;
    pub const REMOVE_PDR: u16 = 15;
    pub const REMOVE_FAR: u16 = 16;
    pub const REMOVE_URR: u16 = 17;
    pub const REMOVE_QER: u16 = 18;
    pub const CAUSE: u16 = 19;
    pub const SOURCE_INTERFACE: u16 = 20;
    pub const F_TEID: u16 = 21;
    pub const NETWORK_INSTANCE: u16 = 22;
    pub const SDF_FILTER: u16 = 23;
    pub const APPLICATION_ID: u16 = 24;
    pub const GATE_STATUS: u16 = 25;
    pub const MBR: u16 = 26;
    pub const GBR: u16 = 27;
    pub const QER_CORRELATION_ID: u16 = 28;
    pub const PRECEDENCE: u16 = 29;
    pub const TRANSPORT_LEVEL_MARKING: u16 = 30;
    pub const VOLUME_THRESHOLD: u16 = 31;
    pub const TIME_THRESHOLD: u16 = 32;
    pub const MONITORING_TIME: u16 = 33;
    pub const SUBSEQUENT_VOLUME_THRESHOLD: u16 = 34;
    pub const SUBSEQUENT_TIME_THRESHOLD: u16 = 35;
    pub const INACTIVITY_DETECTION_TIME: u16 = 36;
    pub const REPORTING_TRIGGERS: u16 = 37;
    pub const REDIRECT_INFORMATION: u16 = 38;
    pub const REPORT_TYPE: u16 = 39;
    pub const OFFENDING_IE: u16 = 40;
    pub const FORWARDING_POLICY: u16 = 41;
    pub const DESTINATION_INTERFACE: u16 = 42;
    pub const UP_FUNCTION_FEATURES: u16 = 43;
    pub const APPLY_ACTION: u16 = 44;
    pub const DOWNLINK_DATA_SERVICE_INFORMATION: u16 = 45;
    pub const DOWNLINK_DATA_NOTIFICATION_DELAY: u16 = 46;
    pub const DL_BUFFERING_DURATION: u16 = 47;
    pub const DL_BUFFERING_SUGGESTED_PACKET_COUNT: u16 = 48;
    pub const PFCPSMREQ_FLAGS: u16 = 49;
    pub const PFCPSRRSP_FLAGS: u16 = 50;
    pub const LOAD_CONTROL_INFORMATION: u16 = 51;
    pub const SEQUENCE_NUMBER: u16 = 52;
    pub const METRIC: u16 = 53;
    pub const OVERLOAD_CONTROL_INFORMATION: u16 = 54;
    pub const TIMER: u16 = 55;
    pub const PDR_ID: u16 = 56;
    pub const F_SEID: u16 = 57;
    pub const APPLICATION_IDS_PFDS: u16 = 58;
    pub const PFD_CONTEXT: u16 = 59;
    pub const NODE_ID: u16 = 60;
    pub const PFD_CONTENTS: u16 = 61;
    pub const MEASUREMENT_METHOD: u16 = 62;
    pub const USAGE_REPORT_TRIGGER: u16 = 63;
    pub const MEASUREMENT_PERIOD: u16 = 64;
    pub const FQ_CSID: u16 = 65;
    pub const VOLUME_MEASUREMENT: u16 = 66;
    pub const DURATION_MEASUREMENT: u16 = 67;
    pub const APPLICATION_DETECTION_INFORMATION: u16 = 68;
    pub const TIME_OF_FIRST_PACKET: u16 = 69;
    pub const TIME_OF_LAST_PACKET: u16 = 70;
    pub const QUOTA_HOLDING_TIME: u16 = 71;
    pub const DROPPED_DL_TRAFFIC_THRESHOLD: u16 = 72;
    pub const VOLUME_QUOTA: u16 = 73;
    pub const TIME_QUOTA: u16 = 74;
    pub const START_TIME: u16 = 75;
    pub const END_TIME: u16 = 76;
    pub const QUERY_URR: u16 = 77;
    pub const USAGE_REPORT_SMR: u16 = 78;
    pub const USAGE_REPORT_SDR: u16 = 79;
    pub const USAGE_REPORT_SRR: u16 = 80;
    pub const URR_ID: u16 = 81;
    pub const LINKED_URR_ID: u16 = 82;
    pub const DOWNLINK_DATA_REPORT: u16 = 83;
    pub const OUTER_HEADER_CREATION: u16 = 84;
    pub const CREATE_BAR: u16 = 85;
    pub const UPDATE_BAR_REQUEST: u16 = 86;
    pub const REMOVE_BAR: u16 = 87;
    pub const BAR_ID: u16 = 88;
    pub const CP_FUNCTION_FEATURES: u16 = 89;
    pub const USAGE_INFORMATION: u16 = 90;
    pub const APPLICATION_INSTANCE_ID: u16 = 91;
    pub const FLOW_INFORMATION: u16 = 92;
    pub const UE_IP_ADDRESS: u16 = 93;
    pub const PACKET_RATE: u16 = 94;
    pub const OUTER_HEADER_REMOVAL: u16 = 95;
    pub const RECOVERY_TIME_STAMP: u16 = 96;
    pub const DL_FLOW_LEVEL_MARKING: u16 = 97;
    pub const HEADER_ENRICHMENT: u16 = 98;
    pub const ERROR_INDICATION_REPORT: u16 = 99;
    pub const MEASUREMENT_INFORMATION: u16 = 100;
    pub const NODE_REPORT_TYPE: u16 = 101;
    pub const USER_PLANE_PATH_FAILURE_REPORT: u16 = 102;
    pub const REMOTE_GTP_U_PEER: u16 = 103;
    pub const UR_SEQN: u16 = 104;
    pub const UPDATE_DUPLICATING_PARAMETERS: u16 = 105;
    pub const ACTIVATE_PREDEFINED_RULES: u16 = 106;
    pub const DEACTIVATE_PREDEFINED_RULES: u16 = 107;
    pub const FAR_ID: u16 = 108;
    pub const QER_ID: u16 = 109;
    pub const OCI_FLAGS: u16 = 110;
    pub const PFCP_ASSOCIATION_RELEASE_REQUEST: u16 = 111;
    pub const GRACEFUL_RELEASE_PERIOD: u16 = 112;
    pub const PDN_TYPE: u16 = 113;
    pub const FAILED_RULE_ID: u16 = 114;
    pub const TIME_QUOTA_MECHANISM: u16 = 115;
    pub const USER_PLANE_IP_RESOURCE_INFORMATION: u16 = 116;
    pub const USER_PLANE_INACTIVITY_TIMER: u16 = 117;
    pub const AGGREGATED_URRS: u16 = 118;
    pub const MULTIPLIER: u16 = 119;
    pub const AGGREGATED_URR_ID: u16 = 120;
    pub const SUBSEQUENT_VOLUME_QUOTA: u16 = 121;
    pub const SUBSEQUENT_TIME_QUOTA: u16 = 122;
    pub const RQI: u16 = 123;
    pub const QFI: u16 = 124;
    pub const QUERY_URR_REFERENCE: u16 = 125;
    pub const ADDITIONAL_USAGE_REPORTS_INFORMATION: u16 = 126;
    pub const CREATE_TRAFFIC_ENDPOINT: u16 = 127;
    pub const CREATED_TRAFFIC_ENDPOINT: u16 = 128;
    pub const UPDATE_TRAFFIC_ENDPOINT: u16 = 129;
    pub const REMOVE_TRAFFIC_ENDPOINT: u16 = 130;
    pub const TRAFFIC_ENDPOINT_ID: u16 = 131;
    pub const ETHERNET_PACKET_FILTER: u16 = 132;
    pub const MAC_ADDRESS: u16 = 133;
    pub const C_TAG: u16 = 134;
    pub const S_TAG: u16 = 135;
    pub const ETHERTYPE: u16 = 136;
    pub const PROXYING: u16 = 137;
    pub const ETHERNET_FILTER_ID: u16 = 138;
    pub const ETHERNET_FILTER_PROPERTIES: u16 = 139;
    pub const SUGGESTED_BUFFERING_PACKETS_COUNT: u16 = 140;
    pub const USER_ID: u16 = 141;
    pub const ETHERNET_PDU_SESSION_INFORMATION: u16 = 142;
    pub const ETHERNET_TRAFFIC_INFORMATION: u16 = 143;
    pub const MAC_ADDRESSES_DETECTED: u16 = 144;
    pub const MAC_ADDRESSES_REMOVED: u16 = 145;
    pub const ETHERNET_INACTIVITY_TIMER: u16 = 146;
    pub const ADDITIONAL_MONITORING_TIME: u16 = 147;
    pub const EVENT_QUOTA: u16 = 148;
    pub const EVENT_THRESHOLD: u16 = 149;
    pub const SUBSEQUENT_EVENT_QUOTA: u16 = 150;
    pub const SUBSEQUENT_EVENT_THRESHOLD: u16 = 151;
    pub const TRACE_INFORMATION: u16 = 152;
    pub const FRAMED_ROUTE: u16 = 153;
    pub const FRAMED_ROUTING: u16 = 154;
    pub const FRAMED_IPV6_ROUTE: u16 = 155;
    pub const EVENT_TIME_STAMP: u16 = 156;
    pub const AVERAGING_WINDOW: u16 = 157;
    pub const PAGING_POLICY_INDICATOR: u16 = 158;
    pub const APN_DNN: u16 = 159;
    pub const TGPP_INTERFACE_TYPE: u16 = 160;
    pub const PFCPSRREQ_FLAGS: u16 = 161;
    pub const PFCPAUREQ_FLAGS: u16 = 162;
    pub const ACTIVATION_TIME: u16 = 163;
    pub const DEACTIVATION_TIME: u16 = 164;
    pub const CREATE_MAR: u16 = 165;
    pub const ACCESS_FORWARDING_ACTION_INFORMATION_1: u16 = 166;
    pub const ACCESS_FORWARDING_ACTION_INFORMATION_2: u16 = 167;
    pub const REMOVE_MAR: u16 = 168;
    pub const UPDATE_MAR: u16 = 169;
    pub const MAR_ID: u16 = 170;
    pub const STEERING_FUNCTIONALITY: u16 = 171;
    pub const STEERING_MODE: u16 = 172;
    pub const WEIGHT: u16 = 173;
    pub const PRIORITY: u16 = 174;
    pub const UPDATE_ACCESS_FORWARDING_ACTION_INFORMATION_1: u16 = 175;
    pub const UPDATE_ACCESS_FORWARDING_ACTION_INFORMATION_2: u16 = 176;
    pub const UE_IP_ADDRESS_POOL_IDENTITY: u16 = 177;
    pub const ALTERNATIVE_SMF_IP_ADDRESS: u16 = 178;
    pub const PACKET_REPLICATION_AND_DETECTION_CARRY_ON_INFORMATION: u16 = 179;
    pub const SMF_SET_ID: u16 = 180;
    pub const QUOTA_VALIDITY_TIME: u16 = 181;
    pub const NUMBER_OF_REPORTS: u16 = 182;
    pub const PFCP_SESSION_RETENTION_INFORMATION: u16 = 183;
    pub const PFCPASRSP_FLAGS: u16 = 184;
    pub const CP_PFCP_ENTITY_IP_ADDRESS: u16 = 185;
    pub const PFCPSEREQ_FLAGS: u16 = 186;
    pub const USER_PLANE_PATH_RECOVERY_REPORT: u16 = 187;
    pub const IP_MULTICAST_ADDRESSING_INFO: u16 = 188;
    pub const JOIN_IP_MULTICAST_INFORMATION: u16 = 189;
    pub const LEAVE_IP_MULTICAST_INFORMATION: u16 = 190;
    // NOTE (#321): every constant from here down was WRONG before #321. The table
    // omitted IP Multicast Address (191), so 191 onward was shifted by one, and
    // further omissions grew the shift to seven by 202 — e.g. TSC Management
    // Information within a Session Modification Request was declared as 193
    // (really Packet Rate Status) instead of 199. `S_NSSAI` was the only one of the
    // 65 with a caller, and it was live: `add_s_nssai` sent every 5GC session's
    // slice identity as IE 250, "DL Data Packets Size". Nothing in this tree reads
    // S-NSSAI over N4, which is why it went unnoticed. Pinned against
    // `nextgcore_pfcp::ie::IeType` by a test at the bottom of this file so it
    // cannot drift again.
    pub const IP_MULTICAST_ADDRESS: u16 = 191;
    pub const SOURCE_IP_ADDRESS: u16 = 192;
    pub const PACKET_RATE_STATUS: u16 = 193;
    pub const CREATE_BRIDGE_INFO_FOR_TSC: u16 = 194;
    pub const CREATED_BRIDGE_INFO_FOR_TSC: u16 = 195;
    pub const DS_TT_PORT_NUMBER: u16 = 196;
    pub const NW_TT_PORT_NUMBER: u16 = 197;
    pub const FIVEGS_USER_PLANE_NODE: u16 = 198;
    pub const TSC_MANAGEMENT_INFORMATION_WITHIN_SESSION_MODIFICATION_REQUEST: u16 = 199;
    pub const TSC_MANAGEMENT_INFORMATION_WITHIN_SESSION_MODIFICATION_RESPONSE: u16 = 200;
    pub const TSC_MANAGEMENT_INFORMATION_WITHIN_SESSION_REPORT_REQUEST: u16 = 201;
    pub const PORT_MANAGEMENT_INFORMATION_CONTAINER: u16 = 202;
    pub const CLOCK_DRIFT_CONTROL_INFORMATION: u16 = 203;
    pub const REQUESTED_CLOCK_DRIFT_INFORMATION: u16 = 204;
    pub const CLOCK_DRIFT_REPORT: u16 = 205;
    pub const TIME_DOMAIN_NUMBER: u16 = 206;
    pub const TIME_OFFSET_THRESHOLD: u16 = 207;
    pub const CUMULATIVE_RATE_RATIO_THRESHOLD: u16 = 208;
    pub const TIME_OFFSET_MEASUREMENT: u16 = 209;
    pub const CUMULATIVE_RATE_RATIO_MEASUREMENT: u16 = 210;
    pub const REMOVE_SRR: u16 = 211;
    pub const CREATE_SRR: u16 = 212;
    pub const UPDATE_SRR: u16 = 213;
    pub const SESSION_REPORT: u16 = 214;
    pub const SRR_ID: u16 = 215;
    pub const ACCESS_AVAILABILITY_CONTROL_INFORMATION: u16 = 216;
    pub const REQUESTED_ACCESS_AVAILABILITY_INFORMATION: u16 = 217;
    pub const ACCESS_AVAILABILITY_REPORT: u16 = 218;
    pub const ACCESS_AVAILABILITY_INFORMATION: u16 = 219;
    pub const PROVIDE_ATSSS_CONTROL_INFORMATION: u16 = 220;
    pub const ATSSS_CONTROL_PARAMETERS: u16 = 221;
    pub const MPTCP_CONTROL_INFORMATION: u16 = 222;
    pub const ATSSS_LL_CONTROL_INFORMATION: u16 = 223;
    pub const PMF_CONTROL_INFORMATION: u16 = 224;
    pub const MPTCP_PARAMETERS: u16 = 225;
    pub const ATSSS_LL_PARAMETERS: u16 = 226;
    pub const PMF_PARAMETERS: u16 = 227;
    pub const MPTCP_ADDRESS_INFORMATION: u16 = 228;
    pub const UE_LINK_SPECIFIC_IP_ADDRESS: u16 = 229;
    pub const PMF_ADDRESS_INFORMATION: u16 = 230;
    pub const ATSSS_LL_INFORMATION: u16 = 231;
    pub const DATA_NETWORK_ACCESS_IDENTIFIER: u16 = 232;
    pub const UE_IP_ADDRESS_POOL_INFORMATION: u16 = 233;
    pub const AVERAGE_PACKET_DELAY: u16 = 234;
    pub const MINIMUM_PACKET_DELAY: u16 = 235;
    pub const MAXIMUM_PACKET_DELAY: u16 = 236;
    pub const QOS_REPORT_TRIGGER: u16 = 237;
    pub const GTP_U_PATH_QOS_CONTROL_INFORMATION: u16 = 238;
    pub const GTP_U_PATH_QOS_REPORT: u16 = 239;
    pub const QOS_INFORMATION_IN_GTP_U_PATH_QOS_REPORT: u16 = 240;
    pub const GTP_U_PATH_INTERFACE_TYPE: u16 = 241;
    pub const QOS_MONITORING_PER_QOS_FLOW_CONTROL_INFORMATION: u16 = 242;
    pub const REQUESTED_QOS_MONITORING: u16 = 243;
    pub const REPORTING_FREQUENCY: u16 = 244;
    pub const PACKET_DELAY_THRESHOLDS: u16 = 245;
    pub const MINIMUM_WAIT_TIME: u16 = 246;
    pub const QOS_MONITORING_REPORT: u16 = 247;
    pub const QOS_MONITORING_MEASUREMENT: u16 = 248;
    pub const MT_EDT_CONTROL_INFORMATION: u16 = 249;
    pub const DL_DATA_PACKETS_SIZE: u16 = 250;
    pub const QER_CONTROL_INDICATIONS: u16 = 251;
    pub const PACKET_RATE_STATUS_REPORT: u16 = 252;
    pub const NF_INSTANCE_ID: u16 = 253;
    pub const ETHERNET_CONTEXT_INFORMATION: u16 = 254;
    pub const REDUNDANT_TRANSMISSION_PARAMETERS: u16 = 255;
    pub const UPDATED_PDR: u16 = 256;
    pub const S_NSSAI: u16 = 257;
    pub const IP_VERSION: u16 = 258;
    pub const PFCPASREQ_FLAGS: u16 = 259;
    pub const DATA_STATUS: u16 = 260;
    pub const PROVIDE_RDS_CONFIGURATION_INFORMATION: u16 = 261;
    pub const RDS_CONFIGURATION_INFORMATION: u16 = 262;
    /// TS 29.244 §8.2.182, the UMIC (#321).
    pub const USER_PLANE_NODE_MANAGEMENT_INFORMATION_CONTAINER: u16 = 266;
}

// ============================================================================
// PFCP Modify Flags
// ============================================================================

/// PFCP modify flags for session modification requests
pub mod modify_flags {
    pub const CREATE: u64 = 1 << 0;
    pub const REMOVE: u64 = 1 << 1;
    pub const ACTIVATE: u64 = 1 << 2;
    pub const DEACTIVATE: u64 = 1 << 3;
    pub const DL_ONLY: u64 = 1 << 4;
    pub const UL_ONLY: u64 = 1 << 5;
    pub const INDIRECT: u64 = 1 << 6;
    pub const END_MARKER: u64 = 1 << 7;
    pub const TFT_NEW: u64 = 1 << 8;
    pub const TFT_ADD: u64 = 1 << 9;
    pub const TFT_REPLACE: u64 = 1 << 10;
    pub const TFT_DELETE: u64 = 1 << 11;
    pub const EPC_TFT_UPDATE: u64 = 1 << 12;
    pub const OUTER_HEADER_REMOVAL: u64 = 1 << 13;
    pub const QOS_MODIFY: u64 = 1 << 14;
    pub const EPC_QOS_UPDATE: u64 = 1 << 15;
    pub const URR_MEAS_METHOD: u64 = 1 << 16;
    pub const URR_REPORT_TRIGGER: u64 = 1 << 17;
    pub const URR_VOLUME_THRESH: u64 = 1 << 18;
    pub const URR_VOLUME_QUOTA: u64 = 1 << 19;
    pub const URR_TIME_THRESH: u64 = 1 << 20;
    pub const URR_TIME_QUOTA: u64 = 1 << 21;
    pub const URR_QUOTA_VALIDITY_TIME: u64 = 1 << 22;
    pub const SESSION: u64 = 1 << 23;
    pub const ERROR_INDICATION: u64 = 1 << 24;
    pub const HOME_ROUTED_ROAMING: u64 = 1 << 25;
    pub const XN_HANDOVER: u64 = 1 << 26;
    pub const N2_HANDOVER: u64 = 1 << 27;
    pub const FROM_ACTIVATING: u64 = 1 << 28;
    pub const RESTORATION_INDICATION: u64 = 1 << 29;
    /// Re-provision the Measurement Period on an Update URR (#80).
    ///
    /// Its own flag rather than folded into `URR_TIME_THRESH`, because TS 29.244 Table
    /// 7.5.4.1-1 makes each URR member independently modifiable — and sharing a flag
    /// would have a caller re-thresholding a rule silently restate (or clear) its
    /// reporting cadence.
    pub const URR_MEASUREMENT_PERIOD: u64 = 1 << 30;
}

// ============================================================================
// PFCP Delete Triggers
// ============================================================================

/// PFCP delete triggers
pub mod delete_trigger {
    pub const LOCAL_INITIATED: i32 = 1;
    pub const UE_REQUESTED: i32 = 2;
    pub const AMF_UPDATE_SM_CONTEXT: i32 = 3;
    pub const AMF_RELEASE_SM_CONTEXT: i32 = 4;
    pub const PCF_INITIATED: i32 = 5;
}

// ============================================================================
// PFCP Interface Types
// ============================================================================

/// PFCP source/destination interface types
pub mod interface {
    pub const ACCESS: u8 = 0;
    pub const CORE: u8 = 1;
    pub const SGI_LAN_N6_LAN: u8 = 2;
    pub const CP_FUNCTION: u8 = 3;
    pub const LI_FUNCTION: u8 = 4;
    pub const N6_LAN: u8 = 5;
}

// ============================================================================
// PFCP Apply Action Flags
// ============================================================================

/// PFCP apply action flags
/// The [`apply_action`] flags of an Apply Action IE value (TS 29.244 §8.2.26),
/// read by the same library codec [`PfcpMessageBuilder::add_apply_action`] writes
/// with (#1008): octet 5 first. A one-octet value is octet 5.
pub fn decode_apply_action(value: &[u8]) -> u16 {
    nextgcore_pfcp::types::ApplyAction::decode_ie(value).encode()
}

pub mod apply_action {
    pub const DROP: u16 = 1 << 0;
    pub const FORW: u16 = 1 << 1;
    pub const BUFF: u16 = 1 << 2;
    pub const NOCP: u16 = 1 << 3;
    pub const DUPL: u16 = 1 << 4;
    pub const IPMA: u16 = 1 << 5;
    pub const IPMD: u16 = 1 << 6;
    pub const DFRT: u16 = 1 << 7;
    pub const EDRT: u16 = 1 << 8;
    pub const BDPN: u16 = 1 << 9;
    pub const DDPN: u16 = 1 << 10;
}

// ============================================================================
// PFCP Message Builder
// ============================================================================

/// PFCP message builder
#[derive(Debug, Clone, Default)]
pub struct PfcpMessageBuilder {
    buffer: BytesMut,
}

impl PfcpMessageBuilder {
    /// Create a new PFCP message builder
    pub fn new() -> Self {
        Self {
            buffer: BytesMut::with_capacity(4096),
        }
    }

    /// Create with specific capacity
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            buffer: BytesMut::with_capacity(capacity),
        }
    }

    /// Get the current length
    pub fn len(&self) -> usize {
        self.buffer.len()
    }

    /// Check if empty
    pub fn is_empty(&self) -> bool {
        self.buffer.is_empty()
    }

    /// Clear the buffer
    pub fn clear(&mut self) {
        self.buffer.clear();
    }

    /// Build and return the message bytes
    pub fn build(self) -> Vec<u8> {
        self.buffer.to_vec()
    }

    /// Add a TLV IE (Type-Length-Value)
    pub fn add_tlv(&mut self, ie_type: u16, value: &[u8]) -> &mut Self {
        self.buffer.put_u16(ie_type);
        self.buffer.put_u16(value.len() as u16);
        self.buffer.put_slice(value);
        self
    }

    /// Add a u8 IE
    pub fn add_u8(&mut self, ie_type: u16, value: u8) -> &mut Self {
        self.add_tlv(ie_type, &[value])
    }

    /// Add a u16 IE
    pub fn add_u16(&mut self, ie_type: u16, value: u16) -> &mut Self {
        self.add_tlv(ie_type, &value.to_be_bytes())
    }

    /// Add a u32 IE
    pub fn add_u32(&mut self, ie_type: u16, value: u32) -> &mut Self {
        self.add_tlv(ie_type, &value.to_be_bytes())
    }

    /// Add a u64 IE
    pub fn add_u64(&mut self, ie_type: u16, value: u64) -> &mut Self {
        self.add_tlv(ie_type, &value.to_be_bytes())
    }

    /// Add Node ID IE
    /// Add a pre-encoded Node ID IE value (must already start with the
    /// Node ID Type octet per TS 29.244 8.2.38).
    pub fn add_node_id(&mut self, node_id: &[u8]) -> &mut Self {
        self.add_tlv(pfcp_ie::NODE_ID, node_id)
    }

    /// Add an IPv4 Node ID IE (TS 29.244 8.2.38: type octet 0 = IPv4,
    /// followed by the 4 address octets).
    pub fn add_node_id_ipv4(&mut self, ip: [u8; 4]) -> &mut Self {
        let mut value = [0u8; 5];
        value[0] = 0; // Node ID Type = IPv4 address
        value[1..5].copy_from_slice(&ip);
        self.add_tlv(pfcp_ie::NODE_ID, &value)
    }

    /// Add F-SEID IE
    pub fn add_f_seid(
        &mut self,
        seid: u64,
        ipv4: Option<[u8; 4]>,
        ipv6: Option<[u8; 16]>,
    ) -> &mut Self {
        let mut value = BytesMut::new();
        let mut flags: u8 = 0;

        if ipv6.is_some() {
            flags |= 0x01; // V6 flag
        }
        if ipv4.is_some() {
            flags |= 0x02; // V4 flag
        }

        value.put_u8(flags);
        value.put_u64(seid);

        if let Some(addr) = ipv4 {
            value.put_slice(&addr);
        }
        if let Some(addr) = ipv6 {
            value.put_slice(&addr);
        }

        self.add_tlv(pfcp_ie::F_SEID, &value)
    }

    /// Add PDR ID IE
    pub fn add_pdr_id(&mut self, pdr_id: u16) -> &mut Self {
        self.add_u16(pfcp_ie::PDR_ID, pdr_id)
    }

    /// Add FAR ID IE
    pub fn add_far_id(&mut self, far_id: u32) -> &mut Self {
        self.add_u32(pfcp_ie::FAR_ID, far_id)
    }

    /// Add URR ID IE
    pub fn add_urr_id(&mut self, urr_id: u32) -> &mut Self {
        self.add_u32(pfcp_ie::URR_ID, urr_id)
    }

    /// Add QER ID IE
    pub fn add_qer_id(&mut self, qer_id: u32) -> &mut Self {
        self.add_u32(pfcp_ie::QER_ID, qer_id)
    }

    /// Add BAR ID IE
    pub fn add_bar_id(&mut self, bar_id: u8) -> &mut Self {
        self.add_u8(pfcp_ie::BAR_ID, bar_id)
    }

    /// Add Cause IE
    pub fn add_cause(&mut self, cause: PfcpCause) -> &mut Self {
        self.add_u8(pfcp_ie::CAUSE, cause as u8)
    }

    /// Add Cause IE from raw u8 value
    pub fn add_cause_raw(&mut self, cause: u8) -> &mut Self {
        self.add_u8(pfcp_ie::CAUSE, cause)
    }

    /// Add Precedence IE
    pub fn add_precedence(&mut self, precedence: u32) -> &mut Self {
        self.add_u32(pfcp_ie::PRECEDENCE, precedence)
    }

    /// Add Source Interface IE
    pub fn add_source_interface(&mut self, interface: u8) -> &mut Self {
        self.add_u8(pfcp_ie::SOURCE_INTERFACE, interface)
    }

    /// Add Transport Level Marking IE (TS 29.244 §8.2.12), a null one for `None`: the
    /// FAR then has none (§5.6.3).
    pub fn add_transport_level_marking(&mut self, dscp: Option<u8>) -> &mut Self {
        use nextgcore_pfcp::qos_monitoring::{TransportLevelMarking, TypedIe};
        let mut value = bytes::BytesMut::new();
        if let Some(dscp) = dscp {
            TransportLevelMarking::from_dscp(dscp).encode_value(&mut value);
        }
        self.add_tlv(pfcp_ie::TRANSPORT_LEVEL_MARKING, &value)
    }

    /// Add Destination Interface IE
    pub fn add_destination_interface(&mut self, interface: u8) -> &mut Self {
        self.add_u8(pfcp_ie::DESTINATION_INTERFACE, interface)
    }

    /// Add Apply Action IE
    /// Add Apply Action IE (TS 29.244 §8.2.26). `action` is a set of [`apply_action`]
    /// flags, octet 5 in the low byte and octet 6 in the high byte, the numbering of
    /// the library's `ApplyAction`; its codec writes octet 5 first.
    ///
    /// #1008: this wrote the `u16` big-endian, so octet 5 went out second: FORW
    /// arrived as BDPN and BUFF|NOCP as DDPN|FSSM, and a conformant UPF saw no
    /// forwarding action at all. upfd decoded the same swapped way, so the pair
    /// worked and nothing noticed.
    pub fn add_apply_action(&mut self, action: u16) -> &mut Self {
        nextgcore_pfcp::types::ApplyAction::decode(action).encode_ie(&mut self.buffer);
        self
    }

    /// Add PDN Type IE
    pub fn add_pdn_type(&mut self, pdn_type: u8) -> &mut Self {
        self.add_u8(pfcp_ie::PDN_TYPE, pdn_type)
    }

    /// Add QFI IE
    pub fn add_qfi(&mut self, qfi: u8) -> &mut Self {
        self.add_u8(pfcp_ie::QFI, qfi)
    }

    /// Add APN/DNN IE
    pub fn add_apn_dnn(&mut self, apn: &str) -> &mut Self {
        // Build FQDN format
        let mut fqdn = Vec::new();
        for label in apn.split('.') {
            fqdn.push(label.len() as u8);
            fqdn.extend_from_slice(label.as_bytes());
        }
        self.add_tlv(pfcp_ie::APN_DNN, &fqdn)
    }

    /// Add S-NSSAI IE
    pub fn add_s_nssai(&mut self, sst: u8, sd: Option<u32>) -> &mut Self {
        let mut value = BytesMut::new();
        value.put_u8(sst);
        if let Some(sd_val) = sd {
            // SD is 3 bytes
            value.put_u8((sd_val >> 16) as u8);
            value.put_u8((sd_val >> 8) as u8);
            value.put_u8(sd_val as u8);
        }
        self.add_tlv(pfcp_ie::S_NSSAI, &value)
    }

    /// Add User ID IE
    pub fn add_user_id(
        &mut self,
        imsi: Option<&[u8]>,
        imeisv: Option<&[u8]>,
        msisdn: Option<&[u8]>,
    ) -> &mut Self {
        let mut value = BytesMut::new();
        let mut flags: u8 = 0;

        if imsi.is_some() {
            flags |= 0x01; // IMSIF
        }
        if imeisv.is_some() {
            flags |= 0x02; // IMEIF
        }
        if msisdn.is_some() {
            flags |= 0x04; // MSISDNF
        }

        value.put_u8(flags);

        if let Some(id) = imsi {
            value.put_u8(id.len() as u8);
            value.put_slice(id);
        }
        if let Some(id) = imeisv {
            value.put_u8(id.len() as u8);
            value.put_slice(id);
        }
        if let Some(id) = msisdn {
            value.put_u8(id.len() as u8);
            value.put_slice(id);
        }

        self.add_tlv(pfcp_ie::USER_ID, &value)
    }

    /// Add PFCPSEREQ Flags IE (Session Establishment Request Flags)
    pub fn add_pfcpsereq_flags(&mut self, restoration_indication: bool) -> &mut Self {
        let mut flags: u8 = 0;
        if restoration_indication {
            flags |= 0x01;
        }
        self.add_u8(pfcp_ie::PFCPSEREQ_FLAGS, flags)
    }

    /// Add Outer Header Removal IE
    pub fn add_outer_header_removal(&mut self, description: u8) -> &mut Self {
        self.add_u8(pfcp_ie::OUTER_HEADER_REMOVAL, description)
    }

    /// Add F-TEID IE
    ///
    /// With `choose_id` the UP function is asked to CHOOSE the F-TEID (TS 29.244 §8.2.3):
    /// CH and CHID are set, the TEID and address fields are absent ("If the CH bit is set
    /// to 1, TEID, IPv4 address and IPv6 address fields shall not be present"), V4 / V6
    /// name the address family to choose from (`ipv4` / `ipv6` being `Some`, their value
    /// unused), and PDRs sharing a CHOOSE ID get the same F-TEID (§5.5.3).
    pub fn add_f_teid(
        &mut self,
        teid: u32,
        ipv4: Option<[u8; 4]>,
        ipv6: Option<[u8; 16]>,
        choose_id: Option<u8>,
    ) -> &mut Self {
        let mut value = BytesMut::new();
        if let Some(id) = choose_id {
            // #982: V4 (0x01) / V6 (0x02), CH (0x04), CHID (0x08), then the CHOOSE ID.
            let flags = u8::from(ipv4.is_some()) | (u8::from(ipv6.is_some()) << 1) | 0x0C;
            value.put_u8(flags);
            value.put_u8(id);
            return self.add_tlv(pfcp_ie::F_TEID, &value);
        }
        let mut flags: u8 = 0;

        // TS 29.244 §8.2.3 Fig 8.2.3-1, octet 5: Bit1=V4 (0x01), Bit2=V6 (0x02),
        // Bit3=CH (0x04), Bit4=CHID (0x08). NOTE: this bit order is SPECIFIC to
        // F-TEID. It is the OPPOSITE of F-SEID (§8.2.37) and UE IP Address
        // (§8.2.62), which both use Bit1=V6/Bit2=V4 — do not "harmonize" them.
        if ipv4.is_some() {
            flags |= 0x01; // V4 flag (Bit1)
        }
        if ipv6.is_some() {
            flags |= 0x02; // V6 flag (Bit2)
        }

        value.put_u8(flags);
        value.put_u32(teid);

        if let Some(addr) = ipv4 {
            value.put_slice(&addr);
        }
        if let Some(addr) = ipv6 {
            value.put_slice(&addr);
        }

        self.add_tlv(pfcp_ie::F_TEID, &value)
    }

    /// Add UE IP Address IE
    ///
    /// TS 29.244 §8.2.62, octet 5: Bit1 = V6 (0x01), Bit2 = V4 (0x02),
    /// Bit3 = S/D (0x04) with 0 = Source and 1 = Destination (the S/D flag
    /// is only meaningful in a PDI). A UL PDR (PDI source-interface =
    /// Access) carries the UE IP as the packet SOURCE, so its S/D bit MUST
    /// be 0; a DL PDR carries it as the DESTINATION, so its S/D bit is 1.
    //
    // TODO(follow-up refactor, out of WSB-2 batch scope): converge the
    // smfd/upfd inline PFCP builders onto the shared
    // libs/nextgcore-pfcp UeIpAddress codec instead of hand-rolling the
    // IE here.
    pub fn add_ue_ip_address(
        &mut self,
        ipv4: Option<[u8; 4]>,
        ipv6: Option<[u8; 16]>,
        source: bool,
        destination: bool,
    ) -> &mut Self {
        let mut value = BytesMut::new();
        let mut flags: u8 = 0;

        if ipv6.is_some() {
            flags |= 0x01; // V6 flag
        }
        if ipv4.is_some() {
            flags |= 0x02; // V4 flag
        }
        // S/D flag = 0 for source (TS 29.244 §8.2.62): the bit stays CLEAR.
        debug_assert!(
            !(source && destination),
            "UE IP Address S/D flag: source and destination are mutually exclusive"
        );
        if destination {
            flags |= 0x04; // S/D flag = 1 for destination
        }

        value.put_u8(flags);

        if let Some(addr) = ipv4 {
            value.put_slice(&addr);
        }
        if let Some(addr) = ipv6 {
            value.put_slice(&addr);
        }

        self.add_tlv(pfcp_ie::UE_IP_ADDRESS, &value)
    }

    /// Add Outer Header Creation IE
    pub fn add_outer_header_creation(
        &mut self,
        description: u16,
        teid: u32,
        ipv4: Option<[u8; 4]>,
        ipv6: Option<[u8; 16]>,
    ) -> &mut Self {
        let mut value = BytesMut::new();
        value.put_u16(description);
        value.put_u32(teid);

        if let Some(addr) = ipv4 {
            value.put_slice(&addr);
        }
        if let Some(addr) = ipv6 {
            value.put_slice(&addr);
        }

        self.add_tlv(pfcp_ie::OUTER_HEADER_CREATION, &value)
    }

    /// Add MBR (Maximum Bit Rate) IE. `uplink`/`downlink` are in bit/s; the
    /// TS 29.244 §8.2.8 field is kbit/s (5 octets each), so convert (round up).
    pub fn add_mbr(&mut self, uplink: u64, downlink: u64) -> &mut Self {
        let mut value = BytesMut::new();
        value.put_slice(&kbps_field(uplink));
        value.put_slice(&kbps_field(downlink));
        self.add_tlv(pfcp_ie::MBR, &value)
    }

    /// Add GBR (Guaranteed Bit Rate) IE. `uplink`/`downlink` are in bit/s; the
    /// TS 29.244 §8.2.9 field is kbit/s (5 octets each), so convert (round up).
    pub fn add_gbr(&mut self, uplink: u64, downlink: u64) -> &mut Self {
        let mut value = BytesMut::new();
        value.put_slice(&kbps_field(uplink));
        value.put_slice(&kbps_field(downlink));
        self.add_tlv(pfcp_ie::GBR, &value)
    }

    /// Add Gate Status IE
    pub fn add_gate_status(&mut self, dl_gate: u8, ul_gate: u8) -> &mut Self {
        let value = (dl_gate & 0x03) | ((ul_gate & 0x03) << 2);
        self.add_u8(pfcp_ie::GATE_STATUS, value)
    }

    /// Add Measurement Method IE
    pub fn add_measurement_method(
        &mut self,
        duration: bool,
        volume: bool,
        event: bool,
    ) -> &mut Self {
        let mut flags: u8 = 0;
        if duration {
            flags |= 0x01;
        }
        if volume {
            flags |= 0x02;
        }
        if event {
            flags |= 0x04;
        }
        self.add_u8(pfcp_ie::MEASUREMENT_METHOD, flags)
    }

    /// Add Reporting Triggers IE
    pub fn add_reporting_triggers(&mut self, triggers: u32) -> &mut Self {
        // Reporting triggers is a 3-byte field
        let mut value = BytesMut::new();
        value.put_u8((triggers >> 16) as u8);
        value.put_u8((triggers >> 8) as u8);
        value.put_u8(triggers as u8);
        self.add_tlv(pfcp_ie::REPORTING_TRIGGERS, &value)
    }

    /// Add Volume Threshold IE
    pub fn add_volume_threshold(
        &mut self,
        total: Option<u64>,
        uplink: Option<u64>,
        downlink: Option<u64>,
    ) -> &mut Self {
        let mut value = BytesMut::new();
        let mut flags: u8 = 0;

        if total.is_some() {
            flags |= 0x01;
        }
        if uplink.is_some() {
            flags |= 0x02;
        }
        if downlink.is_some() {
            flags |= 0x04;
        }

        value.put_u8(flags);

        if let Some(v) = total {
            value.put_u64(v);
        }
        if let Some(v) = uplink {
            value.put_u64(v);
        }
        if let Some(v) = downlink {
            value.put_u64(v);
        }

        self.add_tlv(pfcp_ie::VOLUME_THRESHOLD, &value)
    }

    /// Add Volume Quota IE
    pub fn add_volume_quota(
        &mut self,
        total: Option<u64>,
        uplink: Option<u64>,
        downlink: Option<u64>,
    ) -> &mut Self {
        let mut value = BytesMut::new();
        let mut flags: u8 = 0;

        if total.is_some() {
            flags |= 0x01;
        }
        if uplink.is_some() {
            flags |= 0x02;
        }
        if downlink.is_some() {
            flags |= 0x04;
        }

        value.put_u8(flags);

        if let Some(v) = total {
            value.put_u64(v);
        }
        if let Some(v) = uplink {
            value.put_u64(v);
        }
        if let Some(v) = downlink {
            value.put_u64(v);
        }

        self.add_tlv(pfcp_ie::VOLUME_QUOTA, &value)
    }

    /// Add Time Threshold IE
    pub fn add_time_threshold(&mut self, seconds: u32) -> &mut Self {
        self.add_u32(pfcp_ie::TIME_THRESHOLD, seconds)
    }

    /// Add Time Quota IE
    pub fn add_time_quota(&mut self, seconds: u32) -> &mut Self {
        self.add_u32(pfcp_ie::TIME_QUOTA, seconds)
    }

    /// Add Quota Validity Time IE
    pub fn add_quota_validity_time(&mut self, seconds: u32) -> &mut Self {
        self.add_u32(pfcp_ie::QUOTA_VALIDITY_TIME, seconds)
    }

    /// Add Redirect Information IE with a URL (TS 29.244 §8.2.20)
    pub fn add_redirect_url(&mut self, url: &str) -> &mut Self {
        const URL: u8 = 2;
        let length = (url.len() as u16).to_be_bytes();
        let value = [&[URL], &length[..], url.as_bytes()].concat();
        self.add_tlv(pfcp_ie::REDIRECT_INFORMATION, &value)
    }

    /// Add SDF Filter IE
    pub fn add_sdf_filter(
        &mut self,
        flow_description: Option<&str>,
        tos_traffic_class: Option<u16>,
        security_param_index: Option<u32>,
        flow_label: Option<u32>,
        sdf_filter_id: Option<u32>,
    ) -> &mut Self {
        let mut value = BytesMut::new();
        let mut flags: u8 = 0;

        if flow_description.is_some() {
            flags |= 0x01; // FD
        }
        if tos_traffic_class.is_some() {
            flags |= 0x02; // TTC
        }
        if security_param_index.is_some() {
            flags |= 0x04; // SPI
        }
        if flow_label.is_some() {
            flags |= 0x08; // FL
        }
        if sdf_filter_id.is_some() {
            flags |= 0x10; // BID
        }

        value.put_u8(flags);
        value.put_u8(0); // Spare

        if let Some(fd) = flow_description {
            let fd_bytes = fd.as_bytes();
            value.put_u16(fd_bytes.len() as u16);
            value.put_slice(fd_bytes);
        }
        if let Some(ttc) = tos_traffic_class {
            value.put_u16(ttc);
        }
        if let Some(spi) = security_param_index {
            value.put_u32(spi);
        }
        if let Some(fl) = flow_label {
            // Flow label is 3 bytes
            value.put_u8((fl >> 16) as u8);
            value.put_u8((fl >> 8) as u8);
            value.put_u8(fl as u8);
        }
        if let Some(bid) = sdf_filter_id {
            value.put_u32(bid);
        }

        self.add_tlv(pfcp_ie::SDF_FILTER, &value)
    }
}

// ============================================================================
// Session Establishment Request Builder
// ============================================================================

/// Build PFCP Session Establishment Request
/// Port of smf_n4_build_session_establishment_request
pub fn build_session_establishment_request(
    smf_n4_seid: u64,
    node_id: &[u8],
    local_addr_v4: Option<[u8; 4]>,
    local_addr_v6: Option<[u8; 16]>,
    pdn_type: Option<u8>,
    apn_dnn: Option<&str>,
    s_nssai: Option<(u8, Option<u32>)>,
    user_id: Option<(&[u8], Option<&[u8]>, Option<&[u8]>)>,
    restoration_indication: bool,
) -> Vec<u8> {
    let mut builder = PfcpMessageBuilder::new();

    // Node ID
    builder.add_node_id(node_id);

    // F-SEID
    builder.add_f_seid(smf_n4_seid, local_addr_v4, local_addr_v6);

    // PDN Type
    if let Some(pdn) = pdn_type {
        builder.add_pdn_type(pdn);
    }

    // User ID
    if let Some((imsi, imeisv, msisdn)) = user_id {
        builder.add_user_id(Some(imsi), imeisv, msisdn);
    }

    // APN/DNN
    if let Some(apn) = apn_dnn {
        builder.add_apn_dnn(apn);
    }

    // S-NSSAI (5GC only)
    if let Some((sst, sd)) = s_nssai {
        builder.add_s_nssai(sst, sd);
    }

    // Restoration Indication
    if restoration_indication {
        builder.add_pfcpsereq_flags(true);
    }

    builder.build()
}

/// Session modification request parameters
#[derive(Debug, Clone, Default)]
pub struct SessionModificationParams {
    /// PDRs to create
    pub create_pdrs: Vec<PdrParams>,
    /// PDRs to update (pdr_id, outer_header_removal)
    pub update_pdrs: Vec<(u16, Option<u8>)>,
    /// PDRs to update with a whole new body: the Update PDR carries the PDR's full IE
    /// set, its PDI included (TS 29.244 Table 7.5.4.2-1), so a dedicated EPS bearer's
    /// downlink SDF filters can change in place (#619).
    pub replace_pdrs: Vec<PdrParams>,
    /// PDRs to remove
    pub remove_pdr_ids: Vec<u16>,
    /// FARs to create
    pub create_fars: Vec<FarParams>,
    /// FARs to update-activate (far_id, dst_if, outer_header_creation, send_end_marker)
    pub update_fars_activate: Vec<(
        u32,
        u8,
        Option<(u16, u32, Option<[u8; 4]>, Option<[u8; 16]>)>,
        bool,
    )>,
    /// The DSCP of FARs, activated by this message or already there (far_id, DSCP), in
    /// their Transport Level Marking (#2757, TS 29.244 §5.4.13). `None` removes it.
    pub far_dscp: Vec<(u32, Option<u8>)>,
    /// FARs to update-deactivate
    pub update_fars_deactivate: Vec<u32>,
    /// FARs whose Apply Action alone is updated (far_id, [`apply_action`] flags):
    /// #1707's step 3c policy toward a UE the AMF reported unreachable.
    pub update_fars_apply_action: Vec<(u32, u16)>,
    /// The BAR to create, with nothing but its ID (#3241).
    pub create_bar: Option<u8>,
    /// FARs that get a BAR (far_id, bar_id).
    pub far_bars: Vec<(u32, u8)>,
    /// The DL Buffering Duration of a BAR (bar_id, octet 5 of TS 29.244 §8.2.29).
    pub buffering_duration: Option<(u8, u8)>,
    /// FARs to remove
    pub remove_far_ids: Vec<u32>,
    /// QERs to create
    pub create_qers: Vec<QerParams>,
    /// QERs to update
    pub update_qers: Vec<QerParams>,
    /// QERs to remove
    pub remove_qer_ids: Vec<u32>,
    /// URRs to create
    pub create_urrs: Vec<UrrParams>,
    /// URRs to update (params, modify_flags)
    pub update_urrs: Vec<(UrrParams, u64)>,
    /// URRs to remove
    pub remove_urr_ids: Vec<u32>,
    /// URRs whose usage the answer is to report (Query URR, Table 7.5.4.10-1), #3157.
    pub query_urr_ids: Vec<u32>,
    /// PDRs of which only the URR IDs are replaced (pdr_id, urr_ids), #3157.
    pub update_pdr_urrs: Vec<(u16, Vec<u32>)>,
    /// PDRs of which only the QER IDs are replaced (pdr_id, qer_ids), #2741.
    pub update_pdr_qers: Vec<(u16, Vec<u32>)>,
    /// PDRs of which only the FAR is replaced (pdr_id, far_id), #3801.
    pub update_pdr_fars: Vec<(u16, u32)>,
    /// TSC Management Information IEs (IE 199, TS 29.244 §7.5.4.18), #321.
    ///
    /// The codec lives in `nextgcore-pfcp`; this builder emits its bytes under the
    /// carrier IE type, so there is ONE encoder for the containers even though this
    /// crate builds its messages with a raw TLV builder rather than the library's
    /// typed messages.
    pub tsc_management_info: Vec<nextgcore_pfcp::types::TscManagementInformation>,
    /// #1390: SRRs to create (TS 29.244 Table 7.5.2.9-1): an SRR ID and its QoS
    /// Monitoring per QoS flow Control Information IEs (IE 242).
    pub create_srrs: Vec<(
        u8,
        Vec<nextgcore_pfcp::qos_monitoring::QosMonitoringPerQosFlowControlInformation>,
    )>,
    /// #1390: SRRs to remove (Table 7.5.4.19-1), by SRR ID.
    pub remove_srr_ids: Vec<u8>,
    /// #1390 review: SRRs to update (Table 7.5.4.20-1): an SRR ID and the QoS
    /// Monitoring per QoS flow Control Information IEs that replace its own.
    pub update_srrs: Vec<(
        u8,
        Vec<nextgcore_pfcp::qos_monitoring::QosMonitoringPerQosFlowControlInformation>,
    )>,
    /// #2208: Update PDRs carrying only Transport Delay Reporting (IE 271, TS
    /// 29.244 Table 7.5.4.2-1, "present if Transport Delay Reporting is to be
    /// activated or deactivated"): `Some` activates it with that preceding UL
    /// GTP-U peer, `None` deactivates it (the IE with no value).
    pub update_pdr_transport_delay: Vec<(
        u16,
        Option<nextgcore_pfcp::qos_monitoring::TransportDelayReporting>,
    )>,
}

/// The Remote GTP-U Peer (TS 29.244 §8.2.70) of GTP-U peer `ip`, by address only.
pub fn remote_gtpu_peer(ip: std::net::IpAddr) -> nextgcore_pfcp::types::RemoteGtpUPeer {
    let mut p = nextgcore_pfcp::types::RemoteGtpUPeer::default();
    match ip.to_canonical() {
        std::net::IpAddr::V4(v4) => p.ipv4 = Some(v4.octets()),
        std::net::IpAddr::V6(v6) => p.ipv6 = Some(v6.octets()),
    }
    p
}

/// An Update PDR (TS 29.244 Table 7.5.4.2-1) with the PDR ID and Transport Delay
/// Reporting only (#2208): the IE 271 of `tdr`, or an IE 271 with no value to
/// deactivate it.
pub fn build_update_pdr_transport_delay(
    pdr_id: u16,
    tdr: Option<&nextgcore_pfcp::qos_monitoring::TransportDelayReporting>,
) -> Vec<u8> {
    use nextgcore_pfcp::qos_monitoring::TypedIe;
    let mut builder = PfcpMessageBuilder::new();
    builder.add_pdr_id(pdr_id);
    let mut body = builder.build();
    match tdr {
        Some(t) => {
            let mut v = bytes::BytesMut::new();
            t.encode_ie(&mut v);
            body.extend_from_slice(&v);
        }
        None => {
            body.extend_from_slice(
                &(nextgcore_pfcp::ie::IeType::TransportDelayReporting as u16).to_be_bytes(),
            );
            body.extend_from_slice(&0u16.to_be_bytes());
        }
    }
    body
}

/// Build PFCP Session Modification Request
/// Port of smf_n4_build_session_modification_request
pub fn build_session_modification_request(params: &SessionModificationParams) -> Vec<u8> {
    let mut builder = PfcpMessageBuilder::new();

    // Create PDRs
    for pdr in &params.create_pdrs {
        let pdr_bytes = build_create_pdr(pdr);
        builder.add_tlv(pfcp_ie::CREATE_PDR, &pdr_bytes);
    }

    // Update PDRs
    for (pdr_id, ohr) in &params.update_pdrs {
        let pdr_bytes = build_update_pdr(*pdr_id, *ohr);
        builder.add_tlv(pfcp_ie::UPDATE_PDR, &pdr_bytes);
    }

    for (pdr_id, urr_ids) in &params.update_pdr_urrs {
        let mut pdr = PfcpMessageBuilder::new();
        pdr.add_pdr_id(*pdr_id);
        for urr_id in urr_ids {
            pdr.add_urr_id(*urr_id);
        }
        builder.add_tlv(pfcp_ie::UPDATE_PDR, &pdr.build());
    }

    for (pdr_id, qer_ids) in &params.update_pdr_qers {
        let mut pdr = PfcpMessageBuilder::new();
        pdr.add_pdr_id(*pdr_id);
        for qer_id in qer_ids {
            pdr.add_qer_id(*qer_id);
        }
        builder.add_tlv(pfcp_ie::UPDATE_PDR, &pdr.build());
    }

    for (pdr_id, far_id) in &params.update_pdr_fars {
        let mut pdr = PfcpMessageBuilder::new();
        pdr.add_pdr_id(*pdr_id).add_far_id(*far_id);
        builder.add_tlv(pfcp_ie::UPDATE_PDR, &pdr.build());
    }

    for pdr in &params.replace_pdrs {
        builder.add_tlv(pfcp_ie::UPDATE_PDR, &build_create_pdr(pdr));
    }

    for (pdr_id, tdr) in &params.update_pdr_transport_delay {
        builder.add_tlv(
            pfcp_ie::UPDATE_PDR,
            &build_update_pdr_transport_delay(*pdr_id, tdr.as_ref()),
        );
    }

    // Remove PDRs
    for pdr_id in &params.remove_pdr_ids {
        let pdr_bytes = build_remove_pdr(*pdr_id);
        builder.add_tlv(pfcp_ie::REMOVE_PDR, &pdr_bytes);
    }

    // Create FARs
    for far in &params.create_fars {
        let dscp = params.far_dscp.iter().find(|(id, _)| *id == far.far_id);
        let far_bytes = build_create_far_marked(far, dscp.and_then(|(_, dscp)| *dscp));
        builder.add_tlv(pfcp_ie::CREATE_FAR, &far_bytes);
    }

    // Update FARs (activate)
    for (far_id, dst_if, ohc, send_em) in &params.update_fars_activate {
        let dscp = params.far_dscp.iter().find(|(id, _)| id == far_id);
        let dscp = dscp.map(|(_, dscp)| *dscp);
        let far_bytes = build_update_far_activate(*far_id, *dst_if, *ohc, *send_em, dscp);
        builder.add_tlv(pfcp_ie::UPDATE_FAR, &far_bytes);
    }

    // Update FARs (Transport Level Marking only)
    for (far_id, dscp) in &params.far_dscp {
        let written = params.update_fars_activate.iter().any(|f| f.0 == *far_id)
            || params.create_fars.iter().any(|f| f.far_id == *far_id);
        if !written {
            let far_bytes = build_update_far_dscp(*far_id, *dscp);
            builder.add_tlv(pfcp_ie::UPDATE_FAR, &far_bytes);
        }
    }

    // Update FARs (deactivate)
    for far_id in &params.update_fars_deactivate {
        let far_bytes = build_update_far_deactivate(*far_id);
        builder.add_tlv(pfcp_ie::UPDATE_FAR, &far_bytes);
    }

    // Update FARs (Apply Action only)
    for (far_id, action) in &params.update_fars_apply_action {
        let far_bytes = build_update_far_apply_action(*far_id, *action);
        builder.add_tlv(pfcp_ie::UPDATE_FAR, &far_bytes);
    }

    if let Some(bar_id) = params.create_bar {
        let mut bar = PfcpMessageBuilder::new();
        bar.add_u8(pfcp_ie::BAR_ID, bar_id);
        builder.add_tlv(pfcp_ie::CREATE_BAR, &bar.build());
    }
    for (far_id, bar_id) in &params.far_bars {
        let mut far = PfcpMessageBuilder::new();
        far.add_far_id(*far_id);
        far.add_u8(pfcp_ie::BAR_ID, *bar_id);
        builder.add_tlv(pfcp_ie::UPDATE_FAR, &far.build());
    }
    if let Some((bar_id, octet)) = params.buffering_duration {
        let mut bar = PfcpMessageBuilder::new();
        bar.add_u8(pfcp_ie::BAR_ID, bar_id);
        bar.add_u8(pfcp_ie::DL_BUFFERING_DURATION, octet);
        builder.add_tlv(pfcp_ie::UPDATE_BAR_REQUEST, &bar.build());
    }

    // Remove FARs
    for far_id in &params.remove_far_ids {
        let far_bytes = build_remove_far(*far_id);
        builder.add_tlv(pfcp_ie::REMOVE_FAR, &far_bytes);
    }

    // Create QERs
    for qer in &params.create_qers {
        let qer_bytes = build_create_qer(qer);
        builder.add_tlv(pfcp_ie::CREATE_QER, &qer_bytes);
    }

    // Update QERs
    for qer in &params.update_qers {
        let qer_bytes = build_update_qer(qer);
        builder.add_tlv(pfcp_ie::UPDATE_QER, &qer_bytes);
    }

    // Remove QERs
    for qer_id in &params.remove_qer_ids {
        let qer_bytes = build_remove_qer(*qer_id);
        builder.add_tlv(pfcp_ie::REMOVE_QER, &qer_bytes);
    }

    // Create URRs
    for urr in &params.create_urrs {
        let urr_bytes = build_create_urr(urr);
        builder.add_tlv(pfcp_ie::CREATE_URR, &urr_bytes);
    }

    // Update URRs
    for (urr, flags) in &params.update_urrs {
        let urr_bytes = build_update_urr(urr, *flags);
        builder.add_tlv(pfcp_ie::UPDATE_URR, &urr_bytes);
    }

    // Remove URRs
    for urr_id in &params.remove_urr_ids {
        let urr_bytes = build_remove_urr(*urr_id);
        builder.add_tlv(pfcp_ie::REMOVE_URR, &urr_bytes);
    }

    for urr_id in &params.query_urr_ids {
        builder.add_tlv(pfcp_ie::QUERY_URR, &build_remove_urr(*urr_id));
    }

    // TSC Management Information (IE 199, TS 29.244 §7.5.4.18), #321. The grouped
    // payload is produced by `nextgcore-pfcp`'s codec rather than assembled here, so
    // the PMIC/UMIC/NW-TT encoding has exactly one implementation in the tree.
    for tsc in params.tsc_management_info.iter().filter(|t| !t.is_empty()) {
        let mut tsc_buf = bytes::BytesMut::new();
        tsc.encode(&mut tsc_buf);
        builder.add_tlv(
            pfcp_ie::TSC_MANAGEMENT_INFORMATION_WITHIN_SESSION_MODIFICATION_REQUEST,
            &tsc_buf,
        );
    }

    // #1390: Remove SRR, then Create SRR, the order §7.5.4 applies them in.
    for id in &params.remove_srr_ids {
        let mut srr = PfcpMessageBuilder::new();
        srr.add_u8(pfcp_ie::SRR_ID, *id);
        builder.add_tlv(pfcp_ie::REMOVE_SRR, &srr.build());
    }
    let srr_with = |id: u8, controls: &[nextgcore_pfcp::qos_monitoring::QosMonitoringPerQosFlowControlInformation]| {
        use nextgcore_pfcp::qos_monitoring::TypedIe;
        let mut srr = PfcpMessageBuilder::new();
        srr.add_u8(pfcp_ie::SRR_ID, id);
        let mut body = srr.build();
        for c in controls {
            let mut v = bytes::BytesMut::new();
            c.encode_ie(&mut v);
            body.extend_from_slice(&v);
        }
        body
    };
    for (id, controls) in &params.create_srrs {
        builder.add_tlv(pfcp_ie::CREATE_SRR, &srr_with(*id, controls));
    }
    for (id, controls) in &params.update_srrs {
        builder.add_tlv(pfcp_ie::UPDATE_SRR, &srr_with(*id, controls));
    }

    builder.build()
}

/// Build a complete PFCP Session Establishment Request with PDR/FAR/QER/URR rules
/// This is the full version that includes all forwarding rules for session setup.
/// Port of the full smf_5gc_n4_build_session_establishment_request()
pub fn build_session_establishment_request_full(
    smf_n4_seid: u64,
    node_id: &[u8],
    local_addr_v4: Option<[u8; 4]>,
    local_addr_v6: Option<[u8; 16]>,
    pdn_type: Option<u8>,
    apn_dnn: Option<&str>,
    s_nssai: Option<(u8, Option<u32>)>,
    user_id: Option<(&[u8], Option<&[u8]>, Option<&[u8]>)>,
    restoration_indication: bool,
    create_pdrs: &[PdrParams],
    create_fars: &[FarParams],
    create_qers: &[QerParams],
    create_urrs: &[UrrParams],
    create_bars: &[BarParams],
) -> Vec<u8> {
    let mut builder = PfcpMessageBuilder::new();

    // Node ID
    builder.add_node_id(node_id);

    // F-SEID
    builder.add_f_seid(smf_n4_seid, local_addr_v4, local_addr_v6);

    // PDN Type
    if let Some(pdn) = pdn_type {
        builder.add_pdn_type(pdn);
    }

    // User ID
    if let Some((imsi, imeisv, msisdn)) = user_id {
        builder.add_user_id(Some(imsi), imeisv, msisdn);
    }

    // APN/DNN
    if let Some(apn) = apn_dnn {
        builder.add_apn_dnn(apn);
    }

    // S-NSSAI (5GC only)
    if let Some((sst, sd)) = s_nssai {
        builder.add_s_nssai(sst, sd);
    }

    // Restoration Indication
    if restoration_indication {
        builder.add_pfcpsereq_flags(true);
    }

    // Create PDRs
    for pdr in create_pdrs {
        let pdr_bytes = build_create_pdr(pdr);
        builder.add_tlv(pfcp_ie::CREATE_PDR, &pdr_bytes);
    }

    // Create FARs
    for far in create_fars {
        let far_bytes = build_create_far(far);
        builder.add_tlv(pfcp_ie::CREATE_FAR, &far_bytes);
    }

    // Create QERs
    for qer in create_qers {
        let qer_bytes = build_create_qer(qer);
        builder.add_tlv(pfcp_ie::CREATE_QER, &qer_bytes);
    }

    // Create URRs
    for urr in create_urrs {
        let urr_bytes = build_create_urr(urr);
        builder.add_tlv(pfcp_ie::CREATE_URR, &urr_bytes);
    }

    // Create BARs
    for bar in create_bars {
        let bar_bytes = build_create_bar(bar);
        builder.add_tlv(pfcp_ie::CREATE_BAR, &bar_bytes);
    }

    builder.build()
}

/// Build PFCP Session Deletion Request
/// Port of smf_n4_build_session_deletion_request
pub fn build_session_deletion_request() -> Vec<u8> {
    // Session deletion request has no IEs in the body
    Vec::new()
}

// ============================================================================
// PDR Builder
// ============================================================================

/// #2314: the precedence of a session's match-all PDRs: the default QoS flow's
/// uplink PDR 1 and downlink PDR 2 at the establishment, PDR 1 when it is
/// recovered, the N3 uplink PDRs EPS→5GS interworking creates, and the I-UPF
/// leg's two PDRs.
///
/// PDRs are evaluated in increasing order of precedence (TS 23.501 §5.7.1.9,
/// TS 29.244 §8.2.11, an Unsigned32), and the PDRs installed for a PCC rule take
/// the rule's precedence (TS 23.501 §5.7.1.5). A PCC rule's precedence is a
/// Uinteger, 0-255 unless "ExtendedPrecedenceRange" is supported (TS 29.512
/// Table 5.6.2.6-1, NOTE 4), so only the largest value puts these PDRs behind
/// every PCC rule's whatever the PCF sends. At 100 they were ahead of pcfd's
/// AF rules (100 + medCompN), whose PDRs would then never match.
pub const MATCH_ALL_PDR_PRECEDENCE: u32 = u32::MAX;

/// PDR (Packet Detection Rule) parameters
#[derive(Debug, Clone, Default)]
pub struct PdrParams {
    pub pdr_id: u16,
    pub precedence: u32,
    pub source_interface: u8,
    pub far_id: Option<u32>,
    pub urr_ids: Vec<u32>,
    pub qer_id: Option<u32>,
    /// #2315: QER IDs after `qer_id`, each enforced too (TS 29.244 Table 7.5.2.2-1
    /// lets a PDR name several): a PCC rule's PDR is policed by the rule's QER and
    /// by the Session-AMBR's.
    pub extra_qer_ids: Vec<u32>,
    pub outer_header_removal: Option<u8>,
    pub f_teid: Option<(u32, Option<[u8; 4]>, Option<[u8; 16]>)>,
    pub ue_ip_address: Option<(Option<[u8; 4]>, Option<[u8; 16]>, bool)>,
    /// #3563: beside `ue_ip_address`: either matches (Table 7.5.2.2-2 NOTE 5).
    pub framed_routes: crate::framed_routes::FramedRoutes,
    pub sdf_filters: Vec<String>,
    pub qfi: Option<u8>,
    /// Further QFIs the PDI matches (TS 29.244 Table 7.5.2.2-2: several IEs may exist).
    pub extra_qfis: Vec<u8>,
    pub network_instance: Option<String>,
    /// #982: ask the UP function to CHOOSE an IPv4 F-TEID with this CHOOSE ID (TS 29.244
    /// §8.2.3, §5.5.3), instead of `f_teid`. PDRs sharing the CHOOSE ID share the F-TEID.
    pub f_teid_choose: Option<u8>,
    /// #2208: the PDI's Source Interface Type (3GPP Interface Type IE 160, TS 29.244
    /// §8.2.118, Table 7.5.2.2-2), e.g. 15 for N9. Omitted when `None`.
    pub source_interface_type: Option<u8>,
    /// #3509: the session carries Ethernet frames (ETHI of the Ethernet PDU Session
    /// Information, §8.2.102), in a downlink PDR.
    pub ethernet_session: bool,
    /// The values of its Ethernet Packet Filter IEs (Table 7.5.2.2-3).
    pub ethernet_filters: Vec<Vec<u8>>,
    /// The Application ID (§8.2.6) that the packets have to be of.
    pub application_id: Option<&'static str>,
}

/// [`PdrParams::f_teid`] for an IPv4 F-TEID that the UPF chooses, for this PDR alone.
pub const CHOOSE_F_TEID: (u32, Option<[u8; 4]>, Option<[u8; 16]>) = (0, None, None);

/// Build Create PDR IE
pub fn build_create_pdr(params: &PdrParams) -> Vec<u8> {
    let mut builder = PfcpMessageBuilder::new();

    // PDR ID
    builder.add_pdr_id(params.pdr_id);

    // Precedence
    builder.add_precedence(params.precedence);

    // PDI (Packet Detection Information) - grouped IE
    let mut pdi_builder = PfcpMessageBuilder::new();

    // Source Interface
    pdi_builder.add_source_interface(params.source_interface);

    // F-TEID
    if let Some(id) = params.f_teid_choose {
        pdi_builder.add_f_teid(0, Some([0; 4]), None, Some(id));
    } else if params.f_teid == Some(CHOOSE_F_TEID) {
        // V4 and CH (TS 29.244 §8.2.3), and nothing after them.
        pdi_builder.add_tlv(pfcp_ie::F_TEID, &[0x05]);
    } else if let Some((teid, ipv4, ipv6)) = params.f_teid {
        pdi_builder.add_f_teid(teid, ipv4, ipv6, None);
    }

    // UE IP Address
    if let Some((ipv4, ipv6, source)) = params.ue_ip_address {
        pdi_builder.add_ue_ip_address(ipv4, ipv6, source, !source);
    }
    for (ie, value) in params.framed_routes.iter().map(|r| r.ie()) {
        pdi_builder.add_tlv(ie, value.as_bytes());
    }

    // SDF Filters
    for sdf in &params.sdf_filters {
        pdi_builder.add_sdf_filter(Some(sdf), None, None, None, None);
    }

    // QFI
    for qfi in params.qfi.iter().chain(&params.extra_qfis) {
        pdi_builder.add_qfi(*qfi);
    }

    // Network Instance
    if let Some(ref ni) = params.network_instance {
        pdi_builder.add_tlv(pfcp_ie::NETWORK_INSTANCE, ni.as_bytes());
    }

    // #2208: Source Interface Type (3GPP Interface Type, §8.2.118: spare bits 7-8).
    if let Some(t) = params.source_interface_type {
        pdi_builder.add_tlv(pfcp_ie::TGPP_INTERFACE_TYPE, &[t & 0x3f]);
    }

    if params.ethernet_session {
        pdi_builder.add_u8(pfcp_ie::ETHERNET_PDU_SESSION_INFORMATION, 1);
    }
    for filter in &params.ethernet_filters {
        pdi_builder.add_tlv(pfcp_ie::ETHERNET_PACKET_FILTER, filter);
    }

    if let Some(id) = params.application_id {
        pdi_builder.add_tlv(pfcp_ie::APPLICATION_ID, id.as_bytes());
    }

    // Add PDI to Create PDR
    builder.add_tlv(pfcp_ie::PDI, &pdi_builder.build());

    // Outer Header Removal
    if let Some(ohr) = params.outer_header_removal {
        builder.add_outer_header_removal(ohr);
    }

    // FAR ID
    if let Some(far_id) = params.far_id {
        builder.add_far_id(far_id);
    }

    // URR IDs
    for urr_id in &params.urr_ids {
        builder.add_urr_id(*urr_id);
    }

    // QER ID
    if let Some(qer_id) = params.qer_id {
        builder.add_qer_id(qer_id);
    }
    for qer_id in &params.extra_qer_ids {
        builder.add_qer_id(*qer_id);
    }

    builder.build()
}

/// Build Update PDR IE
pub fn build_update_pdr(pdr_id: u16, outer_header_removal: Option<u8>) -> Vec<u8> {
    let mut builder = PfcpMessageBuilder::new();

    // PDR ID
    builder.add_pdr_id(pdr_id);

    // Outer Header Removal
    if let Some(ohr) = outer_header_removal {
        builder.add_outer_header_removal(ohr);
    }

    builder.build()
}

/// Build Remove PDR IE
pub fn build_remove_pdr(pdr_id: u16) -> Vec<u8> {
    let mut builder = PfcpMessageBuilder::new();
    builder.add_pdr_id(pdr_id);
    builder.build()
}

// ============================================================================
// FAR Builder
// ============================================================================

/// FAR (Forwarding Action Rule) parameters
#[derive(Debug, Clone, Default)]
pub struct FarParams {
    pub far_id: u32,
    pub apply_action: u16,
    pub destination_interface: Option<u8>,
    pub outer_header_creation: Option<(u16, u32, Option<[u8; 4]>, Option<[u8; 16]>)>,
    pub network_instance: Option<String>,
    /// The requests for an IP address that the UPF answers in an Ethernet session, the flags of
    /// [`proxying`] (#3554, TS 29.244 §5.13.3).
    pub proxying: u8,
    /// The URL that the UPF answers HTTP requests with (#3626, TS 29.244 §5.4.7).
    pub redirect: Option<String>,
}

/// The flags of the Proxying IE (TS 29.244 §8.2.97).
pub mod proxying {
    pub const ARP: u8 = 0x01;
    pub const INS: u8 = 0x02;
}

/// Build Create FAR IE
pub fn build_create_far(params: &FarParams) -> Vec<u8> {
    build_create_far_marked(params, None)
}

/// [`build_create_far`], with the DSCP of its Transport Level Marking.
fn build_create_far_marked(params: &FarParams, dscp: Option<u8>) -> Vec<u8> {
    let mut builder = PfcpMessageBuilder::new();

    // FAR ID
    builder.add_far_id(params.far_id);

    // Apply Action
    builder.add_apply_action(params.apply_action);

    // Forwarding Parameters (grouped IE) - only if FORW action, or for what has to stay when
    // an Update FAR starts to forward (#3554).
    if params.apply_action & apply_action::FORW != 0 || params.proxying != 0 {
        let mut fp_builder = PfcpMessageBuilder::new();

        // Destination Interface
        if let Some(dst_if) = params.destination_interface {
            fp_builder.add_destination_interface(dst_if);
        }

        // Network Instance
        if let Some(ref ni) = params.network_instance {
            fp_builder.add_tlv(pfcp_ie::NETWORK_INSTANCE, ni.as_bytes());
        }

        // Outer Header Creation
        if let Some((desc, teid, ipv4, ipv6)) = params.outer_header_creation {
            fp_builder.add_outer_header_creation(desc, teid, ipv4, ipv6);
        }

        if dscp.is_some() {
            fp_builder.add_transport_level_marking(dscp);
        }

        if params.proxying != 0 {
            fp_builder.add_u8(pfcp_ie::PROXYING, params.proxying);
        }

        if let Some(url) = &params.redirect {
            fp_builder.add_redirect_url(url);
        }

        builder.add_tlv(pfcp_ie::FORWARDING_PARAMETERS, &fp_builder.build());
    }

    builder.build()
}

/// SNDEM of the PFCPSMReq-Flags IE (TS 29.244 §8.2.31): send End Marker packets.
pub const PFCPSMREQ_SNDEM: u8 = 0x02;

/// Build Update FAR IE for activation
pub fn build_update_far_activate(
    far_id: u32,
    destination_interface: u8,
    outer_header_creation: Option<(u16, u32, Option<[u8; 4]>, Option<[u8; 16]>)>,
    send_end_marker: bool,
    dscp: Option<Option<u8>>,
) -> Vec<u8> {
    let mut builder = PfcpMessageBuilder::new();

    // FAR ID
    builder.add_far_id(far_id);

    // Apply Action - FORW
    builder.add_apply_action(apply_action::FORW);

    // Update Forwarding Parameters (grouped IE)
    let mut ufp_builder = PfcpMessageBuilder::new();

    // Destination Interface
    ufp_builder.add_destination_interface(destination_interface);

    // Outer Header Creation
    if let Some((desc, teid, ipv4, ipv6)) = outer_header_creation {
        ufp_builder.add_outer_header_creation(desc, teid, ipv4, ipv6);
    }

    if let Some(dscp) = dscp {
        ufp_builder.add_transport_level_marking(dscp);
    }

    // SNDEM (#2761, TS 29.244 Table 7.5.4.3-2): End Markers toward the tunnel this
    // FAR leaves. The PFCPSMReq-Flags of the message (Table 7.5.4.1-1) is not for it.
    if send_end_marker {
        ufp_builder.add_u8(pfcp_ie::PFCPSMREQ_FLAGS, PFCPSMREQ_SNDEM);
    }

    builder.add_tlv(pfcp_ie::UPDATE_FORWARDING_PARAMETERS, &ufp_builder.build());

    builder.build()
}

/// Build Update FAR IE for deactivation
pub fn build_update_far_deactivate(far_id: u32) -> Vec<u8> {
    let mut builder = PfcpMessageBuilder::new();

    // FAR ID
    builder.add_far_id(far_id);

    // Apply Action - BUFF | NOCP
    builder.add_apply_action(apply_action::BUFF | apply_action::NOCP);

    builder.build()
}

/// Build an Update FAR IE that changes the Transport Level Marking only (#2757).
pub fn build_update_far_dscp(far_id: u32, dscp: Option<u8>) -> Vec<u8> {
    let mut ufp = PfcpMessageBuilder::new();
    ufp.add_transport_level_marking(dscp);
    let mut builder = PfcpMessageBuilder::new();
    builder.add_far_id(far_id);
    builder.add_tlv(pfcp_ie::UPDATE_FORWARDING_PARAMETERS, &ufp.build());
    builder.build()
}

/// Build an Update FAR IE that changes the Apply Action only (#1707, TS 29.244
/// §7.5.4.3): the FAR keeps its Forwarding and Buffering parameters.
pub fn build_update_far_apply_action(far_id: u32, action: u16) -> Vec<u8> {
    let mut builder = PfcpMessageBuilder::new();
    builder.add_far_id(far_id);
    builder.add_apply_action(action);
    builder.build()
}

/// Build Remove FAR IE
pub fn build_remove_far(far_id: u32) -> Vec<u8> {
    let mut builder = PfcpMessageBuilder::new();
    builder.add_far_id(far_id);
    builder.build()
}

// ============================================================================
// URR Builder
// ============================================================================

/// Reporting Triggers bits (TS 29.244 §8.2.19) — #80.
///
/// The IE is three octets sent most-significant first, and
/// [`PfcpMessageBuilder::add_reporting_triggers`] shifts a `u32` down by 16/8/0 to lay
/// them out. So octet 1's bits are `0x01_00_00`..`0x80_00_00` here, octet 2's are
/// `0x00_01_00`.., and the constants have to be written in that frame rather than as
/// the raw bit positions the spec tables list. Named rather than spelled inline,
/// because the pre-#80 tree used a bare `0x010000` literal in tests and nothing said
/// which trigger it was (it is VOLTH).
pub mod reporting_trigger {
    /// Periodic reporting — needs a Measurement Period (§8.2.17) to have a cadence.
    pub const PERIO: u32 = 0x01_00_00;
    /// Volume threshold: report, keep forwarding.
    pub const VOLTH: u32 = 0x02_00_00;
    /// Time threshold: report, keep forwarding.
    pub const TIMTH: u32 = 0x04_00_00;
    /// Volume quota: report AND stop forwarding (§5.2.2.2.2).
    pub const VOLQU: u32 = 0x00_01_00;
    /// Time quota: report AND stop forwarding.
    pub const TIMQU: u32 = 0x00_02_00;
    /// MAC addresses that the UE uses (§5.13.5).
    pub const MACAR: u32 = 0x00_08_00;
}

/// URR (Usage Reporting Rule) parameters
#[derive(Debug, Clone, Default)]
pub struct UrrParams {
    pub urr_id: u32,
    pub measurement_method: (bool, bool, bool), // (duration, volume, event)
    pub reporting_triggers: u32,
    pub volume_threshold: Option<(Option<u64>, Option<u64>, Option<u64>)>,
    pub volume_quota: Option<(Option<u64>, Option<u64>, Option<u64>)>,
    pub time_threshold: Option<u32>,
    pub time_quota: Option<u32>,
    pub quota_validity_time: Option<u32>,
    /// Measurement Period in seconds (IE 64, TS 29.244 §8.2.17) — the PERIO trigger's
    /// cadence, #80.
    ///
    /// Absent before #80, so this SMF could set the PERIO trigger and had no way to say
    /// how often: the UPF parses the IE (#306) and would have found none, leaving
    /// `measurement_period_secs` at `None` and no periodic report ever firing. A trigger
    /// the sender cannot qualify is the same class of defect as a quota the receiver
    /// cannot read.
    pub measurement_period: Option<u32>,
    /// Inactivity Detection Time in seconds (IE 36, TS 29.244 §8.2.13): time is not measured
    /// after this long without a packet (#3157).
    pub inactivity_detection_time: Option<u32>,
    /// Ethernet Inactivity Timer in seconds (IE 146): a MAC address counts as gone after this
    /// long without a frame from it (#3509).
    pub ethernet_inactivity_timer: Option<u32>,
    /// What is done without a quota (#3626, TS 29.244 §5.2.2.2.1): the FAR ID and the Exempted
    /// SDF Filters for Quota Action. An Update URR does not have them.
    pub quota_far_id: Option<u32>,
    pub exempted: Vec<String>,
}

/// Build Create URR IE
pub fn build_create_urr(params: &UrrParams) -> Vec<u8> {
    let mut builder = PfcpMessageBuilder::new();

    // URR ID
    builder.add_urr_id(params.urr_id);

    // Measurement Method
    let (duration, volume, event) = params.measurement_method;
    builder.add_measurement_method(duration, volume, event);

    // Reporting Triggers
    builder.add_reporting_triggers(params.reporting_triggers);

    // Volume Threshold
    if let Some((total, uplink, downlink)) = params.volume_threshold {
        builder.add_volume_threshold(total, uplink, downlink);
    }

    // Volume Quota
    if let Some((total, uplink, downlink)) = params.volume_quota {
        builder.add_volume_quota(total, uplink, downlink);
    }

    // Time Threshold
    if let Some(seconds) = params.time_threshold {
        builder.add_time_threshold(seconds);
    }

    // Time Quota
    if let Some(seconds) = params.time_quota {
        builder.add_time_quota(seconds);
    }

    // Measurement Period (#80): the PERIO trigger's cadence. Without it the UPF's
    // periodic reporter has no interval and never fires.
    if let Some(seconds) = params.measurement_period {
        builder.add_u32(pfcp_ie::MEASUREMENT_PERIOD, seconds);
    }

    // Quota Validity Time
    if let Some(seconds) = params.quota_validity_time {
        builder.add_quota_validity_time(seconds);
    }

    if let Some(seconds) = params.inactivity_detection_time {
        builder.add_u32(pfcp_ie::INACTIVITY_DETECTION_TIME, seconds);
    }
    if let Some(seconds) = params.ethernet_inactivity_timer {
        builder.add_u32(pfcp_ie::ETHERNET_INACTIVITY_TIMER, seconds);
    }
    if let Some(far_id) = params.quota_far_id {
        builder.add_far_id(far_id);
    }
    for filter in &params.exempted {
        builder.add_sdf_filter(Some(filter), None, None, None, None);
    }

    builder.build()
}

/// Build Update URR IE
pub fn build_update_urr(params: &UrrParams, modify_flags: u64) -> Vec<u8> {
    let mut builder = PfcpMessageBuilder::new();

    // URR ID
    builder.add_urr_id(params.urr_id);

    // Measurement Method
    if modify_flags & modify_flags::URR_MEAS_METHOD != 0 {
        let (duration, volume, event) = params.measurement_method;
        builder.add_measurement_method(duration, volume, event);
    }

    // Reporting Triggers
    if modify_flags & modify_flags::URR_REPORT_TRIGGER != 0 {
        builder.add_reporting_triggers(params.reporting_triggers);
    }

    // Volume Threshold
    if modify_flags & modify_flags::URR_VOLUME_THRESH != 0 {
        if let Some((total, uplink, downlink)) = params.volume_threshold {
            builder.add_volume_threshold(total, uplink, downlink);
        }
    }

    // Volume Quota
    if modify_flags & modify_flags::URR_VOLUME_QUOTA != 0 {
        if let Some((total, uplink, downlink)) = params.volume_quota {
            builder.add_volume_quota(total, uplink, downlink);
        }
    }

    // Time Threshold
    if modify_flags & modify_flags::URR_TIME_THRESH != 0 {
        if let Some(seconds) = params.time_threshold {
            builder.add_time_threshold(seconds);
        }
    }

    // Time Quota
    if modify_flags & modify_flags::URR_TIME_QUOTA != 0 {
        if let Some(seconds) = params.time_quota {
            builder.add_time_quota(seconds);
        }
    }

    // Measurement Period (#80)
    if modify_flags & modify_flags::URR_MEASUREMENT_PERIOD != 0 {
        if let Some(seconds) = params.measurement_period {
            builder.add_u32(pfcp_ie::MEASUREMENT_PERIOD, seconds);
        }
    }

    // Quota Validity Time
    if modify_flags & modify_flags::URR_QUOTA_VALIDITY_TIME != 0 {
        if let Some(seconds) = params.quota_validity_time {
            builder.add_quota_validity_time(seconds);
        }
    }

    builder.build()
}

/// Build Remove URR IE
pub fn build_remove_urr(urr_id: u32) -> Vec<u8> {
    let mut builder = PfcpMessageBuilder::new();
    builder.add_urr_id(urr_id);
    builder.build()
}

// ============================================================================
// QER Builder
// ============================================================================

/// QER (QoS Enforcement Rule) parameters
#[derive(Debug, Clone, Default)]
pub struct QerParams {
    pub qer_id: u32,
    pub gate_status: (u8, u8),   // (dl_gate, ul_gate)
    pub mbr: Option<(u64, u64)>, // (uplink, downlink)
    pub gbr: Option<(u64, u64)>, // (uplink, downlink)
    /// In ms, when it is not the default of the UPF (TS 29.244 §8.2.115).
    pub averaging_window: Option<u32>,
    pub qfi: Option<u8>,
}

/// Build Create QER IE
pub fn build_create_qer(params: &QerParams) -> Vec<u8> {
    let mut builder = PfcpMessageBuilder::new();

    // QER ID
    builder.add_qer_id(params.qer_id);

    // Gate Status
    let (dl_gate, ul_gate) = params.gate_status;
    builder.add_gate_status(dl_gate, ul_gate);

    // MBR
    if let Some((uplink, downlink)) = params.mbr {
        builder.add_mbr(uplink, downlink);
    }

    // GBR
    if let Some((uplink, downlink)) = params.gbr {
        builder.add_gbr(uplink, downlink);
    }

    if let Some(ms) = params.averaging_window {
        builder.add_u32(pfcp_ie::AVERAGING_WINDOW, ms);
    }

    // QFI
    if let Some(qfi) = params.qfi {
        builder.add_qfi(qfi);
    }

    builder.build()
}

/// Build Update QER IE
pub fn build_update_qer(params: &QerParams) -> Vec<u8> {
    // Same as create for now
    build_create_qer(params)
}

/// Build Remove QER IE
pub fn build_remove_qer(qer_id: u32) -> Vec<u8> {
    let mut builder = PfcpMessageBuilder::new();
    builder.add_qer_id(qer_id);
    builder.build()
}

// ============================================================================
// BAR Builder
// ============================================================================

/// BAR (Buffering Action Rule) parameters
#[derive(Debug, Clone, Default)]
pub struct BarParams {
    pub bar_id: u8,
    pub downlink_data_notification_delay: Option<u8>,
    pub suggested_buffering_packets_count: Option<u8>,
}

/// Build Create BAR IE
pub fn build_create_bar(params: &BarParams) -> Vec<u8> {
    let mut builder = PfcpMessageBuilder::new();

    // BAR ID
    builder.add_bar_id(params.bar_id);

    // Downlink Data Notification Delay
    if let Some(delay) = params.downlink_data_notification_delay {
        builder.add_u8(pfcp_ie::DOWNLINK_DATA_NOTIFICATION_DELAY, delay);
    }

    // Suggested Buffering Packets Count
    if let Some(count) = params.suggested_buffering_packets_count {
        builder.add_u8(pfcp_ie::SUGGESTED_BUFFERING_PACKETS_COUNT, count);
    }

    builder.build()
}

/// #2314, for tests: the (PDR ID, Precedence) of each Create PDR at the top
/// level of a PFCP request body, in order.
#[cfg(test)]
pub(crate) fn create_pdr_precedences(body: &[u8]) -> Vec<(u16, u32)> {
    fn ies(buf: &[u8]) -> Vec<(u16, &[u8])> {
        let mut out = Vec::new();
        let mut off = 0;
        while off + 4 <= buf.len() {
            let t = u16::from_be_bytes([buf[off], buf[off + 1]]);
            let l = usize::from(u16::from_be_bytes([buf[off + 2], buf[off + 3]]));
            let end = (off + 4 + l).min(buf.len());
            out.push((t, &buf[off + 4..end]));
            off = end;
        }
        out
    }
    ies(body)
        .into_iter()
        .filter(|(t, _)| *t == pfcp_ie::CREATE_PDR)
        .map(|(_, pdr)| {
            let inner = ies(pdr);
            let get = |ty: u16| {
                inner
                    .iter()
                    .find(|(t, _)| *t == ty)
                    .map(|(_, v)| *v)
                    .unwrap_or_else(|| panic!("a Create PDR without IE {ty}: {pdr:02x?}"))
            };
            (
                u16::from_be_bytes(get(pfcp_ie::PDR_ID).try_into().unwrap()),
                u32::from_be_bytes(get(pfcp_ie::PRECEDENCE).try_into().unwrap()),
            )
        })
        .collect()
}

// ============================================================================
// Tests
// ============================================================================

/// The 5-octet kbit/s of an MBR or GBR IE for a rate in bit/s: rounded up, at most what fits.
fn kbps_field(bps: u64) -> [u8; 5] {
    let [_, _, _, kbps @ ..] = bps.div_ceil(1000).min((1 << 40) - 1).to_be_bytes();
    kbps
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Pin this crate's `pfcp_ie` numbers against `nextgcore_pfcp::ie::IeType`,
    /// which is the tree's authoritative TS 29.244 Table 8.1.2-1 transcription (#321).
    ///
    /// # Why this test exists
    ///
    /// Before #321 this table was WRONG from IE 191 down. It omitted IP Multicast
    /// Address (191), which shifted everything after it, and further omissions grew
    /// the shift to seven by IE 202 — so `S_NSSAI` was declared as 250 instead of
    /// 257, and `add_s_nssai` sent every 5GC session's slice identity under
    /// "DL Data Packets Size". It went unnoticed for two reasons worth naming: no
    /// peer in this tree reads S-NSSAI over N4, and the other 64 shifted constants
    /// had no callers at all, so nothing failed. A second, hand-maintained copy of a
    /// 250-row wire table cannot be kept correct by review; it has to be pinned.
    ///
    /// Only the numbers are compared, not the names: this module spells them
    /// `SCREAMING_SNAKE` and uses some alternative-but-equivalent names (e.g.
    /// `UPDATE_BAR_RESPONSE` for the library's `UpdateBar`), and those are
    /// deliberate rather than drift.
    #[test]
    fn test_pfcp_ie_numbers_match_the_authoritative_table() {
        use nextgcore_pfcp::ie::IeType;

        // (this crate's constant, the library's constant) for every IE this module
        // declares that the library also declares. A mismatch here means one of the
        // two disagrees with TS 29.244, and the library is the one with the
        // round-trip tests.
        let pairs: [(&str, u16, u16); 24] = [
            (
                "IpMulticastAddress",
                pfcp_ie::IP_MULTICAST_ADDRESS,
                IeType::IpMulticastAddress as u16,
            ),
            (
                "SourceIpAddress",
                pfcp_ie::SOURCE_IP_ADDRESS,
                IeType::SourceIpAddress as u16,
            ),
            (
                "PacketRateStatus",
                pfcp_ie::PACKET_RATE_STATUS,
                IeType::PacketRateStatus as u16,
            ),
            (
                "CreateBridgeInfoForTsc",
                pfcp_ie::CREATE_BRIDGE_INFO_FOR_TSC,
                IeType::CreateBridgeInfoForTsc as u16,
            ),
            (
                "CreatedBridgeInfoForTsc",
                pfcp_ie::CREATED_BRIDGE_INFO_FOR_TSC,
                IeType::CreatedBridgeInfoForTsc as u16,
            ),
            (
                "DsTtPortNumber",
                pfcp_ie::DS_TT_PORT_NUMBER,
                IeType::DsTtPortNumber as u16,
            ),
            (
                "NwTtPortNumber",
                pfcp_ie::NW_TT_PORT_NUMBER,
                IeType::NwTtPortNumber as u16,
            ),
            (
                "FivegsUserPlaneNode",
                pfcp_ie::FIVEGS_USER_PLANE_NODE,
                IeType::FivegsUserPlaneNode as u16,
            ),
            (
                "TscManagementInformationSmr",
                pfcp_ie::TSC_MANAGEMENT_INFORMATION_WITHIN_SESSION_MODIFICATION_REQUEST,
                IeType::TscManagementInformationSmr as u16,
            ),
            (
                "TscManagementInformationSmrsp",
                pfcp_ie::TSC_MANAGEMENT_INFORMATION_WITHIN_SESSION_MODIFICATION_RESPONSE,
                IeType::TscManagementInformationSmrsp as u16,
            ),
            (
                "TscManagementInformationSrr",
                pfcp_ie::TSC_MANAGEMENT_INFORMATION_WITHIN_SESSION_REPORT_REQUEST,
                IeType::TscManagementInformationSrr as u16,
            ),
            (
                "PortManagementInformationContainer",
                pfcp_ie::PORT_MANAGEMENT_INFORMATION_CONTAINER,
                IeType::PortManagementInformationContainer as u16,
            ),
            (
                "ClockDriftControlInformation",
                pfcp_ie::CLOCK_DRIFT_CONTROL_INFORMATION,
                IeType::ClockDriftControlInformation as u16,
            ),
            (
                "RequestedClockDriftInformation",
                pfcp_ie::REQUESTED_CLOCK_DRIFT_INFORMATION,
                IeType::RequestedClockDriftInformation as u16,
            ),
            (
                "ClockDriftReport",
                pfcp_ie::CLOCK_DRIFT_REPORT,
                IeType::ClockDriftReport as u16,
            ),
            (
                "TimeDomainNumber",
                pfcp_ie::TIME_DOMAIN_NUMBER,
                IeType::TimeDomainNumber as u16,
            ),
            ("RemoveSrr", pfcp_ie::REMOVE_SRR, IeType::RemoveSrr as u16),
            ("CreateSrr", pfcp_ie::CREATE_SRR, IeType::CreateSrr as u16),
            (
                "SessionReport",
                pfcp_ie::SESSION_REPORT,
                IeType::SessionReport as u16,
            ),
            ("SrrId", pfcp_ie::SRR_ID, IeType::SrrId as u16),
            (
                "AtsssControlParameters",
                pfcp_ie::ATSSS_CONTROL_PARAMETERS,
                IeType::AtsssControlParameters as u16,
            ),
            (
                "QosMonitoringReport",
                pfcp_ie::QOS_MONITORING_REPORT,
                IeType::QosMonitoringReport as u16,
            ),
            (
                "NfInstanceId",
                pfcp_ie::NF_INSTANCE_ID,
                IeType::NfInstanceId as u16,
            ),
            (
                "RedundantTransmissionParameters",
                pfcp_ie::REDUNDANT_TRANSMISSION_PARAMETERS,
                IeType::RedundantTransmissionParameters as u16,
            ),
        ];
        for (name, ours, theirs) in pairs {
            assert_eq!(
                ours, theirs,
                "{name}: smfd's pfcp_ie says {ours}, nextgcore-pfcp's IeType says \
                 {theirs} — one of them disagrees with TS 29.244 Table 8.1.2-1"
            );
        }

        // S-NSSAI is past the library table's range (it stops at 255 and resumes at
        // 290), so it is pinned against the spec directly. TS 29.244 §8.2.176
        // Figure 8.2.176-1: "Type = 257 (decimal)". This is the one that was live and
        // wrong, so it gets its own assertion with the clause cited.
        assert_eq!(
            pfcp_ie::S_NSSAI,
            257,
            "S-NSSAI is IE 257 (TS 29.244 §8.2.176); 250 is DL Data Packets Size"
        );
        // The UMIC, likewise past the library's contiguous range (§8.2.182).
        assert_eq!(
            pfcp_ie::USER_PLANE_NODE_MANAGEMENT_INFORMATION_CONTAINER,
            266,
            "User Plane Node Management Information Container is IE 266 (§8.2.182)"
        );
    }

    #[test]
    fn test_pfcp_cause_from_u8() {
        assert_eq!(PfcpCause::from(1), PfcpCause::RequestAccepted);
        assert_eq!(PfcpCause::from(64), PfcpCause::RequestRejected);
        assert_eq!(PfcpCause::from(65), PfcpCause::SessionContextNotFound);
        assert_eq!(PfcpCause::from(77), PfcpCause::SystemFailure);
        assert_eq!(PfcpCause::from(255), PfcpCause::SystemFailure); // Unknown
    }

    #[test]
    fn test_pfcp_cause_default() {
        assert_eq!(PfcpCause::default(), PfcpCause::RequestAccepted);
    }

    #[test]
    fn test_pfcp_message_builder_new() {
        let builder = PfcpMessageBuilder::new();
        assert!(builder.is_empty());
        assert_eq!(builder.len(), 0);
    }

    #[test]
    fn test_pfcp_message_builder_add_u8() {
        let mut builder = PfcpMessageBuilder::new();
        builder.add_u8(pfcp_ie::CAUSE, 1);
        let data = builder.build();

        // Type (2 bytes) + Length (2 bytes) + Value (1 byte)
        assert_eq!(data.len(), 5);
        assert_eq!(data[0], 0); // Type high byte
        assert_eq!(data[1], pfcp_ie::CAUSE as u8); // Type low byte
        assert_eq!(data[2], 0); // Length high byte
        assert_eq!(data[3], 1); // Length low byte
        assert_eq!(data[4], 1); // Value
    }

    #[test]
    fn test_pfcp_message_builder_add_u16() {
        let mut builder = PfcpMessageBuilder::new();
        builder.add_u16(pfcp_ie::PDR_ID, 0x1234);
        let data = builder.build();

        assert_eq!(data.len(), 6);
        assert_eq!(data[4], 0x12);
        assert_eq!(data[5], 0x34);
    }

    #[test]
    fn test_pfcp_message_builder_add_u32() {
        let mut builder = PfcpMessageBuilder::new();
        builder.add_u32(pfcp_ie::FAR_ID, 0x12345678);
        let data = builder.build();

        assert_eq!(data.len(), 8);
        assert_eq!(data[4], 0x12);
        assert_eq!(data[5], 0x34);
        assert_eq!(data[6], 0x56);
        assert_eq!(data[7], 0x78);
    }

    #[test]
    fn test_pfcp_message_builder_add_f_seid() {
        let mut builder = PfcpMessageBuilder::new();
        builder.add_f_seid(0x123456789ABCDEF0, Some([192, 168, 1, 1]), None);
        let data = builder.build();

        // Type (2) + Length (2) + Flags (1) + SEID (8) + IPv4 (4) = 17
        assert_eq!(data.len(), 17);
        // F-SEID (§8.2.37) legitimately uses Bit1=V6/Bit2=V4, so an IPv4-only
        // F-SEID has octet-5 == 0x02. This is the OPPOSITE of F-TEID (§8.2.3,
        // see test_add_f_teid_octet5_flags_spec_conformant) — do NOT "fix" it.
        assert_eq!(data[4], 0x02); // V4 flag (F-SEID Bit2)
    }

    /// TS 29.244 §8.2.3 Fig 8.2.3-1 octet-5 flag conformance for F-TEID:
    /// Bit1 (0x01) = V4, Bit2 (0x02) = V6, Bit3 (0x04) = CH. Pins the wire
    /// byte so the smfd↔upfd N4 path stays spec-correct AND mutually
    /// consistent (matches nextgcore-upfd add_f_teid). Earlier code SWAPPED
    /// these (V4=0x02/V6=0x01); this guards the regression.
    #[test]
    fn test_add_f_teid_octet5_flags_spec_conformant() {
        // octet-5 lands at data[4]: TLV type(2) + length(2) precede the value.
        // V4-only -> octet-5 == 0x01
        let mut b = PfcpMessageBuilder::new();
        b.add_f_teid(0x0001_0001, Some([192, 168, 1, 1]), None, None);
        assert_eq!(b.build()[4], 0x01, "V4-only F-TEID octet-5 must be 0x01");

        // V6-only -> octet-5 == 0x02
        let mut b = PfcpMessageBuilder::new();
        b.add_f_teid(0x0002_0002, None, Some([0u8; 16]), None);
        assert_eq!(b.build()[4], 0x02, "V6-only F-TEID octet-5 must be 0x02");

        // V4+V6 (dual-stack) -> octet-5 == 0x03
        let mut b = PfcpMessageBuilder::new();
        b.add_f_teid(0x0003_0003, Some([10, 0, 0, 1]), Some([0u8; 16]), None);
        assert_eq!(b.build()[4], 0x03, "dual-stack F-TEID octet-5 must be 0x03");
    }

    /// #982, TS 29.244 §8.2.3: a CHOOSE F-TEID with a CHOOSE ID is the flags octet (V4,
    /// CH, CHID) and the CHOOSE ID, with no TEID or address -- the shape upfd's parser
    /// reads, so PDRs sharing the CHOOSE ID get one F-TEID.
    #[test]
    fn a_choose_f_teid_carries_no_teid_or_address() {
        let mut b = PfcpMessageBuilder::new();
        b.add_f_teid(0, Some([0; 4]), None, Some(0x82));
        assert_eq!(b.build(), vec![0, 21, 0, 2, 0x0D, 0x82]);
        let pdr = build_create_pdr(&PdrParams {
            pdr_id: 0x55,
            f_teid: Some((0x1234, Some([1, 2, 3, 4]), None)),
            f_teid_choose: Some(7),
            ..Default::default()
        });
        let pdi = crate::pfcp_path::find_ie(&pdr, pfcp_ie::PDI).expect("PDI");
        assert_eq!(
            crate::pfcp_path::find_ie(pdi, pfcp_ie::F_TEID),
            Some(&[0x0D, 7][..]),
            "the CHOOSE wins over a fixed F-TEID"
        );
        // #3259: for one PDR alone, V4 and CH and nothing else.
        let pdr = build_create_pdr(&PdrParams {
            f_teid: Some(CHOOSE_F_TEID),
            ..Default::default()
        });
        let pdi = crate::pfcp_path::find_ie(&pdr, pfcp_ie::PDI).expect("PDI");
        assert_eq!(
            crate::pfcp_path::find_ie(pdi, pfcp_ie::F_TEID),
            Some(&[0x05][..])
        );
    }

    #[test]
    fn test_pfcp_message_builder_add_apn_dnn() {
        let mut builder = PfcpMessageBuilder::new();
        builder.add_apn_dnn("internet");
        let data = builder.build();

        // Type (2) + Length (2) + FQDN (1 + 8) = 13
        assert_eq!(data.len(), 13);
        assert_eq!(data[4], 8); // Label length
        assert_eq!(&data[5..13], b"internet");
    }

    #[test]
    fn test_pfcp_message_builder_add_s_nssai() {
        let mut builder = PfcpMessageBuilder::new();
        builder.add_s_nssai(1, Some(0x010203));
        let data = builder.build();

        // Type (2) + Length (2) + SST (1) + SD (3) = 8
        assert_eq!(data.len(), 8);
        assert_eq!(data[4], 1); // SST
        assert_eq!(data[5], 0x01); // SD high
        assert_eq!(data[6], 0x02); // SD mid
        assert_eq!(data[7], 0x03); // SD low
    }

    #[test]
    fn test_pfcp_message_builder_add_s_nssai_no_sd() {
        let mut builder = PfcpMessageBuilder::new();
        builder.add_s_nssai(1, None);
        let data = builder.build();

        // Type (2) + Length (2) + SST (1) = 5
        assert_eq!(data.len(), 5);
        assert_eq!(data[4], 1); // SST
    }

    #[test]
    fn test_build_session_establishment_request() {
        let data = build_session_establishment_request(
            0x123456789ABCDEF0,
            &[0x00, 192, 168, 1, 1], // Node ID (IPv4)
            Some([192, 168, 1, 1]),
            None,
            Some(1), // IPv4
            Some("internet"),
            Some((1, Some(0x010203))),
            None,
            false,
        );

        assert!(!data.is_empty());
    }

    #[test]
    fn test_build_session_deletion_request() {
        let data = build_session_deletion_request();
        assert!(data.is_empty());
    }

    #[test]
    fn test_build_create_pdr() {
        let params = PdrParams {
            pdr_id: 1,
            precedence: 100,
            source_interface: interface::ACCESS,
            far_id: Some(1),
            qfi: Some(9),
            ..Default::default()
        };

        let data = build_create_pdr(&params);
        assert!(!data.is_empty());
    }

    /// TS 29.244 §8.2.62 octet-5 flag conformance for UE IP Address:
    /// Bit1 (0x01) = V6, Bit2 (0x02) = V4, Bit3 (0x04) = S/D where
    /// 0 = Source, 1 = Destination. Earlier code set the S/D bit in BOTH
    /// branches (UL flags byte was 0x06 instead of 0x02); this guards the
    /// regression (Wave-6 WSB-2).
    #[test]
    fn test_add_ue_ip_address_octet5_flags_spec_conformant() {
        // octet-5 lands at data[4]: TLV type(2) + length(2) precede the value.
        // IPv4 + Source -> V4 only, S/D CLEAR -> 0x02
        let mut b = PfcpMessageBuilder::new();
        b.add_ue_ip_address(Some([10, 45, 0, 2]), None, true, false);
        assert_eq!(b.build()[4], 0x02, "IPv4 Source UE IP octet-5 must be 0x02");

        // IPv4 + Destination -> V4 | S/D -> 0x06
        let mut b = PfcpMessageBuilder::new();
        b.add_ue_ip_address(Some([10, 45, 0, 2]), None, false, true);
        assert_eq!(
            b.build()[4],
            0x06,
            "IPv4 Destination UE IP octet-5 must be 0x06"
        );

        // IPv6 + Source -> V6 only -> 0x01
        let mut b = PfcpMessageBuilder::new();
        b.add_ue_ip_address(None, Some([0u8; 16]), true, false);
        assert_eq!(b.build()[4], 0x01, "IPv6 Source UE IP octet-5 must be 0x01");

        // IPv6 + Destination -> V6 | S/D -> 0x05
        let mut b = PfcpMessageBuilder::new();
        b.add_ue_ip_address(None, Some([0u8; 16]), false, true);
        assert_eq!(
            b.build()[4],
            0x05,
            "IPv6 Destination UE IP octet-5 must be 0x05"
        );

        // Dual-stack + Source -> V4 | V6 -> 0x03
        let mut b = PfcpMessageBuilder::new();
        b.add_ue_ip_address(Some([10, 45, 0, 2]), Some([0u8; 16]), true, false);
        assert_eq!(
            b.build()[4],
            0x03,
            "dual-stack Source UE IP octet-5 must be 0x03"
        );
    }

    /// Golden byte-vector for the LIVE UL PDR shape (main.rs `ul_pdr`,
    /// PDU-session establishment): pdr_id=1, precedence=100,
    /// source-interface=Access(0), F-TEID teid=0 (UPF allocates),
    /// UE IP = 10.45.0.2 as SOURCE, OHR=GTP-U/UDP/IPv4(0), FAR=1, QER=1,
    /// QFI=9.
    ///
    /// Every byte below is HAND-DERIVED from TS 29.244 (NOT captured from
    /// the encoder): §8.1.2 IE TLV = type(u16 BE) | length(u16 BE) | value;
    /// IE types §8.1.2 Table 8.1.2-1 (PDR ID=56, Precedence=29, PDI=2,
    /// Source Interface=20, F-TEID=21, UE IP Address=93, QFI=124, Outer
    /// Header Removal=95, FAR ID=108, QER ID=109); UE IP Address octet 5
    /// per §8.2.62 (Bit1=V6, Bit2=V4, Bit3=S/D 0=Source/1=Destination) so
    /// the UL (Source) v4 flags byte is 0x02 — the pre-WSB-2 encoder
    /// emitted 0x06 here, which this test MUST fail on.
    #[test]
    fn test_golden_ul_pdr_ue_ip_source_sd_bit_clear() {
        let ul_pdr = PdrParams {
            pdr_id: 1,
            precedence: 100,
            source_interface: 0, // Access
            f_teid: Some(CHOOSE_F_TEID),
            ue_ip_address: Some((Some([10, 45, 0, 2]), None, true)), // source
            outer_header_removal: Some(0),                           // GTP-U/UDP/IPv4
            far_id: Some(1),
            qer_id: Some(1),
            qfi: Some(9),
            ..Default::default()
        };
        let data = build_create_pdr(&ul_pdr);

        #[rustfmt::skip]
        let expected: [u8; 63] = [
            // PDR ID (type 56, len 2): 1
            0x00, 0x38, 0x00, 0x02, 0x00, 0x01,
            // Precedence (type 29, len 4): 100
            0x00, 0x1D, 0x00, 0x04, 0x00, 0x00, 0x00, 0x64,
            // PDI (type 2, grouped, len 24)
            0x00, 0x02, 0x00, 0x18,
            //   Source Interface (type 20, len 1): 0 = Access (§8.2.2)
            0x00, 0x14, 0x00, 0x01, 0x00,
            //   F-TEID (type 21, len 1): flags CH and V4 (§8.2.3)
            0x00, 0x15, 0x00, 0x01, 0x05,
            //   UE IP Address (type 93, len 5): flags 0x02 = V4, S/D=0
            //   (SOURCE, §8.2.62) + 10.45.0.2
            0x00, 0x5D, 0x00, 0x05, 0x02, 0x0A, 0x2D, 0x00, 0x02,
            //   QFI (type 124, len 1): 9 (§8.2.89)
            0x00, 0x7C, 0x00, 0x01, 0x09,
            // Outer Header Removal (type 95, len 1): 0 = GTP-U/UDP/IPv4 (§8.2.64)
            0x00, 0x5F, 0x00, 0x01, 0x00,
            // FAR ID (type 108, len 4): 1
            0x00, 0x6C, 0x00, 0x04, 0x00, 0x00, 0x00, 0x01,
            // QER ID (type 109, len 4): 1
            0x00, 0x6D, 0x00, 0x04, 0x00, 0x00, 0x00, 0x01,
        ];
        assert_eq!(
            data, expected,
            "UL Create PDR bytes must match the hand-derived golden vector"
        );

        // Explicit anchor on the full UE IP Address IE TLV and its flags byte:
        assert_eq!(
            &data[28..37],
            &[0x00, 0x5D, 0x00, 0x05, 0x02, 0x0A, 0x2D, 0x00, 0x02],
            "UL UE IP Address IE TLV must advertise S/D=0 (Source)"
        );
        assert_eq!(
            data[32], 0x02,
            "UL UE IP Address value[0] must be 0x02 (V4, S/D=0)"
        );
    }

    /// Golden byte-vector for the LIVE DL PDR shape (main.rs `dl_pdr`):
    /// pdr_id=2, precedence=100, source-interface=Core(1), UE IP =
    /// 10.45.0.2 as DESTINATION, FAR=2, QER=1, QFI=9. Hand-derived exactly
    /// as in the UL test; the DL (Destination) v4 flags byte is 0x06
    /// (V4 | S/D=1) per TS 29.244 §8.2.62.
    #[test]
    fn test_golden_dl_pdr_ue_ip_destination_sd_bit_set() {
        let dl_pdr = PdrParams {
            pdr_id: 2,
            precedence: 100,
            source_interface: 1,                                      // Core
            ue_ip_address: Some((Some([10, 45, 0, 2]), None, false)), // destination
            far_id: Some(2),
            qer_id: Some(1),
            qfi: Some(9),
            ..Default::default()
        };
        let data = build_create_pdr(&dl_pdr);

        #[rustfmt::skip]
        let expected: [u8; 53] = [
            // PDR ID (type 56, len 2): 2
            0x00, 0x38, 0x00, 0x02, 0x00, 0x02,
            // Precedence (type 29, len 4): 100
            0x00, 0x1D, 0x00, 0x04, 0x00, 0x00, 0x00, 0x64,
            // PDI (type 2, grouped, len 19)
            0x00, 0x02, 0x00, 0x13,
            //   Source Interface (type 20, len 1): 1 = Core (§8.2.2)
            0x00, 0x14, 0x00, 0x01, 0x01,
            //   UE IP Address (type 93, len 5): flags 0x06 = V4 | S/D=1
            //   (DESTINATION, §8.2.62) + 10.45.0.2
            0x00, 0x5D, 0x00, 0x05, 0x06, 0x0A, 0x2D, 0x00, 0x02,
            //   QFI (type 124, len 1): 9 (§8.2.89)
            0x00, 0x7C, 0x00, 0x01, 0x09,
            // FAR ID (type 108, len 4): 2
            0x00, 0x6C, 0x00, 0x04, 0x00, 0x00, 0x00, 0x02,
            // QER ID (type 109, len 4): 1
            0x00, 0x6D, 0x00, 0x04, 0x00, 0x00, 0x00, 0x01,
        ];
        assert_eq!(
            data, expected,
            "DL Create PDR bytes must match the hand-derived golden vector"
        );

        // Explicit anchor on the full UE IP Address IE TLV and its flags byte:
        assert_eq!(
            &data[23..32],
            &[0x00, 0x5D, 0x00, 0x05, 0x06, 0x0A, 0x2D, 0x00, 0x02],
            "DL UE IP Address IE TLV must advertise S/D=1 (Destination)"
        );
        assert_eq!(
            data[27], 0x06,
            "DL UE IP Address value[0] must be 0x06 (V4, S/D=1)"
        );
    }

    #[test]
    fn test_build_remove_pdr() {
        let data = build_remove_pdr(1);

        // Type (2) + Length (2) + PDR ID (2) = 6
        assert_eq!(data.len(), 6);
    }

    #[test]
    fn test_build_create_far() {
        let params = FarParams {
            far_id: 1,
            apply_action: apply_action::FORW,
            destination_interface: Some(interface::CORE),
            ..Default::default()
        };

        let data = build_create_far(&params);
        assert!(!data.is_empty());
    }

    #[test]
    fn test_build_update_far_activate() {
        let data = build_update_far_activate(
            1,
            interface::ACCESS,
            Some((0x0100, 0x12345678, Some([10, 0, 0, 1]), None)),
            true,
            None,
        );

        assert!(!data.is_empty());
    }

    #[test]
    fn test_build_update_far_deactivate() {
        let data = build_update_far_deactivate(1);
        assert!(!data.is_empty());
    }

    #[test]
    fn test_build_remove_far() {
        let data = build_remove_far(1);

        // Type (2) + Length (2) + FAR ID (4) = 8
        assert_eq!(data.len(), 8);
    }

    #[test]
    fn test_build_create_urr() {
        let params = UrrParams {
            urr_id: 1,
            measurement_method: (true, true, false),
            reporting_triggers: reporting_trigger::PERIO,
            volume_threshold: Some((Some(1000000), None, None)),
            time_threshold: Some(3600),
            ..Default::default()
        };

        let data = build_create_urr(&params);
        assert!(!data.is_empty());
    }

    /// Split a flat IE stream into `(type, value)` pairs — a minimal TLV walker for the
    /// tests below (#80).
    ///
    /// Deliberately independent of `PfcpMessageBuilder`: a decoder sharing code with the
    /// encoder it checks would agree with it about a wrong layout, which is how the
    /// pre-#321 IE table survived. Four-octet header (type u16, length u16) per
    /// TS 29.244 §8.1.
    fn ies_of(buf: &[u8]) -> Vec<(u16, Vec<u8>)> {
        let mut out = Vec::new();
        let mut rest = buf;
        while rest.len() >= 4 {
            let ty = u16::from_be_bytes([rest[0], rest[1]]);
            let len = u16::from_be_bytes([rest[2], rest[3]]) as usize;
            if rest.len() < 4 + len {
                break;
            }
            out.push((ty, rest[4..4 + len].to_vec()));
            rest = &rest[4 + len..];
        }
        out
    }

    /// #80 criterion 1 (builder half): a Create URR carries every member it was given,
    /// under the right IE number, in the layout TS 29.244 states.
    ///
    /// Asserted on the DECODED BYTES rather than on `!data.is_empty()` — which is what
    /// the pre-#80 test above checks, and which a builder emitting nothing but a URR ID
    /// would also satisfy. The Measurement Period assertion is the one that matters
    /// most: it did not exist before #80, so this SMF could set the PERIO trigger and
    /// had no way to say how often, leaving the UPF's periodic reporter with no cadence.
    #[test]
    fn a_create_urr_carries_quotas_thresholds_and_the_measurement_period() {
        let params = UrrParams {
            urr_id: 7,
            measurement_method: (true, true, false),
            reporting_triggers: reporting_trigger::VOLTH
                | reporting_trigger::TIMTH
                | reporting_trigger::PERIO
                | reporting_trigger::VOLQU
                | reporting_trigger::TIMQU,
            volume_threshold: Some((Some(1_000_000), None, None)),
            volume_quota: Some((Some(5_000_000), None, None)),
            time_threshold: Some(60),
            time_quota: Some(120),
            measurement_period: Some(30),
            quota_validity_time: None,
            ..Default::default()
        };
        let ies = ies_of(&build_create_urr(&params));
        let find = |ty: u16| -> Vec<u8> {
            ies.iter()
                .find(|(t, _)| *t == ty)
                .map(|(_, v)| v.clone())
                .unwrap_or_else(|| panic!("IE {ty} missing from Create URR; got {ies:?}"))
        };

        assert_eq!(find(pfcp_ie::URR_ID), 7u32.to_be_bytes());
        // Measurement Method (§8.2.16): DURAT | VOLUM.
        assert_eq!(find(pfcp_ie::MEASUREMENT_METHOD), vec![0x03]);

        // Reporting Triggers (§8.2.19) is three octets, MSB first. The quota bits live
        // in octet 2 — the octet the UPF did not read at all before #80.
        let triggers = find(pfcp_ie::REPORTING_TRIGGERS);
        assert_eq!(triggers.len(), 3, "Reporting Triggers is a 3-octet field");
        assert_eq!(triggers[0] & 0x01, 0x01, "PERIO in octet 1 bit 1");
        assert_eq!(triggers[0] & 0x02, 0x02, "VOLTH in octet 1 bit 2");
        assert_eq!(triggers[0] & 0x04, 0x04, "TIMTH in octet 1 bit 3");
        assert_eq!(triggers[1] & 0x01, 0x01, "VOLQU in octet 2 bit 1");
        assert_eq!(triggers[1] & 0x02, 0x02, "TIMQU in octet 2 bit 2");

        // Volume Threshold / Volume Quota: flags octet then one u64 per set flag.
        // TOVOL only here, so 1 + 8 bytes.
        let mut expect_vol = vec![0x01u8];
        expect_vol.extend_from_slice(&1_000_000u64.to_be_bytes());
        assert_eq!(find(pfcp_ie::VOLUME_THRESHOLD), expect_vol);
        let mut expect_quota = vec![0x01u8];
        expect_quota.extend_from_slice(&5_000_000u64.to_be_bytes());
        assert_eq!(
            find(pfcp_ie::VOLUME_QUOTA),
            expect_quota,
            "the Volume Quota is what gates traffic (§5.2.2.2.2); a Create URR that \
             omits it provisions measurement without enforcement"
        );

        assert_eq!(find(pfcp_ie::TIME_THRESHOLD), 60u32.to_be_bytes());
        assert_eq!(find(pfcp_ie::TIME_QUOTA), 120u32.to_be_bytes());
        assert_eq!(
            find(pfcp_ie::MEASUREMENT_PERIOD),
            30u32.to_be_bytes(),
            "the PERIO trigger's cadence: set without this, no periodic report can fire"
        );
        // Not provisioned, because the UPF neither parses nor enforces it.
        assert!(
            !ies.iter().any(|(t, _)| *t == pfcp_ie::QUOTA_VALIDITY_TIME),
            "Quota Validity Time must not be claimed: nothing enforces it"
        );
    }

    /// #80: a Create PDR binds to its URR, which is what makes the UPF measure that
    /// PDR's traffic against the rule (TS 29.244 §7.5.2.2).
    ///
    /// A URR created and referenced by nothing measures nothing — which is half of why
    /// the capability was inert. Asserted on the wire, inside the Create PDR IE.
    #[test]
    fn a_create_pdr_binds_to_its_urr() {
        let pdr = PdrParams {
            pdr_id: 1,
            precedence: 100,
            source_interface: 0,
            far_id: Some(1),
            urr_ids: vec![9],
            ..Default::default()
        };
        let ies = ies_of(&build_create_pdr(&pdr));
        let urr_ids: Vec<Vec<u8>> = ies
            .iter()
            .filter(|(t, _)| *t == pfcp_ie::URR_ID)
            .map(|(_, v)| v.clone())
            .collect();
        assert_eq!(
            urr_ids,
            vec![9u32.to_be_bytes().to_vec()],
            "the PDR must carry the URR ID it is measured against; got {ies:?}"
        );

        // And a PDR with no URR carries none, so the binding is evidence of a decision
        // rather than something every PDR has anyway.
        let plain = PdrParams {
            pdr_id: 2,
            ..pdr.clone()
        };
        let plain = PdrParams {
            urr_ids: vec![],
            ..plain
        };
        assert!(
            !ies_of(&build_create_pdr(&plain))
                .iter()
                .any(|(t, _)| *t == pfcp_ie::URR_ID),
            "a PDR bound to no URR must carry no URR ID"
        );
    }

    #[test]
    fn test_build_remove_urr() {
        let data = build_remove_urr(1);

        // Type (2) + Length (2) + URR ID (4) = 8
        assert_eq!(data.len(), 8);
    }

    #[test]
    fn test_build_create_qer() {
        let params = QerParams {
            qer_id: 1,
            gate_status: (0, 0), // Open
            mbr: Some((100000000, 100000000)),
            qfi: Some(9),
            ..Default::default()
        };

        let data = build_create_qer(&params);
        assert!(!data.is_empty());
    }

    #[test]
    fn a_rate_is_never_encoded_as_none_2665() {
        assert_eq!(kbps_field(0), [0; 5]);
        assert_eq!(kbps_field(1), [0, 0, 0, 0, 1]);
        assert_eq!(kbps_field(1001), [0, 0, 0, 0, 2]);
        assert_eq!(kbps_field((1 << 40) * 1000), [0xFF; 5]);
        assert_eq!(kbps_field(u64::MAX), [0xFF; 5]);
    }

    /// #1475, TS 29.244 §8.2.8 / §8.2.9: QerParams carries bit/s; the MBR and GBR
    /// IEs carry kbit/s, rounded up. These are the exact bytes upfd's
    /// `create_qer_keeps_the_spec_kbps_mbr_and_gbr_1475` parses back as kbit/s.
    #[test]
    fn create_qer_encodes_mbr_and_gbr_in_kbps_1475() {
        let data = build_create_qer(&QerParams {
            qer_id: 1,
            gate_status: (0, 0),
            mbr: Some((64_000, 1_000_000_000)),
            gbr: Some((32_000, 1)),
            averaging_window: None,
            qfi: Some(9),
        });
        let find = |ie_type: u16| -> Vec<u8> {
            let mut off = 0;
            while off + 4 <= data.len() {
                let t = u16::from_be_bytes([data[off], data[off + 1]]);
                let l = u16::from_be_bytes([data[off + 2], data[off + 3]]) as usize;
                if t == ie_type {
                    return data[off + 4..off + 4 + l].to_vec();
                }
                off += 4 + l;
            }
            panic!("IE {ie_type} missing");
        };
        assert_eq!(
            find(pfcp_ie::MBR),
            [0x00, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x0F, 0x42, 0x40],
            "UL 64 kbps, DL 1 000 000 kbps"
        );
        assert_eq!(
            find(pfcp_ie::GBR),
            [0x00, 0x00, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x01],
            "UL 32 kbps; DL 1 bit/s rounds UP to 1 kbps"
        );
    }

    #[test]
    fn test_build_remove_qer() {
        let data = build_remove_qer(1);

        // Type (2) + Length (2) + QER ID (4) = 8
        assert_eq!(data.len(), 8);
    }

    #[test]
    fn test_build_create_bar() {
        let params = BarParams {
            bar_id: 1,
            downlink_data_notification_delay: Some(50),
            suggested_buffering_packets_count: Some(10),
        };

        let data = build_create_bar(&params);
        assert!(!data.is_empty());
    }

    #[test]
    fn test_modify_flags_constants() {
        assert_eq!(modify_flags::CREATE, 1);
        assert_eq!(modify_flags::REMOVE, 2);
        assert_eq!(modify_flags::ACTIVATE, 4);
        assert_eq!(modify_flags::DEACTIVATE, 8);
    }

    #[test]
    fn test_delete_trigger_constants() {
        assert_eq!(delete_trigger::LOCAL_INITIATED, 1);
        assert_eq!(delete_trigger::UE_REQUESTED, 2);
        assert_eq!(delete_trigger::AMF_UPDATE_SM_CONTEXT, 3);
        assert_eq!(delete_trigger::AMF_RELEASE_SM_CONTEXT, 4);
        assert_eq!(delete_trigger::PCF_INITIATED, 5);
    }

    #[test]
    fn test_interface_constants() {
        assert_eq!(interface::ACCESS, 0);
        assert_eq!(interface::CORE, 1);
        assert_eq!(interface::CP_FUNCTION, 3);
    }

    #[test]
    fn test_apply_action_constants() {
        assert_eq!(apply_action::DROP, 1);
        assert_eq!(apply_action::FORW, 2);
        assert_eq!(apply_action::BUFF, 4);
        assert_eq!(apply_action::NOCP, 8);
    }

    /// #1008, TS 29.244 §8.2.26 (Figure 8.2.26-1): octet 5 carries DROP (bit 1), FORW
    /// (bit 2), BUFF (bit 3) and NOCP (bit 4); octet 6 carries EDRT (bit 1), BDPN
    /// (bit 2) and DDPN (bit 3). Golden bytes, then the library's decoder over the
    /// FARs this SMF actually builds.
    #[test]
    fn apply_action_goes_out_octet_5_first() {
        let ie = |action: u16| {
            let mut b = PfcpMessageBuilder::new();
            b.add_apply_action(action);
            b.build()
        };
        assert_eq!(
            ie(apply_action::FORW),
            vec![0x00, 0x2c, 0x00, 0x02, 0x02, 0x00]
        );
        assert_eq!(
            ie(apply_action::BUFF | apply_action::NOCP),
            vec![0x00, 0x2c, 0x00, 0x02, 0x0c, 0x00]
        );
        assert_eq!(
            ie(apply_action::DROP),
            vec![0x00, 0x2c, 0x00, 0x02, 0x01, 0x00]
        );
        assert_eq!(
            ie(apply_action::DDPN),
            vec![0x00, 0x2c, 0x00, 0x02, 0x00, 0x04],
            "an octet-6 flag in octet 6"
        );

        let decoded = |far: &[u8]| {
            let ie = crate::pfcp_path::find_ie(far, pfcp_ie::APPLY_ACTION).expect("Apply Action");
            nextgcore_pfcp::types::ApplyAction::decode_ie(ie)
        };
        let forward = build_create_far(&FarParams {
            far_id: 1,
            apply_action: apply_action::FORW,
            destination_interface: Some(0),
            outer_header_creation: Some((0x0100, 0x1234, Some([10, 0, 0, 1]), None)),
            network_instance: None,
            proxying: 0,
            redirect: None,
        });
        let aa = decoded(&forward);
        assert!(aa.forw && !aa.bdpn && !aa.edrt, "{aa:?}");
        let buffer = build_create_far(&FarParams {
            far_id: 2,
            apply_action: apply_action::BUFF | apply_action::NOCP,
            ..Default::default()
        });
        let aa = decoded(&buffer);
        assert!(aa.buff && aa.nocp && !aa.ddpn && !aa.forw, "{aa:?}");
        let aa = decoded(&build_update_far_deactivate(2));
        assert!(aa.buff && aa.nocp && !aa.forw, "{aa:?}");
    }

    #[test]
    fn test_pfcp_message_builder_clear() {
        let mut builder = PfcpMessageBuilder::new();
        builder.add_u8(pfcp_ie::CAUSE, 1);
        assert!(!builder.is_empty());

        builder.clear();
        assert!(builder.is_empty());
    }

    #[test]
    fn test_pfcp_message_builder_chaining() {
        let mut builder = PfcpMessageBuilder::new();
        builder
            .add_u8(pfcp_ie::CAUSE, 1)
            .add_u16(pfcp_ie::PDR_ID, 1)
            .add_u32(pfcp_ie::FAR_ID, 1);

        // 5 + 6 + 8 = 19 bytes
        assert_eq!(builder.len(), 19);
    }

    #[test]
    fn test_build_update_pdr() {
        let data = build_update_pdr(1, Some(0));
        assert!(!data.is_empty());
    }

    #[test]
    fn test_build_update_urr() {
        let params = UrrParams {
            urr_id: 1,
            volume_quota: Some((Some(500000), None, None)),
            ..Default::default()
        };

        let data = build_update_urr(&params, modify_flags::URR_VOLUME_QUOTA);
        assert!(!data.is_empty());
    }

    #[test]
    fn test_pfcp_message_builder_add_user_id() {
        let mut builder = PfcpMessageBuilder::new();
        builder.add_user_id(Some(&[0x00, 0x10, 0x10]), None, None);
        let data = builder.build();

        assert!(!data.is_empty());
        // Flags should have IMSIF set
        assert_eq!(data[4] & 0x01, 0x01);
    }

    #[test]
    fn test_pfcp_message_builder_add_sdf_filter() {
        let mut builder = PfcpMessageBuilder::new();
        builder.add_sdf_filter(
            Some("permit out ip from any to any"),
            None,
            None,
            None,
            None,
        );
        let data = builder.build();

        assert!(!data.is_empty());
    }

    /// #2757 (TS 29.244 §5.4.13, §8.2.12): the marking goes in the FAR the message
    /// activates or creates, else in an Update FAR of its own; a null IE removes it.
    #[test]
    fn a_marking_goes_in_the_far_it_is_for_2757() {
        let ohc = Some((0x0100, 0x77, Some([10, 0, 0, 5]), None));
        let body = build_session_modification_request(&SessionModificationParams {
            create_fars: vec![FarParams {
                far_id: 0x71,
                apply_action: apply_action::FORW,
                outer_header_creation: ohc,
                ..Default::default()
            }],
            update_fars_activate: vec![(2, 0, ohc, false)],
            far_dscp: vec![(2, Some(46)), (0x71, Some(34)), (3, Some(0)), (4, None)],
            ..Default::default()
        });
        let ohc = [0, 84, 0, 10, 1, 0, 0, 0, 0, 0x77, 10, 0, 0, 5];
        let far = |ie: u8, id: u8, action: &[u8], fp: u8, params: &[&[u8]]| {
            let params = params.concat();
            let id = [0, 108, 0, 4, 0, 0, 0, id];
            let far = [&id[..], action, &[0, fp, 0, params.len() as u8], &params].concat();
            [&[0, ie, 0, far.len() as u8][..], &far].concat()
        };
        let forw = [0, 44, 0, 2, 0x02, 0];
        let expected = [
            far(3, 0x71, &forw, 4, &[&ohc, &[0, 30, 0, 2, 0x88, 0xFC]]),
            far(
                10,
                2,
                &forw,
                11,
                &[&[0, 42, 0, 1, 0], &ohc, &[0, 30, 0, 2, 0xB8, 0xFC]],
            ),
            far(10, 3, &[], 11, &[&[0, 30, 0, 2, 0, 0xFC]]),
            far(10, 4, &[], 11, &[&[0, 30, 0, 0]]),
        ];
        assert_eq!(body, expected.concat());
    }

    /// #2761 (TS 29.244 Tables 7.5.4.3-1 and 7.5.4.3-2): SNDEM is in the Update
    /// Forwarding Parameters of the FAR whose tunnel changes, not in the message.
    #[test]
    fn sndem_is_in_the_update_forwarding_parameters_2761() {
        let ohc = Some((0x0100, 0x77, Some([10, 0, 0, 5]), None));
        let body = build_session_modification_request(&SessionModificationParams {
            update_fars_activate: vec![(2, 0, ohc, true), (0x71, 0, ohc, false)],
            ..Default::default()
        });
        let far = |id: u8, flags: &[u8]| {
            let ohc = [0, 84, 0, 10, 1, 0, 0, 0, 0, 0x77, 10, 0, 0, 5];
            let ufp = [&[0, 42, 0, 1, 0][..], &ohc, flags].concat();
            let head = [0, 108, 0, 4, 0, 0, 0, id, 0, 44, 0, 2, 0x02, 0];
            let far = [&head[..], &[0, 11, 0, ufp.len() as u8], &ufp].concat();
            [&[0, 10, 0, far.len() as u8][..], &far].concat()
        };
        assert_eq!(
            body,
            [far(2, &[0, 49, 0, 1, 0x02]), far(0x71, &[])].concat()
        );
    }

    #[test]
    fn test_build_session_modification_request_empty() {
        let params = SessionModificationParams::default();
        let data = build_session_modification_request(&params);
        assert!(data.is_empty());
    }

    #[test]
    fn test_build_session_modification_request_create_pdr_far() {
        let params = SessionModificationParams {
            create_pdrs: vec![PdrParams {
                pdr_id: 1,
                precedence: 100,
                source_interface: interface::ACCESS,
                far_id: Some(1),
                qfi: Some(9),
                ..Default::default()
            }],
            create_fars: vec![FarParams {
                far_id: 1,
                apply_action: apply_action::FORW,
                destination_interface: Some(interface::CORE),
                ..Default::default()
            }],
            ..Default::default()
        };
        let data = build_session_modification_request(&params);
        assert!(!data.is_empty());
    }

    #[test]
    fn test_build_session_modification_request_remove_rules() {
        let params = SessionModificationParams {
            remove_pdr_ids: vec![1, 2],
            remove_far_ids: vec![1, 2],
            remove_qer_ids: vec![1],
            remove_urr_ids: vec![1],
            ..Default::default()
        };
        let data = build_session_modification_request(&params);
        assert!(!data.is_empty());
    }

    #[test]
    fn test_build_session_modification_request_update_far() {
        let params = SessionModificationParams {
            update_fars_activate: vec![(
                1,
                interface::ACCESS,
                Some((0x0100, 0x12345678, Some([10, 0, 0, 1]), None)),
                false,
            )],
            update_fars_deactivate: vec![2],
            ..Default::default()
        };
        let data = build_session_modification_request(&params);
        assert!(!data.is_empty());
    }

    #[test]
    fn test_build_session_modification_request_qer_urr() {
        let params = SessionModificationParams {
            create_qers: vec![QerParams {
                qer_id: 1,
                gate_status: (0, 0),
                mbr: Some((100_000_000, 100_000_000)),
                qfi: Some(9),
                ..Default::default()
            }],
            update_qers: vec![QerParams {
                qer_id: 2,
                gate_status: (0, 0),
                mbr: Some((200_000_000, 200_000_000)),
                ..Default::default()
            }],
            create_urrs: vec![UrrParams {
                urr_id: 1,
                measurement_method: (true, true, false),
                reporting_triggers: 0x010000,
                ..Default::default()
            }],
            update_urrs: vec![(
                UrrParams {
                    urr_id: 2,
                    volume_quota: Some((Some(500_000), None, None)),
                    ..Default::default()
                },
                modify_flags::URR_VOLUME_QUOTA,
            )],
            ..Default::default()
        };
        let data = build_session_modification_request(&params);
        assert!(!data.is_empty());
    }

    #[test]
    fn test_build_session_establishment_request_full_basic() {
        let data = build_session_establishment_request_full(
            0x123456789ABCDEF0,
            &[0x00, 192, 168, 1, 1],
            Some([192, 168, 1, 1]),
            None,
            Some(1),
            Some("internet"),
            Some((1, Some(0x010203))),
            None,
            false,
            &[],
            &[],
            &[],
            &[],
            &[],
        );
        assert!(!data.is_empty());
    }

    #[test]
    fn test_build_session_establishment_request_full_with_rules() {
        let pdrs = vec![
            PdrParams {
                pdr_id: 1,
                precedence: 100,
                source_interface: interface::ACCESS,
                far_id: Some(1),
                qer_id: Some(1),
                qfi: Some(9),
                ..Default::default()
            },
            PdrParams {
                pdr_id: 2,
                precedence: 200,
                source_interface: interface::CORE,
                far_id: Some(2),
                qer_id: Some(1),
                ue_ip_address: Some((Some([10, 45, 0, 1]), None, false)),
                ..Default::default()
            },
        ];
        let fars = vec![
            FarParams {
                far_id: 1,
                apply_action: apply_action::BUFF | apply_action::NOCP,
                ..Default::default()
            },
            FarParams {
                far_id: 2,
                apply_action: apply_action::FORW,
                destination_interface: Some(interface::ACCESS),
                ..Default::default()
            },
        ];
        let qers = vec![QerParams {
            qer_id: 1,
            gate_status: (0, 0),
            mbr: Some((100_000_000, 100_000_000)),
            qfi: Some(9),
            ..Default::default()
        }];
        let urrs = vec![UrrParams {
            urr_id: 1,
            measurement_method: (true, true, false),
            reporting_triggers: 0x010000,
            volume_threshold: Some((Some(1_000_000), None, None)),
            ..Default::default()
        }];
        let bars = vec![BarParams {
            bar_id: 1,
            downlink_data_notification_delay: Some(50),
            suggested_buffering_packets_count: Some(10),
        }];

        let data = build_session_establishment_request_full(
            0x100,
            &[0x00, 10, 0, 0, 1],
            Some([10, 0, 0, 1]),
            None,
            Some(1),
            Some("internet"),
            Some((1, None)),
            Some((&[0x00, 0x10, 0x10], None, None)),
            true,
            &pdrs,
            &fars,
            &qers,
            &urrs,
            &bars,
        );
        assert!(!data.is_empty());
        // Should be significantly larger than basic version due to rules
        let basic_data = build_session_establishment_request(
            0x100,
            &[0x00, 10, 0, 0, 1],
            Some([10, 0, 0, 1]),
            None,
            Some(1),
            Some("internet"),
            Some((1, None)),
            Some((&[0x00, 0x10, 0x10], None, None)),
            true,
        );
        assert!(data.len() > basic_data.len());
    }
}
