//! UPF N4 (PFCP) Message Building
//!
//! Port of src/upf/n4-build.c - PFCP message building for UPF

use bytes::{BufMut, BytesMut};
use std::net::{Ipv4Addr, Ipv6Addr};

// ============================================================================
// PFCP Message Types
// ============================================================================

/// PFCP message types
pub mod pfcp_type {
    pub const HEARTBEAT_REQUEST: u8 = 1;
    pub const HEARTBEAT_RESPONSE: u8 = 2;
    pub const ASSOCIATION_SETUP_REQUEST: u8 = 5;
    pub const ASSOCIATION_SETUP_RESPONSE: u8 = 6;
    pub const ASSOCIATION_UPDATE_REQUEST: u8 = 7;
    pub const ASSOCIATION_UPDATE_RESPONSE: u8 = 8;
    pub const ASSOCIATION_RELEASE_REQUEST: u8 = 9;
    pub const ASSOCIATION_RELEASE_RESPONSE: u8 = 10;
    pub const VERSION_NOT_SUPPORTED_RESPONSE: u8 = 11;
    pub const SESSION_ESTABLISHMENT_REQUEST: u8 = 50;
    pub const SESSION_ESTABLISHMENT_RESPONSE: u8 = 51;
    pub const SESSION_MODIFICATION_REQUEST: u8 = 52;
    pub const SESSION_MODIFICATION_RESPONSE: u8 = 53;
    pub const SESSION_DELETION_REQUEST: u8 = 54;
    pub const SESSION_DELETION_RESPONSE: u8 = 55;
    pub const SESSION_REPORT_REQUEST: u8 = 56;
    pub const SESSION_REPORT_RESPONSE: u8 = 57;
    /// Node Report Request / Response (Table 7.3-1), #935.
    pub const NODE_REPORT_REQUEST: u8 = 12;
    pub const NODE_REPORT_RESPONSE: u8 = 13;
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
    pub const REDIRECT_INFORMATION: u16 = 38;
    pub const CREATE_URR: u16 = 6;
    pub const CREATE_QER: u16 = 7;
    pub const CREATED_PDR: u16 = 8;
    pub const UPDATE_PDR: u16 = 9;
    pub const UPDATE_FAR: u16 = 10;
    pub const UPDATE_FORWARDING_PARAMETERS: u16 = 11;
    pub const UPDATE_URR: u16 = 13;
    pub const UPDATE_QER: u16 = 14;
    pub const REMOVE_PDR: u16 = 15;
    pub const REMOVE_FAR: u16 = 16;
    pub const REMOVE_URR: u16 = 17;
    pub const REMOVE_QER: u16 = 18;
    /// Query URR (TS 29.244 §7.5.4.10): report ONE named URR's ongoing measurement.
    ///
    /// The per-URR counterpart of the QAURR flag, which this daemon has honoured
    /// since #306. NOTE 3 (`29244-k00.txt:22672`) makes the two **exclusive**: a
    /// request either names URRs or asks for all of them.
    pub const QUERY_URR: u16 = 77;
    /// TS 29.244 Table 8.1.2-1 (29244-k00.txt:27160), §8.2.90.
    pub const QUERY_URR_REFERENCE: u16 = 125;
    pub const CAUSE: u16 = 19;
    pub const SOURCE_INTERFACE: u16 = 20;
    /// 3GPP Interface Type (TS 29.244 §8.2.118): in a PDI, the Source Interface Type.
    pub const TGPP_INTERFACE_TYPE: u16 = 160;
    pub const F_TEID: u16 = 21;
    pub const NETWORK_INSTANCE: u16 = 22;
    pub const SDF_FILTER: u16 = 23;
    pub const ETHERNET_PACKET_FILTER: u16 = 132;
    pub const MAC_ADDRESS: u16 = 133;
    pub const C_TAG: u16 = 134;
    pub const S_TAG: u16 = 135;
    pub const ETHERTYPE: u16 = 136;
    pub const ETHERNET_FILTER_ID: u16 = 138;
    pub const ETHERNET_FILTER_PROPERTIES: u16 = 139;
    pub const ETHERNET_PDU_SESSION_INFORMATION: u16 = 142;
    pub const ETHERNET_TRAFFIC_INFORMATION: u16 = 143;
    pub const MAC_ADDRESSES_DETECTED: u16 = 144;
    pub const MAC_ADDRESSES_REMOVED: u16 = 145;
    pub const ETHERNET_INACTIVITY_TIMER: u16 = 146;
    pub const PACKET_INSPECTION_FUNCTIONALITY: u16 = 360;
    pub const PRECEDENCE: u16 = 29;
    pub const VOLUME_THRESHOLD: u16 = 31;
    pub const TIME_THRESHOLD: u16 = 32;
    pub const REPORTING_TRIGGERS: u16 = 37;
    pub const REPORT_TYPE: u16 = 39;
    pub const OFFENDING_IE: u16 = 40;
    pub const FAILED_RULE_ID: u16 = 114;
    pub const DESTINATION_INTERFACE: u16 = 42;
    pub const UP_FUNCTION_FEATURES: u16 = 43;
    pub const APPLY_ACTION: u16 = 44;
    pub const LOAD_CONTROL_INFORMATION: u16 = 51;
    pub const SEQUENCE_NUMBER: u16 = 52;
    pub const METRIC: u16 = 53;
    pub const PDR_ID: u16 = 56;
    pub const F_SEID: u16 = 57;
    pub const NODE_ID: u16 = 60;
    /// Node Report Type (§8.2.69): octet 5 bit 1 UPFR, bit 2 UPRR.
    pub const NODE_REPORT_TYPE: u16 = 101;
    /// User Plane Path Failure Report (Table 7.4.5.1.2-1).
    pub const USER_PLANE_PATH_FAILURE_REPORT: u16 = 102;
    /// Remote GTP-U Peer (§8.2.70).
    pub const REMOTE_GTP_U_PEER: u16 = 103;
    /// User Plane Path Recovery Report (Table 7.4.5.1.3-1).
    pub const USER_PLANE_PATH_RECOVERY_REPORT: u16 = 187;
    pub const MEASUREMENT_METHOD: u16 = 62;
    pub const USAGE_REPORT_TRIGGER: u16 = 63;
    /// TS 29.244 §8.2.37. Parsed since #306: the PERIO reporting-trigger FLAG was
    /// parsed and the period itself was not, so a periodic URR was provisioned with
    /// no cadence and `DataPlaneUrr::measurement_period_secs`'s only reader could
    /// never fire.
    pub const MEASUREMENT_PERIOD: u16 = 64;
    /// Inactivity Detection Time (§8.2.18), u32 seconds.
    pub const INACTIVITY_DETECTION_TIME: u16 = 36;
    /// Measurement Information (§8.2.68); bit 4 of octet 5 is ISTM.
    pub const MEASUREMENT_INFORMATION: u16 = 100;
    pub const VOLUME_MEASUREMENT: u16 = 66;
    pub const DURATION_MEASUREMENT: u16 = 67;
    pub const TIME_OF_FIRST_PACKET: u16 = 69;
    pub const TIME_OF_LAST_PACKET: u16 = 70;
    pub const VOLUME_QUOTA: u16 = 73;
    pub const TIME_QUOTA: u16 = 74;
    pub const START_TIME: u16 = 75;
    pub const END_TIME: u16 = 76;
    pub const USAGE_REPORT_SMR: u16 = 78;
    pub const USAGE_REPORT_SDR: u16 = 79;
    pub const USAGE_REPORT_SRR: u16 = 80;
    pub const URR_ID: u16 = 81;
    pub const OUTER_HEADER_CREATION: u16 = 84;
    pub const CREATE_BAR: u16 = 85;
    pub const REMOVE_BAR: u16 = 87;
    pub const BAR_ID: u16 = 88;
    pub const UE_IP_ADDRESS: u16 = 93;
    pub const OUTER_HEADER_REMOVAL: u16 = 95;
    pub const RECOVERY_TIME_STAMP: u16 = 96;
    pub const FAR_ID: u16 = 108;
    pub const QER_ID: u16 = 109;
    pub const PDN_TYPE: u16 = 113;
    pub const QFI: u16 = 124;
    /// Averaging Window (TS 29.244 §8.2.115)
    pub const AVERAGING_WINDOW: u16 = 157;
    /// Reflective QoS Indicator (TS 29.244 §8.2.88)
    pub const RQI: u16 = 123;
    /// Paging Policy Indicator (TS 29.244 §8.2.116)
    pub const PAGING_POLICY_INDICATOR: u16 = 158;
    pub const FRAMED_ROUTE: u16 = 153;
    pub const FRAMED_ROUTING: u16 = 154;
    pub const FRAMED_IPV6_ROUTE: u16 = 155;
    pub const APN_DNN: u16 = 159;
    pub const PFCPSEREQ_FLAGS: u16 = 186;
    /// PFCP Session Retention Information (TS 29.244 Table 7.4.4.1-2), grouped (#718)
    pub const PFCP_SESSION_RETENTION_INFORMATION: u16 = 183;
    /// PFCPASRsp-Flags (TS 29.244 8.2.134): PSREI / UUPSI (#718)
    pub const PFCPASRSP_FLAGS: u16 = 184;
    /// CP PFCP Entity IP Address (TS 29.244 8.2.135), within the retention IE (#718)
    pub const CP_PFCP_ENTITY_IP_ADDRESS: u16 = 185;
    /// PFCPSMReq-Flags (TS 29.244 8.2.50): DROBU / SNDEM / QAURR
    pub const PFCPSMREQ_FLAGS: u16 = 49;
    /// Transport Level Marking (TS 29.244 §8.2.12)
    pub const TRANSPORT_LEVEL_MARKING: u16 = 30;
    /// Application ID (TS 29.244 §8.2.6), #3554.
    pub const APPLICATION_ID: u16 = 24;
    /// Proxying (TS 29.244 §8.2.97), #3554.
    pub const PROXYING: u16 = 137;
    /// Downlink Data Notification Delay (TS 29.244 8.2.28)
    pub const DOWNLINK_DATA_NOTIFICATION_DELAY: u16 = 46;
    /// Update BAR within Session Modification Request (TS 29.244 7.5.4.11)
    pub const UPDATE_BAR: u16 = 86;
    /// The Update BAR of a Session Report Response, which has a type of its own (§7.5.9.2).
    pub const UPDATE_BAR_IN_REPORT_RESPONSE: u16 = 12;
    pub const DL_BUFFERING_DURATION: u16 = 47;
    pub const DL_BUFFERING_SUGGESTED_PACKET_COUNT: u16 = 48;
    /// UR-SEQN (TS 29.244 8.2.60)
    pub const UR_SEQN: u16 = 104;
    /// Suggested Buffering Packets Count (TS 29.244 8.2.103)
    pub const SUGGESTED_BUFFERING_PACKETS_COUNT: u16 = 140;
    /// NW-TT Port Number (TS 29.244 §8.2.142), #321.
    pub const NW_TT_PORT_NUMBER: u16 = 197;
    /// TSC Management Information within a Session Modification Request
    /// (TS 29.244 §7.5.4.18), #321.
    pub const TSC_MANAGEMENT_INFORMATION_WITHIN_SESSION_MODIFICATION_REQUEST: u16 = 199;
    /// TSC Management Information within a Session Modification Response
    /// (TS 29.244 §7.5.5.3), #321.
    pub const TSC_MANAGEMENT_INFORMATION_WITHIN_SESSION_MODIFICATION_RESPONSE: u16 = 200;
    /// TSC Management Information within a Session Report Request
    /// (TS 29.244 §7.5.8.5), #321.
    pub const TSC_MANAGEMENT_INFORMATION_WITHIN_SESSION_REPORT_REQUEST: u16 = 201;
    /// #1389 part 3: Session Reporting Rules (TS 29.244 §7.5.2.9, §7.5.4.19-20,
    /// §7.5.8.6) and the SRR ID (§8.2.151).
    pub const REMOVE_SRR: u16 = 211;
    pub const CREATE_SRR: u16 = 212;
    pub const UPDATE_SRR: u16 = 213;
    pub const SESSION_REPORT: u16 = 214;
    pub const SRR_ID: u16 = 215;
    /// #1450: Transport Delay Reporting in a Create or Update PDR (TS 29.244
    /// Table 7.5.2.2-6, Table 8.1.2-1: 271).
    pub const TRANSPORT_DELAY_REPORTING: u16 = 271;
    /// Updated PDR in a Session Modification Response (TS 29.244 §7.5.5.5,
    /// Table 8.1.2-1: 256), #1682.
    pub const UPDATED_PDR: u16 = 256;
}

/// PFCPSMReq-Flags bit values (TS 29.244 8.2.50)
pub mod pfcpsmreq_flags {
    /// DROBU — drop buffered packets
    pub const DROBU: u8 = 0x01;
    /// SNDEM — send End Marker packets
    pub const SNDEM: u8 = 0x02;
    /// QAURR — query all URRs
    pub const QAURR: u8 = 0x04;
}

// ============================================================================
// Created PDR Structure
// ============================================================================

/// Created PDR information for session establishment/modification response
#[derive(Debug, Clone, Default)]
pub struct CreatedPdr {
    pub pdr_id: u16,
    pub local_f_teid: Option<FTeid>,
    pub ue_ip_address: Option<UeIpAddress>,
}

/// F-TEID (Fully Qualified Tunnel Endpoint Identifier)
#[derive(Debug, Clone, Default)]
pub struct FTeid {
    pub teid: u32,
    pub ipv4: Option<Ipv4Addr>,
    pub ipv6: Option<Ipv6Addr>,
    pub choose: bool,
    pub choose_id: Option<u8>,
}

/// UE IP Address
#[derive(Debug, Clone, Default)]
pub struct UeIpAddress {
    pub ipv4: Option<Ipv4Addr>,
    pub ipv6: Option<Ipv6Addr>,
    pub ipv6_prefix_len: u8,
}

/// Usage Report for session deletion/report
#[derive(Debug, Clone, Default)]
pub struct UsageReport {
    pub urr_id: u32,
    pub ur_seqn: u32,
    pub trigger: UsageReportTrigger,
    pub start_time: Option<u32>,
    pub end_time: Option<u32>,
    pub volume_measurement: Option<VolumeMeasurement>,
    pub duration_measurement: Option<u32>,
    pub time_of_first_packet: Option<u32>,
    pub time_of_last_packet: Option<u32>,
    /// #1835: the Query URR Reference (IE 125, TS 29.244 §8.2.90) of the Session
    /// Modification Request whose query this report answers. Present only then
    /// (Table 7.5.5.2-1), and set to the value that request carried.
    pub query_urr_reference: Option<u32>,
    /// #3509: the Ethernet Traffic Information, when there is some.
    pub macs: crate::mac_reports::MacChanges,
}

/// Usage Report Trigger flags
#[derive(Debug, Clone, Default)]
pub struct UsageReportTrigger {
    pub periodic_reporting: bool,
    pub volume_threshold: bool,
    pub time_threshold: bool,
    pub quota_holding_time: bool,
    pub start_of_traffic: bool,
    pub stop_of_traffic: bool,
    pub dropped_dl_traffic_threshold: bool,
    pub immediate_report: bool,
    pub volume_quota: bool,
    pub time_quota: bool,
    pub linked_usage_reporting: bool,
    pub termination_report: bool,
    pub monitoring_time: bool,
    pub envelope_closure: bool,
    pub mac_addresses_reporting: bool,
    pub event_threshold: bool,
    pub event_quota: bool,
    pub termination_by_up_function_report: bool,
    pub ip_multicast_join_leave: bool,
    pub quota_validity_time: bool,
}

/// Volume Measurement
#[derive(Debug, Clone, Default)]
pub struct VolumeMeasurement {
    pub total_volume: Option<u64>,
    pub uplink_volume: Option<u64>,
    pub downlink_volume: Option<u64>,
    pub total_packets: Option<u64>,
    pub uplink_packets: Option<u64>,
    pub downlink_packets: Option<u64>,
}

/// User Plane Report (for session report request)
#[derive(Debug, Clone, Default)]
pub struct UserPlaneReport {
    pub report_type: ReportType,
    pub downlink_data_report: Option<DownlinkDataReport>,
    pub usage_reports: Vec<UsageReport>,
    pub error_indication_report: Option<ErrorIndicationReport>,
}

/// Report Type flags
#[derive(Debug, Clone, Default)]
pub struct ReportType {
    pub downlink_data_report: bool,
    pub usage_report: bool,
    pub error_indication_report: bool,
    pub uplink_data_report: bool,
    pub session_report: bool,
}

/// Downlink Data Report
#[derive(Debug, Clone, Default)]
pub struct DownlinkDataReport {
    pub pdr_id: u16,
    pub downlink_data_service_info: Option<DownlinkDataServiceInfo>,
}

/// Downlink Data Service Information
#[derive(Debug, Clone, Default)]
pub struct DownlinkDataServiceInfo {
    pub ppi: Option<u8>,
    pub qfi: Option<u8>,
}

/// Error Indication Report
#[derive(Debug, Clone, Default)]
pub struct ErrorIndicationReport {
    pub remote_f_teid: FTeid,
}

// ============================================================================
// Node ID
// ============================================================================

/// PFCP Node ID types
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeId {
    Ipv4(Ipv4Addr),
    Ipv6(Ipv6Addr),
    Fqdn(String),
}

impl Default for NodeId {
    fn default() -> Self {
        NodeId::Ipv4(Ipv4Addr::UNSPECIFIED)
    }
}

impl NodeId {
    /// Encode node ID to bytes
    pub fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        match self {
            NodeId::Ipv4(addr) => {
                buf.push(0); // Type = IPv4
                buf.extend_from_slice(&addr.octets());
            }
            NodeId::Ipv6(addr) => {
                buf.push(1); // Type = IPv6
                buf.extend_from_slice(&addr.octets());
            }
            NodeId::Fqdn(fqdn) => {
                buf.push(2); // Type = FQDN
                             // Encode as DNS label format
                for label in fqdn.split('.') {
                    buf.push(label.len() as u8);
                    buf.extend_from_slice(label.as_bytes());
                }
            }
        }
        buf
    }
}

// ============================================================================
// F-SEID
// ============================================================================

/// F-SEID (Fully Qualified SEID)
#[derive(Debug, Clone, Default)]
pub struct FSeid {
    pub seid: u64,
    pub ipv4: Option<Ipv4Addr>,
    pub ipv6: Option<Ipv6Addr>,
}

impl FSeid {
    /// Encode F-SEID to bytes
    pub fn encode(&self) -> Vec<u8> {
        let mut buf = BytesMut::new();
        let mut flags: u8 = 0;
        if self.ipv6.is_some() {
            flags |= 0x01;
        }
        if self.ipv4.is_some() {
            flags |= 0x02;
        }
        buf.put_u8(flags);
        buf.put_u64(self.seid);
        if let Some(addr) = self.ipv4 {
            buf.put_slice(&addr.octets());
        }
        if let Some(addr) = self.ipv6 {
            buf.put_slice(&addr.octets());
        }
        buf.to_vec()
    }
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
    pub fn add_node_id(&mut self, node_id: &NodeId) -> &mut Self {
        self.add_tlv(pfcp_ie::NODE_ID, &node_id.encode())
    }

    /// Add F-SEID IE
    pub fn add_f_seid(&mut self, f_seid: &FSeid) -> &mut Self {
        self.add_tlv(pfcp_ie::F_SEID, &f_seid.encode())
    }

    /// Add Cause IE
    pub fn add_cause(&mut self, cause: PfcpCause) -> &mut Self {
        self.add_u8(pfcp_ie::CAUSE, cause as u8)
    }

    /// Add PDR ID IE
    pub fn add_pdr_id(&mut self, pdr_id: u16) -> &mut Self {
        self.add_u16(pfcp_ie::PDR_ID, pdr_id)
    }

    /// Add F-TEID IE
    pub fn add_f_teid(&mut self, f_teid: &FTeid) -> &mut Self {
        let mut value = BytesMut::new();
        let mut flags: u8 = 0;
        // TS 29.244 §8.2.3 Fig 8.2.3-1, octet 5: Bit1=V4 (0x01), Bit2=V6 (0x02),
        // Bit3=CH (0x04), Bit4=CHID (0x08). NOTE: this bit order is SPECIFIC to
        // F-TEID. It is the OPPOSITE of F-SEID (§8.2.37) and UE IP Address
        // (§8.2.62), which both use Bit1=V6/Bit2=V4 — do not "harmonize" them.
        if f_teid.ipv4.is_some() {
            flags |= 0x01;
        }
        if f_teid.ipv6.is_some() {
            flags |= 0x02;
        }
        if f_teid.choose {
            flags |= 0x04;
        }
        if f_teid.choose_id.is_some() {
            // TS 29.244 §8.2.3: CHID (Bit4 = 0x08) MUST be set when a CHOOSE ID
            // octet is appended. CHID is only valid together with CH (Bit3 = 0x04).
            debug_assert!(f_teid.choose, "upfd-05: CHID flag requires CH to be set");
            flags |= 0x08;
        }
        value.put_u8(flags);
        // TS 29.244 §8.2.3: when CH (CHOOSE) is set the TEID and address fields
        // are OMITTED on the wire. Only the optional CHOOSE ID octet (Bit4=CHID)
        // may follow. The parser mirrors this (see ParsedFTeid::parse).
        if !f_teid.choose {
            value.put_u32(f_teid.teid);
            if let Some(addr) = f_teid.ipv4 {
                value.put_slice(&addr.octets());
            }
            if let Some(addr) = f_teid.ipv6 {
                value.put_slice(&addr.octets());
            }
        }
        if let Some(id) = f_teid.choose_id {
            value.put_u8(id);
        }
        self.add_tlv(pfcp_ie::F_TEID, &value)
    }

    /// Add UE IP Address IE
    pub fn add_ue_ip_address(&mut self, ue_ip: &UeIpAddress, source: bool) -> &mut Self {
        let mut value = BytesMut::new();
        let mut flags: u8 = 0;
        if ue_ip.ipv6.is_some() {
            flags |= 0x01;
        }
        if ue_ip.ipv4.is_some() {
            flags |= 0x02;
        }
        if source {
            flags |= 0x04;
        }
        if ue_ip.ipv6_prefix_len > 0 {
            // TS 29.244 §8.2.62 Fig 8.2.62-1, octet-5: Bit7 (0x40) = IP6PL
            // (IPv6 Prefix Length field present). Bit4 (0x08) = IPv6D (Prefix
            // Delegation Bits) is a DISTINCT flag for a different optional field.
            // Using 0x08 here was wrong: a conformant peer reading IPv6D=1 would
            // expect a Prefix Delegation Bits octet, not a prefix length.
            flags |= 0x40; // IP6PL
        }
        value.put_u8(flags);
        if let Some(addr) = ue_ip.ipv4 {
            value.put_slice(&addr.octets());
        }
        if let Some(addr) = ue_ip.ipv6 {
            value.put_slice(&addr.octets());
        }
        if ue_ip.ipv6_prefix_len > 0 {
            value.put_u8(ue_ip.ipv6_prefix_len);
        }
        self.add_tlv(pfcp_ie::UE_IP_ADDRESS, &value)
    }

    /// Add Created PDR IE
    pub fn add_created_pdr(&mut self, created_pdr: &CreatedPdr) -> &mut Self {
        let mut inner = PfcpMessageBuilder::new();
        inner.add_pdr_id(created_pdr.pdr_id);
        if let Some(ref f_teid) = created_pdr.local_f_teid {
            inner.add_f_teid(f_teid);
        }
        if let Some(ref ue_ip) = created_pdr.ue_ip_address {
            inner.add_ue_ip_address(ue_ip, false);
        }
        self.add_tlv(pfcp_ie::CREATED_PDR, &inner.build())
    }

    /// Add an Updated PDR IE (TS 29.244 §7.5.5.5, #1682): the PDR ID and the
    /// local F-TEID the UP function allocated for an Update PDR whose PDI asked
    /// it to (CHOOSE).
    pub fn add_updated_pdr(&mut self, updated_pdr: &CreatedPdr) -> &mut Self {
        let mut inner = PfcpMessageBuilder::new();
        inner.add_pdr_id(updated_pdr.pdr_id);
        if let Some(ref f_teid) = updated_pdr.local_f_teid {
            inner.add_f_teid(f_teid);
        }
        self.add_tlv(pfcp_ie::UPDATED_PDR, &inner.build())
    }

    /// Add Usage Report IE (for Session Modification/Deletion Response)
    pub fn add_usage_report(&mut self, report: &UsageReport, ie_type: u16) -> &mut Self {
        let mut inner = PfcpMessageBuilder::new();
        inner.add_u32(pfcp_ie::URR_ID, report.urr_id);
        // UR-SEQN
        inner.add_u32(104, report.ur_seqn); // UR_SEQN IE type
                                            // Usage Report Trigger
        inner.add_usage_report_trigger(&report.trigger);
        if let Some(t) = report.start_time {
            inner.add_u32(pfcp_ie::START_TIME, t);
        }
        if let Some(t) = report.end_time {
            inner.add_u32(pfcp_ie::END_TIME, t);
        }
        if let Some(ref vol) = report.volume_measurement {
            inner.add_volume_measurement(vol);
        }
        if let Some(dur) = report.duration_measurement {
            inner.add_u32(pfcp_ie::DURATION_MEASUREMENT, dur);
        }
        if let Some(t) = report.time_of_first_packet {
            inner.add_u32(pfcp_ie::TIME_OF_FIRST_PACKET, t);
        }
        if let Some(t) = report.time_of_last_packet {
            inner.add_u32(pfcp_ie::TIME_OF_LAST_PACKET, t);
        }
        // #1835: Table 7.5.5.2-1 / 7.5.8.3-1, after Usage Information.
        if let Some(r) = report.query_urr_reference {
            inner.add_u32(pfcp_ie::QUERY_URR_REFERENCE, r);
        }
        if !report.macs.is_empty() {
            let mut traffic = PfcpMessageBuilder::new();
            for (ie_type, value) in report.macs.ies() {
                traffic.add_tlv(ie_type, &value);
            }
            inner.add_tlv(pfcp_ie::ETHERNET_TRAFFIC_INFORMATION, &traffic.build());
        }
        self.add_tlv(ie_type, &inner.build())
    }

    /// Add Usage Report Trigger IE
    fn add_usage_report_trigger(&mut self, trigger: &UsageReportTrigger) -> &mut Self {
        let mut flags: [u8; 3] = [0, 0, 0];
        if trigger.periodic_reporting {
            flags[0] |= 0x01;
        }
        if trigger.volume_threshold {
            flags[0] |= 0x02;
        }
        if trigger.time_threshold {
            flags[0] |= 0x04;
        }
        if trigger.quota_holding_time {
            flags[0] |= 0x08;
        }
        if trigger.start_of_traffic {
            flags[0] |= 0x10;
        }
        if trigger.stop_of_traffic {
            flags[0] |= 0x20;
        }
        if trigger.dropped_dl_traffic_threshold {
            flags[0] |= 0x40;
        }
        if trigger.immediate_report {
            flags[0] |= 0x80;
        }
        if trigger.volume_quota {
            flags[1] |= 0x01;
        }
        if trigger.time_quota {
            flags[1] |= 0x02;
        }
        if trigger.linked_usage_reporting {
            flags[1] |= 0x04;
        }
        if trigger.termination_report {
            flags[1] |= 0x08;
        }
        if trigger.monitoring_time {
            flags[1] |= 0x10;
        }
        if trigger.envelope_closure {
            flags[1] |= 0x20;
        }
        if trigger.mac_addresses_reporting {
            flags[1] |= 0x40;
        }
        if trigger.event_threshold {
            flags[1] |= 0x80;
        }
        if trigger.event_quota {
            flags[2] |= 0x01;
        }
        if trigger.termination_by_up_function_report {
            flags[2] |= 0x02;
        }
        if trigger.ip_multicast_join_leave {
            flags[2] |= 0x04;
        }
        if trigger.quota_validity_time {
            flags[2] |= 0x08;
        }
        self.add_tlv(pfcp_ie::USAGE_REPORT_TRIGGER, &flags)
    }

    /// Add Volume Measurement IE
    fn add_volume_measurement(&mut self, vol: &VolumeMeasurement) -> &mut Self {
        let mut value = BytesMut::new();
        let mut flags: u8 = 0;
        if vol.total_volume.is_some() {
            flags |= 0x01;
        }
        if vol.uplink_volume.is_some() {
            flags |= 0x02;
        }
        if vol.downlink_volume.is_some() {
            flags |= 0x04;
        }
        if vol.total_packets.is_some() {
            flags |= 0x08;
        }
        if vol.uplink_packets.is_some() {
            flags |= 0x10;
        }
        if vol.downlink_packets.is_some() {
            flags |= 0x20;
        }
        value.put_u8(flags);
        if let Some(v) = vol.total_volume {
            value.put_u64(v);
        }
        if let Some(v) = vol.uplink_volume {
            value.put_u64(v);
        }
        if let Some(v) = vol.downlink_volume {
            value.put_u64(v);
        }
        if let Some(v) = vol.total_packets {
            value.put_u64(v);
        }
        if let Some(v) = vol.uplink_packets {
            value.put_u64(v);
        }
        if let Some(v) = vol.downlink_packets {
            value.put_u64(v);
        }
        self.add_tlv(pfcp_ie::VOLUME_MEASUREMENT, &value)
    }

    /// Add Report Type IE
    pub fn add_report_type(&mut self, report_type: &ReportType) -> &mut Self {
        let mut flags: u8 = 0;
        if report_type.downlink_data_report {
            flags |= 0x01;
        }
        if report_type.usage_report {
            flags |= 0x02;
        }
        if report_type.error_indication_report {
            flags |= 0x04;
        }
        if report_type.uplink_data_report {
            flags |= 0x08;
        }
        // SESR is bit 6 (TS 29.244 §8.2.21); 0x10 is TMIR.
        if report_type.session_report {
            flags |= 0x20;
        }
        self.add_u8(pfcp_ie::REPORT_TYPE, flags)
    }
}

// ============================================================================
// UPF N4 Message Building Functions
// ============================================================================

/// Build Session Establishment Response
/// Port of upf_n4_build_session_establishment_response
pub fn build_session_establishment_response(
    msg_type: u8,
    upf_n4_seid: u64,
    node_id: &NodeId,
    f_seid: &FSeid,
    created_pdrs: &[CreatedPdr],
) -> Vec<u8> {
    let mut builder = PfcpMessageBuilder::new();

    // Node ID
    builder.add_node_id(node_id);

    // Cause - Request Accepted
    builder.add_cause(PfcpCause::RequestAccepted);

    // UP F-SEID
    builder.add_f_seid(f_seid);

    // Created PDRs
    for pdr in created_pdrs {
        builder.add_created_pdr(pdr);
    }

    let _ = msg_type; // Used for header construction
    let _ = upf_n4_seid;
    builder.build()
}

/// Build Session Modification Response
/// Port of upf_n4_build_session_modification_response
pub fn build_session_modification_response(msg_type: u8, created_pdrs: &[CreatedPdr]) -> Vec<u8> {
    build_session_modification_response_with_reports(msg_type, created_pdrs, &[])
}

/// Build Session Modification Response, optionally carrying Usage Reports.
///
/// The carrier is IE 78 (`USAGE_REPORT_SMR`) — the Session-Modification-Response
/// spelling of the Usage Report, distinct from the 79/80 the Deletion Response and
/// Report Request use. #306 needs it so a Remove URR can report the volume it
/// measured before the rule is detached, and so QAURR can be honoured; the constant
/// and `add_usage_report`'s carrier parameter were both already here, with no caller.
pub fn build_session_modification_response_with_reports(
    msg_type: u8,
    created_pdrs: &[CreatedPdr],
    usage_reports: &[UsageReport],
) -> Vec<u8> {
    build_session_modification_response_full(msg_type, created_pdrs, &[], usage_reports, &[])
}

/// Build Session Modification Response, also carrying the TSC Management
/// Information the UP function applied (IE 200, TS 29.244 §7.5.5.3), #321.
///
/// The echo is what lets the CP function tell "applied" from "accepted": a bare
/// `RequestAccepted` for a TSC modification says the message was well-formed, not
/// that any port configuration landed.
pub fn build_session_modification_response_full(
    msg_type: u8,
    created_pdrs: &[CreatedPdr],
    updated_pdrs: &[CreatedPdr],
    usage_reports: &[UsageReport],
    tsc_management_info: &[nextgcore_pfcp::types::TscManagementInformation],
) -> Vec<u8> {
    let mut builder = PfcpMessageBuilder::new();

    // Cause - Request Accepted
    builder.add_cause(PfcpCause::RequestAccepted);

    // Created PDRs
    for pdr in created_pdrs {
        builder.add_created_pdr(pdr);
    }

    // Updated PDRs (#1682): the F-TEIDs chosen for Update PDRs.
    for pdr in updated_pdrs {
        builder.add_updated_pdr(pdr);
    }

    for report in usage_reports {
        builder.add_usage_report(report, pfcp_ie::USAGE_REPORT_SMR);
    }

    // TSC Management Information (IE 200), encoded by the library codec.
    for tsc in tsc_management_info.iter().filter(|t| !t.is_empty()) {
        let mut tsc_buf = BytesMut::new();
        tsc.encode(&mut tsc_buf);
        builder.add_tlv(
            pfcp_ie::TSC_MANAGEMENT_INFORMATION_WITHIN_SESSION_MODIFICATION_RESPONSE,
            &tsc_buf,
        );
    }

    let _ = msg_type;
    builder.build()
}

/// Build Session Deletion Response
/// Port of upf_n4_build_session_deletion_response
pub fn build_session_deletion_response(msg_type: u8, usage_reports: &[UsageReport]) -> Vec<u8> {
    let mut builder = PfcpMessageBuilder::new();

    // Cause - Request Accepted
    builder.add_cause(PfcpCause::RequestAccepted);

    // Usage Reports (with termination trigger)
    for report in usage_reports {
        builder.add_usage_report(report, pfcp_ie::USAGE_REPORT_SDR);
    }

    let _ = msg_type;
    builder.build()
}

/// Build Session Report Request
/// Port of nextgcore_pfcp_build_session_report_request
pub fn build_session_report_request(msg_type: u8, report: &UserPlaneReport) -> Vec<u8> {
    let mut builder = PfcpMessageBuilder::new();

    // Report Type
    builder.add_report_type(&report.report_type);

    // Downlink Data Report
    if let Some(ref dldr) = report.downlink_data_report {
        let mut inner = PfcpMessageBuilder::new();
        inner.add_pdr_id(dldr.pdr_id);
        if let Some(ref info) = dldr.downlink_data_service_info {
            let mut dds_value = BytesMut::new();
            let mut flags: u8 = 0;
            if info.ppi.is_some() {
                flags |= 0x01;
            }
            if info.qfi.is_some() {
                flags |= 0x02;
            }
            dds_value.put_u8(flags);
            if let Some(ppi) = info.ppi {
                dds_value.put_u8(ppi);
            }
            if let Some(qfi) = info.qfi {
                dds_value.put_u8(qfi);
            }
            inner.add_tlv(45, &dds_value); // DOWNLINK_DATA_SERVICE_INFORMATION
        }
        builder.add_tlv(83, &inner.build()); // DOWNLINK_DATA_REPORT
    }

    // Usage Reports
    for ur in &report.usage_reports {
        builder.add_usage_report(ur, pfcp_ie::USAGE_REPORT_SRR);
    }

    // Error Indication Report
    if let Some(ref eir) = report.error_indication_report {
        let mut inner = PfcpMessageBuilder::new();
        inner.add_f_teid(&eir.remote_f_teid);
        builder.add_tlv(99, &inner.build()); // ERROR_INDICATION_REPORT
    }

    let _ = msg_type;
    builder.build()
}

// ============================================================================
// PFCP Message Parsing
// ============================================================================

/// Parsed PFCP message header
#[derive(Debug, Clone, Default)]
pub struct ParsedPfcpHeader {
    pub version: u8,
    pub msg_type: u8,
    pub length: u16,
    pub seid_present: bool,
    pub seid: u64,
    pub sequence_number: u32,
}

impl ParsedPfcpHeader {
    /// Parse PFCP header from bytes
    pub fn parse(data: &[u8]) -> Result<(Self, &[u8]), &'static str> {
        if data.len() < 8 {
            return Err("PFCP message too short");
        }

        let flags = data[0];
        let version = flags >> 5;
        let seid_present = (flags & 0x01) != 0;

        if version != 1 {
            return Err("Unsupported PFCP version");
        }

        let msg_type = data[1];
        let length = u16::from_be_bytes([data[2], data[3]]);

        let (seid, seq_offset) = if seid_present {
            if data.len() < 16 {
                return Err("PFCP message too short for SEID");
            }
            let seid = u64::from_be_bytes([
                data[4], data[5], data[6], data[7], data[8], data[9], data[10], data[11],
            ]);
            (seid, 12)
        } else {
            (0, 4)
        };

        let seq_start = seq_offset;
        if data.len() < seq_start + 4 {
            return Err("PFCP message too short for sequence");
        }
        let sequence_number =
            u32::from_be_bytes([0, data[seq_start], data[seq_start + 1], data[seq_start + 2]]);

        let header_len = if seid_present { 16 } else { 8 };
        let payload = &data[header_len..];

        Ok((
            Self {
                version,
                msg_type,
                length,
                seid_present,
                seid,
                sequence_number,
            },
            payload,
        ))
    }
}

/// Parsed PFCP IE (Information Element)
#[derive(Debug, Clone)]
pub struct ParsedIe {
    pub ie_type: u16,
    pub length: u16,
    pub value: Vec<u8>,
}

impl ParsedIe {
    /// Parse all IEs from PFCP message payload
    pub fn parse_all(mut data: &[u8]) -> Vec<ParsedIe> {
        let mut ies = Vec::new();
        while data.len() >= 4 {
            let ie_type = u16::from_be_bytes([data[0], data[1]]);
            let length = u16::from_be_bytes([data[2], data[3]]);
            data = &data[4..];

            if data.len() < length as usize {
                break;
            }

            let value = data[..length as usize].to_vec();
            data = &data[length as usize..];

            ies.push(ParsedIe {
                ie_type,
                length,
                value,
            });
        }
        ies
    }

    /// Find IE by type
    pub fn find_ie(ies: &[ParsedIe], ie_type: u16) -> Option<&ParsedIe> {
        ies.iter().find(|ie| ie.ie_type == ie_type)
    }

    /// Find all IEs of a type
    pub fn find_all_ies(ies: &[ParsedIe], ie_type: u16) -> Vec<&ParsedIe> {
        ies.iter().filter(|ie| ie.ie_type == ie_type).collect()
    }
}

/// Parsed F-SEID from request
#[derive(Debug, Clone, Default)]
pub struct ParsedFSeid {
    pub seid: u64,
    pub ipv4: Option<Ipv4Addr>,
    pub ipv6: Option<Ipv6Addr>,
}

impl ParsedFSeid {
    /// Parse F-SEID IE value
    pub fn parse(data: &[u8]) -> Result<Self, &'static str> {
        if data.is_empty() {
            return Err("F-SEID IE empty");
        }
        let flags = data[0];
        let v6 = (flags & 0x01) != 0;
        let v4 = (flags & 0x02) != 0;

        let mut cursor = &data[1..];
        if cursor.len() < 8 {
            return Err("F-SEID too short for SEID");
        }
        let seid = u64::from_be_bytes([
            cursor[0], cursor[1], cursor[2], cursor[3], cursor[4], cursor[5], cursor[6], cursor[7],
        ]);
        cursor = &cursor[8..];

        let ipv4 = if v4 {
            if cursor.len() < 4 {
                return Err("F-SEID too short for IPv4");
            }
            let addr = Ipv4Addr::new(cursor[0], cursor[1], cursor[2], cursor[3]);
            cursor = &cursor[4..];
            Some(addr)
        } else {
            None
        };

        let ipv6 = if v6 {
            if cursor.len() < 16 {
                return Err("F-SEID too short for IPv6");
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&cursor[..16]);
            Some(Ipv6Addr::from(octets))
        } else {
            None
        };

        Ok(Self { seid, ipv4, ipv6 })
    }
}

/// Parsed F-TEID from request
#[derive(Debug, Clone, Default)]
pub struct ParsedFTeid {
    pub teid: u32,
    pub ipv4: Option<Ipv4Addr>,
    pub ipv6: Option<Ipv6Addr>,
    /// The V4 / V6 flags as sent (§8.2.3). With CH set no address follows, and these
    /// say which address family the UP function shall assign (#985).
    pub v4: bool,
    pub v6: bool,
    pub ch: bool,   // CHOOSE flag
    pub chid: bool, // CHOOSE ID flag
    pub choose_id: Option<u8>,
}

impl ParsedFTeid {
    /// Parse F-TEID IE value
    pub fn parse(data: &[u8]) -> Result<Self, &'static str> {
        if data.is_empty() {
            return Err("F-TEID IE empty");
        }
        let flags = data[0];
        // TS 29.244 §8.2.3 Fig 8.2.3-1, octet 5: Bit1=V4 (0x01), Bit2=V6 (0x02),
        // Bit3=CH (0x04), Bit4=CHID (0x08). This F-TEID bit order is the OPPOSITE
        // of F-SEID (§8.2.37) and UE IP Address (§8.2.62) which use Bit1=V6.
        let v4 = (flags & 0x01) != 0;
        let v6 = (flags & 0x02) != 0;
        let ch = (flags & 0x04) != 0;
        let chid = (flags & 0x08) != 0;

        let mut cursor = &data[1..];

        // TS 29.244 8.2.3: when the CH (CHOOSE) flag is set the SMF is asking
        // the UPF to allocate the F-TEID, so the TEID and address fields are
        // omitted on the wire (only the optional CHOOSE ID may follow). Only
        // read the TEID/addresses when CH is clear.
        let teid = if ch {
            0
        } else {
            if cursor.len() < 4 {
                return Err("F-TEID too short for TEID");
            }
            let t = u32::from_be_bytes([cursor[0], cursor[1], cursor[2], cursor[3]]);
            cursor = &cursor[4..];
            t
        };

        let ipv4 = if v4 && !ch {
            if cursor.len() < 4 {
                return Err("F-TEID too short for IPv4");
            }
            let addr = Ipv4Addr::new(cursor[0], cursor[1], cursor[2], cursor[3]);
            cursor = &cursor[4..];
            Some(addr)
        } else {
            None
        };

        let ipv6 = if v6 && !ch {
            if cursor.len() < 16 {
                return Err("F-TEID too short for IPv6");
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&cursor[..16]);
            cursor = &cursor[16..];
            Some(Ipv6Addr::from(octets))
        } else {
            None
        };

        let choose_id = if chid && !cursor.is_empty() {
            Some(cursor[0])
        } else {
            None
        };

        Ok(Self {
            teid,
            ipv4,
            ipv6,
            v4,
            v6,
            ch,
            chid,
            choose_id,
        })
    }
}

/// Parsed UE IP Address from request
#[derive(Debug, Clone, Default)]
pub struct ParsedUeIpAddr {
    pub ipv4: Option<Ipv4Addr>,
    pub ipv6: Option<Ipv6Addr>,
    /// The UE's IPv6 prefix length (TS 29.244 §8.2.62): 64 less the IPv6 Prefix
    /// Delegation Bits when IPv6D is set, the IPv6 Prefix Length when IP6PL is,
    /// otherwise the default /64. A field of 0 ("determined by the local
    /// configuration") is the default /64 too. 0 with no IPv6 address.
    pub ipv6_prefix_len: u8,
    pub source: bool,      // SD=0: source (uplink)
    pub destination: bool, // SD=1: destination (downlink)
}

impl ParsedUeIpAddr {
    /// Parse UE IP Address IE value
    pub fn parse(data: &[u8]) -> Result<Self, &'static str> {
        if data.is_empty() {
            return Err("UE IP Address IE empty");
        }
        let flags = data[0];
        let v6 = (flags & 0x01) != 0;
        let v4 = (flags & 0x02) != 0;
        let sd = (flags & 0x04) != 0; // Source/Destination
        let ipv6d = (flags & 0x08) != 0; // IPv6 prefix delegated
        let ip6pl = (flags & 0x40) != 0; // IPv6 Prefix Length present

        let mut cursor = &data[1..];

        let ipv4 = if v4 {
            if cursor.len() < 4 {
                return Err("UE IP too short for IPv4");
            }
            let addr = Ipv4Addr::new(cursor[0], cursor[1], cursor[2], cursor[3]);
            cursor = &cursor[4..];
            Some(addr)
        } else {
            None
        };

        let ipv6 = if v6 {
            if cursor.len() < 16 {
                return Err("UE IP too short for IPv6");
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&cursor[..16]);
            cursor = &cursor[16..];
            Some(Ipv6Addr::from(octets))
        } else {
            None
        };

        // #2396: octet r (IPv6D) is the number of bits delegated relative to the
        // default /64, so a /60 is "4"; octet s (IP6PL, only without IPv6D) is the
        // prefix length itself. Octet r used to be taken for the length.
        let ipv6_prefix_len = if !v6 {
            0
        } else if ipv6d {
            match cursor.first() {
                None => return Err("UE IP Address: IPv6D set, no Prefix Delegation Bits"),
                Some(0) => 64,
                Some(&bits) if bits <= 64 => 64 - bits,
                Some(_) => return Err("UE IP Address: more than 64 Prefix Delegation Bits"),
            }
        } else if ip6pl {
            match cursor.first() {
                None => return Err("UE IP Address: IP6PL set, no IPv6 Prefix Length"),
                Some(0) => 64,
                Some(&len) if len <= 128 => len,
                Some(_) => return Err("UE IP Address: IPv6 Prefix Length above 128"),
            }
        } else {
            64
        };

        Ok(Self {
            ipv4,
            ipv6,
            ipv6_prefix_len,
            source: !sd,
            destination: sd,
        })
    }
}

/// Parsed Outer Header Creation
#[derive(Debug, Clone, Default)]
pub struct ParsedOuterHeaderCreation {
    pub description: u16,
    pub teid: u32,
    pub ipv4: Option<Ipv4Addr>,
    pub ipv6: Option<Ipv6Addr>,
    pub port: Option<u16>,
}

impl ParsedOuterHeaderCreation {
    /// Parse Outer Header Creation IE value
    pub fn parse(data: &[u8]) -> Result<Self, &'static str> {
        if data.len() < 2 {
            return Err("Outer Header Creation too short");
        }
        let description = u16::from_be_bytes([data[0], data[1]]);
        let mut cursor = &data[2..];

        // GTP-U/UDP/IPv4 = 0x0100
        // GTP-U/UDP/IPv6 = 0x0200
        let gtpu_ipv4 = (description & 0x0100) != 0;
        let gtpu_ipv6 = (description & 0x0200) != 0;

        let teid = if gtpu_ipv4 || gtpu_ipv6 {
            if cursor.len() < 4 {
                return Err("OHC too short for TEID");
            }
            let t = u32::from_be_bytes([cursor[0], cursor[1], cursor[2], cursor[3]]);
            cursor = &cursor[4..];
            t
        } else {
            0
        };

        let ipv4 = if gtpu_ipv4 {
            if cursor.len() < 4 {
                return Err("OHC too short for IPv4");
            }
            let addr = Ipv4Addr::new(cursor[0], cursor[1], cursor[2], cursor[3]);
            cursor = &cursor[4..];
            Some(addr)
        } else {
            None
        };

        let ipv6 = if gtpu_ipv6 {
            if cursor.len() < 16 {
                return Err("OHC too short for IPv6");
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&cursor[..16]);
            cursor = &cursor[16..];
            Some(Ipv6Addr::from(octets))
        } else {
            None
        };

        // Port is optional
        let port = if cursor.len() >= 2 {
            Some(u16::from_be_bytes([cursor[0], cursor[1]]))
        } else {
            None
        };

        Ok(Self {
            description,
            teid,
            ipv4,
            ipv6,
            port,
        })
    }
}

/// The Unsigned32 at the start of `ie`'s value, or `short` when the value is
/// under 4 octets (#1616).
fn be_u32(ie: &ParsedIe, short: &'static str) -> Result<u32, &'static str> {
    ie.value
        .get(..4)
        .and_then(|v| <[u8; 4]>::try_from(v).ok())
        .map(u32::from_be_bytes)
        .ok_or(short)
}

/// Parse Create PDR IE and extract relevant fields
pub fn parse_create_pdr(data: &[u8]) -> Result<ParsedCreatePdr, &'static str> {
    let ies = ParsedIe::parse_all(data);
    let mut pdr = ParsedCreatePdr::default();

    // PDR ID (mandatory, §8.2.36: 2 octets). A present but shorter ID is a
    // semantically invalid value (§7.6.8), refused like a short QER ID; it used
    // to install the rule as PDR 0 (#1605).
    let ie = ParsedIe::find_ie(&ies, pfcp_ie::PDR_ID).ok_or("PDR ID missing")?;
    let id: [u8; 2] = ie
        .value
        .get(..2)
        .and_then(|v| v.try_into().ok())
        .ok_or("PDR ID shorter than 2 octets")?;
    pdr.pdr_id = u16::from_be_bytes(id);

    // Precedence (mandatory, §8.2.11: Unsigned32). A shorter one is refused
    // (§7.6.8), not read as precedence 0, the highest (#1616).
    // Nor is one that is not there (#2755).
    let ie = ParsedIe::find_ie(&ies, pfcp_ie::PRECEDENCE).ok_or("Precedence missing")?;
    pdr.precedence = be_u32(ie, "Precedence shorter than 4 octets")?;

    // PDI (mandatory). Without one the PDR would match every packet (#2755).
    let ie = ParsedIe::find_ie(&ies, pfcp_ie::PDI).ok_or("PDI missing")?;
    pdr.pdi = parse_pdi(&ie.value)?;

    // Outer Header Removal
    if let Some(ie) = ParsedIe::find_ie(&ies, pfcp_ie::OUTER_HEADER_REMOVAL) {
        if !ie.value.is_empty() {
            pdr.outer_header_removal = Some(ie.value[0]);
        }
    }

    // The rules the PDR references: FAR ID (§8.2.74), URR ID (§8.2.54) and
    // QER ID (§8.2.75), each 4 octets. A shorter reference is refused (§7.6.8)
    // rather than skipped, which installed the PDR with no FAR, or missing a URR
    // or QER, and accepted the request (#1616).
    if let Some(ie) = ParsedIe::find_ie(&ies, pfcp_ie::FAR_ID) {
        pdr.far_id = Some(be_u32(ie, "FAR ID shorter than 4 octets")?);
    }
    for ie in ParsedIe::find_all_ies(&ies, pfcp_ie::URR_ID) {
        pdr.urr_ids
            .push(be_u32(ie, "URR ID shorter than 4 octets")?);
    }
    // Every QER ID (Table 7.5.2.2-1: "a list of QERs to be associated to the
    // PDR"); only the first used to be kept (#1672).
    for ie in ParsedIe::find_all_ies(&ies, pfcp_ie::QER_ID) {
        pdr.qer_ids
            .push(be_u32(ie, "QER ID shorter than 4 octets")?);
    }
    if let Some(ie) = ParsedIe::find_ie(&ies, pfcp_ie::TRANSPORT_DELAY_REPORTING) {
        pdr.transport_delay_reporting = Some(ie.value.clone());
    }

    Ok(pdr)
}

/// An Update PDR (TS 29.244 Table 7.5.4.2-1): the changes it carries to a stored
/// PDR, and nothing else (#1673).
///
/// §5.6.3 (29244-k00.txt:6060-6095): an IE the update does not carry keeps its
/// provisioned value, a present IE replaces it, and an IE "to be removed" is sent
/// with a null length. For an IE that may occur several times, one null
/// occurrence removes them all, and the URR ID and QER ID lists of an Update PDR
/// are "the list of all the URR/QER IDs to be associated to the PDR". In every
/// field below, `None` means "keep".
#[derive(Debug, Clone, Default)]
pub struct ParsedUpdatePdr {
    pub pdr_id: u16,
    pub precedence: Option<u32>,
    /// Replaces the stored PDI whole (Table 7.5.4.2-1).
    pub pdi: Option<ParsedPdi>,
    /// `Some(None)`: removed (null length).
    pub outer_header_removal: Option<Option<u8>>,
    /// Never removed: a null FAR ID is refused (#1672, see [`parse_update_pdr`]).
    pub far_id: Option<u32>,
    /// The new list; empty when a null URR ID removed them all.
    pub urr_ids: Option<Vec<u32>>,
    /// The new list; empty when a null QER ID removed them all.
    pub qer_ids: Option<Vec<u32>>,
    /// #1450: Transport Delay Reporting, "present if \[it\] needs to be changed (e.g.
    /// activated or deactivated)" (Table 7.5.4.2-1). `Some(None)`: deactivated
    /// (null length, §5.6.3).
    pub transport_delay_reporting: Option<Option<Vec<u8>>>,
}

/// The new list a repeatable rule-reference IE of an Update PDR gives, or
/// `None` when the update carries none (#1673). A null occurrence contributes
/// nothing (§5.6.3: it removes every provisioned one); a 1 to 3-octet value is
/// refused (§7.6.8, #1616).
fn update_id_list(
    ies: &[ParsedIe],
    ie_type: u16,
    short: &'static str,
) -> Result<Option<Vec<u32>>, &'static str> {
    let found = ParsedIe::find_all_ies(ies, ie_type);
    if found.is_empty() {
        return Ok(None);
    }
    let mut ids = Vec::new();
    for ie in found {
        if !ie.value.is_empty() {
            ids.push(be_u32(ie, short)?);
        }
    }
    Ok(Some(ids))
}

/// Parse an Update PDR IE (#1673): see [`ParsedUpdatePdr`].
pub fn parse_update_pdr(data: &[u8]) -> Result<ParsedUpdatePdr, &'static str> {
    let ies = ParsedIe::parse_all(data);
    let mut pdr = ParsedUpdatePdr::default();

    // PDR ID (mandatory, §8.2.36). It names the rule, so it cannot be removed:
    // a short one is refused (#1605).
    let ie = ParsedIe::find_ie(&ies, pfcp_ie::PDR_ID).ok_or("PDR ID missing")?;
    let id: [u8; 2] = ie
        .value
        .get(..2)
        .and_then(|v| v.try_into().ok())
        .ok_or("PDR ID shorter than 2 octets")?;
    pdr.pdr_id = u16::from_be_bytes(id);

    // Precedence and PDI have no "not set" state to remove to, so a null one is
    // as invalid as a short one (§7.6.8).
    if let Some(ie) = ParsedIe::find_ie(&ies, pfcp_ie::PRECEDENCE) {
        pdr.precedence = Some(be_u32(ie, "Precedence shorter than 4 octets")?);
    }
    if let Some(ie) = ParsedIe::find_ie(&ies, pfcp_ie::PDI) {
        if ie.value.is_empty() {
            return Err("PDI is empty");
        }
        pdr.pdi = Some(parse_pdi(&ie.value)?);
    }

    if let Some(ie) = ParsedIe::find_ie(&ies, pfcp_ie::OUTER_HEADER_REMOVAL) {
        pdr.outer_header_removal = Some(ie.value.first().copied());
    }
    if let Some(ie) = ParsedIe::find_ie(&ies, pfcp_ie::FAR_ID) {
        // Not removable (#1672): Table 7.5.2.2-1 makes the FAR ID mandatory in
        // a PDR unless Activate Predefined Rules supplies a FAR or a MAR ID is
        // present, and upfd supports neither. A PDR left without one has no
        // forwarding rule at all, so a null FAR ID asks for a PDR the table does
        // not allow: a semantically invalid value (§7.6.8), as a null
        // Precedence is. §5.6.3's null-length removal names only the URR and
        // QER IDs for an Update PDR.
        if ie.value.is_empty() {
            return Err("FAR ID is null: a PDR cannot be left without a FAR");
        }
        pdr.far_id = Some(be_u32(ie, "FAR ID shorter than 4 octets")?);
    }
    pdr.urr_ids = update_id_list(&ies, pfcp_ie::URR_ID, "URR ID shorter than 4 octets")?;
    pdr.qer_ids = update_id_list(&ies, pfcp_ie::QER_ID, "QER ID shorter than 4 octets")?;
    if let Some(ie) = ParsedIe::find_ie(&ies, pfcp_ie::TRANSPORT_DELAY_REPORTING) {
        pdr.transport_delay_reporting = Some((!ie.value.is_empty()).then(|| ie.value.clone()));
    }

    Ok(pdr)
}

/// Parsed Create PDR structure
#[derive(Debug, Clone, Default)]
pub struct ParsedCreatePdr {
    pub pdr_id: u16,
    pub precedence: u32,
    pub pdi: ParsedPdi,
    pub outer_header_removal: Option<u8>,
    pub far_id: Option<u32>,
    pub urr_ids: Vec<u32>,
    /// Every QER the PDR lists, in order (#1672).
    pub qer_ids: Vec<u32>,
    /// #1450: the Transport Delay Reporting IE's value (Table 7.5.2.2-6), as
    /// received; decoded, and acted on, only with GPQM.
    pub transport_delay_reporting: Option<Vec<u8>>,
}

/// Parsed PDI (Packet Detection Information)
#[derive(Debug, Clone, Default)]
pub struct ParsedPdi {
    pub source_interface: u8,
    pub local_f_teid: Option<ParsedFTeid>,
    pub network_instance: Option<String>,
    pub ue_ip_address: Option<ParsedUeIpAddr>,
    /// Every QFI IE of the PDI, in order: "Several IEs with the same IE type may be
    /// present to provision a list of QFIs" (TS 29.244 Table 7.5.2.2-2). A packet
    /// carrying any of them matches; none means any QFI.
    pub qfis: Vec<u8>,
    /// #2392: every SDF Filter IE of the PDI, in order. A packet matches the PDI
    /// if it matches any of them (TS 29.244 Table 7.5.2.2-2 NOTE 4).
    pub sdf_filters: Vec<ParsedSdfFilter>,
    /// #2208: the Source Interface Type (3GPP Interface Type IE 160, TS 29.244
    /// §8.2.118, Table 7.5.2.2-2), its 6-bit value: 11-14 N3, 15/21/23 N9.
    pub source_interface_type: Option<u8>,
    /// #3509: the Ethernet Packet Filters. A frame matches the PDI if it matches any of them.
    pub ethernet_filters: Vec<crate::ethernet::ParsedEthernetFilter>,
    /// #3509: ETHI of the Ethernet PDU Session Information (§8.2.103): all downlink frames for
    /// the session.
    pub ethernet_session: bool,
    /// #3554: it is for Neighbour Solicitations alone, by the Application ID
    /// [`crate::ethernet::SOLICITATIONS`].
    pub solicitations: bool,
    /// #3563: the Framed-Route and Framed-IPv6-Route IEs, in order.
    pub framed_routes: Vec<crate::framed_routes::FramedIe>,
}

/// Parse PDI IE
pub(crate) fn parse_pdi(data: &[u8]) -> Result<ParsedPdi, &'static str> {
    let ies = ParsedIe::parse_all(data);
    let mut pdi = ParsedPdi::default();

    // Source Interface (mandatory), not read as Access when it is absent or empty (#2755).
    let ie =
        ParsedIe::find_ie(&ies, pfcp_ie::SOURCE_INTERFACE).ok_or("Source Interface missing")?;
    let interface = ie.value.first().ok_or("Source Interface empty")?;
    // Bits 5 to 8 are spare (§8.2.2).
    pdi.source_interface = interface & 0x0F;

    // #2208: Source Interface Type (3GPP Interface Type, §8.2.118).
    if let Some(ie) = ParsedIe::find_ie(&ies, pfcp_ie::TGPP_INTERFACE_TYPE) {
        if let Some(v) = ie.value.first() {
            pdi.source_interface_type = Some(v & 0x3f);
        }
    }

    // Local F-TEID
    if let Some(ie) = ParsedIe::find_ie(&ies, pfcp_ie::F_TEID) {
        pdi.local_f_teid = Some(ParsedFTeid::parse(&ie.value)?);
    }

    // Network Instance
    if let Some(ie) = ParsedIe::find_ie(&ies, pfcp_ie::NETWORK_INSTANCE) {
        pdi.network_instance = Some(String::from_utf8_lossy(&ie.value).to_string());
    }

    // UE IP Address
    if let Some(ie) = ParsedIe::find_ie(&ies, pfcp_ie::UE_IP_ADDRESS) {
        pdi.ue_ip_address = Some(ParsedUeIpAddr::parse(&ie.value)?);
    }

    // Every QFI, not the first one only (Table 7.5.2.2-2: a list of QFIs). The QFI
    // is the low 6 bits of the octet (§8.2.89).
    pdi.qfis = ParsedIe::find_all_ies(&ies, pfcp_ie::QFI)
        .iter()
        .filter_map(|ie| ie.value.first().map(|q| q & 0x3F))
        .collect();

    // #2392: every SDF Filter, not the first one only (Table 7.5.2.2-2 NOTE 4).
    pdi.sdf_filters = ParsedIe::find_all_ies(&ies, pfcp_ie::SDF_FILTER)
        .iter()
        .map(|ie| ParsedSdfFilter::parse(&ie.value))
        .collect();

    pdi.ethernet_filters = ParsedIe::find_all_ies(&ies, pfcp_ie::ETHERNET_PACKET_FILTER)
        .iter()
        .map(|ie| crate::ethernet::ParsedEthernetFilter::parse(&ie.value))
        .collect::<Result<_, _>>()?;
    pdi.ethernet_session = ParsedIe::find_ie(&ies, pfcp_ie::ETHERNET_PDU_SESSION_INFORMATION)
        .is_some_and(|ie| ie.value.first().is_some_and(|v| v & 1 != 0));
    pdi.solicitations = ParsedIe::find_ie(&ies, pfcp_ie::APPLICATION_ID)
        .is_some_and(|ie| ie.value == crate::ethernet::SOLICITATIONS.as_bytes());
    for (ie_type, ipv6) in [
        (pfcp_ie::FRAMED_ROUTE, false),
        (pfcp_ie::FRAMED_IPV6_ROUTE, true),
    ] {
        for ie in ParsedIe::find_all_ies(&ies, ie_type) {
            let route = crate::framed_routes::Route::parse(&ie.value, ipv6);
            let framed = crate::framed_routes::FramedIe { ie_type, route };
            pdi.framed_routes.push(framed);
        }
    }

    Ok(pdi)
}

/// One SDF Filter IE of a PDI (TS 29.244 §8.2.5), as received.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParsedSdfFilter {
    /// Octet 5: FD, TTC, SPI, FL, BID and SMMII (bits 1 to 6).
    pub flags: u8,
    /// The Flow Description (TS 29.212 §5.4.2 IPFilterRule), when FD is set and
    /// the IE holds all of it.
    pub flow_description: Option<String>,
    /// The SDF Filter ID, when BID is set and the IE holds it: a bidirectional
    /// SDF filter (§5.2.1A.3), defined once per session with its Flow
    /// Description and then named by this ID alone.
    pub sdf_filter_id: Option<u32>,
}

impl ParsedSdfFilter {
    /// FD (§8.2.5, octet 5 bit 1): a Flow Description is present.
    pub const FD: u8 = 0x01;
    /// TTC, SPI, FL and SMMII (bits 2, 3, 4 and 6): further fields a packet is to
    /// match (ToS Traffic Class, Security Parameter Index, Flow Label, (S)RTP
    /// multiplexed media), none of which upfd matches on (#2394). BID (bit 5)
    /// only names the filter.
    pub const UNMATCHED_FIELDS: u8 = 0x02 | 0x04 | 0x08 | 0x20;
    /// BID (§8.2.5, octet 5 bit 5): a bidirectional SDF filter, with an SDF
    /// Filter ID.
    pub const BID: u8 = 0x10;

    /// The value of an SDF Filter IE: octet 5 holds the flags, octet 6 is spare,
    /// then with FD a 2-octet length and the Flow Description.
    pub fn parse(value: &[u8]) -> Self {
        let flags = value.first().copied().unwrap_or(0);
        let flow_description = (flags & Self::FD != 0)
            .then(|| {
                let len = usize::from(u16::from_be_bytes([*value.get(2)?, *value.get(3)?]));
                let fd = value.get(4..4 + len)?;
                Some(String::from_utf8_lossy(fd).into_owned())
            })
            .flatten();
        // The SDF Filter ID follows the Flow Description, ToS Traffic Class (2
        // octets), Security Parameter Index (4) and Flow Label (3) each present
        // (Figure 8.2.5-1).
        let sdf_filter_id = (flags & Self::BID != 0)
            .then(|| {
                let mut at = 2;
                if flags & Self::FD != 0 {
                    at += 2 + usize::from(u16::from_be_bytes([*value.get(2)?, *value.get(3)?]));
                }
                at += [(0x02, 2), (0x04, 4), (0x08, 3)]
                    .iter()
                    .filter(|(flag, _)| flags & flag != 0)
                    .map(|(_, len)| len)
                    .sum::<usize>();
                Some(u32::from_be_bytes(value.get(at..at + 4)?.try_into().ok()?))
            })
            .flatten();
        Self {
            flags,
            flow_description,
            sdf_filter_id,
        }
    }
}

/// Parse Create FAR IE
pub fn parse_create_far(data: &[u8]) -> Result<ParsedCreateFar, &'static str> {
    let ies = ParsedIe::parse_all(data);
    let mut far = ParsedCreateFar::default();

    // FAR ID (mandatory, §8.2.74: 4 octets). A shorter one is refused, not read
    // as FAR 0 (#1605, §7.6.8).
    let ie = ParsedIe::find_ie(&ies, pfcp_ie::FAR_ID).ok_or("FAR ID missing")?;
    let id: [u8; 4] = ie
        .value
        .get(..4)
        .and_then(|v| v.try_into().ok())
        .ok_or("FAR ID shorter than 4 octets")?;
    far.far_id = u32::from_be_bytes(id);

    // Apply Action (mandatory; TS 29.244 §8.2.26). Octet 5 (DROP, FORW, BUFF, NOCP,
    // DUPL, ...) comes first, octet 6 (EDRT, BDPN, DDPN, ...) second; the library's
    // codec reads it into the FAR_ACTION_* numbering (octet 5 in the low byte).
    // #1008: this read the two octets big-endian, which swapped them, the mirror of
    // smfd's encoder; a conformant SMF's FORW (`02 00`) read as EDRT.
    // #2755: absent or empty it is refused; it was read as no action, which drops.
    let ie = ParsedIe::find_ie(&ies, pfcp_ie::APPLY_ACTION).ok_or("Apply Action missing")?;
    if ie.value.is_empty() {
        return Err("Apply Action empty");
    }
    far.apply_action = nextgcore_pfcp::types::ApplyAction::decode_ie(&ie.value).encode();

    if let Some(ie) = ParsedIe::find_ie(&ies, pfcp_ie::FORWARDING_PARAMETERS) {
        far.forwarding_parameters = Some(parse_forwarding_parameters(&ie.value)?);
    }

    // BAR ID
    if let Some(ie) = ParsedIe::find_ie(&ies, pfcp_ie::BAR_ID) {
        if !ie.value.is_empty() {
            far.bar_id = Some(ie.value[0]);
        }
    }

    Ok(far)
}

/// Parsed Create FAR structure
#[derive(Debug, Clone, Default)]
pub struct ParsedCreateFar {
    pub far_id: u32,
    pub apply_action: u16,
    pub forwarding_parameters: Option<ParsedForwardingParameters>,
    pub bar_id: Option<u8>,
}

/// Parsed Forwarding Parameters
#[derive(Debug, Clone, Default)]
pub struct ParsedForwardingParameters {
    pub destination_interface: u8,
    pub network_instance: Option<String>,
    pub outer_header_creation: Option<ParsedOuterHeaderCreation>,
    /// The DSCP of the Transport Level Marking (#2757, §8.2.12).
    pub dscp: Option<u8>,
    /// The flags of the Proxying IE (#3554, §8.2.97).
    pub proxying: Option<u8>,
    /// The URL of the Redirect Information (#3626, §8.2.20).
    pub redirect: Option<std::sync::Arc<str>>,
}

/// The flags of the Proxying IE (TS 29.244 §8.2.97).
pub mod proxying {
    pub const ARP: u8 = 0x01;
    pub const INS: u8 = 0x02;
}

fn proxying_of(ies: &[ParsedIe]) -> Option<u8> {
    ParsedIe::find_ie(ies, pfcp_ie::PROXYING)?
        .value
        .first()
        .copied()
}

/// The DSCP of a Transport Level Marking IE (TS 29.244 §8.2.12): the ToS or Traffic
/// Class octet, and the mask octet.
fn parse_transport_level_marking(value: &[u8]) -> Result<u8, &'static str> {
    use nextgcore_pfcp::qos_monitoring::{TransportLevelMarking, TypedIe};
    TransportLevelMarking::decode_value(value)
        .map(|tlm| tlm.dscp())
        .map_err(|_| "Transport Level Marking shorter than 2 octets")
}

/// Parse Forwarding Parameters IE
fn parse_forwarding_parameters(data: &[u8]) -> Result<ParsedForwardingParameters, &'static str> {
    let ies = ParsedIe::parse_all(data);
    let mut fp = ParsedForwardingParameters::default();

    // Destination Interface
    if let Some(ie) = ParsedIe::find_ie(&ies, pfcp_ie::DESTINATION_INTERFACE) {
        if !ie.value.is_empty() {
            fp.destination_interface = ie.value[0] & 0x0F;
        }
    }

    // Network Instance
    if let Some(ie) = ParsedIe::find_ie(&ies, pfcp_ie::NETWORK_INSTANCE) {
        fp.network_instance = Some(String::from_utf8_lossy(&ie.value).to_string());
    }

    // Outer Header Creation
    if let Some(ie) = ParsedIe::find_ie(&ies, pfcp_ie::OUTER_HEADER_CREATION) {
        fp.outer_header_creation = Some(ParsedOuterHeaderCreation::parse(&ie.value)?);
    }

    if let Some(ie) = ParsedIe::find_ie(&ies, pfcp_ie::TRANSPORT_LEVEL_MARKING) {
        fp.dscp = Some(parse_transport_level_marking(&ie.value)?);
    }
    fp.proxying = proxying_of(&ies);
    if let Some(ie) = ParsedIe::find_ie(&ies, pfcp_ie::REDIRECT_INFORMATION) {
        if ie.value.is_empty() {
            return Err("Redirect Information is empty");
        }
        // One that is no such URL refuses the rule: see `unapplied_ie`.
        fp.redirect = crate::redirect::url_of(&ie.value).ok();
    }

    Ok(fp)
}

/// What an Update FAR changes (#2743, TS 29.244 §5.6.3 and Tables 7.5.4.3-1 and
/// 7.5.4.3-2). In every field below, `None` means "keep".
#[derive(Debug, Clone, Default)]
pub struct ParsedUpdateFar {
    pub far_id: u32,
    pub apply_action: Option<u16>,
    pub destination_interface: Option<u8>,
    /// The flags of the Proxying IE (#3554, §8.2.97).
    pub proxying: Option<u8>,
    pub network_instance: Option<String>,
    /// `Some(None)`: removed (null length).
    pub outer_header_creation: Option<Option<ParsedOuterHeaderCreation>>,
    /// `Some(None)`: removed (null length).
    pub bar_id: Option<Option<u8>>,
    /// SNDEM of the PFCPSMReq-Flags in the Update Forwarding Parameters (#2761,
    /// Table 7.5.4.3-2): send End Markers to the tunnel this update moves the FAR from.
    pub send_end_marker: bool,
    /// The DSCP of the Transport Level Marking (#2757). `Some(None)`: removed.
    pub dscp: Option<Option<u8>>,
    /// The URL of the Redirect Information (#3626). `Some(None)`: removed (null length).
    pub redirect: Option<Option<std::sync::Arc<str>>>,
}

/// Parse an Update FAR IE: see [`ParsedUpdateFar`].
pub fn parse_update_far(data: &[u8]) -> Result<ParsedUpdateFar, &'static str> {
    let ies = ParsedIe::parse_all(data);
    let ie = ParsedIe::find_ie(&ies, pfcp_ie::FAR_ID).ok_or("FAR ID missing")?;
    let mut far = ParsedUpdateFar {
        far_id: be_u32(ie, "FAR ID shorter than 4 octets")?,
        ..Default::default()
    };
    // A FAR always has an Apply Action, and Forwarding Parameters a Destination
    // Interface (Tables 7.5.2.3-1 and 7.5.2.3-2, mandatory), so neither can be
    // removed: a null one is invalid (§7.6.8), as a null Precedence is.
    if let Some(ie) = ParsedIe::find_ie(&ies, pfcp_ie::APPLY_ACTION) {
        if ie.value.is_empty() {
            return Err("Apply Action is empty");
        }
        far.apply_action = Some(nextgcore_pfcp::types::ApplyAction::decode_ie(&ie.value).encode());
    }
    if let Some(ie) = ParsedIe::find_ie(&ies, pfcp_ie::UPDATE_FORWARDING_PARAMETERS) {
        let fp = ParsedIe::parse_all(&ie.value);
        if let Some(ie) = ParsedIe::find_ie(&fp, pfcp_ie::DESTINATION_INTERFACE) {
            let v = ie.value.first().ok_or("Destination Interface is empty")?;
            far.destination_interface = Some(*v & 0x0F);
        }
        if let Some(ie) = ParsedIe::find_ie(&fp, pfcp_ie::NETWORK_INSTANCE) {
            far.network_instance = Some(String::from_utf8_lossy(&ie.value).to_string());
        }
        if let Some(ie) = ParsedIe::find_ie(&fp, pfcp_ie::OUTER_HEADER_CREATION) {
            far.outer_header_creation = Some(if ie.value.is_empty() {
                None
            } else {
                Some(ParsedOuterHeaderCreation::parse(&ie.value)?)
            });
        }
        if let Some(ie) = ParsedIe::find_ie(&fp, pfcp_ie::TRANSPORT_LEVEL_MARKING) {
            far.dscp = Some(if ie.value.is_empty() {
                None
            } else {
                Some(parse_transport_level_marking(&ie.value)?)
            });
        }
        far.proxying = proxying_of(&fp);
        if let Some(ie) = ParsedIe::find_ie(&fp, pfcp_ie::REDIRECT_INFORMATION) {
            // Empty, it takes the URL away; `unapplied_ie` refuses one that is no such URL.
            far.redirect = Some(crate::redirect::url_of(&ie.value).ok());
        }
        far.send_end_marker = ParsedIe::find_ie(&fp, pfcp_ie::PFCPSMREQ_FLAGS)
            .and_then(|ie| ie.value.first())
            .is_some_and(|flags| flags & pfcpsmreq_flags::SNDEM != 0);
    }
    if let Some(ie) = ParsedIe::find_ie(&ies, pfcp_ie::BAR_ID) {
        far.bar_id = Some(ie.value.first().copied());
    }
    Ok(far)
}

/// Parse Create QER IE
pub fn parse_create_qer(data: &[u8]) -> Result<ParsedCreateQer, &'static str> {
    let u = parse_update_qer(data)?;
    let (ul_gate, dl_gate) = u.gate.unwrap_or((0, 0));
    let (ul_mbr, dl_mbr) = u.mbr.unwrap_or((0, 0));
    let (ul_gbr, dl_gbr) = u.gbr.unwrap_or((0, 0));
    Ok(ParsedCreateQer {
        qer_id: u.qer_id,
        ul_gate,
        dl_gate,
        ul_mbr,
        dl_mbr,
        ul_gbr,
        dl_gbr,
        averaging_window: u.averaging_window,
        qfi: u.qfi,
        rqi: u.rqi.unwrap_or(false),
        ppi: u.ppi,
    })
}

/// The IEs a Create or Update QER carries, each `None` when absent (#1478).
///
/// TS 29.244 Table 7.5.4.5-1: in an Update QER, Gate Status, MBR, GBR, QFI, RQI and
/// PPI are each present only "if \[it\] needs to be modified", so an absent one keeps
/// the value the QER has. Only [`parse_create_qer`] applies the defaults.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParsedUpdateQer {
    pub qer_id: u32,
    /// (UL, DL) gate, 0 = OPEN, 1 = CLOSED (§8.2.7).
    pub gate: Option<(u8, u8)>,
    /// (UL, DL) MBR in kbit/s, as on the wire (§8.2.8).
    pub mbr: Option<(u64, u64)>,
    /// (UL, DL) GBR in kbit/s (§8.2.9).
    pub gbr: Option<(u64, u64)>,
    /// The time over which the rates are calculated, in ms (§8.2.115).
    pub averaging_window: Option<u32>,
    pub qfi: Option<u8>,
    /// Reflective QoS Indicator (§8.2.88).
    pub rqi: Option<bool>,
    /// Paging Policy Indicator (§8.2.116).
    pub ppi: Option<u8>,
}

/// The UL and DL bit rates of an MBR or GBR IE (TS 29.244 §8.2.8, §8.2.9): two
/// 5-octet kbit/s fields. A shorter IE is malformed (#1478): before, it was ignored,
/// which made the rate unlimited.
fn parse_bitrates(value: &[u8], short: &'static str) -> Result<(u64, u64), &'static str> {
    if value.len() < 10 {
        return Err(short);
    }
    let field = |o: &[u8]| o.iter().fold(0u64, |acc, b| (acc << 8) | u64::from(*b));
    Ok((field(&value[0..5]), field(&value[5..10])))
}

/// Parse a Create or Update QER IE body, keeping which IEs are present (#1478).
/// A present IE too short for its fixed fields is an error, never a default.
pub fn parse_update_qer(data: &[u8]) -> Result<ParsedUpdateQer, &'static str> {
    let ies = ParsedIe::parse_all(data);
    let mut qer = ParsedUpdateQer::default();

    // QER ID (mandatory, §8.2.75: 4 octets).
    let ie = ParsedIe::find_ie(&ies, pfcp_ie::QER_ID).ok_or("QER ID missing")?;
    let id: [u8; 4] = ie
        .value
        .get(..4)
        .and_then(|v| v.try_into().ok())
        .ok_or("QER ID shorter than 4 octets")?;
    qer.qer_id = u32::from_be_bytes(id);

    // Gate Status (IE type 25). TS 29.244 §8.2.7 (Fig 8.2.7-1): octet 5 bits 1-2 =
    // DL Gate, bits 3-4 = UL Gate (matches smfd's add_gate_status encode).
    if let Some(ie) = ParsedIe::find_ie(&ies, 25) {
        let v = *ie.value.first().ok_or("Gate Status is empty")?;
        qer.gate = Some(((v >> 2) & 0x03, v & 0x03));
    }

    // MBR (IE type 26). TS 29.244 §8.2.8: the 5-octet UL/DL fields are
    // kbit/s. Kept in kbit/s: every upfd consumer (DataPlaneQer::set_mbr,
    // TokenBucket::from_mbr_kbps, the install logs) takes kbit/s. Scaling to
    // bit/s here policed every MBR 1000x too loosely (#1475).
    if let Some(ie) = ParsedIe::find_ie(&ies, 26) {
        qer.mbr = Some(parse_bitrates(&ie.value, "MBR shorter than 10 octets")?);
    }

    // GBR (IE type 27). TS 29.244 §8.2.9: kbit/s on the wire, kept in kbit/s
    // (DataPlaneQer::set_gbr takes kbit/s; #1475).
    if let Some(ie) = ParsedIe::find_ie(&ies, 27) {
        qer.gbr = Some(parse_bitrates(&ie.value, "GBR shorter than 10 octets")?);
    }

    // Averaging Window (TS 29.244 §8.2.115): an Unsigned32 in ms.
    if let Some(ie) = ParsedIe::find_ie(&ies, pfcp_ie::AVERAGING_WINDOW) {
        let ms = ie.value.first_chunk::<4>();
        let ms = ms.ok_or("Averaging Window shorter than 4 octets")?;
        qer.averaging_window = Some(u32::from_be_bytes(*ms));
    }

    // QFI
    if let Some(ie) = ParsedIe::find_ie(&ies, pfcp_ie::QFI) {
        qer.qfi = Some(ie.value.first().ok_or("QFI is empty")? & 0x3F);
    }

    // RQI (TS 29.244 §8.2.88, IE type 123): octet 5 bit 1, rest spare. Parsed so
    // the SMF can actually turn reflective QoS on — it was decoded nowhere, so a
    // QER asking for it was silently ignored and the downlink header always went
    // out with RQI clear.
    if let Some(ie) = ParsedIe::find_ie(&ies, pfcp_ie::RQI) {
        qer.rqi = Some(ie.value.first().ok_or("RQI is empty")? & 0x01 != 0);
    }

    // Paging Policy Indicator (TS 29.244 §8.2.116, IE type 158): octet 5 bits
    // 1-3 carry a value 0-7, the rest is spare.
    if let Some(ie) = ParsedIe::find_ie(&ies, pfcp_ie::PAGING_POLICY_INDICATOR) {
        qer.ppi = Some(ie.value.first().ok_or("Paging Policy Indicator is empty")? & 0x07);
    }

    Ok(qer)
}

/// Parsed Create QER structure
#[derive(Debug, Clone, Default)]
pub struct ParsedCreateQer {
    pub qer_id: u32,
    pub ul_gate: u8, // 0=OPEN, 1=CLOSED
    pub dl_gate: u8,
    /// Uplink MBR in kbit/s, as on the wire (TS 29.244 §8.2.8); 0 = absent.
    pub ul_mbr: u64,
    /// Downlink MBR in kbit/s (TS 29.244 §8.2.8); 0 = absent.
    pub dl_mbr: u64,
    /// Uplink GBR in kbit/s (TS 29.244 §8.2.9); 0 = absent.
    pub ul_gbr: u64,
    /// Downlink GBR in kbit/s (TS 29.244 §8.2.9); 0 = absent.
    pub dl_gbr: u64,
    /// The time over which the rates are calculated, in ms (TS 29.244 §8.2.115);
    /// without it the UPF uses its default.
    pub averaging_window: Option<u32>,
    pub qfi: Option<u8>,
    /// Reflective QoS Indicator (TS 29.244 §8.2.88): set on downlink packets
    /// matching this QER so the UE derives its uplink rule (TS 23.501 §5.7.5).
    pub rqi: bool,
    /// Paging Policy Indicator (TS 29.244 §8.2.116), 0-7 when provisioned.
    pub ppi: Option<u8>,
}

/// Parse Create URR IE
pub fn parse_create_urr(data: &[u8]) -> Result<ParsedCreateUrr, &'static str> {
    let ies = ParsedIe::parse_all(data);
    let mut urr = ParsedCreateUrr::default();

    // URR ID (mandatory, §8.2.54: 4 octets). A shorter one is refused, not read
    // as URR 0 (#1605, §7.6.8).
    let ie = ParsedIe::find_ie(&ies, pfcp_ie::URR_ID).ok_or("URR ID missing")?;
    let id: [u8; 4] = ie
        .value
        .get(..4)
        .and_then(|v| v.try_into().ok())
        .ok_or("URR ID shorter than 4 octets")?;
    urr.urr_id = u32::from_be_bytes(id);

    // Measurement Method (IE type 62)
    if let Some(ie) = ParsedIe::find_ie(&ies, pfcp_ie::MEASUREMENT_METHOD) {
        urr.measurement_method_present = true;
        if !ie.value.is_empty() {
            urr.measure_duration = (ie.value[0] & 0x01) != 0;
            urr.measure_volume = (ie.value[0] & 0x02) != 0;
        }
    }

    // Reporting Triggers (IE type 37, TS 29.244 §8.2.19)
    if let Some(ie) = ParsedIe::find_ie(&ies, pfcp_ie::REPORTING_TRIGGERS) {
        if !ie.value.is_empty() {
            urr.trigger_periodic = (ie.value[0] & 0x01) != 0;
            urr.trigger_volume_threshold = (ie.value[0] & 0x02) != 0;
            urr.trigger_time_threshold = (ie.value[0] & 0x04) != 0;
        }
        // #80: the QUOTA triggers live in octet 2 and were not read at all before, so a
        // CP function asking to be told about quota exhaustion was answered with
        // silence. Recorded rather than acted on: what gates traffic is the QUOTA VALUE
        // (IE 73/74) below, not this bit — a trigger with no quota names no limit, and a
        // quota with no trigger is still a limit the UP function must honour
        // (§5.2.2.2.2 conditions the stop on the quota, not on the trigger). Parsed so a
        // mismatch between the two is visible.
        if ie.value.len() >= 2 {
            urr.trigger_volume_quota = (ie.value[1] & 0x01) != 0;
            urr.trigger_time_quota = (ie.value[1] & 0x02) != 0;
        }
        urr.trigger_mac_addresses = Some(ie.value.get(1).is_some_and(|v| v & 0x08 != 0));
    }

    // #820: Inactivity Detection Time (§8.2.18) and ISTM (Measurement Information
    // §8.2.68 octet 5 bit 4), which define how TIME is measured (§5.2.2.2).
    if let Some(ie) = ParsedIe::find_ie(&ies, pfcp_ie::INACTIVITY_DETECTION_TIME) {
        if ie.value.len() >= 4 {
            urr.inactivity_detection_secs = Some(u32::from_be_bytes([
                ie.value[0],
                ie.value[1],
                ie.value[2],
                ie.value[3],
            ]));
        }
    }
    if let Some(ie) = ParsedIe::find_ie(&ies, pfcp_ie::ETHERNET_INACTIVITY_TIMER) {
        let secs = ie.value.first_chunk().copied().map(u32::from_be_bytes);
        urr.ethernet_inactivity_secs = secs;
    }
    if let Some(ie) = ParsedIe::find_ie(&ies, pfcp_ie::MEASUREMENT_INFORMATION) {
        urr.immediate_start_time_metering = ie.value.first().is_some_and(|b| b & 0x08 != 0);
    }

    // Volume Threshold (IE type 31, TS 29.244 §8.2.13) - flags + values.
    // #80: through the shared `parse_volume_ie`, which Volume Quota also uses — the
    // two IEs have the same body and differ only in what the UP function does at the
    // value, so one parser keeps them from drifting.
    if let Some(ie) = ParsedIe::find_ie(&ies, pfcp_ie::VOLUME_THRESHOLD) {
        let (total, ul, dl) = parse_volume_ie(&ie.value);
        urr.volume_threshold_total = total;
        urr.volume_threshold_ul = ul;
        urr.volume_threshold_dl = dl;
    }

    // Time Threshold (IE type 32) - u32 seconds
    if let Some(ie) = ParsedIe::find_ie(&ies, pfcp_ie::TIME_THRESHOLD) {
        if ie.value.len() >= 4 {
            urr.time_threshold_secs = Some(u32::from_be_bytes([
                ie.value[0],
                ie.value[1],
                ie.value[2],
                ie.value[3],
            ]));
        }
    }

    // Measurement Period (IE type 64) - u32 seconds, the PERIO trigger's cadence
    if let Some(ie) = ParsedIe::find_ie(&ies, pfcp_ie::MEASUREMENT_PERIOD) {
        if ie.value.len() >= 4 {
            urr.measurement_period_secs = Some(u32::from_be_bytes([
                ie.value[0],
                ie.value[1],
                ie.value[2],
                ie.value[3],
            ]));
        }
    }

    // Volume Quota (IE type 73, TS 29.244 §8.2.40) - #80.
    //
    // Same flags+values layout as Volume Threshold (§8.2.13), and deliberately
    // parsed by the SAME helper: the two IEs differ only in what the UP function
    // does when the value is reached (report vs. stop forwarding), so two parsers
    // would be two places for the layout to drift. Before #80 this IE's constant
    // existed and nothing read it, so a conformant SMF's quota was silently
    // discarded and the subscriber was never gated.
    if let Some(ie) = ParsedIe::find_ie(&ies, pfcp_ie::VOLUME_QUOTA) {
        let (total, ul, dl) = parse_volume_ie(&ie.value);
        urr.volume_quota_total = total;
        urr.volume_quota_ul = ul;
        urr.volume_quota_dl = dl;
    }

    // Time Quota (IE type 74, TS 29.244 §8.2.41) - u32 seconds.
    if let Some(ie) = ParsedIe::find_ie(&ies, pfcp_ie::TIME_QUOTA) {
        if ie.value.len() >= 4 {
            urr.time_quota_secs = Some(u32::from_be_bytes([
                ie.value[0],
                ie.value[1],
                ie.value[2],
                ie.value[3],
            ]));
        }
    }

    // #3626: what is done without a quota (§5.2.2.2.1).
    if let Some(ie) = ParsedIe::find_ie(&ies, pfcp_ie::FAR_ID) {
        let id = ie.value.first_chunk().copied();
        let id = id.ok_or("FAR ID for Quota Action shorter than 4 octets")?;
        urr.quota_far_id = Some(u32::from_be_bytes(id));
    }
    let exempted = ParsedIe::find_all_ies(&ies, pfcp_ie::SDF_FILTER);
    if !exempted.is_empty() {
        let filters = exempted
            .iter()
            .map(|ie| ParsedSdfFilter::parse(&ie.value))
            .collect();
        urr.exempted_filters = Some(filters);
    }

    Ok(urr)
}

/// Parse the flags+values body shared by Volume Threshold (TS 29.244 §8.2.13) and
/// Volume Quota (§8.2.40): one flags octet (TOVOL/ULVOL/DLVOL) followed by one
/// 64-bit value per set flag, in that order (#80).
///
/// A truncated body yields `None` for the fields it cannot reach rather than a zero:
/// a volume quota of 0 would gate the subscriber's traffic to nothing on the strength
/// of a malformed IE, which is worse than treating the IE as absent.
fn parse_volume_ie(value: &[u8]) -> (Option<u64>, Option<u64>, Option<u64>) {
    if value.is_empty() {
        return (None, None, None);
    }
    let flags = value[0];
    let mut cursor = &value[1..];
    let mut take = |set: bool| -> Option<u64> {
        if !set || cursor.len() < 8 {
            return None;
        }
        let v = u64::from_be_bytes([
            cursor[0], cursor[1], cursor[2], cursor[3], cursor[4], cursor[5], cursor[6], cursor[7],
        ]);
        cursor = &cursor[8..];
        Some(v)
    };
    let total = take((flags & 0x01) != 0);
    let ul = take((flags & 0x02) != 0);
    let dl = take((flags & 0x04) != 0);
    (total, ul, dl)
}

/// Parsed Create URR structure
#[derive(Debug, Clone, Default)]
pub struct ParsedCreateUrr {
    pub urr_id: u32,
    pub measure_duration: bool,
    /// The Measurement Method IE was present (an Update URR changes it only then).
    pub measurement_method_present: bool,
    pub measure_volume: bool,
    pub trigger_periodic: bool,
    pub trigger_volume_threshold: bool,
    pub trigger_time_threshold: bool,
    /// VOLQU / TIMQU (octet 2 of the Reporting Triggers IE), #80. Recorded so a
    /// trigger/value mismatch is visible; the quota VALUES are what gate traffic.
    pub trigger_volume_quota: bool,
    pub trigger_time_quota: bool,
    /// MACAR (#3509). `None`: without the Reporting Triggers IE.
    pub trigger_mac_addresses: Option<bool>,
    /// Ethernet Inactivity Timer (IE 146, §8.2.105).
    pub ethernet_inactivity_secs: Option<u32>,
    pub volume_threshold_total: Option<u64>,
    pub volume_threshold_ul: Option<u64>,
    pub volume_threshold_dl: Option<u64>,
    pub time_threshold_secs: Option<u32>,
    /// Measurement Period (IE type 64), the PERIO trigger's cadence.
    pub measurement_period_secs: Option<u32>,
    /// Inactivity Detection Time (IE 36, §8.2.18), seconds (#820).
    pub inactivity_detection_secs: Option<u32>,
    /// ISTM, Immediate Start Time Metering (Measurement Information IE 100) (#820).
    pub immediate_start_time_metering: bool,
    /// Volume Quota (IE type 73, TS 29.244 §8.2.40) — the volume at which the UP
    /// function STOPS FORWARDING the matching traffic, as distinct from the
    /// threshold at which it merely reports (#80, §5.2.2.2.2).
    pub volume_quota_total: Option<u64>,
    pub volume_quota_ul: Option<u64>,
    pub volume_quota_dl: Option<u64>,
    /// Time Quota (IE type 74, §8.2.41), in seconds — the measured duration after
    /// which forwarding stops.
    pub time_quota_secs: Option<u32>,
    /// FAR ID for Quota Action (#3626).
    pub quota_far_id: Option<u32>,
    /// The Exempted SDF Filters for Quota Action, all of them, if the IE is present.
    pub exempted_filters: Option<Vec<ParsedSdfFilter>>,
}

/// Parsed Node ID
#[derive(Debug, Clone)]
pub enum ParsedNodeId {
    Ipv4(Ipv4Addr),
    Ipv6(Ipv6Addr),
    Fqdn(String),
}

impl ParsedNodeId {
    /// Parse Node ID IE value
    pub fn parse(data: &[u8]) -> Result<Self, &'static str> {
        if data.is_empty() {
            return Err("Node ID IE empty");
        }
        let node_type = data[0];
        let cursor = &data[1..];

        match node_type {
            0 => {
                // IPv4
                if cursor.len() < 4 {
                    return Err("Node ID too short for IPv4");
                }
                Ok(ParsedNodeId::Ipv4(Ipv4Addr::new(
                    cursor[0], cursor[1], cursor[2], cursor[3],
                )))
            }
            1 => {
                // IPv6
                if cursor.len() < 16 {
                    return Err("Node ID too short for IPv6");
                }
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&cursor[..16]);
                Ok(ParsedNodeId::Ipv6(Ipv6Addr::from(octets)))
            }
            2 => {
                // FQDN
                let fqdn = String::from_utf8_lossy(cursor).to_string();
                Ok(ParsedNodeId::Fqdn(fqdn))
            }
            _ => Err("Unknown Node ID type"),
        }
    }
}

/// Build Heartbeat Response
pub fn build_heartbeat_response(recovery_time_stamp: u32) -> Vec<u8> {
    let mut builder = PfcpMessageBuilder::new();
    builder.add_u32(pfcp_ie::RECOVERY_TIME_STAMP, recovery_time_stamp);
    builder.build()
}

/// Build Heartbeat Request (UPF → SMF direction, TS 29.244 7.4.2)
pub fn build_heartbeat_request(recovery_time_stamp: u32) -> Vec<u8> {
    let mut builder = PfcpMessageBuilder::new();
    builder.add_u32(pfcp_ie::RECOVERY_TIME_STAMP, recovery_time_stamp);
    builder.build()
}

/// Build a Heartbeat Request carrying a Load Control Information grouped IE
/// (issue #20: load/compute-aware UPF selection).
///
/// Children per TS 29.244 §7.4.3.2: Load Control Sequence Number (IE 52,
/// u32) + Load Metric (IE 53, one octet, 0..=100 percentage per §8.2.53).
/// Carrying the IE on the heartbeat is a nextgcore extension (TS 29.244
/// defines it for session-level messages); the Rel-19 "Compute-Aware
/// Networking" study has no frozen Stage-3, so the compute reading of the
/// metric is a non-normative research prototype.
pub fn build_heartbeat_request_with_load(
    recovery_time_stamp: u32,
    load_seq: u32,
    load_metric: u8,
) -> Vec<u8> {
    let mut builder = PfcpMessageBuilder::new();
    builder.add_u32(pfcp_ie::RECOVERY_TIME_STAMP, recovery_time_stamp);
    // Grouped LCI: encode the two child TLVs into a scratch buffer first.
    let mut lci = Vec::with_capacity(13);
    lci.extend_from_slice(&pfcp_ie::SEQUENCE_NUMBER.to_be_bytes());
    lci.extend_from_slice(&4u16.to_be_bytes());
    lci.extend_from_slice(&load_seq.to_be_bytes());
    lci.extend_from_slice(&pfcp_ie::METRIC.to_be_bytes());
    lci.extend_from_slice(&1u16.to_be_bytes());
    lci.push(load_metric.min(100));
    builder.add_tlv(pfcp_ie::LOAD_CONTROL_INFORMATION, &lci);
    builder.build()
}

/// The optional UP Function Features the operator enabled (#1389). Both are
/// off by default.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OptionalFeatures {
    /// GPQM: per GTP-U path QoS monitoring (§5.24.5), `--gtpu-path-qos-monitoring`.
    pub gpqm: bool,
    /// UN6DM: N6 delay measurement and reporting (§5.33.8),
    /// `--n6-delay-measurement`.
    pub un6dm: bool,
    /// QFQM: per QoS flow per UE QoS monitoring for packet delay (§5.24.4),
    /// `--qos-flow-monitoring` (#1389 part 3).
    pub qfqm: bool,
    /// Ethernet Packet Filters (#3509), `--ethernet-tap`. They have no bit in the UP Function
    /// Features but MACD of the Packet Inspection functionality (§8.2.250).
    pub macd: bool,
}

/// UP Function Features actually implemented by this UPF.
///
/// Only features with working code paths are advertised (TS 29.244 8.2.25):
/// - FTUP: F-TEID allocation in the UP function (CHOOSE flag handling)
/// - EMPU: sending of End Marker packets
/// - DLBD and DBDM: extended buffering of downlink packets (#3241)
/// - FRRT: framed routes (#3563, §5.16)
/// - QUOAC and QUASF: a FAR for the traffic without a quota, and SDF filters of the traffic
///   that needs none (#3626, §5.2.2.2.1)
/// - TREU: the redirection of HTTP requests to a URL (#3626, §5.4.7)
/// - GPQM, UN6DM and QFQM, only when the operator enabled them ([`OptionalFeatures`]).
///
/// Encoded with the nextgcore-pfcp library codec at minimal length: 8 feature
/// octets (GPQM and QFQM are octet 9, so they do not grow the IE), and 10 only when UN6DM
/// (octet 14 bit 2) is set.
pub fn upf_function_features(opt: OptionalFeatures) -> Vec<u8> {
    use bytes::BytesMut;
    let features = nextgcore_pfcp::types::UpFunctionFeatures {
        ftup: true,
        treu: true,
        empu: true,
        dlbd: true,
        dbdm: true,
        frrt: true,
        quoac: true,
        quasf: true,
        gpqm: opt.gpqm,
        un6dm: opt.un6dm,
        qfqm: opt.qfqm,
        ..Default::default()
    };
    let mut buf = BytesMut::with_capacity(features.encoded_len());
    features.encode(&mut buf);
    buf.to_vec()
}

/// The UP Function Features IE, then (with UN6DM) the N6 Delay Measurement
/// Protocols IE 354 naming STAMP, the one protocol this UPF implements: "should
/// be present if the UPF sends this message and if the UPF indicates support of
/// the UN6DM feature" (Tables 7.4.4.2-1, 7.4.4.4-1).
fn add_up_features(builder: &mut PfcpMessageBuilder, opt: OptionalFeatures) {
    builder.add_tlv(pfcp_ie::UP_FUNCTION_FEATURES, &upf_function_features(opt));
    if opt.macd {
        // IPBD and MACD. Without the IE the SMF decides for itself what this UP function can
        // (Table 7.4.4.2-1 NOTE 1); with it, SDF filters need their bit too.
        builder.add_u8(pfcp_ie::PACKET_INSPECTION_FUNCTIONALITY, 0x03);
    }
    if opt.un6dm {
        use nextgcore_pfcp::qos_monitoring::{N6DelayMeasurementProtocols, TypedIe};
        let mut v = bytes::BytesMut::new();
        N6DelayMeasurementProtocols {
            stamp: true,
            ..Default::default()
        }
        .encode_value(&mut v);
        builder.add_tlv(N6DelayMeasurementProtocols::IE_TYPE as u16, &v);
    }
}

/// A PFCP Node Report Request reporting N3/N9 user-plane path FAILURE (`failure`)
/// or RECOVERY for `peers` (#935, TS 29.244 §7.4.5.1): Node ID, the Node Report Type
/// with UPFR or UPRR, and a User Plane Path Failure Report (IE 102) or a User Plane
/// Path Recovery Report (IE 187) listing each peer as a Remote GTP-U Peer (§8.2.70:
/// V4 = bit 2, V6 = bit 1 of the flags octet).
pub fn build_node_report_request(
    node_id: &NodeId,
    failure: bool,
    peers: &[std::net::IpAddr],
) -> Vec<u8> {
    let mut b = PfcpMessageBuilder::new();
    b.add_node_id(node_id);
    b.add_u8(pfcp_ie::NODE_REPORT_TYPE, if failure { 0x01 } else { 0x02 });
    let mut report = PfcpMessageBuilder::new();
    for peer in peers {
        let value = match peer {
            std::net::IpAddr::V4(v4) => {
                let mut v = vec![0x02];
                v.extend_from_slice(&v4.octets());
                v
            }
            std::net::IpAddr::V6(v6) => {
                let mut v = vec![0x01];
                v.extend_from_slice(&v6.octets());
                v
            }
        };
        report.add_tlv(pfcp_ie::REMOTE_GTP_U_PEER, &value);
    }
    let ie = if failure {
        pfcp_ie::USER_PLANE_PATH_FAILURE_REPORT
    } else {
        pfcp_ie::USER_PLANE_PATH_RECOVERY_REPORT
    };
    b.add_tlv(ie, &report.build());
    b.build()
}

/// A PFCP Node Report Request carrying GTP-U path QoS reports (#1389, TS 29.244
/// §7.4.5.1): Node ID, Node Report Type with GPQR (bit 4, §8.2.69) and one GTP-U
/// Path QoS Report IE (Table 7.4.5.1.5-1) per report.
pub fn build_gtpu_path_qos_node_report(
    node_id: &NodeId,
    reports: &[nextgcore_pfcp::qos_monitoring::GtpUPathQosReport],
) -> Vec<u8> {
    use nextgcore_pfcp::qos_monitoring::TypedIe;
    let mut b = PfcpMessageBuilder::new();
    b.add_node_id(node_id);
    b.add_u8(pfcp_ie::NODE_REPORT_TYPE, 0x08);
    let mut body = b.build();
    let mut buf = bytes::BytesMut::new();
    for r in reports {
        r.encode_ie(&mut buf);
    }
    body.extend_from_slice(&buf);
    body
}

/// The GTP-U Path QoS Control Information IEs (238) of an Association Setup or
/// Update Request (#1389, Table 7.4.4.1.3-1). One that does not decode is
/// skipped and logged, so a malformed instance does not lose the others.
pub fn parse_gtpu_path_qos_control_information(
    payload: &[u8],
) -> Vec<nextgcore_pfcp::qos_monitoring::GtpUPathQosControlInformation> {
    use nextgcore_pfcp::qos_monitoring::{GtpUPathQosControlInformation, TypedIe};
    ParsedIe::parse_all(payload)
        .iter()
        .filter(|ie| ie.ie_type == GtpUPathQosControlInformation::IE_TYPE as u16)
        .filter_map(
            |ie| match GtpUPathQosControlInformation::decode_value(&ie.value) {
                Ok(c) => Some(c),
                Err(e) => {
                    log::warn!("GTP-U Path QoS Control Information ignored: {e}");
                    None
                }
            },
        )
        .collect()
}

/// #1389 part 3: a Create SRR (Table 7.5.2.9-1) or Update SRR (Table
/// 7.5.4.20-1): the SRR ID and its QoS Monitoring per QoS flow Control
/// Information IEs (IE 242). Other members (Access Availability, Traffic
/// Parameter Measurement, Direct Reporting Information, ...) are not modelled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedSrr {
    pub srr_id: u8,
    pub qos_controls:
        Vec<nextgcore_pfcp::qos_monitoring::QosMonitoringPerQosFlowControlInformation>,
}

/// Parse a Create SRR or Update SRR value. The SRR ID is mandatory; a
/// malformed IE 242 makes the whole SRR malformed rather than silently
/// monitoring less than was asked.
pub fn parse_srr(value: &[u8]) -> Result<ParsedSrr, &'static str> {
    use nextgcore_pfcp::qos_monitoring::{QosMonitoringPerQosFlowControlInformation, TypedIe};
    let ies = ParsedIe::parse_all(value);
    let srr_id = parse_srr_id(&ies).ok_or("SRR ID missing")?;
    let mut qos_controls = Vec::new();
    for ie in ParsedIe::find_all_ies(
        &ies,
        QosMonitoringPerQosFlowControlInformation::IE_TYPE as u16,
    ) {
        match QosMonitoringPerQosFlowControlInformation::decode_value(&ie.value) {
            Ok(c) => qos_controls.push(c),
            Err(e) => {
                log::warn!(
                    "SRR {srr_id}: malformed QoS Monitoring per QoS flow Control Information: {e}"
                );
                return Err("malformed QoS Monitoring per QoS flow Control Information");
            }
        }
    }
    Ok(ParsedSrr {
        srr_id,
        qos_controls,
    })
}

/// The SRR ID of a Remove SRR (Table 7.5.4.19-1), if present.
pub fn parse_remove_srr(value: &[u8]) -> Option<u8> {
    parse_srr_id(&ParsedIe::parse_all(value))
}

fn parse_srr_id(ies: &[ParsedIe]) -> Option<u8> {
    ParsedIe::find_ie(ies, pfcp_ie::SRR_ID).and_then(|ie| ie.value.first().copied())
}

/// #1389 part 3: the body of a PFCP Session Report Request carrying QoS
/// monitoring reports (§5.24.4.3, Table 7.5.8.1-1): Report Type with SESR
/// (§8.2.21 bit 6), then one Session Report IE (Table 7.5.8.6-1) per SRR, with
/// its SRR ID and a QoS Monitoring Report IE (IE 247) per report, in order.
pub fn build_qos_monitoring_session_report(
    reports: &[(u8, nextgcore_pfcp::qos_monitoring::QosMonitoringReport)],
) -> Vec<u8> {
    use nextgcore_pfcp::qos_monitoring::TypedIe;
    let mut b = PfcpMessageBuilder::new();
    b.add_report_type(&ReportType {
        session_report: true,
        ..Default::default()
    });
    let mut srr_ids: Vec<u8> = Vec::new();
    for (id, _) in reports {
        if !srr_ids.contains(id) {
            srr_ids.push(*id);
        }
    }
    for id in srr_ids {
        let mut inner = PfcpMessageBuilder::new();
        inner.add_u8(pfcp_ie::SRR_ID, id);
        let mut body = inner.build();
        for (_, r) in reports.iter().filter(|(i, _)| *i == id) {
            let mut v = bytes::BytesMut::new();
            r.encode_ie(&mut v);
            body.extend_from_slice(&v);
        }
        b.add_tlv(pfcp_ie::SESSION_REPORT, &body);
    }
    b.build()
}

/// A PFCP Node Report Request carrying N6 delay measurement reports (#1389 part
/// 2, TS 29.244 §5.33.8.3, §7.4.5.1): Node ID, Node Report Type with N6DR (bit
/// 7, §8.2.69) and one N6 Delay Measurement Report IE (Table 7.4.5.1.8-1) per
/// report.
pub fn build_n6_delay_node_report(
    node_id: &NodeId,
    reports: &[nextgcore_pfcp::qos_monitoring::N6DelayMeasurementReport],
) -> Vec<u8> {
    use nextgcore_pfcp::qos_monitoring::TypedIe;
    let mut b = PfcpMessageBuilder::new();
    b.add_node_id(node_id);
    b.add_u8(pfcp_ie::NODE_REPORT_TYPE, 0x40);
    let mut body = b.build();
    let mut buf = bytes::BytesMut::new();
    for r in reports {
        r.encode_ie(&mut buf);
    }
    body.extend_from_slice(&buf);
    body
}

/// The raw values of the N6 Delay Measurement Control Information IEs (355) of
/// an Association Setup or Update Request (#1389 part 2, Table 7.4.4.1.4-1),
/// in order. Raw, because an Update may carry one with a null length (stop
/// all) or with only its ID (stop that instance), which the full decoder
/// rejects (§5.33.8.2).
pub fn n6_delay_control_values(payload: &[u8]) -> Vec<Vec<u8>> {
    use nextgcore_pfcp::qos_monitoring::{N6DelayMeasurementControlInformation, TypedIe};
    ParsedIe::parse_all(payload)
        .into_iter()
        .filter(|ie| ie.ie_type == N6DelayMeasurementControlInformation::IE_TYPE as u16)
        .map(|ie| ie.value)
        .collect()
}

/// Association Update Response (TS 29.244 §7.4.4.4): Node ID, Cause and the UP
/// Function Features.
pub fn build_association_update_response(
    node_id: &NodeId,
    cause: PfcpCause,
    opt: OptionalFeatures,
) -> Vec<u8> {
    let mut builder = PfcpMessageBuilder::new();
    builder.add_node_id(node_id);
    builder.add_cause(cause);
    add_up_features(&mut builder, opt);
    builder.build()
}

/// Build Association Setup Response
///
/// `sessions_retained` sets PSREI in a PFCPASRsp-Flags IE (TS 29.244 §6.2.6.2.2,
/// §8.2.134): the request carried PFCP Session Retention Information for a Node ID
/// that already had an association, and the requested sessions were kept. The IE is
/// omitted otherwise, which a CP function reads as "nothing was retained".
pub fn build_association_setup_response(
    node_id: &NodeId,
    recovery_time_stamp: u32,
    cause: PfcpCause,
    sessions_retained: bool,
    opt: OptionalFeatures,
) -> Vec<u8> {
    let mut builder = PfcpMessageBuilder::new();
    builder.add_node_id(node_id);
    builder.add_cause(cause);
    builder.add_u32(pfcp_ie::RECOVERY_TIME_STAMP, recovery_time_stamp);
    // UP Function Features — only the bits this UPF really implements
    add_up_features(&mut builder, opt);
    if sessions_retained {
        builder.add_u8(pfcp_ie::PFCPASRSP_FLAGS, 0x01); // PSREI
    }
    builder.build()
}

/// The PFCP Session Retention Information IE of an Association Setup Request
/// (TS 29.244 Table 7.4.4.1-2), parsed (#718).
///
/// `None`: the IE is absent, so the existing association's sessions are deleted.
/// `Some(vec![])`: present with no CP PFCP Entity IP Address, which means "keep all
/// existing sessions". `Some(ips)`: keep the sessions of those CP PFCP entities only.
pub fn parse_session_retention_information(payload: &[u8]) -> Option<Vec<std::net::IpAddr>> {
    let ies = ParsedIe::parse_all(payload);
    let retention = ParsedIe::find_ie(&ies, pfcp_ie::PFCP_SESSION_RETENTION_INFORMATION)?;
    let inner = ParsedIe::parse_all(&retention.value);
    let mut ips = Vec::new();
    for entity in ParsedIe::find_all_ies(&inner, pfcp_ie::CP_PFCP_ENTITY_IP_ADDRESS) {
        // Octet 5: bit 2 = V4, bit 1 = V6 (TS 29.244 §8.2.135); a field the flag
        // announces but the IE is too short to carry is ignored, not read past.
        let v = &entity.value;
        let Some(&flags) = v.first() else { continue };
        let mut off = 1;
        if flags & 0x02 != 0 {
            if let Some(b) = v.get(off..off + 4) {
                ips.push(std::net::IpAddr::V4(Ipv4Addr::new(b[0], b[1], b[2], b[3])));
            }
            off += 4;
        }
        if flags & 0x01 != 0 {
            if let Some(b) = v.get(off..off + 16) {
                let mut o = [0u8; 16];
                o.copy_from_slice(b);
                ips.push(std::net::IpAddr::V6(Ipv6Addr::from(o)));
            }
        }
    }
    Some(ips)
}

/// Build Association Release Response (TS 29.244 7.4.4.2): Node ID + Cause
pub fn build_association_release_response(node_id: &NodeId, cause: PfcpCause) -> Vec<u8> {
    let mut builder = PfcpMessageBuilder::new();
    builder.add_node_id(node_id);
    builder.add_cause(cause);
    builder.build()
}

/// The rule a Session Establishment or Modification could not create or modify: the
/// Failed Rule ID IE (TS 29.244 §8.2.80, Table 8.2.80-1), #1154.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailedRule {
    Pdr(u16),
    Far(u32),
    Qer(u32),
    Urr(u32),
    Bar(u8),
    /// #1389 part 3: Rule ID Type 6, the SRR ID (1 octet, §8.2.151).
    Srr(u8),
}

impl FailedRule {
    /// The IE value: the Rule ID Type in the low 5 bits of octet 5, then the Rule ID
    /// value coded as the PDR ID (2 octets), FAR/QER/URR ID (4) or BAR ID (1) is.
    pub fn encode_value(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(5);
        match *self {
            Self::Pdr(id) => {
                v.push(0);
                v.extend_from_slice(&id.to_be_bytes());
            }
            Self::Far(id) => {
                v.push(1);
                v.extend_from_slice(&id.to_be_bytes());
            }
            Self::Qer(id) => {
                v.push(2);
                v.extend_from_slice(&id.to_be_bytes());
            }
            Self::Urr(id) => {
                v.push(3);
                v.extend_from_slice(&id.to_be_bytes());
            }
            Self::Bar(id) => {
                v.push(4);
                v.push(id);
            }
            Self::Srr(id) => {
                v.push(6);
                v.push(id);
            }
        }
        v
    }
}

/// Build the body of a Session Establishment or Modification Response refusing with
/// "Rule creation/modification Failure" (#1154): Cause 73 and the Failed Rule ID, which
/// TS 29.244 Tables 7.5.3.1-1 and 7.5.5.1-1 make conditional on that cause. No Offending
/// IE: those tables include it only when an IE is missing or faulty.
pub fn build_rule_failure_response(rule: FailedRule) -> Vec<u8> {
    build_faulty_rule_response(rule, None)
}

/// [`build_rule_failure_response`] for a rule with a faulty IE, which it names, so that the CP
/// function can do without it (#3563).
pub fn build_faulty_rule_response(rule: FailedRule, offending_ie: Option<u16>) -> Vec<u8> {
    let mut builder = PfcpMessageBuilder::new();
    builder.add_cause(PfcpCause::RuleCreationModificationFailure);
    if let Some(ie_type) = offending_ie {
        builder.add_u16(pfcp_ie::OFFENDING_IE, ie_type);
    }
    builder.add_tlv(pfcp_ie::FAILED_RULE_ID, &rule.encode_value());
    builder.build()
}

/// Build a failure response body: Cause + Offending IE (TS 29.244 7.5.3/7.5.5)
pub fn build_failure_response(cause: PfcpCause, offending_ie: Option<u16>) -> Vec<u8> {
    let mut builder = PfcpMessageBuilder::new();
    builder.add_cause(cause);
    if let Some(ie_type) = offending_ie {
        builder.add_u16(pfcp_ie::OFFENDING_IE, ie_type);
    }
    builder.build()
}

/// Parse the Recovery Time Stamp IE out of a node-level message payload.
pub fn parse_recovery_time_stamp(payload: &[u8]) -> Option<u32> {
    let ies = ParsedIe::parse_all(payload);
    ParsedIe::find_ie(&ies, pfcp_ie::RECOVERY_TIME_STAMP).and_then(|ie| {
        if ie.value.len() >= 4 {
            // The wire value: NTP-era seconds (TS 29.244 §8.2.65), used as sent (#1033).
            Some(u32::from_be_bytes([
                ie.value[0],
                ie.value[1],
                ie.value[2],
                ie.value[3],
            ]))
        } else {
            None
        }
    })
}

/// The DL Buffering Duration (#3241, TS 29.244 §8.2.29).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BufferingDuration {
    /// "the timer is stopped"
    Stopped,
    For(std::time::Duration),
    Infinite,
}

impl BufferingDuration {
    fn parse(octet: u8) -> Self {
        let value = u64::from(octet & 0x1f);
        let unit = match octet >> 5 {
            0 => 2,
            2 => 10 * 60,
            3 => 60 * 60,
            4 => 10 * 60 * 60,
            7 => return Self::Infinite,
            _ => 60,
        };
        match value {
            0 => Self::Stopped,
            _ => Self::For(std::time::Duration::from_secs(value * unit)),
        }
    }
}

/// Parsed Create BAR (TS 29.244 7.5.2.6)
#[derive(Debug, Clone, Default)]
pub struct ParsedCreateBar {
    pub bar_id: u8,
    pub suggested_buffering_packets_count: Option<u8>,
    pub ddn_delay: Option<u8>,
}

/// What an Update BAR changes (#2743, TS 29.244 §5.6.3 and Table 7.5.4.11-1): an
/// outer `None` means "keep", `Some(None)` removes the value (null length).
#[derive(Debug, Clone, Default)]
pub struct ParsedUpdateBar {
    pub buffering_duration: Option<BufferingDuration>,
    /// The DL Buffering Suggested Packet Count (§8.2.30).
    pub extended_count: Option<u16>,
    pub bar_id: u8,
    pub suggested_buffering_packets_count: Option<Option<u8>>,
    pub ddn_delay: Option<Option<u8>>,
}

/// A Create BAR in a Session Modification sets every value of the BAR.
impl From<ParsedCreateBar> for ParsedUpdateBar {
    fn from(b: ParsedCreateBar) -> Self {
        Self {
            bar_id: b.bar_id,
            suggested_buffering_packets_count: Some(b.suggested_buffering_packets_count),
            ddn_delay: Some(b.ddn_delay),
            // Not in a Create BAR.
            buffering_duration: None,
            extended_count: None,
        }
    }
}

/// Parse an Update BAR grouped IE: see [`ParsedUpdateBar`].
pub fn parse_update_bar(data: &[u8]) -> Result<ParsedUpdateBar, &'static str> {
    let ies = ParsedIe::parse_all(data);
    let value = |ie_type| ParsedIe::find_ie(&ies, ie_type).map(|ie| ie.value.first().copied());
    let count = ParsedIe::find_ie(&ies, pfcp_ie::DL_BUFFERING_SUGGESTED_PACKET_COUNT);
    let count = match count.map(|ie| &ie.value[..]) {
        None | Some([]) => None,
        Some([count]) => Some(u16::from(*count)),
        Some([high, low]) => Some(u16::from_be_bytes([*high, *low])),
        Some(_) => return Err("DL Buffering Suggested Packet Count of more than two octets"),
    };
    Ok(ParsedUpdateBar {
        bar_id: value(pfcp_ie::BAR_ID)
            .ok_or("BAR ID missing")?
            .ok_or("BAR ID empty")?,
        suggested_buffering_packets_count: value(pfcp_ie::SUGGESTED_BUFFERING_PACKETS_COUNT),
        ddn_delay: value(pfcp_ie::DOWNLINK_DATA_NOTIFICATION_DELAY),
        buffering_duration: value(pfcp_ie::DL_BUFFERING_DURATION)
            .map(|octet| octet.map_or(BufferingDuration::Stopped, BufferingDuration::parse)),
        extended_count: count,
    })
}

/// Parse a Create BAR grouped IE
pub fn parse_create_bar(data: &[u8]) -> Result<ParsedCreateBar, &'static str> {
    let ies = ParsedIe::parse_all(data);
    let mut bar = ParsedCreateBar::default();

    // BAR ID (mandatory)
    if let Some(ie) = ParsedIe::find_ie(&ies, pfcp_ie::BAR_ID) {
        if ie.value.is_empty() {
            return Err("BAR ID empty");
        }
        bar.bar_id = ie.value[0];
    } else {
        return Err("BAR ID missing");
    }

    if let Some(ie) = ParsedIe::find_ie(&ies, pfcp_ie::SUGGESTED_BUFFERING_PACKETS_COUNT) {
        if !ie.value.is_empty() {
            bar.suggested_buffering_packets_count = Some(ie.value[0]);
        }
    }
    if let Some(ie) = ParsedIe::find_ie(&ies, pfcp_ie::DOWNLINK_DATA_NOTIFICATION_DELAY) {
        if !ie.value.is_empty() {
            bar.ddn_delay = Some(ie.value[0]);
        }
    }

    Ok(bar)
}

/// Parse the PFCPSMReq-Flags IE (TS 29.244 8.2.50) from a message payload.
/// Returns the raw flags byte (DROBU/SNDEM/QAURR) or None when absent.
pub fn parse_pfcpsmreq_flags(payload: &[u8]) -> Option<u8> {
    let ies = ParsedIe::parse_all(payload);
    ParsedIe::find_ie(&ies, pfcp_ie::PFCPSMREQ_FLAGS).and_then(|ie| ie.value.first().copied())
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    /// #1008, TS 29.244 §8.2.26: octet 5 (DROP, FORW, BUFF, NOCP) first, octet 6
    /// (EDRT, BDPN, DDPN) second. `02 00` is FORW; `00 02` is BDPN, not FORW; a
    /// one-octet value is octet 5.
    #[test]
    fn a_create_fars_apply_action_is_read_octet_5_first() {
        use crate::data_plane::{FAR_ACTION_BUFF, FAR_ACTION_FORW, FAR_ACTION_NOCP};
        let far = |aa: &[u8]| {
            let mut b = PfcpMessageBuilder::new();
            b.add_u32(pfcp_ie::FAR_ID, 7);
            b.add_tlv(pfcp_ie::APPLY_ACTION, aa);
            parse_create_far(&b.build()).expect("FAR").apply_action
        };
        assert_eq!(far(&[0x02, 0x00]), FAR_ACTION_FORW);
        assert_eq!(far(&[0x0c, 0x00]), FAR_ACTION_BUFF | FAR_ACTION_NOCP);
        assert_eq!(far(&[0x02]), FAR_ACTION_FORW);
        let bdpn = far(&[0x00, 0x02]);
        assert_eq!(
            bdpn & FAR_ACTION_FORW,
            0,
            "octet 6 bit 2 is BDPN: {bdpn:#x}"
        );
        assert_eq!(bdpn, 1 << 9);
        // What the library writes, read back.
        let mut lib = bytes::BytesMut::new();
        nextgcore_pfcp::types::ApplyAction::forward().encode_ie(&mut lib);
        assert_eq!(far(&lib[4..]), FAR_ACTION_FORW);
    }

    /// #2757 (TS 29.244 §8.2.12, §5.6.3): the Transport Level Marking of a Create FAR and
    /// an Update FAR: kept when absent, removed by a null IE, invalid with one octet.
    #[test]
    fn a_far_carries_its_transport_level_marking_2757() {
        // FAR ID 2, FORW, and (Update) Forwarding Parameters with only the marking.
        let far = |params: u8, marking: &[u8]| {
            let head = [0, 108, 0, 4, 0, 0, 0, 2, 0, 44, 0, 2, 0x02, 0];
            [&head[..], &[0, params, 0, marking.len() as u8], marking].concat()
        };
        const EF: [u8; 6] = [0, 30, 0, 2, 0xB8, 0xFC];
        let created = parse_create_far(&far(4, &EF)).unwrap();
        assert_eq!(created.forwarding_parameters.unwrap().dscp, Some(46));
        let created = parse_create_far(&far(4, &[])).unwrap();
        assert_eq!(created.forwarding_parameters.unwrap().dscp, None);
        let updated = |marking: &[u8]| parse_update_far(&far(11, marking)).map(|u| u.dscp);
        assert_eq!(updated(&EF), Ok(Some(Some(46))));
        assert_eq!(updated(&[]), Ok(None), "kept");
        assert_eq!(updated(&[0, 30, 0, 0]), Ok(Some(None)), "removed");
        assert!(updated(&[0, 30, 0, 1, 0xB8]).is_err());
        assert!(parse_create_far(&far(4, &[0, 30, 0, 1, 0xB8])).is_err());
    }

    /// TS 29.244 §8.2.21: SESR is bit 6 (0x20); 0x10 is TMIR.
    #[test]
    fn a_session_report_type_is_sesr_not_tmir() {
        let mut b = PfcpMessageBuilder::new();
        b.add_report_type(&ReportType {
            session_report: true,
            ..Default::default()
        });
        assert_eq!(b.build(), vec![0x00, 39, 0x00, 0x01, 0x20]);
    }

    /// #80 criterion 2: `parse_create_urr` decodes Volume Quota (IE 73), Time Quota
    /// (IE 74) and Measurement Period (IE 64).
    ///
    /// The Create URR body is encoded here **byte-for-byte as the SMF's
    /// `build_create_urr` emits it** (flags octet then one big-endian u64 per set flag
    /// for the volume IEs, a bare u32 for the time IEs, three octets MSB-first for the
    /// triggers). The two daemons are separate bin-only crates so they cannot share a
    /// test process — that is the **stated seam**. What closes it is that the SMF side
    /// asserts the same layout from the encoder's end
    /// (`a_create_urr_carries_quotas_thresholds_and_the_measurement_period` in
    /// `smfd/n4_build.rs`), so an encoder/decoder disagreement fails one side or the
    /// other rather than passing on both.
    ///
    /// Before #80 the Volume Quota and Time Quota constants existed here and NOTHING
    /// read them, so a conformant SMF's quota was decoded into nothing and the
    /// subscriber was never gated.
    #[test]
    fn volume_and_time_quota_round_trip_through_the_wire() {
        let mut b = PfcpMessageBuilder::new();
        b.add_u32(pfcp_ie::URR_ID, 42);
        b.add_u8(pfcp_ie::MEASUREMENT_METHOD, 0x03); // DURAT | VOLUM
                                                     // PERIO|VOLTH|TIMTH in octet 1, VOLQU|TIMQU in octet 2.
        b.add_tlv(pfcp_ie::REPORTING_TRIGGERS, &[0x07, 0x03, 0x00]);
        // Volume Threshold: TOVOL only.
        let mut vt = vec![0x01u8];
        vt.extend_from_slice(&1_000_000u64.to_be_bytes());
        b.add_tlv(pfcp_ie::VOLUME_THRESHOLD, &vt);
        // Volume Quota: all three directions, to exercise the multi-field walk.
        let mut vq = vec![0x07u8];
        vq.extend_from_slice(&9_000_000u64.to_be_bytes());
        vq.extend_from_slice(&4_000_000u64.to_be_bytes());
        vq.extend_from_slice(&5_000_000u64.to_be_bytes());
        b.add_tlv(pfcp_ie::VOLUME_QUOTA, &vq);
        b.add_u32(pfcp_ie::TIME_THRESHOLD, 60);
        b.add_u32(pfcp_ie::TIME_QUOTA, 900);
        b.add_u32(pfcp_ie::MEASUREMENT_PERIOD, 30);

        let urr = parse_create_urr(&b.build()).expect("a well-formed Create URR parses");
        assert_eq!(urr.urr_id, 42);
        assert!(urr.measure_duration && urr.measure_volume);
        assert!(urr.trigger_periodic && urr.trigger_volume_threshold && urr.trigger_time_threshold);
        assert!(
            urr.trigger_volume_quota && urr.trigger_time_quota,
            "the QUOTA triggers live in octet 2, which was not read at all before #80"
        );
        assert_eq!(urr.volume_threshold_total, Some(1_000_000));
        assert_eq!(
            (
                urr.volume_quota_total,
                urr.volume_quota_ul,
                urr.volume_quota_dl
            ),
            (Some(9_000_000), Some(4_000_000), Some(5_000_000)),
            "all three Volume Quota fields must decode, in TOVOL/ULVOL/DLVOL order"
        );
        assert_eq!(urr.time_threshold_secs, Some(60));
        assert_eq!(urr.time_quota_secs, Some(900));
        // VOID criterion, kept as a regression guard: #306 already parsed this, and
        // #80's enforcement now depends on it.
        assert_eq!(urr.measurement_period_secs, Some(30));

        // A URR carrying no quota parses as no quota -- so the decode above is evidence
        // of the IEs being read, not of defaults being invented.
        let mut plain = PfcpMessageBuilder::new();
        plain.add_u32(pfcp_ie::URR_ID, 43);
        plain.add_u8(pfcp_ie::MEASUREMENT_METHOD, 0x02);
        let urr = parse_create_urr(&plain.build()).expect("parses");
        assert_eq!(urr.volume_quota_total, None);
        assert_eq!(urr.time_quota_secs, None);
        assert!(!urr.trigger_volume_quota);
    }

    /// #80: a truncated Volume Quota body yields `None` rather than a zero.
    ///
    /// A volume quota of 0 gates the subscriber's traffic to nothing from the first
    /// packet. Inferring one from a malformed IE would turn a wire glitch into a service
    /// outage, so an unreachable field is treated as absent — which TS 29.244 already
    /// has a representation for.
    #[test]
    fn a_truncated_volume_quota_is_absent_not_zero() {
        // Flags claim all three fields; only one u64 follows.
        let mut truncated = vec![0x07u8];
        truncated.extend_from_slice(&7_777u64.to_be_bytes());
        let mut b = PfcpMessageBuilder::new();
        b.add_u32(pfcp_ie::URR_ID, 44);
        b.add_tlv(pfcp_ie::VOLUME_QUOTA, &truncated);
        let urr = parse_create_urr(&b.build()).expect("parses");
        assert_eq!(urr.volume_quota_total, Some(7_777));
        assert_eq!(
            (urr.volume_quota_ul, urr.volume_quota_dl),
            (None, None),
            "fields the body cannot reach must be ABSENT, never a zero quota"
        );

        // And an empty body yields nothing at all rather than panicking on value[0].
        let mut empty = PfcpMessageBuilder::new();
        empty.add_u32(pfcp_ie::URR_ID, 45);
        empty.add_tlv(pfcp_ie::VOLUME_QUOTA, &[]);
        let urr = parse_create_urr(&empty.build()).expect("parses");
        assert_eq!(urr.volume_quota_total, None);
    }

    /// Issue #20 cross-codec check: the raw-TLV heartbeat-with-load builder
    /// must produce bytes the workspace nextgcore-pfcp codec (used by the
    /// SMF receive side) parses back into the same Load Control Information.
    #[test]
    fn test_heartbeat_request_with_load_parses_via_lib_codec() {
        let payload = build_heartbeat_request_with_load(0xDEAD_BEEF, 41, 87);
        let mut bytes = bytes::Bytes::from(payload);
        let decoded = nextgcore_pfcp::message::HeartbeatRequest::decode(&mut bytes)
            .expect("lib codec must parse the UPF-built heartbeat");
        assert_eq!(decoded.recovery_time_stamp, 0xDEAD_BEEF);
        let lci = decoded
            .load_control_information
            .expect("LCI must survive the cross-codec round trip");
        assert_eq!(lci.sequence_number, 41);
        assert_eq!(lci.metric, 87);
    }

    /// The metric is a TS 29.244 §8.2.53 percentage: values above 100 are
    /// clamped at build time.
    #[test]
    fn test_heartbeat_request_with_load_clamps_metric() {
        let payload = build_heartbeat_request_with_load(1, 1, 250);
        let mut bytes = bytes::Bytes::from(payload);
        let decoded = nextgcore_pfcp::message::HeartbeatRequest::decode(&mut bytes).unwrap();
        assert_eq!(decoded.load_control_information.unwrap().metric, 100);
    }

    /// Regression: the default heartbeat builder stays byte-for-byte free of
    /// the Load Control Information IE (feature-off wire compatibility).
    #[test]
    fn test_plain_heartbeat_request_has_no_lci() {
        let payload = build_heartbeat_request(7);
        // One RecoveryTimeStamp TLV only: 4-byte IE header + 4-byte value.
        assert_eq!(payload.len(), 8);
        let mut bytes = bytes::Bytes::from(payload);
        let decoded = nextgcore_pfcp::message::HeartbeatRequest::decode(&mut bytes).unwrap();
        assert_eq!(decoded.recovery_time_stamp, 7);
        assert!(decoded.load_control_information.is_none());
    }

    #[test]
    fn test_pfcp_cause_from_u8() {
        assert_eq!(PfcpCause::from(1), PfcpCause::RequestAccepted);
        assert_eq!(PfcpCause::from(65), PfcpCause::SessionContextNotFound);
        assert_eq!(PfcpCause::from(255), PfcpCause::SystemFailure);
    }

    #[test]
    fn test_node_id_encode_ipv4() {
        let node_id = NodeId::Ipv4(Ipv4Addr::new(192, 168, 1, 1));
        let encoded = node_id.encode();
        assert_eq!(encoded[0], 0); // Type = IPv4
        assert_eq!(&encoded[1..5], &[192, 168, 1, 1]);
    }

    #[test]
    fn test_node_id_encode_ipv6() {
        let node_id = NodeId::Ipv6(Ipv6Addr::LOCALHOST);
        let encoded = node_id.encode();
        assert_eq!(encoded[0], 1); // Type = IPv6
        assert_eq!(encoded.len(), 17);
    }

    #[test]
    fn test_node_id_encode_fqdn() {
        let node_id = NodeId::Fqdn("upf.example.com".to_string());
        let encoded = node_id.encode();
        assert_eq!(encoded[0], 2); // Type = FQDN
        assert_eq!(encoded[1], 3); // "upf" length
        assert_eq!(&encoded[2..5], b"upf");
    }

    #[test]
    fn test_f_seid_encode() {
        let f_seid = FSeid {
            seid: 0x123456789ABCDEF0,
            ipv4: Some(Ipv4Addr::new(10, 0, 0, 1)),
            ipv6: None,
        };
        let encoded = f_seid.encode();
        assert_eq!(encoded[0], 0x02); // V4 flag
        assert_eq!(encoded.len(), 1 + 8 + 4); // flags + seid + ipv4
    }

    #[test]
    fn test_f_seid_encode_dual_stack() {
        let f_seid = FSeid {
            seid: 0x1234,
            ipv4: Some(Ipv4Addr::new(10, 0, 0, 1)),
            ipv6: Some(Ipv6Addr::LOCALHOST),
        };
        let encoded = f_seid.encode();
        assert_eq!(encoded[0], 0x03); // V4 + V6 flags
        assert_eq!(encoded.len(), 1 + 8 + 4 + 16);
    }

    #[test]
    fn test_message_builder_add_tlv() {
        let mut builder = PfcpMessageBuilder::new();
        builder.add_tlv(pfcp_ie::CAUSE, &[1]);
        let msg = builder.build();
        assert_eq!(msg.len(), 4 + 1); // type(2) + len(2) + value(1)
        assert_eq!(&msg[0..2], &pfcp_ie::CAUSE.to_be_bytes());
        assert_eq!(&msg[2..4], &1u16.to_be_bytes());
        assert_eq!(msg[4], 1);
    }

    #[test]
    fn test_message_builder_add_cause() {
        let mut builder = PfcpMessageBuilder::new();
        builder.add_cause(PfcpCause::RequestAccepted);
        let msg = builder.build();
        assert_eq!(msg[4], 1); // RequestAccepted = 1
    }

    #[test]
    fn test_message_builder_add_pdr_id() {
        let mut builder = PfcpMessageBuilder::new();
        builder.add_pdr_id(0x1234);
        let msg = builder.build();
        assert_eq!(&msg[4..6], &0x1234u16.to_be_bytes());
    }

    #[test]
    fn test_build_session_establishment_response() {
        let node_id = NodeId::Ipv4(Ipv4Addr::new(10, 0, 0, 1));
        let f_seid = FSeid {
            seid: 0x1234,
            ipv4: Some(Ipv4Addr::new(10, 0, 0, 1)),
            ipv6: None,
        };
        let created_pdrs = vec![CreatedPdr {
            pdr_id: 1,
            local_f_teid: Some(FTeid {
                teid: 0x5678,
                ipv4: Some(Ipv4Addr::new(10, 0, 0, 1)),
                ipv6: None,
                choose: false,
                choose_id: None,
            }),
            ue_ip_address: None,
        }];
        let msg = build_session_establishment_response(
            pfcp_type::SESSION_ESTABLISHMENT_RESPONSE,
            0x1234,
            &node_id,
            &f_seid,
            &created_pdrs,
        );
        assert!(!msg.is_empty());
    }

    #[test]
    fn test_build_session_modification_response() {
        let msg =
            build_session_modification_response(pfcp_type::SESSION_MODIFICATION_RESPONSE, &[]);
        // Should contain at least cause IE
        assert!(!msg.is_empty());
    }

    #[test]
    fn test_build_session_deletion_response() {
        let usage_reports = vec![UsageReport {
            urr_id: 1,
            ur_seqn: 1,
            trigger: UsageReportTrigger {
                termination_report: true,
                ..Default::default()
            },
            volume_measurement: Some(VolumeMeasurement {
                total_volume: Some(1000),
                uplink_volume: Some(400),
                downlink_volume: Some(600),
                ..Default::default()
            }),
            ..Default::default()
        }];
        let msg =
            build_session_deletion_response(pfcp_type::SESSION_DELETION_RESPONSE, &usage_reports);
        assert!(!msg.is_empty());
    }

    #[test]
    fn test_build_session_report_request() {
        let report = UserPlaneReport {
            report_type: ReportType {
                downlink_data_report: true,
                ..Default::default()
            },
            downlink_data_report: Some(DownlinkDataReport {
                pdr_id: 1,
                downlink_data_service_info: Some(DownlinkDataServiceInfo {
                    qfi: Some(5),
                    ppi: None,
                }),
            }),
            ..Default::default()
        };
        let msg = build_session_report_request(pfcp_type::SESSION_REPORT_REQUEST, &report);
        assert!(!msg.is_empty());
    }

    #[test]
    fn test_usage_report_trigger_encoding() {
        let mut builder = PfcpMessageBuilder::new();
        let trigger = UsageReportTrigger {
            termination_report: true,
            volume_threshold: true,
            ..Default::default()
        };
        builder.add_usage_report_trigger(&trigger);
        let msg = builder.build();
        // Check that flags are encoded correctly
        assert_eq!(msg.len(), 4 + 3); // TLV header + 3 bytes flags
    }

    #[test]
    fn test_volume_measurement_encoding() {
        let mut builder = PfcpMessageBuilder::new();
        let vol = VolumeMeasurement {
            total_volume: Some(1000),
            uplink_volume: Some(400),
            downlink_volume: Some(600),
            ..Default::default()
        };
        builder.add_volume_measurement(&vol);
        let msg = builder.build();
        // flags(1) + total(8) + uplink(8) + downlink(8) = 25 bytes value
        assert_eq!(msg.len(), 4 + 25);
    }

    #[test]
    fn test_created_pdr_encoding() {
        let mut builder = PfcpMessageBuilder::new();
        let pdr = CreatedPdr {
            pdr_id: 0x1234,
            local_f_teid: Some(FTeid {
                teid: 0x5678,
                ipv4: Some(Ipv4Addr::new(10, 0, 0, 1)),
                ipv6: None,
                choose: false,
                choose_id: None,
            }),
            ue_ip_address: None,
        };
        builder.add_created_pdr(&pdr);
        let msg = builder.build();
        assert!(!msg.is_empty());
    }

    #[test]
    fn test_f_teid_encoding() {
        let mut builder = PfcpMessageBuilder::new();
        let f_teid = FTeid {
            teid: 0x12345678,
            ipv4: Some(Ipv4Addr::new(192, 168, 1, 1)),
            ipv6: None,
            choose: false,
            choose_id: None,
        };
        builder.add_f_teid(&f_teid);
        let msg = builder.build();
        // TLV header(4) + flags(1) + teid(4) + ipv4(4) = 13
        assert_eq!(msg.len(), 13);
    }

    /// TS 29.244 §8.2.3 Fig 8.2.3-1 octet-5 flag conformance: Bit1 (0x01) = V4,
    /// Bit2 (0x02) = V6, Bit3 (0x04) = CH, Bit4 (0x08) = CHID. Pins the wire
    /// bytes so the V4/V6 transposition (upfd-01) cannot regress. The F-TEID
    /// flags byte sits at index 4 of the built message (2-byte type + 2-byte
    /// length TLV header precede it).
    #[test]
    fn test_f_teid_octet5_flags_spec_conformant() {
        // V4-only -> octet-5 == 0x01
        let mut b = PfcpMessageBuilder::new();
        b.add_f_teid(&FTeid {
            teid: 0x11223344,
            ipv4: Some(Ipv4Addr::new(10, 45, 0, 7)),
            ipv6: None,
            choose: false,
            choose_id: None,
        });
        assert_eq!(b.build()[4], 0x01, "V4-only F-TEID octet-5 must be 0x01");

        // V6-only -> octet-5 == 0x02
        let mut b = PfcpMessageBuilder::new();
        b.add_f_teid(&FTeid {
            teid: 0x11223344,
            ipv4: None,
            ipv6: Some(Ipv6Addr::from([0xAB; 16])),
            choose: false,
            choose_id: None,
        });
        assert_eq!(b.build()[4], 0x02, "V6-only F-TEID octet-5 must be 0x02");

        // V4+V6 (dual-stack) -> octet-5 == 0x03
        let mut b = PfcpMessageBuilder::new();
        b.add_f_teid(&FTeid {
            teid: 0x11223344,
            ipv4: Some(Ipv4Addr::new(10, 45, 0, 7)),
            ipv6: Some(Ipv6Addr::from([0xAB; 16])),
            choose: false,
            choose_id: None,
        });
        assert_eq!(b.build()[4], 0x03, "dual-stack F-TEID octet-5 must be 0x03");
    }

    /// Decode side of upfd-01: a hand-built spec-conformant F-TEID with octet-5
    /// V4=0x01 parses as IPv4 (not IPv6), and the V6=0x02 + 16-byte address case
    /// parses as IPv6 (not IPv4). TS 29.244 §8.2.3.
    #[test]
    fn test_parse_f_teid_v4_v6_bits_spec_conformant() {
        // octet5 = 0x01 (V4), 4-byte TEID, 4-byte IPv4 address.
        let v4 = [0x01u8, 0x00, 0x01, 0x00, 0x01, 192, 168, 1, 1];
        let parsed = ParsedFTeid::parse(&v4).expect("V4 F-TEID must parse");
        assert_eq!(parsed.ipv4, Some(Ipv4Addr::new(192, 168, 1, 1)));
        assert!(parsed.ipv6.is_none(), "V4=Bit1 must NOT decode as IPv6");
        assert_eq!(parsed.teid, 0x0001_0001);

        // Negative guard: octet5 = 0x02 (V6) + 4-byte TEID + 16-byte IPv6 must
        // decode as IPv6, never IPv4.
        let mut v6 = vec![0x02u8, 0x00, 0x00, 0x00, 0x02];
        v6.extend_from_slice(&[0xFE; 16]);
        let parsed = ParsedFTeid::parse(&v6).expect("V6 F-TEID must parse");
        assert!(parsed.ipv4.is_none(), "V6=Bit2 must NOT decode as IPv4");
        assert_eq!(parsed.ipv6, Some(Ipv6Addr::from([0xFE; 16])));
    }

    #[test]
    fn test_ue_ip_address_encoding() {
        let mut builder = PfcpMessageBuilder::new();
        let ue_ip = UeIpAddress {
            ipv4: Some(Ipv4Addr::new(10, 45, 0, 1)),
            ipv6: None,
            ipv6_prefix_len: 0,
        };
        builder.add_ue_ip_address(&ue_ip, false);
        let msg = builder.build();
        // TLV header(4) + flags(1) + ipv4(4) = 9
        assert_eq!(msg.len(), 9);
    }

    // -- SDF Filter Parsing tests --

    /// Build a raw SDF Filter IE value (the content inside the TLV)
    fn build_sdf_filter_ie_value(flow_desc: &str) -> Vec<u8> {
        let desc_bytes = flow_desc.as_bytes();
        let mut ie_value = Vec::new();
        // Flags: 2 bytes — bit 0 (FD) = flow description present
        ie_value.push(0x01); // FD flag set
        ie_value.push(0x00); // spare
                             // Flow description length: 2 bytes (big-endian)
        ie_value.push((desc_bytes.len() >> 8) as u8);
        ie_value.push((desc_bytes.len() & 0xFF) as u8);
        // Flow description string
        ie_value.extend_from_slice(desc_bytes);
        ie_value
    }

    /// Build a PDI IE containing source_interface + SDF Filter
    fn build_pdi_ie_with_sdf(source_interface: u8, flow_desc: &str) -> Vec<u8> {
        let mut pdi_data = Vec::new();

        // Source Interface IE (type=20, length=1)
        pdi_data.extend_from_slice(&pfcp_ie::SOURCE_INTERFACE.to_be_bytes());
        pdi_data.extend_from_slice(&1u16.to_be_bytes());
        pdi_data.push(source_interface);

        // SDF Filter IE (type=23)
        let sdf_value = build_sdf_filter_ie_value(flow_desc);
        pdi_data.extend_from_slice(&pfcp_ie::SDF_FILTER.to_be_bytes());
        pdi_data.extend_from_slice(&(sdf_value.len() as u16).to_be_bytes());
        pdi_data.extend_from_slice(&sdf_value);

        pdi_data
    }

    #[test]
    fn test_parse_pdi_with_sdf_filter_fd_flag_set() {
        let pdi_data = build_pdi_ie_with_sdf(0, "permit out ip from any to any");
        let pdi = parse_pdi(&pdi_data).unwrap();
        assert_eq!(pdi.source_interface, 0);
        assert_eq!(
            flow_descriptions(&pdi),
            vec![Some("permit out ip from any to any")]
        );
    }

    #[test]
    fn test_parse_pdi_with_sdf_filter_fd_flag_clear() {
        let mut pdi_data = Vec::new();
        // Source Interface
        pdi_data.extend_from_slice(&pfcp_ie::SOURCE_INTERFACE.to_be_bytes());
        pdi_data.extend_from_slice(&1u16.to_be_bytes());
        pdi_data.push(1); // Core

        // SDF Filter with FD flag NOT set
        let mut sdf_value = vec![0x00, 0x00]; // flags = 0 (no FD)
        sdf_value.extend_from_slice(&0u16.to_be_bytes()); // length = 0
        pdi_data.extend_from_slice(&pfcp_ie::SDF_FILTER.to_be_bytes());
        pdi_data.extend_from_slice(&(sdf_value.len() as u16).to_be_bytes());
        pdi_data.extend_from_slice(&sdf_value);

        let pdi = parse_pdi(&pdi_data).unwrap();
        assert_eq!(pdi.source_interface, 1);
        assert_eq!(
            pdi.sdf_filters.len(),
            1,
            "the filter is kept, with no description"
        );
        assert_eq!(flow_descriptions(&pdi), vec![None]);
    }

    #[test]
    fn test_parse_pdi_with_sdf_filter_too_short() {
        let mut pdi_data = Vec::new();
        // Source Interface
        pdi_data.extend_from_slice(&pfcp_ie::SOURCE_INTERFACE.to_be_bytes());
        pdi_data.extend_from_slice(&1u16.to_be_bytes());
        pdi_data.push(0);

        // SDF Filter with only 2 bytes (too short — need >= 4)
        pdi_data.extend_from_slice(&pfcp_ie::SDF_FILTER.to_be_bytes());
        pdi_data.extend_from_slice(&2u16.to_be_bytes());
        pdi_data.extend_from_slice(&[0x01, 0x00]); // flags only, no length

        let pdi = parse_pdi(&pdi_data).unwrap();
        // graceful: not enough bytes for the description it announces
        assert_eq!(flow_descriptions(&pdi), vec![None]);
    }

    #[test]
    fn test_parse_pdi_with_udp_sdf_filter() {
        let flow = "permit out 17 from 10.0.0.1 to 10.0.0.2 80";
        let pdi_data = build_pdi_ie_with_sdf(0, flow);
        let pdi = parse_pdi(&pdi_data).unwrap();
        assert_eq!(flow_descriptions(&pdi), vec![Some(flow)]);
    }

    #[test]
    fn test_parse_pdi_no_sdf_filter() {
        let mut pdi_data = Vec::new();
        // Source Interface only
        pdi_data.extend_from_slice(&pfcp_ie::SOURCE_INTERFACE.to_be_bytes());
        pdi_data.extend_from_slice(&1u16.to_be_bytes());
        pdi_data.push(0);

        let pdi = parse_pdi(&pdi_data).unwrap();
        assert_eq!(pdi.source_interface, 0);
        assert!(pdi.sdf_filters.is_empty());
    }

    /// The Flow Description of each SDF Filter of `pdi`, in order.
    fn flow_descriptions(pdi: &ParsedPdi) -> Vec<Option<&str>> {
        pdi.sdf_filters
            .iter()
            .map(|f| f.flow_description.as_deref())
            .collect()
    }

    /// **#2392.** A PDI with several SDF Filter IEs keeps every one, in order
    /// (TS 29.244 Table 7.5.2.2-2 NOTE 4: the PDI matches a packet matching any).
    /// Before, only the first was read.
    #[test]
    fn every_sdf_filter_of_a_pdi_is_read_2392() {
        let first = "permit out 17 from 198.51.100.1 5000 to assigned";
        let second = "permit out 6 from 203.0.113.9 443 to assigned";
        let mut pdi_data = build_pdi_ie_with_sdf(1, first);
        let sdf_value = build_sdf_filter_ie_value(second);
        pdi_data.extend_from_slice(&pfcp_ie::SDF_FILTER.to_be_bytes());
        pdi_data.extend_from_slice(&(sdf_value.len() as u16).to_be_bytes());
        pdi_data.extend_from_slice(&sdf_value);

        let pdi = parse_pdi(&pdi_data).unwrap();
        assert_eq!(flow_descriptions(&pdi), vec![Some(first), Some(second)]);
    }

    /// Every QFI IE of a PDI is read, in order, its low 6 bits (TS 29.244 Table
    /// 7.5.2.2-2: a list of QFIs; §8.2.89). Before, only the first was read.
    #[test]
    fn every_qfi_of_a_pdi_is_read_2392() {
        let mut pdi_data = build_pdi_ie_with_sdf(1, "permit out ip from any to assigned");
        for q in [5u8, 0xC6] {
            pdi_data.extend_from_slice(&pfcp_ie::QFI.to_be_bytes());
            pdi_data.extend_from_slice(&1u16.to_be_bytes());
            pdi_data.push(q);
        }
        assert_eq!(parse_pdi(&pdi_data).unwrap().qfis, vec![5, 6]);
    }

    /// The SDF Filter ID of a bidirectional SDF filter (BID), after the fields
    /// present before it (Figure 8.2.5-1): with a Flow Description, alone, and
    /// after a ToS Traffic Class and a Flow Label. BID with the ID cut short, and
    /// no BID, read no ID.
    #[test]
    fn the_sdf_filter_id_of_a_bidirectional_filter_is_read_2392() {
        let fd = b"permit out 17 from 198.51.100.1 to assigned";
        let mut with_fd = vec![0x11, 0];
        with_fd.extend_from_slice(&(fd.len() as u16).to_be_bytes());
        with_fd.extend_from_slice(fd);
        with_fd.extend_from_slice(&7u32.to_be_bytes());
        let f = ParsedSdfFilter::parse(&with_fd);
        assert_eq!(f.sdf_filter_id, Some(7));
        assert_eq!(
            f.flow_description.as_deref().map(str::as_bytes),
            Some(&fd[..])
        );

        assert_eq!(
            ParsedSdfFilter::parse(&[0x10, 0, 0, 0, 1, 2]).sdf_filter_id,
            Some(0x102)
        );
        let ttc_fl = [0x1A, 0, 0xB8, 0xFC, 0, 0, 1, 0, 0, 0, 9];
        assert_eq!(ParsedSdfFilter::parse(&ttc_fl).sdf_filter_id, Some(9));
        assert_eq!(
            ParsedSdfFilter::parse(&[0x10, 0, 0, 0, 1]).sdf_filter_id,
            None
        );
        assert_eq!(
            ParsedSdfFilter::parse(&[0x00, 0, 0, 0, 0, 1]).sdf_filter_id,
            None
        );
    }

    // -- Uplink F-TEID allocation round-trip (CH / teid==0 request) --

    /// A CH=1 (CHOOSE) request F-TEID omits the TEID and address fields on the
    /// wire (TS 29.244 8.2.3); the UPF parser must accept it without error.
    #[test]
    fn test_parse_f_teid_choose_flag_no_teid_bytes() {
        // flags = CH (0x04) only, no TEID / address bytes follow.
        let data = [0x04u8];
        let fteid = ParsedFTeid::parse(&data).expect("CH=1 F-TEID must parse");
        assert!(fteid.ch);
        assert_eq!(fteid.teid, 0);
        assert!(fteid.ipv4.is_none());
    }

    /// CH + CHID: CHOOSE ID byte follows the flags, still no TEID/address.
    #[test]
    fn test_parse_f_teid_choose_with_choose_id() {
        let data = [0x0Cu8, 0x07]; // CH (0x04) | CHID (0x08), choose_id = 7
        let fteid = ParsedFTeid::parse(&data).expect("CH+CHID F-TEID must parse");
        assert!(fteid.ch);
        assert!(fteid.chid);
        assert_eq!(fteid.choose_id, Some(7));
        assert_eq!(fteid.teid, 0);
    }

    /// Our SMF signals "UPF allocates" with a concrete-looking F-TEID whose
    /// TEID is 0 (flags = 0, teid = 0). The parser must yield teid == 0 so the
    /// establishment handler triggers allocation.
    #[test]
    fn test_parse_f_teid_zero_teid_request() {
        let data = [0x00u8, 0x00, 0x00, 0x00, 0x00]; // flags=0, teid=0
        let fteid = ParsedFTeid::parse(&data).expect("teid=0 F-TEID must parse");
        assert!(!fteid.ch);
        assert_eq!(fteid.teid, 0);
    }

    /// End-to-end: a "please allocate" request F-TEID yields a Created PDR
    /// carrying a non-zero allocated Local F-TEID (CH=0, real TEID + IPv4)
    /// that the SMF-side decoder accepts.
    #[test]
    fn test_uplink_alloc_round_trip_created_pdr() {
        // 1. SMF sends an uplink PDI F-TEID asking the UPF to allocate.
        let req = [0x04u8]; // CH=1
        let parsed = ParsedFTeid::parse(&req).unwrap();
        assert!(parsed.ch || parsed.teid == 0, "should request allocation");

        // 2. UPF allocates a fresh non-zero TEID + its N3 GTP-U address and
        //    builds a Created PDR (this mirrors the establishment handler).
        let allocated_teid: u32 = 0x10001;
        let upf_n3 = Ipv4Addr::new(172, 23, 0, 7);
        let created = CreatedPdr {
            pdr_id: 1,
            local_f_teid: Some(FTeid {
                teid: allocated_teid,
                ipv4: Some(upf_n3),
                ipv6: None,
                choose: false,
                choose_id: None,
            }),
            ue_ip_address: None,
        };
        let mut builder = PfcpMessageBuilder::new();
        builder.add_created_pdr(&created);
        let created_pdr_ie_value = builder.build();

        // 3. Decode exactly as the SMF does: find inner F-TEID (type 21),
        //    require non-zero TEID and an IPv4 (V4 flag 0x01 per TS 29.244
        //    §8.2.3 octet 5 Bit1). The outer bytes here are the Created PDR IE
        //    itself (type 8).
        let ies = ParsedIe::parse_all(&created_pdr_ie_value);
        let created_ie =
            ParsedIe::find_ie(&ies, pfcp_ie::CREATED_PDR).expect("Created PDR IE must be present");
        let inner = ParsedIe::parse_all(&created_ie.value);
        let fteid_ie =
            ParsedIe::find_ie(&inner, pfcp_ie::F_TEID).expect("Created PDR must carry an F-TEID");
        let fteid_val = &fteid_ie.value;
        assert!(fteid_val.len() >= 5);
        let flags = fteid_val[0];
        let teid = u32::from_be_bytes(fteid_val[1..5].try_into().unwrap());
        assert_ne!(teid, 0, "SMF requires a non-zero allocated F-TEID");
        assert_eq!(teid, allocated_teid);
        assert_eq!(flags & 0x04, 0, "response F-TEID must have CH cleared");
        // Re-baselined to the spec-correct V4 bit: TS 29.244 §8.2.3 octet 5
        // Bit1 (0x01) = V4 (was previously asserting the swapped 0x02 bug).
        assert_ne!(flags & 0x01, 0, "response F-TEID must carry IPv4 (V4=Bit1)");
        assert_eq!(&fteid_val[5..9], &upf_n3.octets());
    }

    /// **#2396: the UE's IPv6 prefix length, TS 29.244 §8.2.62.** Octet r (IPv6D)
    /// is the bits delegated relative to /64 ("if /60 IPv6 prefix is used, the
    /// value shall be set to 4"), octet s (IP6PL) the length itself, and neither
    /// means /64; a field of 0 is left to the local configuration, /64 here. Octet
    /// r used to be taken for the length, so a /60 read as a /4.
    #[test]
    fn the_ue_ipv6_prefix_length_is_read_as_8_2_62_defines_it_2396() {
        let v6 = |flags: u8, tail: &[u8]| {
            let mut v = vec![flags];
            v.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 2, 0, 0, 0, 0, 0, 0, 0, 1]);
            v.extend_from_slice(tail);
            ParsedUeIpAddr::parse(&v).map(|u| u.ipv6_prefix_len)
        };
        assert_eq!(v6(0x01, &[]), Ok(64), "V6 alone: /64");
        assert_eq!(v6(0x01 | 0x08, &[4]), Ok(60), "IPv6D, 4 bits: /60");
        assert_eq!(v6(0x01 | 0x08, &[8]), Ok(56), "IPv6D, 8 bits: /56");
        assert_eq!(
            v6(0x01 | 0x08, &[0]),
            Ok(64),
            "IPv6D, 0: local configuration"
        );
        assert!(v6(0x01 | 0x08, &[65]).is_err(), "IPv6D, more than 64 bits");
        assert!(v6(0x01 | 0x08, &[]).is_err(), "IPv6D with no octet r");
        assert_eq!(v6(0x01 | 0x40, &[72]), Ok(72), "IP6PL 72: /72");
        assert_eq!(v6(0x01 | 0x40, &[128]), Ok(128), "IP6PL 128: one address");
        assert_eq!(
            v6(0x01 | 0x40, &[0]),
            Ok(64),
            "IP6PL 0: local configuration"
        );
        assert!(v6(0x01 | 0x40, &[129]).is_err(), "IP6PL above 128");
        assert_eq!(
            ParsedUeIpAddr::parse(&[0x02, 10, 45, 0, 2]).map(|u| u.ipv6_prefix_len),
            Ok(0),
            "no IPv6 address"
        );
    }

    /// upfd-03: TS 29.244 §8.2.62 Fig 8.2.62-1 — octet-5 Bit7 (0x40) = IP6PL
    /// (IPv6 Prefix Length present). The old code set Bit4 (0x08 = IPv6D) which
    /// is a DISTINCT flag for Prefix Delegation Bits. A conformant SMF reading
    /// 0x08 would expect a different field format and misparse the IE.
    #[test]
    fn test_ue_ip_address_ipv6_prefix_len_uses_ip6pl_flag() {
        // IPv4 + ipv6_prefix_len=64: octet-5 must be V4 (0x02) | IP6PL (0x40) = 0x42
        let mut b = PfcpMessageBuilder::new();
        b.add_ue_ip_address(
            &UeIpAddress {
                ipv4: Some(Ipv4Addr::new(10, 45, 0, 2)),
                ipv6: None,
                ipv6_prefix_len: 64,
            },
            false,
        );
        let msg = b.build();
        // TLV header=4 bytes, then octet-5 at index 4
        let octet5 = msg[4];
        assert_eq!(
            octet5 & 0x40,
            0x40,
            "IP6PL flag (Bit7=0x40) must be set when ipv6_prefix_len>0"
        );
        assert_eq!(
            octet5 & 0x08,
            0,
            "IPv6D flag (Bit4=0x08) must NOT be set for prefix length"
        );
        assert_eq!(octet5 & 0x02, 0x02, "V4 flag (Bit2=0x02) must be set");
        // Trailing byte is the prefix length value
        let expected_len = msg.len();
        assert_eq!(
            msg[expected_len - 1],
            64,
            "trailing byte must be the IPv6 prefix length"
        );

        // V6-only: octet-5 Bit1 (0x01) = V6
        let mut b2 = PfcpMessageBuilder::new();
        b2.add_ue_ip_address(
            &UeIpAddress {
                ipv4: None,
                ipv6: Some(Ipv6Addr::from([0xAB; 16])),
                ipv6_prefix_len: 0,
            },
            false,
        );
        let msg2 = b2.build();
        assert_eq!(
            msg2[4] & 0x01,
            0x01,
            "V6 flag (Bit1=0x01) must be set for IPv6"
        );
    }

    /// upfd-05: TS 29.244 §8.2.3 — CHID flag (Bit4=0x08) must be set in F-TEID
    /// octet-5 whenever a CHOOSE ID octet is appended. The old code appended the
    /// CHOOSE ID byte but never set CHID, causing a peer to misalign the IE.
    #[test]
    fn test_f_teid_chid_flag_set_when_choose_id_present() {
        // CH=true, choose_id=Some(7): octet-5 must have CH (0x04) | CHID (0x08) = 0x0C
        let mut b = PfcpMessageBuilder::new();
        b.add_f_teid(&FTeid {
            teid: 0,
            ipv4: None,
            ipv6: None,
            choose: true,
            choose_id: Some(7),
        });
        let msg = b.build();
        let octet5 = msg[4];
        assert_eq!(octet5 & 0x04, 0x04, "CH flag (0x04) must be set");
        assert_eq!(
            octet5 & 0x08,
            0x08,
            "CHID flag (0x08) must be set when choose_id is Some"
        );
        // CHOOSE ID byte is the last byte of the IE value
        assert_eq!(*msg.last().unwrap(), 7, "CHOOSE ID byte must be 7");

        // Round-trip through ParsedFTeid::parse
        // IE value starts at offset 4 in the built message (2-byte type + 2-byte len)
        let ie_value = &msg[4..];
        let parsed = ParsedFTeid::parse(ie_value).expect("CH+CHID F-TEID must parse");
        assert!(parsed.ch, "parsed CH must be true");
        assert!(parsed.chid, "parsed CHID must be true");
        assert_eq!(
            parsed.choose_id,
            Some(7),
            "parsed choose_id must be Some(7)"
        );
    }

    // ------------------------------------------------------------------
    // #81 criterion 1: the QER's RQI and PPI are parsed, not dropped.
    // ------------------------------------------------------------------

    /// Frame a PFCP IE: 2-octet type, 2-octet length, value.
    fn ie(ie_type: u16, value: &[u8]) -> Vec<u8> {
        let mut out = ie_type.to_be_bytes().to_vec();
        out.extend_from_slice(&(value.len() as u16).to_be_bytes());
        out.extend_from_slice(value);
        out
    }

    fn qer_ies(extra: &[Vec<u8>]) -> Vec<u8> {
        let mut buf = ie(pfcp_ie::QER_ID, &7u32.to_be_bytes());
        // Gate Status: UL and DL both OPEN.
        buf.extend_from_slice(&ie(25, &[0x00]));
        buf.extend_from_slice(&ie(pfcp_ie::QFI, &[9]));
        for e in extra {
            buf.extend_from_slice(e);
        }
        buf
    }

    #[test]
    fn create_qer_parses_the_rqi_and_ppi_flags() {
        // RQI is IE 123, octet 5 bit 1 (TS 29.244 §8.2.88); PPI is IE 158,
        // octet 5 bits 1-3 (§8.2.116).
        let qer =
            parse_create_qer(&qer_ies(&[ie(123, &[0x01]), ie(158, &[0x05])])).expect("QER parses");
        assert_eq!(qer.qer_id, 7);
        assert_eq!(qer.qfi, Some(9));
        assert!(qer.rqi, "RQI=1 must be parsed, not dropped at the QFI");
        assert_eq!(qer.ppi, Some(5));

        // The spare bits above RQI must not be read as the flag.
        let spare_only = parse_create_qer(&qer_ies(&[ie(123, &[0xFE])])).expect("QER parses");
        assert!(
            !spare_only.rqi,
            "only bit 1 of the RQI IE is the flag; the spare bits are not"
        );

        // A PPI value wider than 3 bits is masked to the wire range, not dropped.
        let wide_ppi = parse_create_qer(&qer_ies(&[ie(158, &[0xFF])])).expect("QER parses");
        assert_eq!(wide_ppi.ppi, Some(0x07));

        // Absent IEs leave both off: this is the regression guard for every QER
        // that does not ask for reflective QoS.
        let bare = parse_create_qer(&qer_ies(&[])).expect("QER parses");
        assert!(!bare.rqi);
        assert_eq!(bare.ppi, None);

        // RQI=0 explicitly signalled is still off (TS 29.244 §5.7.5: the SMF sets
        // the bit to 0 to turn reflective QoS off for the flow).
        let explicit_off = parse_create_qer(&qer_ies(&[ie(123, &[0x00])])).expect("QER parses");
        assert!(!explicit_off.rqi);
    }

    /// #1475, TS 29.244 §8.2.8 / §8.2.9: the UL/DL MBR and GBR fields are kbit/s
    /// (1 kbps = 1000 bps) in 5-octet binary, and upfd keeps them in kbit/s, the
    /// unit `DataPlaneQer::set_mbr` / `TokenBucket::from_mbr_kbps` take. The MBR
    /// bytes are exactly what smfd's `add_mbr(64_000, 1_000_000_000)` (bit/s in)
    /// puts on the wire.
    #[test]
    fn create_qer_keeps_the_spec_kbps_mbr_and_gbr_1475() {
        let mbr = ie(
            26,
            &[
                0x00, 0x00, 0x00, 0x00, 0x40, // UL MBR = 64 kbps
                0x00, 0x00, 0x0F, 0x42, 0x40, // DL MBR = 1 000 000 kbps (1 Gbps)
            ],
        );
        let gbr = ie(
            27,
            &[
                0x00, 0x00, 0x00, 0x00, 0x20, // UL GBR = 32 kbps
                0x01, 0x00, 0x00, 0x00, 0x01, // DL GBR = 2^32 + 1 kbps (all 5 octets)
            ],
        );
        let qer = parse_create_qer(&qer_ies(&[mbr, gbr])).expect("QER parses");
        assert_eq!(qer.ul_mbr, 64, "UL MBR is 64 kbit/s, not 64 000");
        assert_eq!(qer.dl_mbr, 1_000_000);
        assert_eq!(qer.ul_gbr, 32);
        assert_eq!(qer.dl_gbr, (1u64 << 32) + 1, "all five octets are read");

        // Absent IEs: 0 = unlimited / no guarantee.
        let bare = parse_create_qer(&qer_ies(&[])).expect("QER parses");
        assert_eq!(
            (bare.ul_mbr, bare.dl_mbr, bare.ul_gbr, bare.dl_gbr),
            (0, 0, 0, 0)
        );
    }

    /// #1478, TS 29.244 Table 7.5.4.5-1: an Update QER says which IEs it carries, so
    /// an absent one can keep its value; a present one too short for its fixed fields
    /// (MBR, GBR: 10 octets; QER ID: 4; the one-octet IEs: 1) is an error.
    #[test]
    fn update_qer_keeps_which_ies_are_present_and_refuses_short_ones_1478() {
        let id = ie(pfcp_ie::QER_ID, &7u32.to_be_bytes());
        let bare = parse_update_qer(&id).expect("QER ID only parses");
        assert_eq!(
            bare,
            ParsedUpdateQer {
                qer_id: 7,
                ..Default::default()
            },
            "nothing but the QER ID is present"
        );

        let mut full = id.clone();
        full.extend_from_slice(&ie(25, &[0x06])); // UL CLOSED (1), DL gate value 2
        full.extend_from_slice(&ie(26, &[0, 0, 0, 0, 0x40, 0, 0, 0, 0, 0x80]));
        full.extend_from_slice(&ie(27, &[0, 0, 0, 0, 0x20, 0, 0, 0, 0, 0x10]));
        full.extend_from_slice(&ie(157, &[0, 0, 0x01, 0xF4]));
        full.extend_from_slice(&ie(pfcp_ie::QFI, &[0x45]));
        full.extend_from_slice(&ie(123, &[0x00]));
        full.extend_from_slice(&ie(158, &[0x03]));
        assert_eq!(
            parse_update_qer(&full).expect("parses"),
            ParsedUpdateQer {
                qer_id: 7,
                gate: Some((1, 2)),
                mbr: Some((64, 128)),
                gbr: Some((32, 16)),
                averaging_window: Some(500),
                qfi: Some(5),
                rqi: Some(false),
                ppi: Some(3),
            }
        );

        let with = |extra: Vec<u8>| {
            let mut b = id.clone();
            b.extend_from_slice(&extra);
            b
        };
        for (body, what) in [
            (with(ie(26, &[0; 9])), "MBR"),
            (with(ie(27, &[0; 4])), "GBR"),
            (with(ie(26, &[])), "empty MBR"),
            (with(ie(25, &[])), "Gate Status"),
            (with(ie(pfcp_ie::QFI, &[])), "QFI"),
            (with(ie(123, &[])), "RQI"),
            (with(ie(158, &[])), "PPI"),
            (ie(pfcp_ie::QER_ID, &[0, 7]), "QER ID"),
        ] {
            assert!(
                parse_update_qer(&body).is_err(),
                "a short {what} is refused"
            );
            assert!(parse_create_qer(&body).is_err(), "and in a Create QER too");
        }
    }

    /// #953 review: an Update URR changes DURAT only when it carries a Measurement
    /// Method (an absent IE parses as `measure_duration == false`).
    #[test]
    fn an_update_urr_says_whether_it_carries_a_measurement_method() {
        let mut b = PfcpMessageBuilder::new();
        b.add_u32(pfcp_ie::URR_ID, 9);
        assert!(
            !parse_create_urr(&b.build())
                .unwrap()
                .measurement_method_present
        );
        let mut b = PfcpMessageBuilder::new();
        b.add_u32(pfcp_ie::URR_ID, 9);
        b.add_u8(pfcp_ie::MEASUREMENT_METHOD, 0x01);
        let urr = parse_create_urr(&b.build()).unwrap();
        assert!(urr.measurement_method_present && urr.measure_duration);
    }

    /// #820: the time-metering IEs of a Create/Update URR are parsed: Inactivity
    /// Detection Time (IE 36, §8.2.18) and ISTM (Measurement Information IE 100,
    /// octet 5 bit 4, §8.2.68).
    #[test]
    fn a_urr_carries_its_inactivity_detection_time_and_istm() {
        let mut b = PfcpMessageBuilder::new();
        b.add_u32(pfcp_ie::URR_ID, 9);
        b.add_u32(pfcp_ie::INACTIVITY_DETECTION_TIME, 45);
        b.add_u8(pfcp_ie::MEASUREMENT_INFORMATION, 0x08);
        let urr = parse_create_urr(&b.build()).expect("parses");
        assert_eq!(urr.inactivity_detection_secs, Some(45));
        assert!(urr.immediate_start_time_metering);

        let mut b = PfcpMessageBuilder::new();
        b.add_u32(pfcp_ie::URR_ID, 9);
        b.add_u8(pfcp_ie::MEASUREMENT_INFORMATION, 0x02); // INAM only
        let urr = parse_create_urr(&b.build()).expect("parses");
        assert_eq!(urr.inactivity_detection_secs, None);
        assert!(!urr.immediate_start_time_metering);
    }
}
