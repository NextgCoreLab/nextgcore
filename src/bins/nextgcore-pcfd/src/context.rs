//! PCF Context Management
//!
//! Port of src/pcf/context.c - PCF context with UE AM/SM lists, session list, and hash tables

use nextgcore_sbi::datetime::now_epoch_secs as now_secs;
use nextgcore_sbi::log_redact::log_ue;
use nextgcore_sbi::moved_consumer::Consumer;
use nextgcore_sbi::types::NfType;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use uuid::Uuid;

/// Access type (TS 29.571 `AccessType`).
///
/// PERSISTED (issue #66/#192). The serialised form is the **3GPP token**, not the
/// Rust variant name: `StateStore` refuses to overwrite a snapshot it cannot
/// parse, so a variant rename would make pcfd fail startup after an upgrade. The
/// spec text is the stable contract; the Rust identifier is ours to change.
///
/// `#[serde(rename)]` rather than a delegating codec because pcfd has **no**
/// existing wire codec for this enum, so these attributes are the only token
/// table and cannot drift from one. Contrast `FlowStatus` in `npcf_handler`,
/// which has `from_wire`/`as_wire` and therefore delegates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
pub enum AccessType {
    #[default]
    #[serde(rename = "3GPP_ACCESS")]
    ThreeGppAccess,
    #[serde(rename = "NON_3GPP_ACCESS")]
    NonThreeGppAccess,
}

/// RAT type (TS 29.571 `RatType`). PERSISTED -- see [`AccessType`] for why the
/// on-disk token is the 3GPP spelling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
pub enum RatType {
    #[default]
    #[serde(rename = "NR")]
    Nr,
    #[serde(rename = "EUTRA")]
    Eutra,
    #[serde(rename = "WLAN")]
    Wlan,
    #[serde(rename = "VIRTUAL")]
    Virtual,
}

/// The MAC addresses kept of one Ethernet PDU session: any host behind the UE can have
/// one.
pub const MAX_UE_MACS: usize = 64;

/// A TS 29.571 `MacAddr48` in lower case with hyphens; `None` if it is not one.
pub fn normalize_mac(mac: &str) -> Option<String> {
    let octets: Vec<&str> = mac.split(['-', ':']).collect();
    let octet = |o: &&str| o.len() == 2 && o.bytes().all(|b| b.is_ascii_hexdigit());
    (octets.len() == 6 && octets.iter().all(octet)).then(|| octets.join("-").to_ascii_lowercase())
}

/// PDU Session Type (TS 29.571 `PduSessionType`). PERSISTED -- see
/// [`AccessType`] for why the on-disk token is the 3GPP spelling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
pub enum PduSessionType {
    #[default]
    #[serde(rename = "IPV4")]
    Ipv4,
    #[serde(rename = "IPV6")]
    Ipv6,
    #[serde(rename = "IPV4V6")]
    Ipv4v6,
    #[serde(rename = "UNSTRUCTURED")]
    Unstructured,
    #[serde(rename = "ETHERNET")]
    Ethernet,
}

/// GUAMI (Globally Unique AMF Identifier)
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct Guami {
    pub plmn_id: PlmnId,
    pub amf_id: AmfId,
}

/// PLMN ID
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct PlmnId {
    pub mcc: String,
    pub mnc: String,
}

/// AMF ID
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct AmfId {
    pub region: u8,
    pub set: u16,
    pub pointer: u8,
}

/// S-NSSAI (Single Network Slice Selection Assistance Information)
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct SNssai {
    pub sst: u8,
    pub sd: Option<u32>,
}

/// AMBR (Aggregate Maximum Bit Rate)
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct Ambr {
    pub uplink: String,
    pub downlink: String,
}

/// Subscribed Default QoS
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct SubscribedDefaultQos {
    pub five_qi: u8,
    pub priority_level: u8,
    pub arp_priority_level: u8,
    pub arp_preempt_cap: bool,
    pub arp_preempt_vuln: bool,
}

/// PCF UE AM (Access Management) context
/// Port of pcf_ue_am_t from context.h
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct PcfUeAm {
    pub id: u64,
    pub association_id: String,
    pub supi: String,
    pub notification_uri: Option<String>,
    pub gpsi: Option<String>,
    pub access_type: AccessType,
    pub pei: Option<String>,
    pub guami: Guami,
    pub rat_type: RatType,
    /// SBI Features - AM Policy Control features
    pub am_policy_control_features: u64,
    /// Subscribed UE AMBR
    pub subscribed_ue_ambr: Option<Ambr>,
    /// Associated stream ID
    pub stream_id: Option<u64>,
    /// URSP rules for this UE (Rel-17, TS 24.526)
    pub ursp_rules: Vec<UrspRule>,
    /// RedCap UE flag (Rel-17)
    pub is_redcap: bool,
    /// SNPN NID (Rel-17)
    pub snpn_nid: Option<String>,
    /// #89: the policy-control request triggers this association subscribes to
    /// (TS 29.507 `RequestTrigger`). Applied from the consumer's
    /// `PolicyAssociationRequest`/`UpdateRequest` and echoed on every
    /// representation, so a GET reports what the PCF actually watches.
    #[serde(default)]
    pub triggers: Vec<String>,
    /// #89: the provisioned access-and-mobility policy for this association —
    /// `servAreaRes`, `rfsp`, `ueAmbr` as the wire members. Stored as the
    /// rendered JSON because it IS the response body's policy half; splitting it
    /// into typed fields would mean re-deriving the same object in three
    /// handlers. Absent members are simply not in the map, which is how the
    /// response avoids emitting schema-invalid nulls.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub am_policy: Option<serde_json::Value>,
    /// #89: the consumer's alternate notification endpoints
    /// (`altNotifIpv4Addrs` / `altNotifFqdns`, TS 29.507), tried in order when
    /// the primary `notification_uri` will not accept a notification
    /// (TS 29.500 §6.10).
    #[serde(default)]
    pub alt_notif_uris: Vec<String>,
    /// #1524: the AMF sent a `ueAmbr` on this association (create or update).
    /// With UE-AMBR_Authorization negotiated in `am_policy_control_features`,
    /// that is what makes the policy carry an authorised UE-AMBR (TS 29.507
    /// §4.2.2.2 item c, §4.2.3.2 item c).
    #[serde(default)]
    pub ue_ambr_requested: bool,
    /// #1580: the AMF sent `servAreaRes` / `rfsp` on this association (create or
    /// update). TS 29.507 §4.2.2.2 items a/b and §4.2.3.2 items a/b answer them
    /// only "if the PCF received" them in the request.
    #[serde(default)]
    pub serv_area_res_requested: bool,
    #[serde(default)]
    pub rfsp_requested: bool,
    /// #2864: the subscribed `servAreaRes`, `rfsp` and `ueAmbr`, as the AMF last sent
    /// them. The policy goes back to them when the operator's own value goes.
    #[serde(default)]
    pub am_subscribed: serde_json::Map<String, serde_json::Value>,
    /// #1937: the verified identity of the NF that created it
    /// (`nextgcore_sbi::owner_binding`); only it may read, update or delete
    /// it. Absent in a snapshot written before #1937: restored ownerless,
    /// which the production profile freezes.
    #[serde(default)]
    pub owner: Option<String>,
    /// #1992 (R32 on #1988): for a record restored ownerless (written before
    /// #1937), the Unix time it lapses; set at restore under production, where
    /// an ownerless record is frozen and could otherwise never be removed.
    #[serde(default)]
    pub ownerless_until: Option<i64>,
    /// #3921: whether the AMF has the answer to its create ([`crate::policy_create`]).
    #[serde(skip)]
    pub create: std::sync::Arc<crate::policy_create::PolicyCreate>,
    /// #3921: held while an UpdateNotify is sent and sent again, so that an older change
    /// does not reach the AMF after a newer one.
    #[serde(skip)]
    pub notify_order: std::sync::Arc<tokio::sync::Mutex<()>>,
}

/// UE Route Selection Policy rule (TS 24.526)
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct UrspRule {
    /// Rule precedence (lower = higher priority, range 0-255)
    pub precedence: u8,
    /// Traffic descriptors for matching packets
    pub traffic_descriptors: Vec<TrafficDescriptor>,
    /// Route selection descriptors (ordered by precedence)
    pub route_selection_descriptors: Vec<RouteSelectionDescriptor>,
}

/// Traffic Descriptor for URSP matching (TS 24.526 5.2)
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct TrafficDescriptor {
    /// Application ID (from OSID/OMA)
    pub app_id: Option<String>,
    /// IP packet filter descriptor (5-tuple)
    pub ip_descriptor: Option<IpPacketFilterDescriptor>,
    /// DNN for this traffic
    pub dnn: Option<String>,
    /// S-NSSAI for this traffic
    pub s_nssai: Option<SNssai>,
    /// Connection capabilities (IMS, MMS, SUPL, Internet)
    pub connection_caps: Option<String>,
}

/// IP Packet Filter Descriptor (5-tuple matching)
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct IpPacketFilterDescriptor {
    /// Source IP address
    pub src_ip: Option<String>,
    /// Source port range
    pub src_port: Option<(u16, u16)>,
    /// Destination IP address
    pub dst_ip: Option<String>,
    /// Destination port range
    pub dst_port: Option<(u16, u16)>,
    /// Protocol (TCP=6, UDP=17, etc.)
    pub protocol: Option<u8>,
}

/// Route Selection Descriptor (TS 24.526 5.2)
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct RouteSelectionDescriptor {
    /// Precedence within route descriptors (lower = higher priority)
    pub precedence: u8,
    /// S-NSSAI for route selection
    pub s_nssai: Option<SNssai>,
    /// DNN for route selection
    pub dnn: Option<String>,
    /// PDU Session Type (IPv4, IPv6, IPv4v6, Ethernet, Unstructured)
    pub pdu_session_type: Option<PduSessionType>,
    /// SSC Mode (1, 2, 3)
    pub ssc_mode: Option<u8>,
    /// Access type preference (3GPP, Non-3GPP)
    pub access_type: Option<Vec<AccessType>>,
}

impl PcfUeAm {
    pub fn new(id: u64, supi: &str) -> Self {
        Self {
            owner: None,
            ownerless_until: None,
            id,
            create: Default::default(),
            notify_order: Default::default(),
            association_id: Uuid::new_v4().to_string(),
            supi: supi.to_string(),
            notification_uri: None,
            gpsi: None,
            access_type: AccessType::default(),
            pei: None,
            guami: Guami::default(),
            rat_type: RatType::default(),
            am_policy_control_features: 0,
            subscribed_ue_ambr: None,
            stream_id: None,
            ursp_rules: Vec::new(),
            is_redcap: false,
            snpn_nid: None,
            triggers: Vec::new(),
            am_policy: None,
            alt_notif_uris: Vec::new(),
            ue_ambr_requested: false,
            serv_area_res_requested: false,
            rfsp_requested: false,
            am_subscribed: serde_json::Map::new(),
        }
    }

    /// Build complete URSP rules from UE subscription data
    /// This creates properly structured URSP rules per TS 24.526
    pub fn build_ursp_rules(&mut self, subscription_data: &UrspSubscriptionData) {
        self.ursp_rules.clear();

        // Build rules from subscription data
        for rule_template in &subscription_data.rule_templates {
            self.ursp_rules.push(UrspRule {
                precedence: rule_template.precedence,
                traffic_descriptors: rule_template.traffic_descriptors.clone(),
                route_selection_descriptors: rule_template.route_selection_descriptors.clone(),
            });
        }

        log::info!(
            "[PCF URSP] Built {} URSP rules for {}",
            self.ursp_rules.len(),
            log_ue(&self.supi)
        );
    }

    /// Generate default URSP rules based on UE subscription.
    ///
    /// In production, rules would come from UDR subscription data.
    /// This creates sensible defaults for standard slice types with full URSP structure.
    pub fn generate_default_ursp_rules(&mut self) {
        self.ursp_rules = vec![
            // Rule 1: IMS traffic → eMBB slice, IMS DNN
            UrspRule {
                precedence: 1,
                traffic_descriptors: vec![TrafficDescriptor {
                    app_id: Some("ims".to_string()),
                    ip_descriptor: None,
                    dnn: Some("ims".to_string()),
                    s_nssai: Some(SNssai { sst: 1, sd: None }),
                    connection_caps: Some("IMS".to_string()),
                }],
                route_selection_descriptors: vec![RouteSelectionDescriptor {
                    precedence: 1,
                    s_nssai: Some(SNssai { sst: 1, sd: None }),
                    dnn: Some("ims".to_string()),
                    pdu_session_type: Some(PduSessionType::Ipv4v6),
                    ssc_mode: Some(1),
                    access_type: Some(vec![AccessType::ThreeGppAccess]),
                }],
            },
            // Rule 2: Internet traffic → eMBB slice, Internet DNN
            UrspRule {
                precedence: 2,
                traffic_descriptors: vec![TrafficDescriptor {
                    app_id: Some("internet".to_string()),
                    ip_descriptor: None,
                    dnn: Some("internet".to_string()),
                    s_nssai: Some(SNssai { sst: 1, sd: None }),
                    connection_caps: Some("Internet".to_string()),
                }],
                route_selection_descriptors: vec![RouteSelectionDescriptor {
                    precedence: 1,
                    s_nssai: Some(SNssai { sst: 1, sd: None }),
                    dnn: Some("internet".to_string()),
                    pdu_session_type: Some(PduSessionType::Ipv4),
                    ssc_mode: Some(1),
                    access_type: Some(vec![
                        AccessType::ThreeGppAccess,
                        AccessType::NonThreeGppAccess,
                    ]),
                }],
            },
            // Rule 3: V2X traffic → URLLC slice, V2X DNN
            UrspRule {
                precedence: 3,
                traffic_descriptors: vec![TrafficDescriptor {
                    app_id: Some("v2x".to_string()),
                    ip_descriptor: None,
                    dnn: Some("v2x".to_string()),
                    s_nssai: Some(SNssai { sst: 4, sd: None }),
                    connection_caps: Some("V2X".to_string()),
                }],
                route_selection_descriptors: vec![RouteSelectionDescriptor {
                    precedence: 1,
                    s_nssai: Some(SNssai { sst: 4, sd: None }),
                    dnn: Some("v2x".to_string()),
                    pdu_session_type: Some(PduSessionType::Ipv4),
                    ssc_mode: Some(2),
                    access_type: Some(vec![AccessType::ThreeGppAccess]),
                }],
            },
        ];
        log::info!(
            "[PCF URSP] Generated {} default URSP rules for {}",
            self.ursp_rules.len(),
            log_ue(&self.supi)
        );
    }

    /// Provision UE policy (URSP) to AMF via UE Configuration Update
    /// Returns true if provisioning was successful
    pub fn provision_ue_policy(&self) -> bool {
        if self.ursp_rules.is_empty() {
            log::warn!(
                "[PCF URSP] No URSP rules to provision for {}",
                log_ue(&self.supi)
            );
            return false;
        }

        log::info!(
            "[PCF URSP] Provisioning {} URSP rules to AMF for {} via UE Configuration Update",
            self.ursp_rules.len(),
            log_ue(&self.supi)
        );

        // In production, this would:
        // 1. Send Namf_Communication_N1N2MessageTransfer to AMF
        // 2. AMF sends NAS UE Configuration Update Command to UE
        // 3. UE acknowledges with UE Configuration Update Complete
        true
    }
}

/// URSP subscription data from UDR
#[derive(Debug, Clone, Default)]
pub struct UrspSubscriptionData {
    /// URSP rule templates from subscription
    pub rule_templates: Vec<UrspRuleTemplate>,
}

/// URSP rule template from subscription
#[derive(Debug, Clone)]
pub struct UrspRuleTemplate {
    /// Rule precedence
    pub precedence: u8,
    /// Traffic descriptors
    pub traffic_descriptors: Vec<TrafficDescriptor>,
    /// Route selection descriptors
    pub route_selection_descriptors: Vec<RouteSelectionDescriptor>,
}

/// PCF UE SM (Session Management) context
/// Port of pcf_ue_sm_t from context.h
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct PcfUeSm {
    pub id: u64,
    pub supi: String,
    pub gpsi: Option<String>,
    /// List of session IDs belonging to this UE
    pub sess_ids: Vec<u64>,
}

impl PcfUeSm {
    pub fn new(id: u64, supi: &str) -> Self {
        Self {
            id,
            supi: supi.to_string(),
            gpsi: None,
            sess_ids: Vec::new(),
        }
    }

    pub fn is_last_session(&self) -> bool {
        self.sess_ids.len() == 1
    }
}

/// BSF Binding information
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct PcfBinding {
    pub resource_uri: Option<String>,
    pub id: Option<String>,
}

impl PcfBinding {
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

/// Serving/Home PLMN presence
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct PlmnPresence {
    pub presence: bool,
    pub plmn_id: PlmnId,
}

/// PCF Session context
/// An SM policy association the PCF could not restore (issue #193).
///
/// The typed `PcfSess` deserialisation is per-record so one schema change does
/// not discard the whole snapshot. What that leaves is an association the SMF
/// still holds and the PCF has no record of: the next `Npcf_SMPolicyControl`
/// update or delete gets 404, with no explanation.
///
/// TS 29.512 §4.2.4 defines the message for closing it honestly -- POST
/// `{notificationUri}/terminate` with a `TerminationNotification` -- and both
/// members here are salvaged from the RAW record, since it failed typed
/// deserialisation rather than JSON parsing.
#[derive(Debug, Clone)]
pub struct UnrestorableAssociation {
    /// The resource id the SMF holds, if salvageable.
    pub sm_policy_id: Option<String>,
    /// The SMF's callback, if salvageable.
    pub notification_uri: Option<String>,
    /// The SMF, if salvageable.
    pub consumer: Option<Consumer>,
    /// What went wrong, for the operator log and the termination cause.
    pub reason: String,
}

/// What [`PcfContext::sess_create_for_supi`] did.
#[derive(Debug)]
pub struct SessCreated {
    /// The session the create answers with.
    pub sess: PcfSess,
    /// The colliding association it replaced (TS 29.512 §4.2.7 NOTE 2), with
    /// its AF app sessions: the caller deregisters its BSF binding and
    /// terminates the apps toward their AFs (TS 29.514 §4.2.5.3).
    pub replaced: Option<(PcfSess, Vec<PcfApp>)>,
    /// The create was the same request again (equal origination timestamps):
    /// `sess` is the existing association, unchanged.
    pub reused: bool,
}

/// The parts of an `SmPolicyContextData` that [`PcfContext::sess_create_for_supi`]
/// decides a collision on (TS 29.512 §4.2.7).
#[derive(Debug, Clone)]
pub struct SessCreateRequest<'a> {
    pub supi: &'a str,
    pub psi: u8,
    pub dnn: &'a str,
    pub s_nssai: SNssai,
    /// `3gpp-Sbi-Origination-Timestamp`, in ms since the epoch.
    pub origination_ms: Option<i64>,
}

/// Why [`PcfContext::sess_create_for_supi`] refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessCreateError {
    /// TS 29.512 §4.2.7: older than the existing association for the same SUPI
    /// and PDU session id; answered 403 LATE_OVERLAPPING_REQUEST.
    LateOverlapping,
    /// The UE SM or session limit.
    Limit,
}

/// #1992 (R32 on #1988): how long a record restored without an owner lives
/// under production, where it is frozen (nobody can manage it), so the SMF or
/// AMF holding it is answered 404 within a day instead of 403 forever. As the
/// ucmfd cap (#1975), it is written back when applied.
pub const OWNERLESS_LAPSE_SECS: i64 = 24 * 3600;

/// Unix time in seconds (#1992 lapses).
pub(crate) fn unix_now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// #1992: a restored record's lapse under `lapse` (the production profile):
/// `(keep, capped)`. An owned record is kept as it is. An ownerless one gets
/// `now + OWNERLESS_LAPSE_SECS` if it has no lapse yet (`capped`), and is
/// dropped once that has passed.
pub(crate) fn restored_lapse(
    owner: &Option<String>,
    until: &mut Option<i64>,
    now: i64,
    lapse: bool,
) -> (bool, bool) {
    if !lapse || owner.is_some() {
        return (true, false);
    }
    match *until {
        Some(t) if t <= now => (false, false),
        Some(_) => (true, false),
        None => {
            *until = Some(now + OWNERLESS_LAPSE_SECS);
            (true, true)
        }
    }
}

/// Port of pcf_sess_t from context.h
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct PcfSess {
    pub id: u64,
    pub sm_policy_id: String,
    pub binding: PcfBinding,
    /// PDU Session Identity
    pub psi: u8,
    pub pdu_session_type: PduSessionType,
    /// DNN
    pub dnn: Option<String>,
    pub full_dnn: Option<String>,
    /// Serving PLMN
    pub serving: PlmnPresence,
    /// Home PLMN
    pub home: PlmnPresence,
    pub notification_uri: Option<String>,
    /// IPv4 address string
    pub ipv4addr_string: Option<String>,
    /// IPv6 prefix string
    pub ipv6prefix_string: Option<String>,
    /// IPv4 address (network byte order)
    pub ipv4addr: u32,
    /// IPv6 prefix
    pub ipv6prefix: Option<(u8, [u8; 16])>,
    /// S-NSSAI
    pub s_nssai: SNssai,
    /// SBI Features
    pub smpolicycontrol_features: u64,
    pub management_features: u64,
    pub policyauthorization_features: u64,
    /// Subscribed session AMBR
    pub subscribed_sess_ambr: Option<Ambr>,
    /// Subscribed default QoS
    pub subscribed_default_qos: Option<SubscribedDefaultQos>,
    /// App session IDs
    pub app_ids: Vec<u64>,
    /// Parent UE SM ID
    pub pcf_ue_sm_id: u64,
    /// Associated stream ID
    pub stream_id: Option<u64>,
    /// PCC rules installed for AF application sessions bound to this PDU
    /// session (TS 29.514 PolicyAuthorization → TS 29.512 SmPolicyDecision).
    /// Pushed to the SMF in the SM policy update notification.
    pub af_pcc_rules: Vec<crate::npcf_handler::AfPccRule>,
    /// #2221: the authorised QoS monitoring policy (TS 29.512 §4.2.3.25.1), one
    /// `QosMonitoringData` per AF app session that subscribed to QOS_MONITORING,
    /// referenced from that app session's PCC rules (`refQosMon`).
    #[serde(default)]
    pub af_qos_mon: Vec<crate::qos_mon::AfQosMon>,
    /// #2221: set once a QoS monitoring policy has been sent to the SMF. From then
    /// on the AF-derived decisions state `refQosMon` and `policyCtrlReqTriggers`
    /// explicitly, so a policy that is withdrawn is withdrawn at the SMF too; a
    /// session that never had one is notified as before.
    #[serde(default)]
    pub qos_mon_provisioned: bool,
    /// #2315: the PCC rules as last sent to the SMF, and those it reported it does
    /// not enforce (TS 29.512 §4.2.4.15), held back while unchanged
    /// ([`crate::rule_status`]). `#[serde(default)]` for older snapshots.
    #[serde(default)]
    pub rule_status: crate::rule_status::RuleStatus,
    /// #2848: the PCC rules the UE asked for. `#[serde(default)]` for older snapshots.
    #[serde(default)]
    pub ue_rules: crate::ue_rules::UeRules,
    /// #2854: what the SMF has yet to confirm removing. `#[serde(default)]` for older
    /// snapshots.
    #[serde(default)]
    pub sm_removals: crate::sm_notify::SmRemovals,
    /// #2845: what the AFs have yet to be told of their rules. `#[serde(default)]` for
    /// older snapshots.
    #[serde(default)]
    pub af_outcomes: crate::af_events::AfOutcomes,
    /// #2854: held by the UpdateNotify in flight ([`crate::sm_notify`]). Every copy of
    /// the session shares it.
    #[serde(skip)]
    pub sm_notify_order: std::sync::Arc<tokio::sync::Mutex<()>>,
    /// #3921: whether the SMF has the answer to its create ([`crate::policy_create`]). Every
    /// copy of the session shares it.
    #[serde(skip)]
    pub create: std::sync::Arc<crate::policy_create::PolicyCreate>,
    /// #2854: a task is repeating the notify until the SMF takes the removals. Every
    /// copy of the session shares it.
    #[serde(skip)]
    pub sm_removal_retry: std::sync::Arc<crate::sm_notify::RemovalRetry>,
    /// #2221: the `policyCtrlReqTriggers` of the create answer. A decision that
    /// carries the list replaces the SMF's (TS 29.512 §4.2.6.2.1), so adding
    /// QOS_MONITORING has to restate these.
    #[serde(default)]
    pub policy_triggers: Vec<String>,
    /// #2221: PacketDelayFailureReport (TS 29.512 feature 73) negotiated with the
    /// SMF; past the 64 bits of `smpolicycontrol_features`.
    #[serde(default)]
    pub sm_packet_delay_failure_report: bool,
    /// Last `accessType` seen for this PDU session (TS 29.512
    /// `SmPolicyContextData`/`SmPolicyUpdateContextData`).
    ///
    /// Held so an SM policy update can be compared against it to detect a
    /// genuine access-type CHANGE, which is what TS 29.523 `AC_TY_CH` reports.
    /// `#[serde(default)]` so a snapshot written before this field existed still
    /// loads as `None` rather than failing the whole record.
    #[serde(default)]
    pub access_type: Option<AccessType>,
    /// The MAC addresses the SMF reported as in use in an Ethernet PDU session
    /// (`ueMac`, `relUeMac`), as [`normalize_mac`] writes them, oldest first (#2869).
    #[serde(default)]
    pub ue_macs: Vec<String>,
    /// #2876: the `ratType` and the `servingNetwork` last seen, as the SMF gave them.
    #[serde(default)]
    pub rat_type: Option<String>,
    #[serde(default)]
    pub serving_network: Option<serde_json::Value>,
    /// The UDR's `SmPolicyDnnData` for this session's S-NSSAI and DNN, as last read
    /// over Nudr_DataRepository (TS 29.519 §5.2).
    ///
    /// #299: stored so a RE-authorisation can carry what the create carried. The create
    /// path reads this resource and maps its `online`/`offline` flags into the
    /// ChargingData decisions, then DISCARDED it — so every later
    /// `Npcf_SMPolicyControl_UpdateNotify` rebuilt the decision without them and
    /// silently reverted the subscriber's charging mode to the local default. It is also
    /// what a policy-data change notification is compared against, so an operator's edit
    /// that changes nothing this PCF maps does not produce a spurious notify.
    ///
    /// Held as the received JSON rather than parsed into fields: only two members are
    /// mapped today, and a struct would have to be widened for every future one while
    /// silently dropping the rest. `#[serde(default)]` for the same snapshot reason as
    /// `access_type`.
    #[serde(default)]
    pub policy_dnn_data: Option<serde_json::Value>,
    /// #2873: the usage monitoring of the session. `#[serde(default)]` for older snapshots.
    #[serde(default)]
    pub usage: crate::usage_mon::SessionUsage,
    /// The last updates with usage that had an idempotency key (#3157, TS 29.500 §5.2.8).
    #[serde(default)]
    pub usage_updates: Vec<crate::usage_mon::UsageRequest>,
    /// The TSC management containers an AF (in practice the TSCTSF) supplied for
    /// this PDU session over `Npcf_PolicyAuthorization`, held for onward delivery
    /// to the SMF in the SM policy decision (#321, TS 23.502 Annex F.1).
    ///
    /// Stored on the SESSION rather than the app session because that is what the
    /// SM policy notification is keyed on, and because a later app-session modify
    /// replacing the containers must replace what the SMF will next be told rather
    /// than add to it. `#[serde(default)]` for the same snapshot reason as
    /// `access_type`.
    #[serde(default)]
    pub tsc_containers: crate::npcf_handler::TscManagementContainers,
    /// The create's `3gpp-Sbi-Origination-Timestamp`, in ms since the epoch,
    /// when it carried one: what a colliding create for the same SUPI and PDU
    /// session id is compared against (TS 29.512 §4.2.7). `#[serde(default)]`
    /// for the same snapshot reason as `access_type`.
    #[serde(default)]
    pub origination_ms: Option<i64>,
    /// The session data the decision the SMF holds was last built from (#1383): the
    /// create's, then each UpdateNotify's.
    ///
    /// What a re-evaluation falls back to when the DB read fails. Without it the only
    /// fallback was the local default (5QI 9, 100/100 Mbps), so a P-CSCF restoration
    /// or a policy-data re-authorisation during a DB outage reset every live session
    /// to it -- TS 29.512 §4.2.6.1 makes a notify a CHANGE to the last decision, and
    /// a DB error is not one. `#[serde(default)]` for the same snapshot reason as
    /// `access_type`.
    #[serde(default)]
    pub authorised_session_data: Option<crate::nudr_handler::SessionData>,
    /// A demo Session-AMBR cap the SMF currently holds for this session
    /// (nextgsim#465's override layer). Persisted so that a pcfd restart, the way
    /// demos are switched off, can tell the SMF the subscribed value again
    /// ([`crate::sbi_path::pcf_restore_demo_capped_sessions`]); in memory the cap
    /// lives in the override layer. Always `None` in a build without a demo that
    /// writes it. `#[serde(default)]` for older snapshots.
    #[serde(default)]
    pub demo_ambr_cap: Option<DemoAmbrCap>,
    /// #1527: the IPv4 address domain the SMF reported for this session's UE IPv4
    /// address (TS 29.512 `SmPolicyContextData.ipDomain` / `SmPolicyUpdateContextData.ipDomain`,
    /// NOTE 11): what tells two sessions holding the same private IPv4 apart when a
    /// P-CSCF restoration names one (TS 29.514 §4.2.2.27). `#[serde(default)]` for
    /// older snapshots.
    #[serde(default)]
    pub ip_domain: Option<String>,
    /// #3563: the networks behind the UE. `#[serde(default)]` for older snapshots.
    #[serde(default)]
    pub framed_routes: crate::framed_routes::FramedRoutes,
    /// #1541: the QoS constraints of the VPLMN in home-routed roaming
    /// (`vplmnQos`, TS 29.512 VPLMN-QoS-Control), last reported by the SMF;
    /// `None` when none apply. Only held when the feature was negotiated.
    /// `#[serde(default)]` for older snapshots.
    #[serde(default)]
    pub vplmn_qos: Option<crate::vplmn_qos::VplmnQosBound>,
    /// #1937: the verified identity of the NF that created it
    /// (`nextgcore_sbi::owner_binding`); only it may read, update or delete
    /// it. Absent in a snapshot written before #1937: restored ownerless,
    /// which the production profile freezes.
    #[serde(default)]
    pub owner: Option<String>,
    /// The `smfId` of the create (TS 29.512 §5.6.2.3): the SMF of an association without an
    /// `owner` (#4016).
    #[serde(default)]
    pub smf_id: Option<String>,
    /// #1992 (R32 on #1988): for a record restored ownerless (written before
    /// #1937), the Unix time it lapses; set at restore under production, where
    /// an ownerless record is frozen and could otherwise never be removed.
    #[serde(default)]
    pub ownerless_until: Option<i64>,
}

/// The cap a demo installed on a session ([`PcfSess::demo_ambr_cap`]).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DemoAmbrCap {
    /// The demo key that wrote it.
    pub writer: String,
    pub uplink_bps: u64,
    pub downlink_bps: u64,
    /// Which write this is ([`next_demo_cap_generation`]), so a restore that
    /// clears "the record it undid" cannot clear a newer throttle with the same
    /// cap values (#1453). 0 in a snapshot written before #1453.
    #[serde(default)]
    pub generation: u64,
}

/// The last [`DemoAmbrCap::generation`] handed out.
static DEMO_CAP_GENERATION: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// A [`DemoAmbrCap::generation`] no earlier write has had: strictly increasing in
/// this process, and seeded from the wall clock (microseconds), so a record a
/// previous process persisted, which a boot restore is undoing, never shares one
/// with a throttle this process writes.
pub fn next_demo_cap_generation() -> u64 {
    use std::sync::atomic::Ordering;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_micros() as u64)
        .unwrap_or(0);
    let next = |g: u64| g.max(now.saturating_sub(1)) + 1;
    let prev = DEMO_CAP_GENERATION
        .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |g| Some(next(g)))
        .unwrap_or_else(|g| g);
    next(prev)
}

/// The SMF that an SM policy association is of: the one that proved to be `owner`, else the one
/// that the create named as `smf_id` (#4016).
fn smf_of(owner: Option<&str>, smf_id: Option<&str>) -> Option<Consumer> {
    Consumer::verified(owner).or_else(|| Consumer::stated(smf_id, &[NfType::Smf]))
}

impl PcfSess {
    /// The SMF, which the notifications go to.
    pub(crate) fn consumer(&self) -> Option<Consumer> {
        smf_of(self.owner.as_deref(), self.smf_id.as_deref())
    }

    pub(crate) fn is_ethernet(&self) -> bool {
        self.pdu_session_type == PduSessionType::Ethernet
    }

    pub fn new(id: u64, pcf_ue_sm_id: u64, psi: u8) -> Self {
        Self {
            owner: None,
            smf_id: None,
            ownerless_until: None,
            id,
            sm_policy_id: Uuid::new_v4().to_string(),
            binding: PcfBinding::default(),
            psi,
            pdu_session_type: PduSessionType::default(),
            dnn: None,
            full_dnn: None,
            serving: PlmnPresence::default(),
            home: PlmnPresence::default(),
            notification_uri: None,
            ipv4addr_string: None,
            ipv6prefix_string: None,
            ipv4addr: 0,
            ipv6prefix: None,
            s_nssai: SNssai::default(),
            smpolicycontrol_features: 0,
            management_features: 0,
            policyauthorization_features: 0,
            subscribed_sess_ambr: None,
            subscribed_default_qos: None,
            app_ids: Vec::new(),
            pcf_ue_sm_id,
            stream_id: None,
            af_pcc_rules: Vec::new(),
            af_qos_mon: Vec::new(),
            qos_mon_provisioned: false,
            rule_status: Default::default(),
            ue_rules: Default::default(),
            sm_removals: Default::default(),
            af_outcomes: Default::default(),
            sm_notify_order: Default::default(),
            create: Default::default(),
            sm_removal_retry: Default::default(),
            policy_triggers: Vec::new(),
            ue_macs: Vec::new(),
            sm_packet_delay_failure_report: false,
            access_type: None,
            rat_type: None,
            serving_network: None,
            policy_dnn_data: None,
            usage: Default::default(),
            usage_updates: Vec::new(),
            tsc_containers: Default::default(),
            origination_ms: None,
            authorised_session_data: None,
            demo_ambr_cap: None,
            ip_domain: None,
            framed_routes: Default::default(),
            vplmn_qos: None,
        }
    }

    /// The `ueMac` (new) or `relUeMac` (no longer used) of an SM policy update.
    pub fn ue_mac_changed(&mut self, new: Option<&str>, released: Option<&str>) {
        if let Some(mac) = released.and_then(normalize_mac) {
            self.ue_macs.retain(|held| *held != mac);
        }
        if let Some(mac) = new.and_then(normalize_mac) {
            if !self.ue_macs.contains(&mac) && self.ue_macs.len() < MAX_UE_MACS {
                self.ue_macs.push(mac);
            }
        }
    }

    pub fn clear_ipv4addr(&mut self) {
        self.ipv4addr_string = None;
        self.ipv4addr = 0;
    }

    /// The `relIpv4Address` and `relIpv6AddressPrefix` of an SM policy update (TS 29.512
    /// §4.2.4.2). One that the session does not have, or not any more, changes nothing.
    pub fn addresses_released(&mut self, ipv4: Option<&str>, ipv6: Option<&str>) {
        if ipv4.is_some_and(|ip| self.ipv4addr_string.as_deref() == Some(ip)) {
            self.clear_ipv4addr();
        }
        // Compared as a number: one prefix can be written in several ways.
        let released = ipv6.and_then(parse_ipv6_prefix);
        if released.is_some() && released == self.ipv6prefix {
            self.ipv6prefix_string = None;
            self.ipv6prefix = None;
        }
    }

    /// Set IPv4 address from string
    pub fn set_ipv4addr(&mut self, ipv4addr: &str) -> bool {
        if let Ok(addr) = ipv4addr.parse::<std::net::Ipv4Addr>() {
            self.ipv4addr_string = Some(ipv4addr.to_string());
            self.ipv4addr = u32::from(addr);
            true
        } else {
            false
        }
    }

    /// Set IPv6 prefix from string
    pub fn set_ipv6prefix(&mut self, ipv6prefix: &str) -> bool {
        let Some(parsed) = parse_ipv6_prefix(ipv6prefix) else {
            return false;
        };
        self.ipv6prefix_string = Some(ipv6prefix.to_string());
        self.ipv6prefix = Some(parsed);
        true
    }
}

// ============================================================================
// Rel-18 PCF Analytics Integration (NWDAF)
// ============================================================================

/// Traffic classification for analytics-based policy decisions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TrafficClass {
    /// Standard best-effort traffic
    #[default]
    BestEffort,
    /// XR interactive traffic (5QI 82-85)
    XrInteractive,
    /// Video streaming
    VideoStreaming,
    /// Voice/VoNR
    Voice,
    /// Machine-type communication
    Mtc,
    /// V2X traffic
    V2x,
}

/// Analytics-based policy adjustment state.
#[derive(Debug, Clone, Default)]
pub struct AnalyticsState {
    /// NWDAF analytics subscription ID (if subscribed)
    pub analytics_subscription_id: Option<String>,
    /// Predicted congestion level from NWDAF (0.0-1.0)
    pub predicted_congestion: f32,
    /// Classified traffic type
    pub traffic_class: TrafficClass,
    /// QoS sustainability score from NWDAF (0.0-1.0)
    pub qos_sustainability: f32,
    /// Whether energy-optimized policy is active
    pub energy_optimized: bool,
    /// Anomaly detection alerts
    pub anomaly_alerts: Vec<AnomalyAlert>,
    /// Last NWDAF query timestamp (epoch seconds)
    pub last_query_epoch: u64,
}

/// Anomaly alert from NWDAF analytics (Rel-18, TS 23.288)
#[derive(Debug, Clone)]
pub struct AnomalyAlert {
    /// Alert type
    pub alert_type: AnomalyAlertType,
    /// Severity (0.0 = info, 1.0 = critical)
    pub severity: f32,
    /// Affected S-NSSAI (if slice-specific)
    pub affected_snssai: Option<SNssai>,
    /// Recommended action
    pub recommended_action: AnomalyAction,
}

/// Types of anomaly alerts
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnomalyAlertType {
    /// Unexpected traffic spike
    TrafficSpike,
    /// DDoS-like pattern detected
    DdosPattern,
    /// Slice SLA violation predicted
    SlaSlaViolation,
    /// Abnormal UE behavior
    AbnormalUeBehavior,
    /// Network congestion predicted
    CongestionPredicted,
}

/// Recommended action for anomaly
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnomalyAction {
    /// No action, informational only
    None,
    /// Throttle affected traffic
    Throttle,
    /// Re-route to different slice
    ReRoute,
    /// Tighten admission control
    TightenAdmission,
    /// Trigger energy saving
    EnergySaving,
}

/// Analytics-based policy engine (Rel-18, TS 23.288 integration)
#[derive(Debug)]
pub struct AnalyticsPolicyEngine {
    /// Congestion threshold for policy downgrade (0.0-1.0)
    pub congestion_threshold: f32,
    /// QoS sustainability floor before adjustment
    pub qos_sustainability_floor: f32,
    /// Number of policies dynamically adjusted
    pub adjustments_count: u64,
}

impl Default for AnalyticsPolicyEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl AnalyticsPolicyEngine {
    /// Create a new analytics policy engine with default thresholds
    pub fn new() -> Self {
        Self {
            congestion_threshold: 0.75,
            qos_sustainability_floor: 0.5,
            adjustments_count: 0,
        }
    }

    /// Evaluate analytics state and produce a policy adjustment if needed.
    /// Returns (adjusted_5qi, adjusted_arp, reason) or None if no change needed.
    pub fn evaluate(
        &mut self,
        analytics: &AnalyticsState,
        current_5qi: u8,
        current_arp: u8,
    ) -> Option<PolicyAdjustment> {
        // Check for anomaly-driven adjustments first
        for alert in &analytics.anomaly_alerts {
            if alert.severity >= 0.8 {
                self.adjustments_count += 1;
                return Some(PolicyAdjustment {
                    adjusted_5qi: current_5qi,
                    adjusted_arp: current_arp.min(14) + 1, // lower priority
                    reason: AdjustmentReason::AnomalyDetected,
                    action: alert.recommended_action,
                });
            }
        }

        // Congestion-based downgrade
        if analytics.predicted_congestion >= self.congestion_threshold {
            self.adjustments_count += 1;
            // Downgrade non-critical traffic to best-effort
            let new_5qi = match analytics.traffic_class {
                TrafficClass::BestEffort | TrafficClass::Mtc => current_5qi,
                _ => 9, // fallback to non-GBR best-effort
            };
            return Some(PolicyAdjustment {
                adjusted_5qi: new_5qi,
                adjusted_arp: current_arp.min(14) + 1,
                reason: AdjustmentReason::CongestionAvoidance,
                action: AnomalyAction::Throttle,
            });
        }

        // QoS sustainability below floor
        if analytics.qos_sustainability < self.qos_sustainability_floor
            && analytics.qos_sustainability > 0.0
        {
            self.adjustments_count += 1;
            return Some(PolicyAdjustment {
                adjusted_5qi: current_5qi,
                adjusted_arp: current_arp,
                reason: AdjustmentReason::QosSustainability,
                action: AnomalyAction::ReRoute,
            });
        }

        None
    }

    /// Number of dynamic adjustments made
    pub fn adjustment_count(&self) -> u64 {
        self.adjustments_count
    }
}

/// Result of analytics-based policy evaluation
#[derive(Debug, Clone)]
pub struct PolicyAdjustment {
    /// Adjusted 5QI value
    pub adjusted_5qi: u8,
    /// Adjusted ARP priority level
    pub adjusted_arp: u8,
    /// Reason for adjustment
    pub reason: AdjustmentReason,
    /// Recommended action
    pub action: AnomalyAction,
}

/// Reason for policy adjustment
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdjustmentReason {
    /// Congestion avoidance
    CongestionAvoidance,
    /// QoS sustainability below threshold
    QosSustainability,
    /// Anomaly detected by NWDAF
    AnomalyDetected,
    /// Energy optimization
    EnergyOptimization,
}

/// Energy-aware policy parameters.
#[derive(Debug, Clone, Default)]
pub struct EnergyAwarePolicy {
    /// Allow extended DRX cycles
    pub allow_extended_drx: bool,
    /// Reduce measurement frequency for idle UEs
    pub reduce_measurement_frequency: bool,
    /// Optimize QoS for battery life
    pub optimize_for_battery: bool,
    /// Maximum inactivity before session release (seconds)
    pub max_inactivity_before_release: u32,
}

// ============================================================================
// Rel-18 UAV Policy Authorization (TS 23.256, TS 23.503)
// ============================================================================

/// UAV communication constraint type
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UavCommConstraint {
    /// Maximum uplink data rate (kbps)
    MaxUplinkRate,
    /// Maximum downlink data rate (kbps)
    MaxDownlinkRate,
    /// Maximum session duration (seconds)
    MaxSessionDuration,
    /// Prohibited during specific time windows
    TimeRestriction,
}

/// UAV flight zone type
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UavFlightZoneType {
    /// Unrestricted zone
    #[default]
    Unrestricted,
    /// Restricted zone (requires authorization)
    Restricted,
    /// Prohibited zone (no-fly)
    Prohibited,
    /// Conditional zone (authorization based on conditions)
    Conditional,
}

/// UAV flight zone definition
#[derive(Debug, Clone, Default)]
pub struct UavFlightZone {
    /// Zone identifier
    pub zone_id: String,
    /// Zone type
    pub zone_type: UavFlightZoneType,
    /// Minimum latitude
    pub min_latitude: f64,
    /// Maximum latitude
    pub max_latitude: f64,
    /// Minimum longitude
    pub min_longitude: f64,
    /// Maximum longitude
    pub max_longitude: f64,
    /// Minimum altitude (meters)
    pub min_altitude: f64,
    /// Maximum altitude (meters)
    pub max_altitude: f64,
    /// Time window start (UTC timestamp)
    pub time_start: Option<u64>,
    /// Time window end (UTC timestamp)
    pub time_end: Option<u64>,
}

impl UavFlightZone {
    /// Create a new flight zone
    pub fn new(zone_id: &str, zone_type: UavFlightZoneType) -> Self {
        Self {
            zone_id: zone_id.to_string(),
            zone_type,
            min_latitude: -90.0,
            max_latitude: 90.0,
            min_longitude: -180.0,
            max_longitude: 180.0,
            min_altitude: 0.0,
            max_altitude: 120.0, // Default max altitude per regulations
            time_start: None,
            time_end: None,
        }
    }

    /// Check if position is within zone
    pub fn contains_position(&self, latitude: f64, longitude: f64, altitude: f64) -> bool {
        latitude >= self.min_latitude
            && latitude <= self.max_latitude
            && longitude >= self.min_longitude
            && longitude <= self.max_longitude
            && altitude >= self.min_altitude
            && altitude <= self.max_altitude
    }

    /// Check if zone is active at given time
    pub fn is_active_at(&self, timestamp: u64) -> bool {
        match (self.time_start, self.time_end) {
            (Some(start), Some(end)) => timestamp >= start && timestamp <= end,
            (Some(start), None) => timestamp >= start,
            (None, Some(end)) => timestamp <= end,
            (None, None) => true,
        }
    }
}

/// UAV Policy Authorization (per TS 23.256)
#[derive(Debug, Clone, Default)]
pub struct UavPolicyAuthorization {
    /// UAV ID (UAVID)
    pub uav_id: Option<String>,
    /// Authorization status
    pub authorized: bool,
    /// Authorized flight zones
    pub flight_zones: Vec<UavFlightZone>,
    /// Global altitude limits (meters)
    pub min_altitude_limit: f64,
    pub max_altitude_limit: f64,
    /// Communication constraints
    pub max_uplink_rate_kbps: Option<u32>,
    pub max_downlink_rate_kbps: Option<u32>,
    pub max_session_duration_sec: Option<u32>,
    /// Priority level for UAV traffic (1-15, lower is higher priority)
    pub priority_level: u8,
    /// Allowed S-NSSAIs for UAV
    pub allowed_snssai: Vec<SNssai>,
    /// CAA (Civil Aviation Authority) authorization reference
    pub caa_authorization_ref: Option<String>,
    /// Emergency override enabled
    pub emergency_override: bool,
    /// Policy creation time
    pub created_at: u64,
    /// Policy expiration time
    pub expires_at: u64,
}

impl UavPolicyAuthorization {
    /// Create a new UAV policy authorization
    pub fn new(uav_id: &str) -> Self {
        Self {
            uav_id: Some(uav_id.to_string()),
            authorized: false,
            flight_zones: Vec::new(),
            min_altitude_limit: 0.0,
            max_altitude_limit: 120.0,
            max_uplink_rate_kbps: Some(1000),     // Default 1 Mbps
            max_downlink_rate_kbps: Some(5000),   // Default 5 Mbps
            max_session_duration_sec: Some(3600), // Default 1 hour
            priority_level: 10,
            allowed_snssai: Vec::new(),
            caa_authorization_ref: None,
            emergency_override: false,
            created_at: 0,
            expires_at: 0,
        }
    }

    /// Authorize UAV for flight
    pub fn grant_authorization(&mut self, caa_ref: &str, duration_sec: u64) {
        self.authorized = true;
        self.caa_authorization_ref = Some(caa_ref.to_string());
        self.created_at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("value expected")
            .as_secs();
        self.expires_at = self.created_at + duration_sec;
        log::info!(
            "[UAV Policy] Authorization granted for UAV {:?}, CAA ref: {}, expires at: {}",
            self.uav_id,
            caa_ref,
            self.expires_at
        );
    }

    /// Revoke UAV authorization
    pub fn revoke_authorization(&mut self, reason: &str) {
        self.authorized = false;
        self.expires_at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("value expected")
            .as_secs();
        log::warn!(
            "[UAV Policy] Authorization revoked for UAV {:?}: {}",
            self.uav_id,
            reason
        );
    }

    /// Add a flight zone
    pub fn add_flight_zone(&mut self, zone: UavFlightZone) {
        log::info!(
            "[UAV Policy] Adding flight zone {} ({:?}) for UAV {:?}",
            zone.zone_id,
            zone.zone_type,
            self.uav_id
        );
        self.flight_zones.push(zone);
    }

    /// Check if UAV is authorized at current time
    pub fn is_authorized(&self) -> bool {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("value expected")
            .as_secs();
        self.authorized && now >= self.created_at && now <= self.expires_at
    }

    /// Check if position is within authorized zones
    pub fn check_position_authorized(
        &self,
        latitude: f64,
        longitude: f64,
        altitude: f64,
        timestamp: u64,
    ) -> bool {
        // Check global altitude limits
        if altitude < self.min_altitude_limit || altitude > self.max_altitude_limit {
            log::warn!(
                "[UAV Policy] Altitude {:.1}m outside limits [{:.1}, {:.1}] for UAV {:?}",
                altitude,
                self.min_altitude_limit,
                self.max_altitude_limit,
                self.uav_id
            );
            return false;
        }

        // If no zones defined, any position is allowed (subject to altitude)
        if self.flight_zones.is_empty() {
            return true;
        }

        // Check if position is in any authorized zone
        for zone in &self.flight_zones {
            if zone.is_active_at(timestamp) {
                match zone.zone_type {
                    UavFlightZoneType::Prohibited => {
                        if zone.contains_position(latitude, longitude, altitude) {
                            log::warn!(
                                "[UAV Policy] Position in prohibited zone {} for UAV {:?}",
                                zone.zone_id,
                                self.uav_id
                            );
                            return false;
                        }
                    }
                    UavFlightZoneType::Restricted | UavFlightZoneType::Conditional => {
                        if zone.contains_position(latitude, longitude, altitude) {
                            return true;
                        }
                    }
                    UavFlightZoneType::Unrestricted => {
                        if zone.contains_position(latitude, longitude, altitude) {
                            return true;
                        }
                    }
                }
            }
        }

        false
    }

    /// Set communication constraints
    pub fn set_comm_constraints(
        &mut self,
        max_ul_kbps: u32,
        max_dl_kbps: u32,
        max_duration_sec: u32,
    ) {
        self.max_uplink_rate_kbps = Some(max_ul_kbps);
        self.max_downlink_rate_kbps = Some(max_dl_kbps);
        self.max_session_duration_sec = Some(max_duration_sec);
    }
}

/// PCF App Session context
/// Port of pcf_app_t from context.h
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct PcfApp {
    pub id: u64,
    pub app_session_id: String,
    pub notif_uri: Option<String>,
    /// nextgsim#798: the `afAppId` the AF named (TS 29.514
    /// `AppSessionContextReqData`), kept with the durable state so that a restarted
    /// pcfd knows which app sessions hold the geofence cap.
    #[cfg(feature = "demo-d442f-geofence-policy")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub af_app_id: Option<String>,
    /// Parent session ID
    pub sess_id: u64,
    /// The AF's `EventsSubscReqData` for this app session, as received
    /// (TS 29.514 §4.2.6). `None` until the AF PUTs the `events-subscription`
    /// sub-resource. Stored verbatim rather than parsed into fields because the
    /// PCF only needs to know WHICH events were subscribed and where to send
    /// them; re-serialising a parsed copy would drop members a future trigger
    /// may need.
    ///
    /// `serde(default)` so a snapshot written before #88 still loads.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub events_subsc: Option<serde_json::Value>,
    /// #1937: the verified identity of the NF that created it
    /// (`nextgcore_sbi::owner_binding`); only it may read, update or delete
    /// it. Absent in a snapshot written before #1937: restored ownerless,
    /// which the production profile freezes.
    #[serde(default)]
    pub owner: Option<String>,
    /// #1992 (R32 on #1988): for a record restored ownerless (written before
    /// #1937), the Unix time it lapses; set at restore under production, where
    /// an ownerless record is frozen and could otherwise never be removed.
    #[serde(default)]
    pub ownerless_until: Option<i64>,
    /// #2221: the PolicyAuthorization features negotiated with the AF (TS 29.514
    /// §5.8): whether it may be sent `qosMonReports` (QoSMonitoring) and `pdmf`
    /// (PacketDelayFailureReport).
    #[serde(default)]
    pub pa_features: u64,
    /// #2221: the PCC rules this app session's media components installed, which
    /// its QoS monitoring policy is referenced from.
    #[serde(default)]
    pub pcc_rule_ids: Vec<String>,
    /// #2842: the service information in force (TS 29.514 `AppSessionContextReqData`
    /// less `evSubsc`), which a PATCH is merged into ([`crate::af_service_info`]).
    /// `None` when restored from a snapshot written before it was kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_info: Option<serde_json::Value>,
    /// #2874: what is known of the transfer policy that `bdtRefId` names.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transfer_policy: Option<crate::transfer_policy::Named>,
}

impl PcfApp {
    pub fn new(id: u64, sess_id: u64) -> Self {
        Self {
            owner: None,
            ownerless_until: None,
            id,
            app_session_id: Uuid::new_v4().to_string(),
            notif_uri: None,
            #[cfg(feature = "demo-d442f-geofence-policy")]
            af_app_id: None,
            sess_id,
            events_subsc: None,
            pa_features: 0,
            pcc_rule_ids: Vec::new(),
            service_info: None,
            transfer_policy: None,
        }
    }

    /// Whether the AF subscribed to `event` (TS 29.514 `AfEvent`) on this app
    /// session.
    pub fn subscribed_to(&self, event: &str) -> bool {
        self.events_subsc
            .as_ref()
            .and_then(|s| s.get("events"))
            .and_then(|e| e.as_array())
            .is_some_and(|list| {
                list.iter()
                    .filter_map(|e| e.get("event").and_then(|v| v.as_str()))
                    .any(|e| e == event)
            })
    }

    /// Where an `EventsNotification` for this app session goes: the
    /// subscription's own `notifUri` when it carried one, else the app session's
    /// (TS 29.514 §4.2.6 — the AF may point events at a different endpoint from
    /// the session's).
    pub fn events_notif_uri(&self) -> Option<String> {
        self.events_subsc
            .as_ref()
            .and_then(|s| s.get("notifUri"))
            .and_then(|v| v.as_str())
            .map(str::to_string)
            .or_else(|| self.notif_uri.clone())
    }
}

/// Does the `/len`-bit prefix of `prefix` cover `addr`?
///
/// Compares whole bytes then the partial byte under a mask, so a prefix length
/// that is not a multiple of 8 is honoured rather than rounded — rounding up
/// would reject a legitimate address, and rounding down would bind an AF request
/// to a neighbouring UE's session.
pub(crate) fn ipv6_prefix_contains(prefix: &[u8; 16], len: u8, addr: &[u8; 16]) -> bool {
    let len = len.min(128) as usize;
    let full_bytes = len / 8;
    if prefix[..full_bytes] != addr[..full_bytes] {
        return false;
    }
    let rem = len % 8;
    if rem == 0 {
        return true;
    }
    let mask = 0xFFu8 << (8 - rem);
    (prefix[full_bytes] & mask) == (addr[full_bytes] & mask)
}

/// Take `address` of session `id` out of an address index. It stays when another session has it
/// by now: the SMF can report the release after it gave the address to that one (#2852).
fn remove_address<K, Q>(index: &mut HashMap<K, u64>, address: &Q, id: u64)
where
    K: std::borrow::Borrow<Q> + std::hash::Hash + Eq,
    Q: std::hash::Hash + Eq + ?Sized,
{
    if index.get(address) == Some(&id) {
        index.remove(address);
    }
}

/// An `Ipv6Prefix` (TS 29.571 Table 5.2.2-1), "2001:db8::/64".
fn parse_ipv6_prefix(prefix: &str) -> Option<(u8, [u8; 16])> {
    let (address, len) = prefix.split_once('/')?;
    let address: std::net::Ipv6Addr = address.parse().ok()?;
    Some((len.parse().ok()?, address.octets()))
}

/// Test-visible wrapper over [`ipv6_prefix_contains`], so the masking rule can
/// be pinned directly rather than only through a session lookup.
#[cfg(test)]
pub fn ipv6_prefix_contains_for_test(prefix: &[u8; 16], len: u8, addr: &[u8; 16]) -> bool {
    ipv6_prefix_contains(prefix, len, addr)
}

/// The policy-control events this PCF can actually DETECT and therefore report
/// (TS 29.523 `PcEvent`).
///
/// `PcEvent` is an `anyOf` over an enum plus a free-form string, so an unknown
/// token is forward-compatibility rather than a bad request and must NOT be
/// rejected — see [`PcEventSubscription::serviceable_events`]. What this table
/// encodes is narrower and different: which tokens have a real PRODUCER in this
/// tree. The other nine tokens in the enum (`SAC_CH`, `SAT_CATEGORY_CH`,
/// `APPLICATION_START`, `APPLICATION_STOP`, `RATE_LIMIT_INFO_REPO`,
/// `SIGNALLING_INFO`, `SLICE_REPLACE_OUTCOME`, `PARTLY_UNSUCC_UE_POL_DEL_SP`,
/// `UNSUCCESS_PCF_SERVICE_AUTHORIZATION`) have no code path that could ever
/// emit them, so a subscription naming only those could never produce a single
/// notification. Advertising a feed that cannot fire is the dishonesty this
/// table exists to prevent (see DECISIONS.md, "advertise only what can
/// actually be served").
pub const PC_EVENTS_WITH_PRODUCERS: &[&str] = &[
    // SM policy update whose accessType differs from the stored session's.
    "AC_TY_CH",
    // AM policy update whose GUAMI PLMN differs from the stored association's.
    "PLMN_CH",
    // MANAGE UE POLICY COMPLETE correlated to a UE policy association.
    "SUCCESS_UE_POL_DEL_SP",
    // MANAGE UE POLICY COMMAND REJECT correlated to a UE policy association.
    "UNSUCCESS_UE_POL_DEL_SP",
];

/// An Individual Policy Control Events Subscription (TS 29.523 §4.2,
/// `PcEventExposureSubsc`).
///
/// PERSISTED. Only the fields this PCF can act on are modelled; the whole
/// received document is kept verbatim in `raw` so a GET echoes back exactly
/// what the consumer sent, including members no code here interprets. That is
/// the same reasoning as storing `MbsSessionId` as the received object rather
/// than canonicalising at ingress: the resource must be echoable.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct PcEventSubscription {
    /// Internal pool id.
    pub id: u64,
    /// The `{subscriptionId}` path segment of the individual resource.
    pub subscription_id: String,
    /// `notifUri` — where `PcEventExposureNotif` is POSTed. Required by schema.
    pub notif_uri: String,
    /// `notifId` — echoed in every notification so the consumer can correlate.
    /// Required by schema.
    pub notif_id: String,
    /// `eventSubs` — the requested `PcEvent` tokens, verbatim (including any
    /// this build cannot produce, so a GET round-trips them).
    pub event_subs: Vec<String>,
    /// `filterDnns` — when non-empty, only events for these DNNs are reported.
    #[serde(default)]
    pub filter_dnns: Vec<String>,
    /// `filterSnssais`: when non-empty, only events for these slices are reported (#2865).
    #[serde(default)]
    pub filter_snssais: Vec<SNssai>,
    /// `snssaiDnns`: when non-empty, only events for these slices, each with its DNNs
    /// (any without) (#2865).
    #[serde(default)]
    pub snssai_dnns: Vec<(SNssai, Vec<String>)>,
    /// `groupId`. This PCF knows no groups, so it is refused (#2865). One in a state file of
    /// an older build stays, and nothing is reported for it.
    #[serde(default)]
    pub group_id: Option<String>,
    /// `eventsRepInfo.maxReportNbr`. `None` means unlimited.
    #[serde(default)]
    pub max_report_nbr: Option<u32>,
    /// How many notifications this subscription has already produced, so
    /// `maxReportNbr` can be enforced across a restart rather than reset by it.
    #[serde(default)]
    pub report_count: u32,
    /// `eventsRepInfo.monDur`: the end of the subscription, in seconds since 1970 (#2866).
    #[serde(default)]
    pub expiry: Option<u64>,
    /// `repPeriod` of a PERIODIC subscription, in seconds, and when the last period began.
    #[serde(default)]
    pub period: Option<u64>,
    #[serde(default)]
    pub period_start: u64,
    /// `sampRatio`: the percentage of the UEs that is reported.
    #[serde(default)]
    pub sampling: Option<u8>,
    /// The received document, echoed verbatim on GET.
    pub raw: serde_json::Value,
    /// #1865: the verified NF Instance ID of the consumer that subscribed
    /// (`nextgcore_sbi::owner_binding`), the only one that may read, replace or
    /// remove it. `None` when it subscribed with no verified identity (`dev`)
    /// or was restored from a state file written before #1865.
    #[serde(default)]
    pub owner: Option<String>,
}

impl PcEventSubscription {
    /// The subset of `event_subs` this build has a producer for.
    ///
    /// Deliberately NOT a validation gate on individual tokens: `PcEvent`'s
    /// free-form `anyOf` alternative makes an unrecognised token legal, and
    /// TS 29.523 defines no per-item failure report on this resource (unlike
    /// Nsmf/Nnwdaf `failEventReports`), so there is nowhere conformant to say
    /// "I kept your subscription but cannot serve token X". A subscription is
    /// therefore accepted whenever AT LEAST ONE requested event is serviceable,
    /// and refused only when NONE is — because that subscription would leave
    /// the consumer waiting on a feed that can never fire.
    pub fn serviceable_events(events: &[String]) -> Vec<String> {
        events
            .iter()
            .filter(|e| PC_EVENTS_WITH_PRODUCERS.contains(&e.as_str()))
            .cloned()
            .collect()
    }

    /// Whether `event` is to be reported when it happens.
    pub fn wants(&self, event: &str) -> bool {
        self.period.is_none() && self.event_subs.iter().any(|e| e == event)
    }

    /// Whether the subscription ceased to exist: `monDur` or `maxReportNbr` is reached.
    pub fn over(&self, now: u64) -> bool {
        self.expiry.is_some_and(|at| at <= now)
            || self
                .max_report_nbr
                .is_some_and(|max| self.report_count >= max)
    }

    /// Whether an event about `subject` passes the filters. What the event does not have
    /// passes no filter: "unknown" must not be treated as "matches".
    pub fn admits(&self, subject: &EventSubject) -> bool {
        let dnn_in = |dnns: &[String]| {
            let dnn = subject.dnn.as_deref();
            dnn.is_some_and(|dnn| dnns.iter().any(|f| same_dnn(f, dnn)))
        };
        let slice = subject.s_nssai.as_ref();
        let slice_is = |f: &SNssai| slice.is_some_and(|s| same_slice(f, s));
        self.group_id.is_none()
            && (self.filter_dnns.is_empty() || dnn_in(&self.filter_dnns))
            && (self.filter_snssais.is_empty() || self.filter_snssais.iter().any(slice_is))
            && (self.snssai_dnns.is_empty()
                || (self.snssai_dnns.iter())
                    .any(|(s, dnns)| slice_is(s) && (dnns.is_empty() || dnn_in(dnns))))
            && self.samples(subject.supi.as_deref())
    }

    /// Whether the UE is in the random subset that `sampRatio` asks for. It stays the same
    /// for the life of the subscription.
    fn samples(&self, supi: Option<&str>) -> bool {
        use std::hash::{Hash, Hasher};
        let Some(percent) = self.sampling else {
            return true;
        };
        let Some(supi) = supi else {
            return false;
        };
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        (&self.subscription_id, supi).hash(&mut hasher);
        hasher.finish() % 100 < u64::from(percent)
    }
}

/// Which UE and PDU session a policy control event is about, as far as it is known.
#[derive(Debug, Clone, Default)]
pub struct EventSubject {
    pub supi: Option<String>,
    pub dnn: Option<String>,
    pub s_nssai: Option<SNssai>,
}

/// A filter with the Network Identifier only is for each Operator Identifier (TS 29.523
/// Table 5.6.2.2-1). DNNs are not case sensitive (TS 23.003 §9.1).
fn same_dnn(filter: &str, dnn: &str) -> bool {
    let network = |d: &str| {
        let lower = d.to_ascii_lowercase();
        lower.split(".mnc").next().unwrap_or_default().to_string()
    };
    if filter.to_ascii_lowercase().contains(".mnc") && dnn.to_ascii_lowercase().contains(".mnc") {
        filter.eq_ignore_ascii_case(dnn)
    } else {
        network(filter) == network(dnn)
    }
}

/// SD FFFFFF is "no SD" (TS 23.003 §28.4.2).
fn same_slice(a: &SNssai, b: &SNssai) -> bool {
    let sd = |s: &SNssai| s.sd.filter(|sd| *sd != 0xFF_FFFF);
    a.sst == b.sst && sd(a) == sd(b)
}

/// PCF Context - main context structure for PCF
/// Port of pcf_context_t from context.h
///
/// # Lock order
///
/// Whoever holds more than one of the locks below took them in this order:
///
/// 1. `ue_am_list`, `supi_am_hash`, `association_id_hash`
/// 2. `sess_list`, `sm_policy_id_hash`, `ipv4addr_hash`, `ipv6prefix_hash`,
///    `ue_sm_list`, `supi_sm_hash`
/// 3. `app_list`, `app_session_id_hash`
/// 4. `event_sub_list`, `event_sub_id_hash`
///
/// So `sess_list` before `app_list` ([`Self::app_sess_modify`], `app_add`,
/// `app_remove_with`); a removed SM policy's app sessions go after its own locks are
/// released. `persist` is called with none held: it takes the state file's lock, then
/// reads one list at a time.
///
/// They are held for in-memory work only, never across an `.await`: their guards are
/// not `Send`, so a spawned task that did would not compile. `PcfSess::sm_notify_order`
/// is held across one, and is taken with none of these held.
pub struct PcfContext {
    /// UE AM list (by pool ID)
    ue_am_list: RwLock<HashMap<u64, PcfUeAm>>,
    /// UE SM list (by pool ID)
    ue_sm_list: RwLock<HashMap<u64, PcfUeSm>>,
    /// Session list (by pool ID)
    sess_list: RwLock<HashMap<u64, PcfSess>>,
    /// SM policy associations a restore could not reinstate (issue #193).
    /// Declared beside `sess_list` because it describes records that failed to
    /// land there.
    unrestorable_associations: RwLock<Vec<UnrestorableAssociation>>,
    /// App session list (by pool ID)
    app_list: RwLock<HashMap<u64, PcfApp>>,
    /// #1992: the earliest `ownerless_until` among restored records
    /// (`i64::MAX` when none), so [`Self::sweep_lapsed_ownerless`] is O(1)
    /// until something can actually lapse.
    next_ownerless_lapse: std::sync::atomic::AtomicI64,
    /// SUPI -> UE AM ID hash
    supi_am_hash: RwLock<HashMap<String, u64>>,
    /// SUPI -> UE SM ID hash
    supi_sm_hash: RwLock<HashMap<String, u64>>,
    /// IPv4 address -> Session ID hash
    ipv4addr_hash: RwLock<HashMap<u32, u64>>,
    /// IPv6 prefix -> Session ID hash
    ipv6prefix_hash: RwLock<HashMap<String, u64>>,
    /// Association ID -> UE AM ID hash
    association_id_hash: RwLock<HashMap<String, u64>>,
    /// SM Policy ID -> Session ID hash
    sm_policy_id_hash: RwLock<HashMap<String, u64>>,
    /// App Session ID -> App ID hash
    app_session_id_hash: RwLock<HashMap<String, u64>>,
    /// Npcf_EventExposure subscription list (by pool ID). A primary list: the
    /// `subscription_id` index below is derived from it on restore.
    event_sub_list: RwLock<HashMap<u64, PcEventSubscription>>,
    /// Subscription ID -> Event subscription ID hash
    event_sub_id_hash: RwLock<HashMap<String, u64>>,
    /// Next UE AM ID
    next_ue_am_id: AtomicUsize,
    /// Next UE SM ID
    next_ue_sm_id: AtomicUsize,
    /// Next session ID
    next_sess_id: AtomicUsize,
    /// Next app ID
    next_app_id: AtomicUsize,
    /// Next Npcf_EventExposure subscription ID
    next_event_sub_id: AtomicUsize,
    /// Maximum number of UE AMs
    max_num_of_ue: usize,
    /// Maximum number of sessions
    max_num_of_sess: usize,
    /// Context initialized flag
    initialized: AtomicBool,
    /// Durable snapshot of the four primary lists (issue #66/#192). Disabled
    /// unless a state file is configured, in which case behaviour is
    /// byte-identical to before.
    ///
    /// `StateStore` rather than the `read_snapshot`/`write_snapshot` free
    /// functions: it enforces "never overwrite a snapshot you could not read"
    /// internally, and a new adopter has no reason to take that on manually.
    state: nextgcore_core::state_store::StateStore,
}

/// Why durable state could not be loaded (issue #66/#192).
#[derive(Debug, thiserror::Error)]
pub enum PcfStateError {
    /// The snapshot file itself could not be read or parsed.
    #[error(transparent)]
    Store(#[from] nextgcore_core::state_store::StateStoreError),
    /// The snapshot was written by a newer build. Refused rather than partially
    /// restored: restoring only what this build recognises and then persisting
    /// would rewrite a newer-format file in the older format, discarding the
    /// rest.
    #[error(
        "state file {path} was written by a newer pcfd (snapshot version {found}; this build \
         understands {supported}). Refusing to restore or overwrite it. Run the newer build, or \
         move the file aside to start fresh."
    )]
    UnsupportedVersion {
        path: std::path::PathBuf,
        found: u64,
        supported: u64,
    },
}

/// Take a write guard, using the data even when the lock is POISONED (#338).
///
/// The pattern this replaces on the removal paths is `self.x.write().ok()?`, which
/// turns a poisoned lock into a silent `None` return. On a *lookup* that reads as
/// "not found"; on a *removal* it is a LEAK, because the record stays and the
/// caller is told the removal happened as far as it can tell — it only sees
/// `Option`, and every removal already returns `None` for "was not there".
///
/// The concrete failure it caused: `sess_remove` acquired five locks this way
/// BEFORE `sess_list.remove(&id)`, and two of them (`ipv4addr_hash`,
/// `ipv6prefix_hash`) are not touched by `sess_add`. So with either one poisoned,
/// a create SUCCEEDS, the UAV refusal path's compensating `sess_remove` returns
/// `None` having removed nothing, and the refused session is leaked — reproduced
/// deterministically in
/// `a_poisoned_index_does_not_turn_a_removal_into_a_silent_no_op`. Because a
/// poisoned lock stays poisoned for the life of the process, EVERY later removal
/// leaked too, including ordinary SM-policy deletes, until `max_num_of_sess`
/// refused all creates. That is the unbounded growth #90 fixed, reachable again by
/// another route.
///
/// Using the data through the poison is the right trade here: the alternative is a
/// permanent, unbounded leak, and the worst case is a stale INDEX entry, whose
/// lookups resolve to an id that is no longer in the primary list and answer
/// `None` — which is what a caller of a removed record should get anyway.
fn write_through_poison<T>(lock: &RwLock<T>) -> std::sync::RwLockWriteGuard<'_, T> {
    lock.write().unwrap_or_else(|e| e.into_inner())
}

/// Take a read guard, using the data even when the lock is POISONED (#344).
///
/// The read half of [`write_through_poison`], and the same judgement reached for
/// the same reason. #338 fixed the five removal functions because there a silent
/// give-up is a leak; #344 asked which of three semantics the LOOKUP family
/// should get, since answering from a map a panic left mid-update is a different
/// trade from answering `None` for a record that is sitting right there.
///
/// **This file now has one semantics: read and write THROUGH the poison.** The
/// reasoning, recorded because the alternatives are defensible:
///
/// - A poisoned lock means a thread unwound while holding it. Every write scope
///   here is a short straight line of `insert`/`remove` calls on `HashMap`s under
///   separate locks, so the realistic torn state is ONE INDEX UPDATED AND ITS
///   SIBLING NOT — exactly the state `write_through_poison` already accepts on the
///   removal paths, and a state whose stale index entry resolves to an id that is
///   not in the primary list and so answers `None` anyway.
/// - A false "not found" is not the safer answer. Poison is PERMANENT, so from the
///   first panic every lookup 404s a live session for the life of the process: the
///   SMF is told its association does not exist, deletes nothing, and the record
///   is leaked. That is the #338 defect reached from the read side.
/// - Propagating the poison as a distinguishable error (so a handler could 503)
///   was rejected: it changes 14 signatures and every caller, and a PCF that 503s
///   every request forever is the availability outcome of aborting without the
///   clarity of a crash. Aborting the process was rejected for the same reason
///   #338 chose to keep serving — a localized bug should not take the NF down.
fn read_through_poison<T>(lock: &RwLock<T>) -> std::sync::RwLockReadGuard<'_, T> {
    lock.read().unwrap_or_else(|e| e.into_inner())
}

impl PcfContext {
    pub fn new() -> Self {
        Self {
            ue_am_list: RwLock::new(HashMap::new()),
            ue_sm_list: RwLock::new(HashMap::new()),
            sess_list: RwLock::new(HashMap::new()),
            unrestorable_associations: RwLock::new(Vec::new()),
            app_list: RwLock::new(HashMap::new()),
            next_ownerless_lapse: std::sync::atomic::AtomicI64::new(i64::MAX),
            supi_am_hash: RwLock::new(HashMap::new()),
            supi_sm_hash: RwLock::new(HashMap::new()),
            ipv4addr_hash: RwLock::new(HashMap::new()),
            ipv6prefix_hash: RwLock::new(HashMap::new()),
            association_id_hash: RwLock::new(HashMap::new()),
            sm_policy_id_hash: RwLock::new(HashMap::new()),
            app_session_id_hash: RwLock::new(HashMap::new()),
            event_sub_list: RwLock::new(HashMap::new()),
            event_sub_id_hash: RwLock::new(HashMap::new()),
            next_ue_am_id: AtomicUsize::new(1),
            next_ue_sm_id: AtomicUsize::new(1),
            next_sess_id: AtomicUsize::new(1),
            next_app_id: AtomicUsize::new(1),
            next_event_sub_id: AtomicUsize::new(1),
            max_num_of_ue: 0,
            max_num_of_sess: 0,
            initialized: AtomicBool::new(false),
            state: nextgcore_core::state_store::StateStore::disabled(),
        }
    }

    pub fn init(&mut self, max_ue: usize, max_sess: usize) {
        if self.initialized.load(Ordering::SeqCst) {
            return;
        }
        self.max_num_of_ue = max_ue;
        self.max_num_of_sess = max_sess;
        self.initialized.store(true, Ordering::SeqCst);
        log::info!("PCF context initialized with max {max_ue} UEs, {max_sess} sessions");
    }

    pub fn fini(&mut self) {
        if !self.initialized.load(Ordering::SeqCst) {
            return;
        }
        // Issue #66/#192: DISABLE the store before clearing anything. `fini`
        // empties every list, and pcfd has background tasks (the event loop and
        // the intent loop) that can still reach a mutation during shutdown -- so a
        // persist reached afterwards would write an empty snapshot over a good one
        // and lose every live policy association. Disabling first is the only
        // ordering that cannot lose data regardless of what runs next.
        self.state = nextgcore_core::state_store::StateStore::disabled();
        self.ue_am_remove_all();
        self.ue_sm_remove_all();
        // Event subscriptions hang off no UE, so the two removals above do not
        // reach them; cleared explicitly or a re-init would inherit the previous
        // run's subscriptions (and, in tests, the previous test's).
        write_through_poison(&self.event_sub_list).clear();
        write_through_poison(&self.event_sub_id_hash).clear();
        self.initialized.store(false, Ordering::SeqCst);
        log::info!("PCF context finalized");
    }

    pub fn is_initialized(&self) -> bool {
        self.initialized.load(Ordering::SeqCst)
    }

    // ── durable state (issue #66/#192) ───────────────────────────────────────

    /// Snapshot document version. Bump ONLY for a change no `#[serde(default)]`
    /// can absorb; a bump makes every older snapshot unreadable.
    pub const SNAPSHOT_VERSION: u64 = 1;

    /// Point this context at a snapshot file and restore any prior state,
    /// returning how many records were installed.
    ///
    /// Call once at startup, **after** [`init`](Self::init) and **before** the SBI
    /// server can accept a request, so a restored association is never shadowed
    /// by a fresh one.
    ///
    /// An unreadable snapshot is an **error**: the caller should refuse to start
    /// rather than answer "no such association" for associations that exist.
    pub fn set_state_file(&mut self, path: std::path::PathBuf) -> Result<usize, PcfStateError> {
        // #1992: ownerless records lapse only where they are frozen.
        self.set_state_file_with(path, nextgcore_sbi::owner_binding::identity_required())
    }

    /// [`Self::set_state_file`] with the #1992 ownerless lapse explicitly on or
    /// off (it follows the production profile).
    pub(crate) fn set_state_file_with(
        &mut self,
        path: std::path::PathBuf,
        lapse: bool,
    ) -> Result<usize, PcfStateError> {
        use nextgcore_core::state_store::{Loaded, StateStore};
        self.state = StateStore::new(Some(path.clone()));
        match self.state.load()? {
            Loaded::Snapshot(doc) => {
                let restored = self.restore_from(&doc, &path, lapse);
                if let Ok((_, true)) = restored {
                    // #1992 (as #1975 for ucmfd): a cap applied at restore is
                    // written back at once, or every restart would grant
                    // another 24 h.
                    self.persist();
                }
                let restored = restored.map(|(n, _)| n);
                if restored.is_err() {
                    // The store is not poisoned (the load itself succeeded), so a
                    // caller that logs and carries on could otherwise overwrite a
                    // snapshot this build cannot fully read. Disable instead.
                    self.state = StateStore::disabled();
                }
                restored
            }
            Loaded::Absent => Ok(0),
        }
    }

    // ── Npcf_EventExposure subscriptions (TS 29.523) ─────────────────────────

    /// Create an Individual Policy Control Events Subscription from `sub`, whose ids are
    /// assigned here.
    pub fn event_sub_add(&self, sub: PcEventSubscription) -> PcEventSubscription {
        let sub = {
            let mut list = write_through_poison(&self.event_sub_list);
            let mut hash = write_through_poison(&self.event_sub_id_hash);
            let id = self.next_event_sub_id.fetch_add(1, Ordering::SeqCst) as u64;
            let sub = PcEventSubscription {
                id,
                // Opaque to the consumer and unguessable, so one AF cannot walk
                // another's subscription resources by incrementing an integer.
                subscription_id: Uuid::new_v4().to_string(),
                ..sub
            };
            hash.insert(sub.subscription_id.clone(), id);
            list.insert(id, sub.clone());
            sub
        };
        self.persist();
        sub
    }

    /// The subscription, unless it is over.
    pub fn event_sub_find_by_subscription_id(&self, sub_id: &str) -> Option<PcEventSubscription> {
        // `event_sub_list` before its index, as everywhere.
        let list = read_through_poison(&self.event_sub_list);
        let id = *read_through_poison(&self.event_sub_id_hash).get(sub_id)?;
        list.get(&id).filter(|s| !s.over(now_secs())).cloned()
    }

    /// Replace a subscription in place (PUT). The `subscription_id` and pool id
    /// are preserved by the caller, so the derived index needs no update.
    pub fn event_sub_update(&self, sub: &PcEventSubscription) -> bool {
        let ok = {
            let mut list = write_through_poison(&self.event_sub_list);
            match list.get_mut(&sub.id) {
                Some(slot) => {
                    *slot = sub.clone();
                    true
                }
                None => false,
            }
        };
        if ok {
            self.persist();
        }
        ok
    }

    pub fn event_sub_remove(&self, sub_id: &str) -> Option<PcEventSubscription> {
        let sub = {
            // Poison-tolerant (#338): see `write_through_poison`.
            let mut list = write_through_poison(&self.event_sub_list);
            let mut hash = write_through_poison(&self.event_sub_id_hash);
            let id = hash.remove(sub_id)?;
            list.remove(&id)?
        };
        self.persist();
        Some(sub)
    }

    /// The subscriptions to which `event` about `subject` is to be reported.
    pub fn event_subs_wanting(
        &self,
        event: &str,
        subject: &EventSubject,
    ) -> Vec<PcEventSubscription> {
        self.event_subs_where(|s| s.wants(event) && s.admits(subject))
    }

    /// The subscriptions that are not over and that `pred` accepts, ordered by id.
    fn event_subs_where(
        &self,
        pred: impl Fn(&PcEventSubscription) -> bool,
    ) -> Vec<PcEventSubscription> {
        // Through the poison (#344): giving up here returns "nobody subscribed",
        // which drops every notification for the life of the process.
        let list = read_through_poison(&self.event_sub_list);
        let now = now_secs();
        let live = list.values().filter(|s| !s.over(now) && pred(s));
        let mut out: Vec<PcEventSubscription> = live.cloned().collect();
        out.sort_by_key(|s| s.id);
        out
    }

    /// Count one report of this subscription, before it is sent: `false` when it may send
    /// none any more. With its last report the subscription ceases to exist (TS 29.523 Table
    /// 5.6.2.4-1, `maxReportNbr`).
    pub fn event_sub_claim_report(&self, id: u64) -> bool {
        let claimed = {
            let mut list = write_through_poison(&self.event_sub_list);
            let now = now_secs();
            let Some(sub) = list.get_mut(&id).filter(|s| !s.over(now)) else {
                return false;
            };
            sub.report_count = sub.report_count.saturating_add(1);
            if sub.over(now) {
                let sub_id = sub.subscription_id.clone();
                write_through_poison(&self.event_sub_id_hash).remove(&sub_id);
                list.remove(&id);
            }
            true
        };
        self.persist();
        claimed
    }

    /// Remove the subscriptions that are over: how many.
    pub fn event_subs_sweep(&self) -> usize {
        let now = now_secs();
        if !read_through_poison(&self.event_sub_list)
            .values()
            .any(|s| s.over(now))
        {
            return 0;
        }
        let gone = {
            let mut list = write_through_poison(&self.event_sub_list);
            let mut hash = write_through_poison(&self.event_sub_id_hash);
            let before = list.len();
            list.retain(|_, s| !s.over(now));
            hash.retain(|_, id| list.contains_key(id));
            before - list.len()
        };
        self.persist();
        gone
    }

    /// The PERIODIC subscriptions whose period ended. The next one starts now.
    pub fn event_subs_periodic_due(&self) -> Vec<PcEventSubscription> {
        let now = now_secs();
        let due = self.event_subs_where(|s| {
            s.period
                .is_some_and(|p| s.period_start.saturating_add(p) <= now)
        });
        if !due.is_empty() {
            let mut list = write_through_poison(&self.event_sub_list);
            for sub in &due {
                if let Some(sub) = list.get_mut(&sub.id) {
                    sub.period_start = now;
                }
            }
        }
        due
    }

    /// The SUPIs that have an AM policy association or an SM one, some of them twice.
    pub(crate) fn supis_with_policies(&self) -> Vec<String> {
        let am = read_through_poison(&self.ue_am_list);
        let mut supis: Vec<String> = am.values().map(|ue| ue.supi.clone()).collect();
        drop(am);
        let sm = read_through_poison(&self.ue_sm_list);
        let with_sessions = sm.values().filter(|ue| !ue.sess_ids.is_empty());
        supis.extend(with_sessions.map(|ue| ue.supi.clone()));
        supis
    }

    /// Every AM policy association, ordered by id.
    pub fn ue_am_all(&self) -> Vec<PcfUeAm> {
        let mut all: Vec<PcfUeAm> = read_through_poison(&self.ue_am_list)
            .values()
            .cloned()
            .collect();
        all.sort_by_key(|a| a.id);
        all
    }

    pub fn event_sub_count(&self) -> usize {
        read_through_poison(&self.event_sub_list).len()
    }

    /// Serialize the four primary lists to one snapshot document.
    ///
    /// **Takes one lock at a time, holding at most one at any instant.**
    /// `context.rs` carries six documented AB-BA lock-inversion fixes, each
    /// naming a pair that deadlocked; a function holding four guards at once
    /// would be a seventh waiting to happen. Cloning each list out and dropping
    /// its guard before taking the next means this function cannot participate in
    /// any cycle, whatever order the mutators use.
    ///
    /// The cost is that the document is not one atomic instant across all four
    /// lists. That is acceptable: every mutation persists immediately after its
    /// guards drop, so the next write reconciles any skew — and the alternative
    /// risks wedging the NF, which no amount of snapshot precision is worth.
    ///
    /// The seven secondary indexes are deliberately absent; see
    /// [`restore_from`](Self::restore_from).
    fn snapshot(&self) -> serde_json::Value {
        fn sorted<T: Clone, K: Ord>(
            lock: &RwLock<HashMap<u64, T>>,
            key: impl Fn(&T) -> K,
        ) -> Vec<T> {
            // Through the poison (#344), and this is the site with the worst
            // consequence in the file: `unwrap_or_default()` here made a poisoned
            // list serialise as an EMPTY array, and `persist` then wrote that over
            // a good snapshot. Every record in that list was lost on disk, silently
            // and permanently -- the durable-state analogue of the leak #338 fixed
            // in memory, and the one thing #66's "refuse to overwrite what you
            // could not read" rule exists to prevent.
            let mut v: Vec<T> = read_through_poison(lock).values().cloned().collect();
            v.sort_by_key(|t| key(t));
            v
        }
        // Each of these acquires and releases before the next begins.
        let ue_ams = sorted(&self.ue_am_list, |u: &PcfUeAm| u.id);
        let ue_sms = sorted(&self.ue_sm_list, |u: &PcfUeSm| u.id);
        let sessions = sorted(&self.sess_list, |s: &PcfSess| s.id);
        let apps = sorted(&self.app_list, |a: &PcfApp| a.id);
        let event_subs = sorted(&self.event_sub_list, |s: &PcEventSubscription| s.id);

        serde_json::json!({
            "version": Self::SNAPSHOT_VERSION,
            "ueAms": ue_ams,
            "ueSms": ue_sms,
            "sessions": sessions,
            "apps": apps,
            // Added after SNAPSHOT_VERSION 1 shipped. No version bump: `records`
            // defaults a missing key to empty, so a v1 snapshot restores with no
            // event subscriptions rather than failing, and this build's snapshot
            // is still readable by the version check. Bumping would have made
            // every existing state file unloadable for a purely additive field.
            "eventSubs": event_subs,
            // Persisted AND recomputed on restore -- see restore_from.
            "nextIds": {
                "ueAm": self.next_ue_am_id.load(Ordering::SeqCst),
                "ueSm": self.next_ue_sm_id.load(Ordering::SeqCst),
                "sess": self.next_sess_id.load(Ordering::SeqCst),
                "app": self.next_app_id.load(Ordering::SeqCst),
                "eventSub": self.next_event_sub_id.load(Ordering::SeqCst),
            },
        })
    }

    /// Restore the four primary lists, **rebuild all seven secondary indexes**,
    /// and lift every id allocator above the restored maximum.
    ///
    /// # Why indexes are rebuilt rather than persisted
    ///
    /// All seven are derivable from the primary lists, and a persisted index can
    /// *disagree* with its list — after a schema change, or a snapshot written
    /// mid-mutation. A disagreeing index is worse than a missing one:
    /// `sess_find_by_sm_policy_id` would return a stale id resolving to a
    /// **different** session, or to nothing while the session is sitting right
    /// there. Deriving makes disagreement impossible by construction.
    ///
    /// This is #192's BSF criterion generalised — *"a restored binding is
    /// discoverable by the same query that found it before the restart"* — and
    /// here that means all six lookup paths, not just the primary key.
    ///
    /// # Why every allocator must be lifted
    ///
    /// The counters start at 1. Left alone, the first association created after a
    /// restart takes id 1, which a restored record already holds, and
    /// `insert` **silently replaces it** — leaving `supi_am_hash` and
    /// `association_id_hash` pointing at a record for a different subscriber.
    /// That is data *substitution*, not loss, and nothing logs it. Same shape as
    /// #191's IP pool, times four.
    ///
    /// Each counter becomes `max(persisted, max_restored_id + 1)`: persisting
    /// alone trusts a value that could predate the records, recomputing alone
    /// would reuse a deleted record's id.
    /// Policy associations this restore could not reinstate, with whatever
    /// consumer callback could be salvaged (issue #193).
    ///
    /// See [`UnrestorableAssociation`]. Drained once at boot by
    /// `sbi_path::pcf_notify_unrestorable_at_boot`; not persisted, because it
    /// describes one restore rather than durable state.
    pub fn take_unrestorable_associations(&self) -> Vec<UnrestorableAssociation> {
        std::mem::take(&mut *write_through_poison(&self.unrestorable_associations))
    }

    /// Queue an unrestorable association without a snapshot, for the wire test
    /// in `sbi_path` (#193). `restore_from` is the only production writer.
    #[cfg(test)]
    pub fn queue_unrestorable_association_for_test(
        &self,
        sm_policy_id: Option<String>,
        notification_uri: Option<String>,
        reason: String,
    ) {
        write_through_poison(&self.unrestorable_associations).push(UnrestorableAssociation {
            sm_policy_id,
            notification_uri,
            consumer: None,
            reason,
        });
    }

    /// `Ok((restored, capped))`: `capped` when a #1992 ownerless lapse was
    /// applied, so the caller must write the state back.
    fn restore_from(
        &self,
        doc: &serde_json::Value,
        path: &std::path::Path,
        lapse: bool,
    ) -> Result<(usize, bool), PcfStateError> {
        let found = doc
            .get("version")
            .and_then(|v| v.as_u64())
            .unwrap_or(Self::SNAPSHOT_VERSION);
        if found > Self::SNAPSHOT_VERSION {
            return Err(PcfStateError::UnsupportedVersion {
                path: path.to_path_buf(),
                found,
                supported: Self::SNAPSHOT_VERSION,
            });
        }

        /// Deserialize an array member, skipping individual malformed records:
        /// the file was already validated as JSON by the store, so a bad record
        /// means a schema change, not corruption.
        fn records<T: serde::de::DeserializeOwned>(doc: &serde_json::Value, key: &str) -> Vec<T> {
            doc.get(key)
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| match serde_json::from_value::<T>(v.clone()) {
                            Ok(t) => Some(t),
                            Err(e) => {
                                log::warn!("skipping unreadable PCF {key} record: {e}");
                                None
                            }
                        })
                        .collect()
                })
                .unwrap_or_default()
        }

        let ue_ams: Vec<PcfUeAm> = records(doc, "ueAms");
        let ue_sms: Vec<PcfUeSm> = records(doc, "ueSms");

        // #193: a skipped `sessions` record is an SM policy association the SMF
        // still believes in. TS 29.512 §4.2.4 defines the message for exactly this
        // -- POST {notificationUri}/terminate -- so the association can be closed
        // honestly instead of answering 404 the next time the SMF touches it. Both
        // members are salvaged from the RAW record: the record failed TYPED
        // deserialisation, not JSON parsing, so they are still readable.
        let mut unrestorable: Vec<UnrestorableAssociation> = Vec::new();
        let sessions: Vec<PcfSess> = doc
            .get("sessions")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| match serde_json::from_value::<PcfSess>(v.clone()) {
                        Ok(t) => Some(t),
                        Err(e) => {
                            log::warn!("skipping unreadable PCF sessions record: {e}");
                            unrestorable.push(UnrestorableAssociation {
                                sm_policy_id: v
                                    .get("sm_policy_id")
                                    .and_then(|i| i.as_str())
                                    .map(str::to_string),
                                notification_uri: v
                                    .get("notification_uri")
                                    .and_then(|u| u.as_str())
                                    .map(str::to_string),
                                consumer: smf_of(v["owner"].as_str(), v["smf_id"].as_str()),
                                reason: format!("policy association could not be restored: {e}"),
                            });
                            None
                        }
                    })
                    .collect()
            })
            .unwrap_or_default();
        let mut apps: Vec<PcfApp> = records(doc, "apps");
        let event_subs: Vec<PcEventSubscription> = records(doc, "eventSubs");
        // #1992 (R32 on #1988): under production an ownerless record is
        // frozen, so it lapses OWNERLESS_LAPSE_SECS after the first restart
        // that finds it, and one already past its lapse is not restored. An
        // app session goes with a lapsed SM policy.
        let now = unix_now_secs();
        let mut capped = false;
        let mut earliest = i64::MAX;
        let mut ue_ams = ue_ams;
        let mut sessions = sessions;
        let mut keep = |owner: &Option<String>, until: &mut Option<i64>, what: &str| {
            let (kept, c) = restored_lapse(owner, until, now, lapse);
            capped |= c;
            if let Some(t) = *until {
                if kept {
                    earliest = earliest.min(t);
                }
            }
            if !kept {
                log::warn!("dropping a restored ownerless {what}: it lapsed (#1992)");
            }
            kept
        };
        ue_ams.retain_mut(|r| keep(&r.owner, &mut r.ownerless_until, "AM policy association"));
        sessions.retain_mut(|r| keep(&r.owner, &mut r.ownerless_until, "SM policy association"));
        let live_sessions: std::collections::HashSet<u64> = sessions.iter().map(|s| s.id).collect();
        apps.retain_mut(|r| {
            live_sessions.contains(&r.sess_id)
                && keep(&r.owner, &mut r.ownerless_until, "app session")
        });
        self.next_ownerless_lapse.store(earliest, Ordering::SeqCst);
        let restored = ue_ams.len() + ue_sms.len() + sessions.len() + apps.len() + event_subs.len();
        if !unrestorable.is_empty() {
            log::error!(
                "{} SM policy association(s) could not be restored: the SMF still holds them and \
                 would get 404 on its next update. Their consumers are notified at boot where a \
                 notificationUri could be salvaged.",
                unrestorable.len()
            );
            write_through_poison(&self.unrestorable_associations).extend(unrestorable);
        }

        let mut max_ue_am = 0u64;
        let mut max_ue_sm = 0u64;
        let mut max_sess = 0u64;
        let mut max_app = 0u64;
        let mut max_event_sub = 0u64;

        // ── primary lists + the indexes derived from each ────────────────────
        {
            let mut list = write_through_poison(&self.ue_am_list);
            let mut supi_hash = write_through_poison(&self.supi_am_hash);
            let mut assoc_hash = write_through_poison(&self.association_id_hash);
            for ue_am in ue_ams {
                max_ue_am = max_ue_am.max(ue_am.id);
                supi_hash.insert(ue_am.supi.clone(), ue_am.id);
                assoc_hash.insert(ue_am.association_id.clone(), ue_am.id);
                list.insert(ue_am.id, ue_am);
            }
        }
        {
            // A UE SM no restored session belongs to is dropped (#892): older
            // snapshots kept one per SUPI ever served. Its id still lifts the
            // allocator, so a removed id is never reused.
            let owners: std::collections::HashSet<u64> =
                sessions.iter().map(|s| s.pcf_ue_sm_id).collect();
            let mut list = write_through_poison(&self.ue_sm_list);
            let mut supi_hash = write_through_poison(&self.supi_sm_hash);
            for ue_sm in ue_sms {
                max_ue_sm = max_ue_sm.max(ue_sm.id);
                if !owners.contains(&ue_sm.id) {
                    log::debug!(
                        "[{}] dropping restored PCF UE SM with no session",
                        ue_sm.supi
                    );
                    continue;
                }
                supi_hash.insert(ue_sm.supi.clone(), ue_sm.id);
                list.insert(ue_sm.id, ue_sm);
            }
        }
        {
            let mut list = write_through_poison(&self.sess_list);
            let mut policy_hash = write_through_poison(&self.sm_policy_id_hash);
            let mut v4 = write_through_poison(&self.ipv4addr_hash);
            let mut v6 = write_through_poison(&self.ipv6prefix_hash);
            for sess in sessions {
                max_sess = max_sess.max(sess.id);
                policy_hash.insert(sess.sm_policy_id.clone(), sess.id);
                // Same conditions sess_remove/sess_update use, so the rebuilt
                // index has exactly the entries the live one would have.
                if sess.ipv4addr != 0 {
                    v4.insert(sess.ipv4addr, sess.id);
                }
                if let Some(ref prefix) = sess.ipv6prefix_string {
                    v6.insert(prefix.clone(), sess.id);
                }
                list.insert(sess.id, sess);
            }
        }
        {
            let mut list = write_through_poison(&self.app_list);
            let mut app_hash = write_through_poison(&self.app_session_id_hash);
            for app in apps {
                max_app = max_app.max(app.id);
                app_hash.insert(app.app_session_id.clone(), app.id);
                list.insert(app.id, app);
            }
        }
        // The subscription_id index is DERIVED here for the same reason as the
        // other seven: a persisted index that disagreed with the list would make
        // GET/PUT/DELETE resolve to a different consumer's subscription, which is
        // worse than resolving to nothing.
        {
            let mut list = write_through_poison(&self.event_sub_list);
            let mut sub_hash = write_through_poison(&self.event_sub_id_hash);
            for sub in event_subs {
                max_event_sub = max_event_sub.max(sub.id);
                sub_hash.insert(sub.subscription_id.clone(), sub.id);
                list.insert(sub.id, sub);
            }
        }

        // ── allocators, lifted above both the persisted counter and the data ──
        let persisted = |key: &str| -> usize {
            doc.pointer(&format!("/nextIds/{key}"))
                .and_then(|v| v.as_u64())
                .unwrap_or(0) as usize
        };
        for (counter, key, max_id) in [
            (&self.next_ue_am_id, "ueAm", max_ue_am),
            (&self.next_ue_sm_id, "ueSm", max_ue_sm),
            (&self.next_sess_id, "sess", max_sess),
            (&self.next_app_id, "app", max_app),
            (&self.next_event_sub_id, "eventSub", max_event_sub),
        ] {
            let floor = (max_id as usize).saturating_add(1);
            let next = persisted(key).max(floor).max(1);
            counter.store(next, Ordering::SeqCst);
        }

        log::info!(
            "PCF durable state restored: {restored} record(s); next ids am={} sm={} sess={} \
             app={} eventSub={}",
            self.next_ue_am_id.load(Ordering::SeqCst),
            self.next_ue_sm_id.load(Ordering::SeqCst),
            self.next_sess_id.load(Ordering::SeqCst),
            self.next_app_id.load(Ordering::SeqCst),
            self.next_event_sub_id.load(Ordering::SeqCst),
        );
        Ok((restored, capped))
    }

    /// #1992: remove every restored ownerless record whose lapse has passed
    /// (an app session with its SM policy). O(1) until the earliest lapse;
    /// called at the top of each PCF request. Returns how many were removed.
    pub fn sweep_lapsed_ownerless(&self, now: i64) -> usize {
        if now < self.next_ownerless_lapse.load(Ordering::SeqCst) {
            return 0;
        }
        let lapsed = |owner: &Option<String>, until: Option<i64>| {
            owner.is_none() && until.is_some_and(|t| t <= now)
        };
        let ams: Vec<u64> = read_through_poison(&self.ue_am_list)
            .values()
            .filter(|r| lapsed(&r.owner, r.ownerless_until))
            .map(|r| r.id)
            .collect();
        let sesss: Vec<u64> = read_through_poison(&self.sess_list)
            .values()
            .filter(|r| lapsed(&r.owner, r.ownerless_until))
            .map(|r| r.id)
            .collect();
        let apps: Vec<u64> = read_through_poison(&self.app_list)
            .values()
            .filter(|r| lapsed(&r.owner, r.ownerless_until))
            .map(|r| r.id)
            .collect();
        let mut removed = 0;
        for id in ams {
            removed += usize::from(self.ue_am_remove(id).is_some());
        }
        for id in sesss {
            removed += usize::from(self.sess_remove_with_apps(id).is_some());
        }
        for id in apps {
            removed += usize::from(self.app_remove(id).is_some());
        }
        // The next lapse still pending, if any.
        let next = read_through_poison(&self.ue_am_list)
            .values()
            .filter_map(|r| r.owner.is_none().then_some(r.ownerless_until).flatten())
            .chain(
                read_through_poison(&self.sess_list)
                    .values()
                    .filter_map(|r| r.owner.is_none().then_some(r.ownerless_until).flatten()),
            )
            .chain(
                read_through_poison(&self.app_list)
                    .values()
                    .filter_map(|r| r.owner.is_none().then_some(r.ownerless_until).flatten()),
            )
            .min()
            .unwrap_or(i64::MAX);
        self.next_ownerless_lapse.store(next, Ordering::SeqCst);
        if removed > 0 {
            log::warn!("{removed} restored ownerless record(s) lapsed and were removed (#1992)");
        }
        removed
    }

    /// Write the snapshot after a mutation. A no-op with no state file, and
    /// refused (loudly) when the previous load failed.
    ///
    /// **Every caller must have dropped its write guards first.** `persist` ->
    /// `snapshot` takes read locks on the same lists and `std::sync::RwLock` is
    /// not reentrant; the mutators here hold up to five guards at once, so this is
    /// the sharpest version of the rule #197 and #198 already follow.
    ///
    /// Synchronous on every mutation, with no deferred flush: unlike nwdafd,
    /// pcfd has no periodic sweep rewriting every record, so each write is one
    /// consumer request rather than N-per-tick.
    fn persist(&self) {
        if !self.state.is_enabled() {
            return;
        }
        // #2151: snapshot under the store's write lock, so concurrent persists
        // publish in snapshot order.
        if let Err(e) = self.state.persist_with(|| self.snapshot()) {
            // The association exists in memory but not on disk: the request was
            // answered and will not survive a restart.
            log::error!("PCF state was NOT persisted: {e}");
        }
    }

    /// Whether durable state is configured (introspection/tests).
    pub fn state_is_enabled(&self) -> bool {
        self.state.is_enabled()
    }

    // UE AM management

    pub fn ue_am_add(&self, supi: &str) -> Option<PcfUeAm> {
        let mut ue_am_list = write_through_poison(&self.ue_am_list);
        let mut supi_am_hash = write_through_poison(&self.supi_am_hash);
        let mut association_id_hash = write_through_poison(&self.association_id_hash);

        if ue_am_list.len() >= self.max_num_of_ue {
            log::error!("Maximum number of UE AMs [{}] reached", self.max_num_of_ue);
            return None;
        }

        let id = self.next_ue_am_id.fetch_add(1, Ordering::SeqCst) as u64;
        let ue_am = PcfUeAm::new(id, supi);

        supi_am_hash.insert(supi.to_string(), id);
        association_id_hash.insert(ue_am.association_id.clone(), id);
        ue_am_list.insert(id, ue_am.clone());

        log::debug!("[{supi}] PCF UE AM added (id={id})");
        // Guards MUST drop before persisting: persist -> snapshot read-locks this
        // same list and std RwLock is not reentrant (issue #66/#192).
        drop((ue_am_list, supi_am_hash, association_id_hash));
        self.persist();
        Some(ue_am)
    }

    pub fn ue_am_remove(&self, id: u64) -> Option<PcfUeAm> {
        // Poison-tolerant for the reason given on `write_through_poison`: a
        // removal that gives up silently is a leak, not a "not found" (#338).
        let mut ue_am_list = write_through_poison(&self.ue_am_list);
        let mut supi_am_hash = write_through_poison(&self.supi_am_hash);
        let mut association_id_hash = write_through_poison(&self.association_id_hash);

        if let Some(ue_am) = ue_am_list.remove(&id) {
            ue_am.create.settle();
            // #2841: at a re-registration the AMF makes the new association first
            // and deletes the old one afterwards, so the SUPI may name another.
            if supi_am_hash.get(&ue_am.supi) == Some(&id) {
                supi_am_hash.remove(&ue_am.supi);
            }
            association_id_hash.remove(&ue_am.association_id);
            log::debug!("[{}] PCF UE AM removed (id={})", ue_am.supi, id);
            // Guards dropped before persisting (see ue_am_add). Removals are
            // persisted too, or a restart resurrects an association the AMF
            // explicitly deleted.
            drop((ue_am_list, supi_am_hash, association_id_hash));
            self.persist();
            return Some(ue_am);
        }
        None
    }

    pub fn ue_am_remove_all(&self) {
        // Through the poison (#344): `*_remove_all` is a REMOVAL, so a silent
        // give-up here is the leak #338 fixed -- reached by a different syntax,
        // which is why the `.ok()?` sweep missed it. `fini` calls this, so on a
        // poisoned index the previous run's associations survived a re-init.
        write_through_poison(&self.ue_am_list).clear();
        write_through_poison(&self.supi_am_hash).clear();
        write_through_poison(&self.association_id_hash).clear();
    }

    pub fn ue_am_find_by_supi(&self, supi: &str) -> Option<PcfUeAm> {
        // AB-BA: ue_am_list before supi_am_hash (canonical primary-list-first).
        // ue_am_add/remove take ue_am_list then supi_am_hash, so a hash-first
        // read here inverts that order and deadlocks a concurrent writer
        // (read(supi_am_hash) waits on write, while write(ue_am_list) waits on read).
        let ue_am_list = read_through_poison(&self.ue_am_list);
        let supi_am_hash = read_through_poison(&self.supi_am_hash);
        supi_am_hash
            .get(supi)
            .and_then(|&id| ue_am_list.get(&id).cloned())
    }

    pub fn ue_am_find_by_association_id(&self, association_id: &str) -> Option<PcfUeAm> {
        // AB-BA: ue_am_list before association_id_hash (canonical
        // primary-list-first; matches ue_am_add/remove).
        let ue_am_list = read_through_poison(&self.ue_am_list);
        let association_id_hash = read_through_poison(&self.association_id_hash);
        association_id_hash
            .get(association_id)
            .and_then(|&id| ue_am_list.get(&id).cloned())
    }

    pub fn ue_am_find_by_id(&self, id: u64) -> Option<PcfUeAm> {
        let ue_am_list = read_through_poison(&self.ue_am_list);
        ue_am_list.get(&id).cloned()
    }

    /// Replace the whole stored association: only for one no other task can reach
    /// yet, a change made since `ue_am` was read is undone. Else
    /// [`ue_am_modify`](Self::ue_am_modify) (#2847).
    pub fn ue_am_update(&self, ue_am: &PcfUeAm) -> bool {
        self.ue_am_modify(ue_am.id, |stored| *stored = ue_am.clone())
            .is_some()
    }

    /// Change one stored AM policy association in place, and persist (#2847; as
    /// [`sess_modify`](Self::sess_modify)). `None` when there is none.
    pub fn ue_am_modify<T>(&self, id: u64, f: impl FnOnce(&mut PcfUeAm) -> T) -> Option<T> {
        let out = write_through_poison(&self.ue_am_list).get_mut(&id).map(f);
        // Guard dropped with the statement above -- see ue_am_add.
        if out.is_some() {
            self.persist();
        }
        out
    }

    // UE SM management

    /// Test-only (#944 review): production resolves the UE SM together with the
    /// session (`sess_add_for_supi` / `sess_create_for_supi`), because a UE SM
    /// added on its own goes nowhere until a session joins it.
    #[cfg(test)]
    pub(crate) fn ue_sm_add(&self, supi: &str) -> Option<PcfUeSm> {
        let mut ue_sm_list = write_through_poison(&self.ue_sm_list);
        let mut supi_sm_hash = write_through_poison(&self.supi_sm_hash);

        if ue_sm_list.len() >= self.max_num_of_ue {
            log::error!("Maximum number of UE SMs [{}] reached", self.max_num_of_ue);
            return None;
        }

        let id = self.next_ue_sm_id.fetch_add(1, Ordering::SeqCst) as u64;
        let ue_sm = PcfUeSm::new(id, supi);

        supi_sm_hash.insert(supi.to_string(), id);
        ue_sm_list.insert(id, ue_sm.clone());

        log::debug!("[{supi}] PCF UE SM added (id={id})");
        drop((ue_sm_list, supi_sm_hash));
        self.persist();
        Some(ue_sm)
    }

    /// Remove a UE's SM-policy context, dropping its AF app sessions without
    /// telling their AFs. Production code uses `app::remove_ue_sm`.
    pub(crate) fn ue_sm_remove(&self, id: u64) -> Option<PcfUeSm> {
        self.ue_sm_remove_with_apps(id).map(|(ue_sm, _apps)| ue_sm)
    }

    /// `Self::ue_sm_remove`, also returning the AF app sessions of the UE's
    /// sessions, which the caller must terminate toward their AFs (TS 29.514
    /// §4.2.5.3; `app::remove_ue_sm`).
    #[must_use = "the removed app sessions must be terminated toward their AFs (TS 29.514 §4.2.5.3)"]
    pub fn ue_sm_remove_with_apps(&self, id: u64) -> Option<(PcfUeSm, Vec<PcfApp>)> {
        // Remove the UE-SM under the ue_sm_list/supi_sm_hash guards, then DROP
        // them before touching sess_list. Holding ue_sm_list while acquiring
        // sess_list (via sess_remove_all_for_ue) inverts the canonical
        // sess_list -> ue_sm_list order used by sess_add/sess_remove and
        // deadlocks under concurrent SBI requests (AB-BA lock inversion).
        let ue_sm = {
            // Poison-tolerant (#338): see `write_through_poison`. This one also
            // cascades into `sess_remove_all_for_ue`, so giving up here would strand
            // the UE's sessions as well as the UE.
            let mut ue_sm_list = write_through_poison(&self.ue_sm_list);
            let mut supi_sm_hash = write_through_poison(&self.supi_sm_hash);
            let ue_sm = ue_sm_list.remove(&id)?;
            supi_sm_hash.remove(&ue_sm.supi);
            ue_sm
        };
        // Guards released: safe to take sess_list in the canonical order.
        let apps = self.sess_remove_all_for_ue(id);
        log::debug!("[{}] PCF UE SM removed (id={})", ue_sm.supi, id);
        // Persisted once, after the cascade: sess_remove_all_for_ue drops the
        // UE's sessions too, so a persist before it would snapshot sessions whose
        // parent is already gone.
        self.persist();
        Some((ue_sm, apps))
    }

    pub fn ue_sm_remove_all(&self) {
        // Through the poison (#344): see ue_am_remove_all.
        write_through_poison(&self.ue_sm_list).clear();
        write_through_poison(&self.supi_sm_hash).clear();
        // Clear sessions and apps
        write_through_poison(&self.sess_list).clear();
        write_through_poison(&self.app_list).clear();
    }

    pub fn ue_sm_find_by_supi(&self, supi: &str) -> Option<PcfUeSm> {
        // AB-BA: ue_sm_list before supi_sm_hash (canonical primary-list-first;
        // matches ue_sm_add, which takes ue_sm_list then supi_sm_hash).
        let ue_sm_list = read_through_poison(&self.ue_sm_list);
        let supi_sm_hash = read_through_poison(&self.supi_sm_hash);
        supi_sm_hash
            .get(supi)
            .and_then(|&id| ue_sm_list.get(&id).cloned())
    }

    pub fn ue_sm_find_by_id(&self, id: u64) -> Option<PcfUeSm> {
        let ue_sm_list = read_through_poison(&self.ue_sm_list);
        ue_sm_list.get(&id).cloned()
    }

    pub fn ue_sm_update(&self, ue_sm: &PcfUeSm) -> bool {
        let updated = {
            let mut ue_sm_list = write_through_poison(&self.ue_sm_list);
            match ue_sm_list.get_mut(&ue_sm.id) {
                Some(existing) => {
                    *existing = ue_sm.clone();
                    true
                }
                None => false,
            }
        };
        if updated {
            self.persist();
        }
        updated
    }

    // Session management

    /// Add the session `(pcf_ue_sm_id, psi)`, or return the existing one. `None`
    /// when the UE SM is gone (it goes with its last session, #892) or the
    /// session limit is reached. The SBI create uses `Self::sess_add_for_supi`.
    pub fn sess_add(&self, pcf_ue_sm_id: u64, psi: u8) -> Option<PcfSess> {
        let mut sess_list = write_through_poison(&self.sess_list);
        let mut sm_policy_id_hash = write_through_poison(&self.sm_policy_id_hash);
        let mut ue_sm_list = write_through_poison(&self.ue_sm_list);
        let (sess, added) = self.sess_insert_locked(
            &mut sess_list,
            &mut sm_policy_id_hash,
            &mut ue_sm_list,
            pcf_ue_sm_id,
            psi,
        )?;
        drop((sess_list, sm_policy_id_hash, ue_sm_list));
        if added {
            self.persist();
        }
        Some(sess)
    }

    /// The session for `(supi, psi)`, resolving or adding the SUPI's UE SM and
    /// adding the session under ONE set of guards (#892). The UE SM goes with its
    /// last session, so a find-the-UE-then-add-the-session sequence could lose
    /// its UE SM to a concurrent delete in between; here no delete can run
    /// between the two steps. A UE SM added for a session that then cannot be
    /// added (session limit) is taken out again, so a refusal leaves nothing.
    /// Test-only: production creates through [`Self::sess_create_for_supi`],
    /// which also applies TS 29.512 §4.2.7 to a colliding create.
    #[cfg(test)]
    pub(crate) fn sess_add_for_supi(&self, supi: &str, psi: u8) -> Option<PcfSess> {
        // sess_list -> sm_policy_id_hash -> ue_sm_list -> supi_sm_hash: the order
        // of `sess_remove_inner`, and ue_sm_list before supi_sm_hash as in
        // `ue_sm_add` / `ue_sm_find_by_supi`.
        let mut sess_list = write_through_poison(&self.sess_list);
        let mut sm_policy_id_hash = write_through_poison(&self.sm_policy_id_hash);
        let mut ue_sm_list = write_through_poison(&self.ue_sm_list);
        let mut supi_sm_hash = write_through_poison(&self.supi_sm_hash);

        let existing = supi_sm_hash
            .get(supi)
            .copied()
            .filter(|id| ue_sm_list.contains_key(id));
        let (ue_sm_id, ue_sm_added) = match existing {
            Some(id) => (id, false),
            None => {
                if ue_sm_list.len() >= self.max_num_of_ue {
                    log::error!("Maximum number of UE SMs [{}] reached", self.max_num_of_ue);
                    return None;
                }
                let id = self.next_ue_sm_id.fetch_add(1, Ordering::SeqCst) as u64;
                supi_sm_hash.insert(supi.to_string(), id);
                ue_sm_list.insert(id, PcfUeSm::new(id, supi));
                log::debug!("[{supi}] PCF UE SM added (id={id})");
                (id, true)
            }
        };
        let inserted = self.sess_insert_locked(
            &mut sess_list,
            &mut sm_policy_id_hash,
            &mut ue_sm_list,
            ue_sm_id,
            psi,
        );
        if inserted.is_none() && ue_sm_added {
            ue_sm_list.remove(&ue_sm_id);
            supi_sm_hash.remove(supi);
        }
        drop((sess_list, sm_policy_id_hash, ue_sm_list, supi_sm_hash));
        match inserted {
            Some((sess, added)) => {
                if added || ue_sm_added {
                    self.persist();
                }
                Some(sess)
            }
            None => None,
        }
    }

    /// `Npcf_SMPolicyControl_Create` for `(supi, psi)` under one set of guards,
    /// applying TS 29.512 §4.2.7 to a create that collides with an existing SM
    /// Policy Association for the same SUPI and PDU session id:
    ///
    /// - the new request is accepted only if its origination timestamp is more
    ///   recent than the stored one, or if either of the two has none; the
    ///   existing association is then deleted locally (NOTE 2) and returned in
    ///   [`SessCreated::replaced`] with its AF app sessions, for the caller to
    ///   deregister and terminate;
    /// - a less recent one is refused ([`SessCreateError::LateOverlapping`],
    ///   403 LATE_OVERLAPPING_REQUEST);
    /// - an EQUAL timestamp, with the same DNN and S-NSSAI, is the same request
    ///   again: the existing association is returned unchanged.
    ///
    /// The equal case is an implementation choice (#980 review): §4.2.7 defines
    /// only "more recent" (accept) and "less recent" (reject). The origination
    /// timestamp is set once by the originating entity and is unchanged on a
    /// retransmission (TS 29.502 §6.1.2.3.2), so an equal stamp is the same
    /// request re-sent after a lost answer, e.g. the SMF's SBI client retrying a
    /// timeout. Replacing it would hand the SMF a second association and
    /// terminate the first one's AF sessions; refusing it would fail the PDU
    /// session. An equal stamp with a DIFFERENT DNN or S-NSSAI is not a
    /// retransmission and is treated as a new request (replace).
    ///
    /// The decision and the replacement happen under the session guards, so two
    /// colliding creates cannot both win, and a delete cannot run in between.
    /// The new session's DNN and S-NSSAI are recorded under the same guards, so
    /// a retransmission racing the first create's later update still compares
    /// against them.
    pub fn sess_create_for_supi(
        &self,
        req: &SessCreateRequest<'_>,
    ) -> Result<SessCreated, SessCreateError> {
        let SessCreateRequest {
            supi,
            psi,
            dnn,
            ref s_nssai,
            origination_ms,
        } = *req;
        // The order of `sess_remove_inner`.
        let mut sess_list = write_through_poison(&self.sess_list);
        let mut sm_policy_id_hash = write_through_poison(&self.sm_policy_id_hash);
        let mut ipv4addr_hash = write_through_poison(&self.ipv4addr_hash);
        let mut ipv6prefix_hash = write_through_poison(&self.ipv6prefix_hash);
        let mut ue_sm_list = write_through_poison(&self.ue_sm_list);
        let mut supi_sm_hash = write_through_poison(&self.supi_sm_hash);

        let existing_ue = supi_sm_hash
            .get(supi)
            .copied()
            .filter(|id| ue_sm_list.contains_key(id));
        let (ue_sm_id, ue_sm_added) = match existing_ue {
            Some(id) => (id, false),
            None => {
                if ue_sm_list.len() >= self.max_num_of_ue {
                    log::error!("Maximum number of UE SMs [{}] reached", self.max_num_of_ue);
                    return Err(SessCreateError::Limit);
                }
                let id = self.next_ue_sm_id.fetch_add(1, Ordering::SeqCst) as u64;
                supi_sm_hash.insert(supi.to_string(), id);
                ue_sm_list.insert(id, PcfUeSm::new(id, supi));
                log::debug!("[{supi}] PCF UE SM added (id={id})");
                (id, true)
            }
        };

        let colliding = sess_list
            .values()
            .find(|s| s.pcf_ue_sm_id == ue_sm_id && s.psi == psi)
            .cloned();
        let mut replaced = None;
        if let Some(old) = colliding {
            match (origination_ms, old.origination_ms) {
                (Some(new), Some(stored)) if new < stored => {
                    log::info!(
                        "[{ue}] SM policy create for PDU session {psi} refused: \
                         origination {new} ms is older than the existing association's \
                         {stored} ms (TS 29.512 §4.2.7)",
                        ue = log_ue(supi)
                    );
                    return Err(SessCreateError::LateOverlapping);
                }
                (Some(new), Some(stored))
                    if new == stored
                        && old.dnn.as_deref() == Some(dnn)
                        && old.s_nssai == *s_nssai =>
                {
                    return Ok(SessCreated {
                        sess: old,
                        replaced: None,
                        reused: true,
                    });
                }
                _ => {
                    // Locally delete the existing association (NOTE 2). The UE SM
                    // stays: the new session joins it below.
                    sess_list.remove(&old.id);
                    sm_policy_id_hash.remove(&old.sm_policy_id);
                    remove_address(&mut ipv4addr_hash, &old.ipv4addr, old.id);
                    if let Some(prefix) = &old.ipv6prefix_string {
                        remove_address(&mut ipv6prefix_hash, prefix, old.id);
                    }
                    if let Some(ue_sm) = ue_sm_list.get_mut(&ue_sm_id) {
                        ue_sm.sess_ids.retain(|&sid| sid != old.id);
                    }
                    log::info!(
                        "[{ue}] SM policy create for PDU session {psi} replaces association \
                         {} (TS 29.512 §4.2.7)",
                        old.sm_policy_id,
                        ue = log_ue(supi)
                    );
                    replaced = Some(old);
                }
            }
        }

        let inserted = self.sess_insert_locked(
            &mut sess_list,
            &mut sm_policy_id_hash,
            &mut ue_sm_list,
            ue_sm_id,
            psi,
        );
        let Some((mut sess, _)) = inserted else {
            // Session limit (the old one, if any, is already gone, so a replacement
            // never hits it). A UE SM added for this create goes again.
            if ue_sm_added {
                ue_sm_list.remove(&ue_sm_id);
                supi_sm_hash.remove(supi);
            }
            return Err(SessCreateError::Limit);
        };
        sess.origination_ms = origination_ms;
        sess.dnn = Some(dnn.to_string());
        sess.s_nssai = s_nssai.clone();
        if let Some(stored) = sess_list.get_mut(&sess.id) {
            stored.origination_ms = origination_ms;
            stored.dnn = sess.dnn.clone();
            stored.s_nssai = sess.s_nssai.clone();
        }
        drop((
            sess_list,
            sm_policy_id_hash,
            ipv4addr_hash,
            ipv6prefix_hash,
            ue_sm_list,
            supi_sm_hash,
        ));
        // The replaced association's app sessions, outside the session guards in
        // the canonical sess_list -> app_list order (as `sess_remove_inner`).
        let replaced = replaced.map(|old| {
            let apps = self.app_remove_all_for_sess(old.id);
            (old, apps)
        });
        self.persist();
        Ok(SessCreated {
            sess,
            replaced,
            reused: false,
        })
    }

    /// The body of [`Self::sess_add`], under the caller's guards. Returns the
    /// session and whether it was added (`false`: an existing one was reused).
    fn sess_insert_locked(
        &self,
        sess_list: &mut HashMap<u64, PcfSess>,
        sm_policy_id_hash: &mut HashMap<String, u64>,
        ue_sm_list: &mut HashMap<u64, PcfUeSm>,
        pcf_ue_sm_id: u64,
        psi: u8,
    ) -> Option<(PcfSess, bool)> {
        // A PDU session is identified by (UE SM, PSI): TS 29.512 §4.2.2.2 makes
        // the SM policy association one-per-PDU-session, so a repeat create for
        // the same pair is the SAME session, not a second one. Without this a
        // retransmitted or replayed SmPolicyCreate minted a fresh id and a fresh
        // sm_policy_id on every call, so `ue_sm.sess_ids` grew without bound and
        // the older sessions became unreachable by (ue_sm, psi) while still
        // holding an entry in `sm_policy_id_hash` — a leak that also made
        // `sess_find_by_psi` answer with whichever duplicate hashing happened to
        // reach first.
        //
        // Scanned inline rather than via `sess_find_by_psi`, which read-locks
        // `sess_list`: std `RwLock` is not reentrant, so calling it while the
        // write guard above is held would deadlock (the same hazard the six
        // documented inversion fixes in this file exist for).
        if let Some(existing) = sess_list
            .values()
            .find(|s| s.pcf_ue_sm_id == pcf_ue_sm_id && s.psi == psi)
            .cloned()
        {
            log::debug!(
                "[ue_sm_id={pcf_ue_sm_id}, psi={psi}] PCF session already exists (id={}) — \
                 reusing rather than minting a duplicate",
                existing.id
            );
            // Nothing mutated, so no persist: the snapshot is already correct.
            return Some((existing, false));
        }

        // The UE SM must still exist (#892): it goes with its last session,
        // so a caller that resolved it before a concurrent delete removed it
        // would otherwise add a session with no parent. The SBI create uses
        // `sess_add_for_supi`, which resolves it under these same guards.
        if !ue_sm_list.contains_key(&pcf_ue_sm_id) {
            log::debug!(
                "[ue_sm_id={pcf_ue_sm_id}, psi={psi}] PCF UE SM is gone; not adding a session"
            );
            return None;
        }

        if sess_list.len() >= self.max_num_of_sess {
            log::error!(
                "Maximum number of sessions [{}] reached",
                self.max_num_of_sess
            );
            return None;
        }

        let id = self.next_sess_id.fetch_add(1, Ordering::SeqCst) as u64;
        let sess = PcfSess::new(id, pcf_ue_sm_id, psi);

        sm_policy_id_hash.insert(sess.sm_policy_id.clone(), id);
        sess_list.insert(id, sess.clone());

        // Add session ID to UE SM (present: checked above, guards still held).
        if let Some(ue_sm) = ue_sm_list.get_mut(&pcf_ue_sm_id) {
            ue_sm.sess_ids.push(id);
        }

        log::debug!("[ue_sm_id={pcf_ue_sm_id}, psi={psi}] PCF session added (id={id})");
        Some((sess, true))
    }

    /// Remove a session, dropping its AF app sessions without telling their AFs.
    /// Only for a session that cannot have any (the UAV-refusal path removes a
    /// session it has just created); otherwise use
    /// [`Self::sess_remove_with_apps`] and `app::terminate_af_app_sessions`.
    pub(crate) fn sess_remove(&self, id: u64) -> Option<PcfSess> {
        self.sess_remove_with_apps(id).map(|(sess, _apps)| sess)
    }

    /// `Self::sess_remove`, also returning the AF app sessions removed with
    /// it. Only the caller whose removal succeeded gets them, so two concurrent
    /// removals of one session cannot both notify its AFs (#767 review).
    #[must_use = "the removed app sessions must be terminated toward their AFs (TS 29.514 §4.2.5.3)"]
    pub fn sess_remove_with_apps(&self, id: u64) -> Option<(PcfSess, Vec<PcfApp>)> {
        let removed = self.sess_remove_inner(id);
        if removed.is_some() {
            // Persisted after the app cascade, so the snapshot cannot contain app
            // sessions whose parent session is already gone.
            self.persist();
        }
        removed
    }

    /// The removal without the persist, for cascades that persist once at the end.
    fn sess_remove_inner(&self, id: u64) -> Option<(PcfSess, Vec<PcfApp>)> {
        // The five guards are scoped so they DROP before persisting: persist ->
        // snapshot read-locks sess_list and ue_sm_list, and std RwLock is not
        // reentrant, so persisting inside this block deadlocks (issue #66/#192).
        let sess = {
            // `write_through_poison`, not `.write().ok()?`: two of these five are
            // never touched by `sess_add`, so a poisoned one used to abort the
            // removal here having added nothing -- leaking the session and, from
            // then on, every session (#338).
            let mut sess_list = write_through_poison(&self.sess_list);
            let mut sm_policy_id_hash = write_through_poison(&self.sm_policy_id_hash);
            let mut ipv4addr_hash = write_through_poison(&self.ipv4addr_hash);
            let mut ipv6prefix_hash = write_through_poison(&self.ipv6prefix_hash);
            let mut ue_sm_list = write_through_poison(&self.ue_sm_list);
            // After ue_sm_list: the canonical primary-list-first order of
            // `ue_sm_add` / `ue_sm_find_by_supi`.
            let mut supi_sm_hash = write_through_poison(&self.supi_sm_hash);

            // The ONLY `None` this function may return: the session was not there.
            let sess = sess_list.remove(&id)?;
            // #2854: a repeat of its removals ends now, not at the end of its pause.
            sess.sm_removal_retry.session_ended();
            // nextgsim#465: a released session's override cap goes with it.
            #[cfg(feature = "ambr-override")]
            crate::ambr_override::forget(&sess.sm_policy_id);
            sm_policy_id_hash.remove(&sess.sm_policy_id);
            remove_address(&mut ipv4addr_hash, &sess.ipv4addr, id);
            if let Some(prefix) = &sess.ipv6prefix_string {
                remove_address(&mut ipv6prefix_hash, prefix, id);
            }
            // Remove session ID from UE SM, and the UE SM itself with its last
            // session (#892): nothing else ever removed it, so the list grew by
            // one per SUPI ever served and the state store kept them across
            // restarts. Done under the same guards as the session removal, so a
            // concurrent create either sees the session (and keeps the UE SM)
            // or finds no UE SM and adds a fresh one; `sess_add` refuses a
            // UE SM that is gone, so no session is left without its parent.
            // A UE SM with no sessions has no AF app sessions either: those
            // hang off sessions and go with them (the caller terminates them).
            if let Some(ue_sm) = ue_sm_list.get_mut(&sess.pcf_ue_sm_id) {
                ue_sm.sess_ids.retain(|&sid| sid != id);
                if ue_sm.sess_ids.is_empty() {
                    let supi = ue_sm.supi.clone();
                    ue_sm_list.remove(&sess.pcf_ue_sm_id);
                    if supi_sm_hash.get(&supi) == Some(&sess.pcf_ue_sm_id) {
                        supi_sm_hash.remove(&supi);
                    }
                    log::debug!(
                        "[{supi}] PCF UE SM removed with its last session (id={})",
                        sess.pcf_ue_sm_id
                    );
                }
            }
            sess
        };
        // Remove all apps for this session. Outside the block: it takes app_list,
        // and the canonical order is sess_list before app_list -- which held here
        // would be an inversion the moment app_remove_all_for_sess grew a
        // sess_list access.
        let apps = self.app_remove_all_for_sess(id);
        log::debug!("[psi={}] PCF session removed (id={})", sess.psi, id);
        Some((sess, apps))
    }

    /// Remove every session of a UE through the full session removal, so the
    /// sm_policy_id / UE-address indexes and the AF app sessions go with them,
    /// and return those app sessions for the caller to terminate (#767 review:
    /// this used to drop the sessions from `sess_list` only, leaking the index
    /// entries and leaving the apps orphaned with no AF told).
    fn sess_remove_all_for_ue(&self, pcf_ue_sm_id: u64) -> Vec<PcfApp> {
        // Through the poison (#344): this is the cascade `ue_sm_remove` relies on,
        // and `ue_sm_remove` is already poison-tolerant (#338). Giving up here
        // stranded every session of a UE whose removal had just succeeded.
        let sess_ids: Vec<u64> = read_through_poison(&self.sess_list)
            .values()
            .filter(|s| s.pcf_ue_sm_id == pcf_ue_sm_id)
            .map(|s| s.id)
            .collect();
        sess_ids
            .into_iter()
            .filter_map(|id| self.sess_remove_inner(id))
            .flat_map(|(_sess, apps)| apps)
            .collect()
    }

    /// Every session, by id (nextgsim#465: the controller's poll, and the
    /// start-up restore of demo-capped sessions).
    pub fn sess_all(&self) -> Vec<PcfSess> {
        let sess_list = read_through_poison(&self.sess_list);
        let mut all: Vec<PcfSess> = sess_list.values().cloned().collect();
        all.sort_by_key(|s| s.id);
        all
    }

    /// #1527: every session `pred` accepts, under one read of the session list (a
    /// scan, bounded by `max_num_of_sess`), ordered by id.
    pub fn sess_find_all(&self, pred: impl Fn(&PcfSess) -> bool) -> Vec<PcfSess> {
        let sess_list = read_through_poison(&self.sess_list);
        let mut found: Vec<PcfSess> = sess_list.values().filter(|s| pred(s)).cloned().collect();
        found.sort_by_key(|s| s.id);
        found
    }

    /// The smPolicyIds of the sessions `pred` accepts, ordered by session id. Copies
    /// nothing else of them, unlike [`Self::sess_find_all`].
    pub fn sm_policy_ids(&self, pred: impl Fn(&PcfSess) -> bool) -> Vec<String> {
        let sess_list = read_through_poison(&self.sess_list);
        let mut found: Vec<&PcfSess> = sess_list.values().filter(|s| pred(s)).collect();
        found.sort_by_key(|s| s.id);
        found.iter().map(|s| s.sm_policy_id.clone()).collect()
    }

    /// The oldest session `pred` accepts: its id and smPolicyId.
    pub fn sess_first(&self, pred: impl Fn(&PcfSess) -> bool) -> Option<(u64, String)> {
        read_through_poison(&self.sess_list)
            .values()
            .filter(|s| pred(s))
            .min_by_key(|s| s.id)
            .map(|s| (s.id, s.sm_policy_id.clone()))
    }

    /// Of the smPolicyIds in `asked`, those of no session (#2870).
    pub fn sm_policies_ended(&self, asked: Vec<String>) -> Vec<String> {
        // Lock order: sess_list before sm_policy_id_hash, as everywhere.
        let sess_list = read_through_poison(&self.sess_list);
        let hash = read_through_poison(&self.sm_policy_id_hash);
        let lives = |policy: &String| {
            hash.get(policy)
                .is_some_and(|id| sess_list.contains_key(id))
        };
        asked.into_iter().filter(|policy| !lives(policy)).collect()
    }

    /// Of the BSF binding ids in `asked`, those no session holds (#3009).
    pub fn bsf_bindings_not_held(&self, asked: &[String]) -> Vec<String> {
        let mut left: std::collections::HashSet<&str> = asked.iter().map(String::as_str).collect();
        for sess in read_through_poison(&self.sess_list).values() {
            if let Some(id) = &sess.binding.id {
                left.remove(id.as_str());
            }
        }
        asked
            .iter()
            .filter(|id| left.contains(id.as_str()))
            .cloned()
            .collect()
    }

    pub fn sess_find_by_id(&self, id: u64) -> Option<PcfSess> {
        let sess_list = read_through_poison(&self.sess_list);
        sess_list.get(&id).cloned()
    }

    pub fn sess_find_by_sm_policy_id(&self, sm_policy_id: &str) -> Option<PcfSess> {
        // AB-BA: sess_list before sm_policy_id_hash (canonical primary-list-first).
        // sess_add/sess_remove take sess_list then sm_policy_id_hash, so a
        // hash-first read here inverts that order and deadlocks a concurrent
        // create/delete — this is the cycle the concurrent sm_policy_* handler
        // tests hit (the 2fbcae0 fix normalized only the list<->list edges).
        let sess_list = read_through_poison(&self.sess_list);
        let sm_policy_id_hash = read_through_poison(&self.sm_policy_id_hash);
        sm_policy_id_hash
            .get(sm_policy_id)
            .and_then(|&id| sess_list.get(&id).cloned())
    }

    pub fn sess_find_by_psi(&self, pcf_ue_sm_id: u64, psi: u8) -> Option<PcfSess> {
        let sess_list = read_through_poison(&self.sess_list);
        sess_list
            .values()
            .find(|s| s.pcf_ue_sm_id == pcf_ue_sm_id && s.psi == psi)
            .cloned()
    }

    pub fn sess_find_by_ipv4addr(&self, ipv4addr_string: &str) -> Option<PcfSess> {
        if let Ok(addr) = ipv4addr_string.parse::<std::net::Ipv4Addr>() {
            let ipv4addr = u32::from(addr);
            // AB-BA: sess_list before ipv4addr_hash (canonical primary-list-first;
            // sess_remove/sess_update take sess_list then ipv4addr_hash).
            let sess_list = read_through_poison(&self.sess_list);
            let ipv4addr_hash = read_through_poison(&self.ipv4addr_hash);
            return ipv4addr_hash
                .get(&ipv4addr)
                .and_then(|&id| sess_list.get(&id).cloned());
        }
        None
    }

    /// Find the session whose IPv6 prefix CONTAINS `ue_ipv6` (TS 29.514
    /// `AppSessionContextReqData.ueIpv6` is a full address, while a session is
    /// allocated a prefix).
    ///
    /// A scan rather than a hash lookup: `ipv6prefix_hash` is keyed by the exact
    /// prefix string, which cannot answer a containment question — an AF sending
    /// `2001:db8::1` would miss a session holding `2001:db8::/64`. Sessions per
    /// PCF are bounded by `max_num_of_sess`, so the scan is bounded too.
    pub fn sess_find_by_ipv6_ue_addr(&self, ue_ipv6: &str) -> Option<PcfSess> {
        let addr: std::net::Ipv6Addr = ue_ipv6.parse().ok()?;
        let octets = addr.octets();
        let sess_list = read_through_poison(&self.sess_list);
        sess_list
            .values()
            .find(|sess| match sess.ipv6prefix {
                Some((len, prefix)) => ipv6_prefix_contains(&prefix, len, &octets),
                None => false,
            })
            .cloned()
    }

    pub fn sess_find_by_ipv6addr(&self, ipv6prefix_string: &str) -> Option<PcfSess> {
        // AB-BA: sess_list before ipv6prefix_hash (canonical primary-list-first;
        // sess_remove/sess_update take sess_list then ipv6prefix_hash).
        let sess_list = read_through_poison(&self.sess_list);
        let ipv6prefix_hash = read_through_poison(&self.ipv6prefix_hash);
        ipv6prefix_hash
            .get(ipv6prefix_string)
            .and_then(|&id| sess_list.get(&id).cloned())
    }

    /// Change one stored session in place under the session-list lock, and persist.
    /// `None` when there is no such session.
    ///
    /// #1453: for a read-modify-write that must not interleave with another writer
    /// of the same field, which a `sess_find_by_id` + [`sess_update`](Self::sess_update)
    /// pair can (each copies the whole session). A changed UE address is indexed
    /// anew (#2847); `f` must not change `sm_policy_id`, whose hash it bypasses.
    /// `f` runs under the session-list lock, so it must not use the context.
    pub fn sess_modify<T>(&self, id: u64, f: impl FnOnce(&mut PcfSess) -> T) -> Option<T> {
        let out = {
            let mut sess_list = write_through_poison(&self.sess_list);
            sess_list.get_mut(&id).map(|sess| {
                let (v4, v6) = (sess.ipv4addr, sess.ipv6prefix_string.clone());
                let out = f(sess);
                self.reindex_address(v4, v6.as_deref(), sess);
                out
            })
        };
        if out.is_some() {
            self.persist();
        }
        out
    }

    /// The address hashes brought in line with `sess`, which had `v4` and `v6`
    /// before. The caller holds the session-list write lock (canonical order:
    /// `sess_list`, `ipv4addr_hash`, `ipv6prefix_hash`).
    fn reindex_address(&self, v4: u32, v6: Option<&str>, sess: &PcfSess) {
        if v4 != sess.ipv4addr {
            let mut hash = write_through_poison(&self.ipv4addr_hash);
            remove_address(&mut hash, &v4, sess.id);
            if sess.ipv4addr != 0 {
                hash.insert(sess.ipv4addr, sess.id);
            }
        }
        if v6 != sess.ipv6prefix_string.as_deref() {
            let mut hash = write_through_poison(&self.ipv6prefix_hash);
            if let Some(old) = v6 {
                remove_address(&mut hash, old, sess.id);
            }
            if let Some(new) = &sess.ipv6prefix_string {
                hash.insert(new.clone(), sess.id);
            }
        }
    }

    /// #1877 (R27 on #1976): store a BSF binding on session `id`, only if it still
    /// exists and still serves `sm_policy_id`, without writing anything else back
    /// (a find-then-`sess_update` of a clone overwrote a policy update made in
    /// between). Under the same `sess_list` write lock `sess_remove` takes, so it is
    /// ordered against a delete. Whether it was stored.
    pub fn sess_set_binding(
        &self,
        id: u64,
        sm_policy_id: &str,
        resource_uri: &str,
        binding_id: &str,
    ) -> bool {
        let stored = {
            let mut sess_list = write_through_poison(&self.sess_list);
            match sess_list.get_mut(&id) {
                Some(sess) if sess.sm_policy_id == sm_policy_id => {
                    sess.binding.store(resource_uri, binding_id);
                    true
                }
                _ => false,
            }
        };
        if stored {
            self.persist();
        }
        stored
    }

    /// Forget BSF binding `binding_id` of session `id`. `false` when the session is gone,
    /// serves another policy or holds another binding.
    pub fn sess_forget_binding(&self, id: u64, sm_policy_id: &str, binding_id: &str) -> bool {
        let forgotten = {
            let mut sess_list = write_through_poison(&self.sess_list);
            let held = |s: &&mut PcfSess| {
                s.sm_policy_id == sm_policy_id && s.binding.id.as_deref() == Some(binding_id)
            };
            sess_list
                .get_mut(&id)
                .filter(held)
                .map(|sess| sess.binding.clear())
                .is_some()
        };
        if forgotten {
            self.persist();
        }
        forgotten
    }

    /// Replace the whole stored session: only for one no other task can reach yet,
    /// a change made since `sess` was read is undone. Else
    /// [`sess_modify`](Self::sess_modify) (#2847).
    pub fn sess_update(&self, sess: &PcfSess) -> bool {
        let updated = self.sess_update_locked(sess);
        // Guards dropped inside the helper -- see sess_remove.
        if updated {
            self.persist();
        }
        updated
    }

    /// The lock-holding half of [`sess_update`](Self::sess_update). Split out so
    /// the guards are released by returning, which is what lets the caller
    /// persist without deadlocking.
    fn sess_update_locked(&self, sess: &PcfSess) -> bool {
        {
            let mut sess_list = write_through_poison(&self.sess_list);
            if let Some(existing) = sess_list.get_mut(&sess.id) {
                self.reindex_address(
                    existing.ipv4addr,
                    existing.ipv6prefix_string.as_deref(),
                    sess,
                );
                *existing = sess.clone();
                return true;
            }
        }
        false
    }

    pub fn sessions_number_by_snssai_and_dnn(
        &self,
        pcf_ue_sm_id: u64,
        s_nssai: &SNssai,
        dnn: &str,
    ) -> usize {
        // Through the poison (#344): 0 here reads as "this UE has no session on
        // this DNN", which is the answer that lets a duplicate through.
        read_through_poison(&self.sess_list)
            .values()
            .filter(|s| {
                s.pcf_ue_sm_id == pcf_ue_sm_id
                    && &s.s_nssai == s_nssai
                    && s.dnn.as_deref() == Some(dnn)
            })
            .count()
    }

    // App session management

    pub fn app_add(&self, sess_id: u64) -> Option<PcfApp> {
        // Canonical lock order is sess_list before app_list: sess_remove holds
        // sess_list then takes app_list (via app_remove_all_for_sess), so
        // app_add/app_remove MUST take sess_list first too — acquiring app_list
        // then sess_list here would deadlock against a concurrent sess_remove
        // (AB-BA lock inversion).
        let mut sess_list = write_through_poison(&self.sess_list);
        let mut app_list = write_through_poison(&self.app_list);
        let mut app_session_id_hash = write_through_poison(&self.app_session_id_hash);

        let id = self.next_app_id.fetch_add(1, Ordering::SeqCst) as u64;
        let app = PcfApp::new(id, sess_id);

        app_session_id_hash.insert(app.app_session_id.clone(), id);
        app_list.insert(id, app.clone());

        // Add app ID to session
        if let Some(sess) = sess_list.get_mut(&sess_id) {
            sess.app_ids.push(id);
        }

        log::debug!("[sess_id={sess_id}] PCF app added (id={id})");
        drop((sess_list, app_list, app_session_id_hash));
        self.persist();
        Some(app)
    }

    pub fn app_remove(&self, id: u64) -> Option<PcfApp> {
        self.app_remove_with(id, |_, _| ()).map(|(app, _)| app)
    }

    /// Remove an app session, with `f` applied to it and to its PDU session under
    /// the same locks (#2847): what it installed goes with it, so that no other
    /// request of the AF can install more in between. The second value is what `f`
    /// returned; `None` when the PDU session is gone.
    pub fn app_remove_with<T>(
        &self,
        id: u64,
        f: impl FnOnce(&PcfApp, &mut PcfSess) -> T,
    ) -> Option<(PcfApp, Option<T>)> {
        // Canonical lock order: sess_list before app_list (see app_add).
        // Poison-tolerant (#338): see `write_through_poison`.
        let mut sess_list = write_through_poison(&self.sess_list);
        let mut app_list = write_through_poison(&self.app_list);
        let mut app_session_id_hash = write_through_poison(&self.app_session_id_hash);

        let app = app_list.remove(&id)?;
        app_session_id_hash.remove(&app.app_session_id);
        let out = sess_list.get_mut(&app.sess_id).map(|sess| {
            let out = f(&app, sess);
            sess.app_ids.retain(|&aid| aid != id);
            out
        });
        log::debug!("PCF app removed (id={id})");
        drop((sess_list, app_list, app_session_id_hash));
        self.persist();
        Some((app, out))
    }

    /// The ids of the app sessions `pred` accepts.
    pub fn app_ids(&self, pred: impl Fn(&PcfApp) -> bool) -> Vec<u64> {
        let app_list = read_through_poison(&self.app_list);
        let found = app_list.values().filter(|a| pred(a));
        found.map(|a| a.id).collect()
    }

    /// Change an app session and the PDU session it is bound to in one step
    /// (#2847), and persist. `None` when either is gone. `f` runs under both list
    /// locks, so it must not use the context, nor change what
    /// [`sess_modify`](Self::sess_modify) says it must not, nor an address.
    pub fn app_sess_modify<T>(
        &self,
        app_id: u64,
        f: impl FnOnce(&mut PcfApp, &mut PcfSess) -> T,
    ) -> Option<T> {
        let out = {
            // Canonical lock order: sess_list before app_list (see app_add).
            let mut sess_list = write_through_poison(&self.sess_list);
            let mut app_list = write_through_poison(&self.app_list);
            let app = app_list.get_mut(&app_id)?;
            let sess = sess_list.get_mut(&app.sess_id)?;
            f(app, sess)
        };
        self.persist();
        Some(out)
    }

    /// Remove a session's apps and return them. The `app_session_id_hash`
    /// entries go too (#767 review: they used to be left behind forever).
    fn app_remove_all_for_sess(&self, sess_id: u64) -> Vec<PcfApp> {
        // Through the poison (#344): the cascade `sess_remove` (already
        // poison-tolerant, #338) relies on. See sess_remove_all_for_ue.
        // Canonical order: app_list before app_session_id_hash (see app_remove).
        let mut app_list = write_through_poison(&self.app_list);
        let mut app_session_id_hash = write_through_poison(&self.app_session_id_hash);
        let app_ids: Vec<u64> = app_list
            .values()
            .filter(|a| a.sess_id == sess_id)
            .map(|a| a.id)
            .collect();
        app_ids
            .into_iter()
            .filter_map(|id| app_list.remove(&id))
            .inspect(|app| {
                app_session_id_hash.remove(&app.app_session_id);
            })
            .collect()
    }

    pub fn app_find_by_id(&self, id: u64) -> Option<PcfApp> {
        let app_list = read_through_poison(&self.app_list);
        app_list.get(&id).cloned()
    }

    /// The app sessions bound to the PDU session `sess_id` (nextgsim#798).
    #[cfg(feature = "demo-d442f-geofence-policy")]
    pub fn apps_of_sess(&self, sess_id: u64) -> Vec<PcfApp> {
        read_through_poison(&self.app_list)
            .values()
            .filter(|a| a.sess_id == sess_id)
            .cloned()
            .collect()
    }

    pub fn app_find_by_app_session_id(&self, app_session_id: &str) -> Option<PcfApp> {
        // AB-BA: app_list before app_session_id_hash (canonical primary-list-first;
        // app_add/app_remove take sess_list then app_list then app_session_id_hash).
        let app_list = read_through_poison(&self.app_list);
        let app_session_id_hash = read_through_poison(&self.app_session_id_hash);
        app_session_id_hash
            .get(app_session_id)
            .and_then(|&id| app_list.get(&id).cloned())
    }

    /// Replace the whole stored app session; as [`sess_update`](Self::sess_update),
    /// else [`app_modify`](Self::app_modify) (#2847).
    pub fn app_update(&self, app: &PcfApp) -> bool {
        self.app_modify(app.id, |stored| *stored = app.clone())
            .is_some()
    }

    /// Change one stored app session in place, and persist (#2847; as
    /// [`sess_modify`](Self::sess_modify)). `None` when there is no such app session.
    pub fn app_modify<T>(&self, id: u64, f: impl FnOnce(&mut PcfApp) -> T) -> Option<T> {
        let out = write_through_poison(&self.app_list).get_mut(&id).map(f);
        if out.is_some() {
            self.persist();
        }
        out
    }

    /// NFProfile `load` gauge reported to the NRF (TS 29.510 §5.2.2.3.2).
    ///
    /// #344 asked whether a load gauge may report "unknown", by analogy with the
    /// UPF's `load: 0` (#325). The question does not arise once the counts are read
    /// through the poison: the length is knowable, so there is nothing to report as
    /// unknown and no `Option` to plumb through the NRF profile builder.
    ///
    /// Note #344's own text says `sess_count()` feeds this. It does not -- this
    /// reads `ue_am_list` and `ue_sm_list` directly -- but the defect it describes
    /// was real at those two lines: `unwrap_or(0)` on a poisoned list made a PCF
    /// serving live associations advertise `load: 0` to the NRF, permanently, and
    /// an SMF doing load-aware selection would pick it every time.
    pub fn get_load(&self) -> i32 {
        let ue_am_count = read_through_poison(&self.ue_am_list).len();
        let ue_sm_count = read_through_poison(&self.ue_sm_list).len();
        let total = ue_am_count + ue_sm_count;
        let max = self.max_num_of_ue * 2;
        if max == 0 {
            return 0;
        }
        ((total * 100) / max) as i32
    }

    pub fn ue_am_count(&self) -> usize {
        read_through_poison(&self.ue_am_list).len()
    }

    pub fn ue_sm_count(&self) -> usize {
        read_through_poison(&self.ue_sm_list).len()
    }

    pub fn sess_count(&self) -> usize {
        read_through_poison(&self.sess_list).len()
    }

    pub fn app_count(&self) -> usize {
        read_through_poison(&self.app_list).len()
    }
}

impl Default for PcfContext {
    fn default() -> Self {
        Self::new()
    }
}

/// Global PCF context (thread-safe singleton)
static GLOBAL_PCF_CONTEXT: std::sync::OnceLock<Arc<RwLock<PcfContext>>> =
    std::sync::OnceLock::new();

/// Get the global PCF context
pub fn pcf_self() -> Arc<RwLock<PcfContext>> {
    GLOBAL_PCF_CONTEXT
        .get_or_init(|| Arc::new(RwLock::new(PcfContext::new())))
        .clone()
}

/// Initialize the global PCF context
pub fn pcf_context_init(max_ue: usize, max_sess: usize) {
    let ctx = pcf_self();
    write_through_poison(&ctx).init(max_ue, max_sess);
    // #1621 review M1: a fresh context has discovered no UDR yet.
    crate::sbi_path::forget_udr();
}

/// Finalize the global PCF context
pub fn pcf_context_final() {
    let ctx = pcf_self();
    write_through_poison(&ctx).fini();
}

/// Get instance load (for NF instance load reporting)
///
/// Through the poison at the OUTER lock too (#344): the inner counts being honest
/// is no use if this wrapper still answers 0 for the whole process.
pub fn pcf_instance_get_load() -> i32 {
    let ctx = pcf_self();
    // Guard bound rather than used inline: a temporary in the tail expression
    // outlives `ctx`, which the borrow checker rejects.
    let context = read_through_poison(&ctx);
    context.get_load()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #767 review: removing a session returns its apps to the one caller that
    /// removed it and clears their app_session_id index; removing a UE goes
    /// through the full session removal, so its sessions' indexes and apps go
    /// too, and the apps come back for the AF to be told.
    #[test]
    fn session_and_ue_removal_hand_back_their_apps_and_leave_no_index() {
        let mut ctx = PcfContext::new();
        ctx.init(64, 64);
        let ue = ctx.ue_sm_add("imsi-001010000000767").expect("ue_sm");
        let s1 = ctx.sess_add(ue.id, 5).expect("sess 1");
        let s2 = ctx.sess_add(ue.id, 6).expect("sess 2");
        let a1 = ctx.app_add(s1.id).expect("app 1");
        let a2 = ctx.app_add(s2.id).expect("app 2");
        let s2_policy = ctx.sess_find_by_id(s2.id).unwrap().sm_policy_id;

        let (_, apps) = ctx
            .sess_remove_with_apps(s1.id)
            .expect("first removal wins");
        assert_eq!(apps.iter().map(|a| a.id).collect::<Vec<_>>(), vec![a1.id]);
        assert!(
            ctx.sess_remove_with_apps(s1.id).is_none(),
            "a second removal gets nothing"
        );
        assert!(!read_through_poison(&ctx.app_session_id_hash).contains_key(&a1.app_session_id));

        let (_, apps) = ctx.ue_sm_remove_with_apps(ue.id).expect("ue removal");
        assert_eq!(apps.iter().map(|a| a.id).collect::<Vec<_>>(), vec![a2.id]);
        assert_eq!(ctx.sess_count(), 0);
        assert_eq!(ctx.app_count(), 0);
        assert!(read_through_poison(&ctx.app_session_id_hash).is_empty());
        assert!(ctx.sess_find_by_sm_policy_id(&s2_policy).is_none());
        assert!(read_through_poison(&ctx.sm_policy_id_hash).is_empty());
    }

    /// #338: a poisoned auxiliary index must not turn a removal into a silent no-op.
    ///
    /// This is the mechanism behind the flake #338 filed, and it is a CORRECTNESS
    /// defect rather than a test artefact — which is the fork #338's last criterion
    /// asks to be decided before fixing.
    ///
    /// `ipv6prefix_hash` is chosen deliberately: `sess_add` does not touch it, so a
    /// create SUCCEEDS while the compensating `sess_remove` on the UAV refusal path
    /// used to abort before reaching `sess_list.remove` and return `None` having
    /// removed nothing. The caller cannot tell that from "was not there", because
    /// both are `None`. And a poisoned lock stays poisoned for the life of the
    /// process, so from the first panic onward EVERY removal leaked — ordinary
    /// SM-policy deletes included.
    ///
    /// A LOCAL `PcfContext` is used, never `pcf_self()`: poisoning is permanent, so
    /// poisoning the process-global here would break every sibling test in the
    /// binary — which is precisely how this defect surfaced in the first place.
    #[test]
    fn a_poisoned_index_does_not_turn_a_removal_into_a_silent_no_op() {
        let mut ctx = PcfContext::new();
        ctx.init(64, 64);
        let ue = ctx.ue_sm_add("imsi-001010000000999").expect("ue_sm");
        let sess = ctx.sess_add(ue.id, 7).expect("sess");
        assert_eq!(ctx.sess_count(), 1, "precondition: the session was created");

        // Poison ONE index that `sess_add` never acquires, the way a panicking
        // sibling does: hold its write guard and unwind.
        let joined = std::thread::scope(|s| {
            s.spawn(|| {
                let _held = ctx.ipv6prefix_hash.write().unwrap();
                panic!("deliberate: poison ipv6prefix_hash");
            })
            .join()
        });
        assert!(joined.is_err(), "the poisoning thread must have panicked");
        assert!(
            ctx.ipv6prefix_hash.is_poisoned(),
            "precondition: the index is poisoned"
        );

        assert!(
            ctx.sess_remove(sess.id).is_some(),
            "a poisoned INDEX must not make the removal report 'was not there'"
        );
        assert_eq!(
            ctx.sess_count(),
            0,
            "the session must be gone: reporting the removal while leaving the record \
             is how a refused UAV create leaked one session per attempt, and then every \
             later delete leaked too, until max_num_of_sess refused all creates"
        );
    }

    /// Poison one lock the way a panicking sibling does, and assert it happened.
    ///
    /// Always on a LOCAL `PcfContext`, never `pcf_self()`: poisoning is permanent,
    /// so poisoning the process-global would break every sibling test in the binary
    /// — which is how the #338 defect surfaced in the first place.
    fn poison<T: Send + Sync>(lock: &RwLock<T>) {
        let joined = std::thread::scope(|s| {
            s.spawn(|| {
                let _held = lock.write().unwrap();
                panic!("deliberate: poison a context lock");
            })
            .join()
        });
        assert!(joined.is_err(), "the poisoning thread must have panicked");
        assert!(lock.is_poisoned(), "precondition: the lock is poisoned");
    }

    /// #344, the lookup family: a poisoned lock must not turn a live record into a
    /// false "not found".
    ///
    /// This is the read-side of #338. `.read().ok()?` returned `None`, which the
    /// caller cannot tell from "was never there" — so an SBI handler 404s a session
    /// that is sitting in the map, the SMF is told its association does not exist,
    /// it deletes nothing, and the record leaks. Permanently, because poison is
    /// permanent.
    #[test]
    fn a_poisoned_lock_does_not_turn_a_lookup_into_a_false_404() {
        let mut ctx = PcfContext::new();
        ctx.init(64, 64);
        let ue = ctx.ue_sm_add("imsi-001010000000111").expect("ue_sm");
        let sess = ctx.sess_add(ue.id, 3).expect("sess");
        let policy_id = sess.sm_policy_id.clone();
        assert!(
            !policy_id.is_empty(),
            "precondition: the session has a policy id"
        );

        poison(&ctx.sess_list);

        let found = ctx
            .sess_find_by_id(sess.id)
            .expect("a poisoned list must not answer 'not found' for a live session");
        assert_eq!(found.id, sess.id);
        assert_eq!(
            ctx.sess_find_by_sm_policy_id(&policy_id).map(|s| s.id),
            Some(sess.id),
            "the indexed lookup must resolve too: this is the one an SBI handler uses"
        );
        assert_eq!(
            ctx.ue_sm_find_by_supi("imsi-001010000000111").map(|u| u.id),
            Some(ue.id),
            "a sibling family reading through the same poison must also resolve"
        );
    }

    /// #344, the add family: a poisoned INDEX must not fail the create.
    ///
    /// `sm_policy_id_hash` is chosen because `sess_add` takes it while the caller's
    /// preceding `ue_sm_add` does not, so the create is the first operation to meet
    /// the poison — the mirror of the index choice in the #338 removal test.
    #[test]
    fn a_poisoned_index_does_not_fail_an_add() {
        let mut ctx = PcfContext::new();
        ctx.init(64, 64);
        let ue = ctx.ue_sm_add("imsi-001010000000222").expect("ue_sm");

        poison(&ctx.sm_policy_id_hash);

        let sess = ctx
            .sess_add(ue.id, 9)
            .expect("a poisoned index must not fail the create");
        assert_eq!(ctx.sess_count(), 1);
        assert_eq!(
            ctx.sess_find_by_sm_policy_id(&sess.sm_policy_id)
                .map(|s| s.id),
            Some(sess.id),
            "the index written through the poison must still resolve"
        );
    }

    /// #344's load question: a poisoned list must not make the PCF advertise
    /// `load: 0` while it is serving associations.
    ///
    /// Same shape as the UPF's `load: 0` (#325), and the reason "may a load gauge
    /// report unknown?" needs no answer: read through the poison and the count is
    /// knowable, so there is nothing to report as unknown.
    #[test]
    fn a_poisoned_list_does_not_make_the_load_gauge_report_zero() {
        let mut ctx = PcfContext::new();
        ctx.init(2, 4); // max_num_of_ue = 2 -> denominator 4
        ctx.ue_am_add("imsi-001010000000331").expect("am");
        ctx.ue_am_add("imsi-001010000000332").expect("am");
        assert_eq!(ctx.get_load(), 50, "precondition: 2 of 4 slots");

        poison(&ctx.ue_am_list);

        assert_eq!(
            ctx.ue_am_count(),
            2,
            "the count must come through the poison, not answer 0"
        );
        assert_eq!(
            ctx.get_load(),
            50,
            "a PCF serving associations must not advertise load: 0 to the NRF"
        );
    }

    /// #344, the site the issue does not name and the worst consequence in the
    /// file: a poisoned list must not be PERSISTED as an empty array.
    ///
    /// `snapshot`'s helper read each list with `.unwrap_or_default()`, so a poisoned
    /// list serialised as `[]` and the very next `persist` wrote that over a good
    /// snapshot. Every record in that list was then gone from disk as well as
    /// unreadable in memory — permanent, silent data loss, and exactly what #66's
    /// "never overwrite what you could not read" rule exists to prevent (it guarded
    /// an unreadable FILE; nothing guarded an unreadable LIST).
    #[test]
    fn a_poisoned_list_is_not_persisted_as_an_empty_snapshot() {
        let path = temp_state_path("poisoned-snapshot");
        let ctx = ctx_with_state(&path);
        let ue_sm = ctx.ue_sm_add("imsi-001010000000441").expect("sm");
        let sess = ctx.sess_add(ue_sm.id, 4).expect("sess");
        let doc: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).expect("read")).expect("json");
        assert_eq!(
            doc["sessions"].as_array().map(Vec::len),
            Some(1),
            "precondition: the session reached the snapshot"
        );

        poison(&ctx.sess_list);

        // Any later mutation re-persists. This one does not touch sess_list at all,
        // so before the fix the session was collateral damage of an unrelated write.
        ctx.ue_am_add("imsi-001010000000442").expect("am");

        let doc: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).expect("read")).expect("json");
        let sessions = doc["sessions"]
            .as_array()
            .expect("sessions must still be an array");
        assert_eq!(
            sessions.len(),
            1,
            "a poisoned list must not be written out as empty: {doc}"
        );
        assert_eq!(
            sessions[0]["id"].as_u64(),
            Some(sess.id),
            "and it must be the same session"
        );

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn test_pcf_context_new() {
        let ctx = PcfContext::new();
        assert!(!ctx.is_initialized());
        assert_eq!(ctx.ue_am_count(), 0);
        assert_eq!(ctx.ue_sm_count(), 0);
        assert_eq!(ctx.sess_count(), 0);
    }

    #[test]
    fn test_pcf_context_init_fini() {
        let mut ctx = PcfContext::new();
        ctx.init(100, 200);
        assert!(ctx.is_initialized());
        ctx.fini();
        assert!(!ctx.is_initialized());
    }

    /// #2841: a re-registration makes the new association before it deletes the old.
    #[test]
    fn deleting_a_replaced_am_association_keeps_the_new_one_2841() {
        let mut ctx = PcfContext::new();
        ctx.init(16, 16);
        let supi = "imsi-001010000002841";
        let old = ctx.ue_am_add(supi).expect("old");
        let new = ctx.ue_am_add(supi).expect("new");
        ctx.ue_am_remove(old.id).expect("removed");
        assert_eq!(ctx.ue_am_find_by_supi(supi).map(|a| a.id), Some(new.id));
        ctx.ue_am_remove(new.id).expect("removed");
        assert!(ctx.ue_am_find_by_supi(supi).is_none());
    }

    #[test]
    fn test_ue_am_add_remove() {
        let mut ctx = PcfContext::new();
        ctx.init(100, 200);

        let ue_am = ctx.ue_am_add("imsi-001010000000001").unwrap();
        assert_eq!(ue_am.supi, "imsi-001010000000001");
        assert_eq!(ctx.ue_am_count(), 1);

        let found = ctx.ue_am_find_by_supi("imsi-001010000000001");
        assert!(found.is_some());

        ctx.ue_am_remove(ue_am.id);
        assert_eq!(ctx.ue_am_count(), 0);
    }

    #[test]
    fn test_ue_sm_add_remove() {
        let mut ctx = PcfContext::new();
        ctx.init(100, 200);

        let ue_sm = ctx.ue_sm_add("imsi-001010000000001").unwrap();
        assert_eq!(ue_sm.supi, "imsi-001010000000001");
        assert_eq!(ctx.ue_sm_count(), 1);

        ctx.ue_sm_remove(ue_sm.id);
        assert_eq!(ctx.ue_sm_count(), 0);
    }

    #[test]
    fn test_sess_add_remove() {
        let mut ctx = PcfContext::new();
        ctx.init(100, 200);

        let ue_sm = ctx.ue_sm_add("imsi-001010000000001").unwrap();
        let sess = ctx.sess_add(ue_sm.id, 1).unwrap();
        assert_eq!(sess.psi, 1);
        assert_eq!(ctx.sess_count(), 1);

        let found = ctx.sess_find_by_psi(ue_sm.id, 1);
        assert!(found.is_some());

        ctx.sess_remove(sess.id);
        assert_eq!(ctx.sess_count(), 0);
    }

    #[test]
    fn test_app_add_remove() {
        let mut ctx = PcfContext::new();
        ctx.init(100, 200);

        let ue_sm = ctx.ue_sm_add("imsi-001010000000001").unwrap();
        let sess = ctx.sess_add(ue_sm.id, 1).unwrap();
        let app = ctx.app_add(sess.id).unwrap();
        assert_eq!(ctx.app_count(), 1);

        ctx.app_remove(app.id);
        assert_eq!(ctx.app_count(), 0);
    }

    #[test]
    fn test_sess_ipv4_lookup() {
        let mut ctx = PcfContext::new();
        ctx.init(100, 200);

        let ue_sm = ctx.ue_sm_add("imsi-001010000000001").unwrap();
        let mut sess = ctx.sess_add(ue_sm.id, 1).unwrap();
        sess.set_ipv4addr("10.45.0.1");
        ctx.sess_update(&sess);

        let found = ctx.sess_find_by_ipv4addr("10.45.0.1");
        assert!(found.is_some());
        assert_eq!(found.unwrap().psi, 1);
    }

    // ── durable state (issue #66/#192) ───────────────────────────────────────

    /// Unique snapshot path per test so parallel runs cannot collide.
    fn temp_state_path(tag: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!(
            "nextgcore-pcf-state-{}-{tag}-{nanos}.json",
            std::process::id()
        ))
    }

    fn ctx_with_state(path: &std::path::Path) -> PcfContext {
        let mut ctx = PcfContext::new();
        ctx.init(100, 200);
        ctx.set_state_file(path.to_path_buf())
            .expect("arming a fresh state file must succeed");
        ctx
    }

    // ── #1992: restored ownerless records lapse under production ──

    fn ctx_with_state_lapsing(path: &std::path::Path) -> PcfContext {
        let mut ctx = PcfContext::new();
        ctx.init(100, 200);
        ctx.set_state_file_with(path.to_path_buf(), true)
            .expect("arming the state file");
        ctx
    }

    /// #1992 (R32 on #1988): an ownerless (pre-#1937) record restored under
    /// production gets a lapse 24 h out, written back at once, so a second
    /// restart does not move it later; an owned record gets none.
    /// REVERT-VERIFIED: with `set_state_file_with` not persisting after a cap,
    /// the second restart re-caps from its own clock and the lapse moves later.
    #[test]
    fn a_restored_ownerless_record_gets_a_lapse_that_does_not_move_1992() {
        let path = temp_state_path("lapse-1992");
        let (ue_am, _, sess, app) = {
            let ctx = ctx_with_state(&path);
            populate(&ctx)
        };
        let first = ctx_with_state_lapsing(&path);
        let until = |c: &PcfContext| {
            (
                c.ue_am_find_by_id(ue_am.id).and_then(|r| r.ownerless_until),
                c.sess_find_by_id(sess.id).and_then(|r| r.ownerless_until),
                c.app_find_by_id(app.id).and_then(|r| r.ownerless_until),
            )
        };
        let (am1, sess1, app1) = until(&first);
        let now = unix_now_secs();
        for t in [am1, sess1, app1] {
            let t = t.expect("an ownerless record gets a lapse");
            assert!(t > now && t <= now + OWNERLESS_LAPSE_SECS, "{t} vs {now}");
        }
        drop(first);
        std::thread::sleep(std::time::Duration::from_millis(1100));
        let second = ctx_with_state_lapsing(&path);
        assert_eq!(
            until(&second),
            (am1, sess1, app1),
            "the lapse does not move later"
        );
        // An owned record gets none.
        let ctx = ctx_with_state(&temp_state_path("lapse-owned-1992"));
        let mut am = ctx.ue_am_add("imsi-001010000091992").unwrap();
        am.owner = Some("aaaaaaaa-1992-4000-8000-0000000000a1".into());
        ctx.ue_am_update(&am);
        let mut kept = None;
        let (keep, capped) = restored_lapse(&am.owner, &mut kept, now, true);
        assert!(keep && !capped && kept.is_none());
        let _ = std::fs::remove_file(&path);
    }

    /// #1992: a record whose lapse has passed is not restored, and the sweep
    /// removes one that lapses while the PCF runs (an app session with its SM
    /// policy). REVERT-VERIFIED: with `restored_lapse` keeping a passed lapse,
    /// the lapsed AM policy is restored; with the sweep a no-op, the running
    /// one stays.
    #[test]
    fn a_lapsed_ownerless_record_is_removed_1992() {
        let path = temp_state_path("lapsed-1992");
        let (ue_am, _, sess, app) = {
            let ctx = ctx_with_state(&path);
            let made = populate(&ctx);
            let mut am = made.0.clone();
            am.ownerless_until = Some(1);
            ctx.ue_am_update(&am);
            made
        };
        let restored = ctx_with_state_lapsing(&path);
        assert!(
            restored.ue_am_find_by_id(ue_am.id).is_none(),
            "a passed lapse is not restored"
        );
        assert!(restored.sess_find_by_id(sess.id).is_some());
        // The session lapses while running: the sweep removes it and its app.
        let until = restored
            .sess_find_by_id(sess.id)
            .unwrap()
            .ownerless_until
            .unwrap();
        assert_eq!(restored.sweep_lapsed_ownerless(until - 1), 0, "not yet");
        assert!(restored.sweep_lapsed_ownerless(until) >= 1);
        assert!(restored.sess_find_by_id(sess.id).is_none());
        assert!(restored.app_find_by_id(app.id).is_none());
        let _ = std::fs::remove_file(&path);
    }

    // ── #193: an association the PCF cannot restore ──

    /// A `sessions` record that fails TYPED deserialisation still yields the
    /// SMF's `notificationUri` and the resource id, because the file is valid JSON.
    ///
    /// That salvage is the whole basis of the boot-time termination: without it
    /// the PCF knows an association is unusable and has no way to say so.
    #[test]
    fn an_unrestorable_association_yields_a_salvaged_callback_and_resource_id() {
        let path = temp_state_path("unrestorable-assoc");
        // `psi` is a u8 on `PcfSess`, so a string fails deserialisation while the
        // object stays perfectly good JSON -- what a schema move looks like.
        let doc = serde_json::json!({
            "version": PcfContext::SNAPSHOT_VERSION,
            "ueAms": [],
            "ueSms": [],
            "sessions": [{
                "sm_policy_id": "pol-193-1",
                "psi": "not-a-number",
                "notification_uri": "http://smf.example/callbacks/sm-policy"
            }],
            "apps": [],
            "eventSubs": []
        });
        std::fs::write(&path, serde_json::to_string(&doc).expect("json")).expect("write snapshot");

        let ctx = ctx_with_state(&path);
        let pending = ctx.take_unrestorable_associations();

        assert_eq!(pending.len(), 1, "the skipped association must be recorded");
        assert_eq!(pending[0].sm_policy_id.as_deref(), Some("pol-193-1"));
        assert_eq!(
            pending[0].notification_uri.as_deref(),
            Some("http://smf.example/callbacks/sm-policy"),
            "the callback must be SALVAGED from the raw record, or the SMF cannot be told"
        );
        assert!(
            pending[0].reason.contains("could not be restored"),
            "the reason carries the deserialisation error, reason was {:?}",
            pending[0].reason
        );
        let _ = std::fs::remove_file(&path);
    }

    /// The list is DRAINED: a second read is empty, so a later boot cannot
    /// terminate an association the SMF released long ago.
    #[test]
    fn unrestorable_associations_are_taken_once() {
        let path = temp_state_path("unrestorable-assoc-once");
        let doc = serde_json::json!({
            "version": PcfContext::SNAPSHOT_VERSION,
            "sessions": [{
                "sm_policy_id": "pol-193-2",
                "psi": "not-a-number",
                "notification_uri": "http://smf.example/callbacks/sm-policy"
            }]
        });
        std::fs::write(&path, serde_json::to_string(&doc).expect("json")).expect("write snapshot");

        let ctx = ctx_with_state(&path);
        assert_eq!(ctx.take_unrestorable_associations().len(), 1);
        assert!(
            ctx.take_unrestorable_associations().is_empty(),
            "the list must be drained, not re-read"
        );
        let _ = std::fs::remove_file(&path);
    }

    /// A well-formed snapshot queues nothing. Without this, "record the failures"
    /// could be satisfied by a version that records every record.
    #[test]
    fn a_readable_snapshot_queues_no_unrestorable_association() {
        let path = temp_state_path("unrestorable-assoc-clean");
        let sess_id = {
            let ctx = ctx_with_state(&path);
            let (_, _, sess, _) = populate(&ctx);
            ctx.persist();
            sess.sm_policy_id
        };

        let restored = ctx_with_state(&path);

        assert!(
            restored.take_unrestorable_associations().is_empty(),
            "every record read cleanly, so nothing is unrestorable"
        );
        assert!(
            restored.sess_find_by_sm_policy_id(&sess_id).is_some(),
            "precondition: the association really did restore"
        );
        let _ = std::fs::remove_file(&path);
    }

    /// Populate one of everything, with the nested trees filled in so a round
    /// trip exercises more than the top level.
    fn populate(ctx: &PcfContext) -> (PcfUeAm, PcfUeSm, PcfSess, PcfApp) {
        let mut ue_am = ctx.ue_am_add("imsi-001010000000001").expect("am");
        ue_am.gpsi = Some("msisdn-491700000001".to_string());
        ue_am.access_type = AccessType::NonThreeGppAccess;
        ue_am.rat_type = RatType::Eutra;
        ue_am.subscribed_ue_ambr = Some(Ambr {
            uplink: "1 Gbps".to_string(),
            downlink: "2 Gbps".to_string(),
        });
        ue_am.generate_default_ursp_rules();
        assert!(ctx.ue_am_update(&ue_am));

        let ue_sm = ctx.ue_sm_add("imsi-001010000000001").expect("sm");
        let mut sess = ctx.sess_add(ue_sm.id, 5).expect("sess");
        sess.dnn = Some("internet".to_string());
        sess.pdu_session_type = PduSessionType::Ipv4v6;
        sess.s_nssai = SNssai {
            sst: 1,
            sd: Some(0x0a_bc_de),
        };
        sess.binding.store("http://bsf/pcfBindings/b1", "b1");
        sess.subscribed_default_qos = Some(SubscribedDefaultQos {
            five_qi: 9,
            priority_level: 8,
            arp_priority_level: 7,
            arp_preempt_cap: true,
            arp_preempt_vuln: false,
        });
        assert!(sess.set_ipv4addr("10.45.0.7"));
        assert!(sess.set_ipv6prefix("2001:db8::/64"));
        assert!(ctx.sess_update(&sess));

        let app = ctx.app_add(sess.id).expect("app");
        // Re-read so the callers see the stored (index-consistent) copies.
        (
            ctx.ue_am_find_by_id(ue_am.id).expect("am stored"),
            ctx.ue_sm_find_by_id(ue_sm.id).expect("sm stored"),
            ctx.sess_find_by_id(sess.id).expect("sess stored"),
            ctx.app_find_by_id(app.id).expect("app stored"),
        )
    }

    /// **Issue #192, the acceptance criterion.** All four primary lists survive a
    /// simulated restart with their nested trees intact.
    #[test]
    fn associations_survive_a_restart() {
        let path = temp_state_path("restart");
        let (ue_am, ue_sm, sess, app) = {
            let ctx = ctx_with_state(&path);
            populate(&ctx)
        };

        let restored = ctx_with_state(&path);
        assert_eq!(restored.ue_am_count(), 1);
        assert_eq!(restored.ue_sm_count(), 1);
        assert_eq!(restored.sess_count(), 1);
        assert_eq!(restored.app_count(), 1);

        let r_am = restored.ue_am_find_by_id(ue_am.id).expect("am back");
        assert_eq!(r_am.supi, "imsi-001010000000001");
        assert_eq!(r_am.gpsi.as_deref(), Some("msisdn-491700000001"));
        assert_eq!(r_am.access_type, AccessType::NonThreeGppAccess);
        assert_eq!(r_am.rat_type, RatType::Eutra);
        assert_eq!(r_am.association_id, ue_am.association_id);
        assert_eq!(
            r_am.subscribed_ue_ambr.as_ref().map(|a| a.uplink.as_str()),
            Some("1 Gbps")
        );
        assert_eq!(r_am.ursp_rules.len(), 3, "the URSP tree must survive");
        assert_eq!(
            r_am.ursp_rules[0].route_selection_descriptors[0].pdu_session_type,
            Some(PduSessionType::Ipv4v6)
        );
        assert_eq!(
            r_am.ursp_rules[2].traffic_descriptors[0].s_nssai,
            Some(SNssai { sst: 4, sd: None })
        );

        let r_sess = restored.sess_find_by_id(sess.id).expect("sess back");
        assert_eq!(r_sess.psi, 5);
        assert_eq!(r_sess.dnn.as_deref(), Some("internet"));
        assert_eq!(r_sess.pdu_session_type, PduSessionType::Ipv4v6);
        assert_eq!(
            r_sess.s_nssai,
            SNssai {
                sst: 1,
                sd: Some(0x0a_bc_de)
            }
        );
        assert_eq!(r_sess.sm_policy_id, sess.sm_policy_id);
        assert!(
            r_sess.binding.is_associated(),
            "the BSF binding must survive"
        );
        assert_eq!(r_sess.binding.id.as_deref(), Some("b1"));
        assert_eq!(
            r_sess.subscribed_default_qos.as_ref().map(|q| q.five_qi),
            Some(9)
        );
        assert_eq!(r_sess.ipv4addr, sess.ipv4addr);
        assert_eq!(r_sess.pcf_ue_sm_id, ue_sm.id);

        let r_sm = restored.ue_sm_find_by_id(ue_sm.id).expect("sm back");
        assert_eq!(
            r_sm.sess_ids,
            vec![sess.id],
            "the parent's session list must survive, or is_last_session lies"
        );
        let r_app = restored.app_find_by_id(app.id).expect("app back");
        assert_eq!(r_app.app_session_id, app.app_session_id);
        assert_eq!(r_app.sess_id, sess.id);

        let _ = std::fs::remove_file(&path);
    }

    /// **The #192 BSF criterion, generalised.** A restored record must be
    /// discoverable by the *same query* that found it before the restart — for
    /// every one of the six lookup paths, not just the primary key.
    ///
    /// The seven secondary indexes are rebuilt from the primary lists rather than
    /// persisted, so this is what proves the rebuild covers them all. Revert-verified:
    /// dropping any one index insert from `restore_from` fails exactly its assertion.
    #[test]
    fn every_lookup_index_is_rebuilt_after_a_restart() {
        let path = temp_state_path("indexes");
        let (ue_am, ue_sm, sess, app) = {
            let ctx = ctx_with_state(&path);
            populate(&ctx)
        };

        let r = ctx_with_state(&path);

        // ue_am_list: supi_am_hash, association_id_hash
        assert_eq!(
            r.ue_am_find_by_supi("imsi-001010000000001").map(|u| u.id),
            Some(ue_am.id),
            "supi_am_hash"
        );
        assert_eq!(
            r.ue_am_find_by_association_id(&ue_am.association_id)
                .map(|u| u.id),
            Some(ue_am.id),
            "association_id_hash"
        );
        // ue_sm_list: supi_sm_hash
        assert_eq!(
            r.ue_sm_find_by_supi("imsi-001010000000001").map(|u| u.id),
            Some(ue_sm.id),
            "supi_sm_hash"
        );
        // sess_list: sm_policy_id_hash, ipv4addr_hash, ipv6prefix_hash
        assert_eq!(
            r.sess_find_by_sm_policy_id(&sess.sm_policy_id)
                .map(|s| s.id),
            Some(sess.id),
            "sm_policy_id_hash -- the SMF's resource URI resolves through this"
        );
        assert_eq!(
            r.sess_find_by_ipv4addr("10.45.0.7").map(|s| s.id),
            Some(sess.id),
            "ipv4addr_hash"
        );
        assert_eq!(
            r.sess_find_by_ipv6addr("2001:db8::/64").map(|s| s.id),
            Some(sess.id),
            "ipv6prefix_hash"
        );
        // app_list: app_session_id_hash
        assert_eq!(
            r.app_find_by_app_session_id(&app.app_session_id)
                .map(|a| a.id),
            Some(app.id),
            "app_session_id_hash"
        );
        // And the non-indexed scan still works.
        assert_eq!(
            r.sess_find_by_psi(ue_sm.id, 5).map(|s| s.id),
            Some(sess.id),
            "sess_find_by_psi"
        );

        let _ = std::fs::remove_file(&path);
    }

    /// A create request for the collision tests: DNN `internet`, S-NSSAI 1.
    fn req(supi: &str, psi: u8, origination_ms: Option<i64>) -> SessCreateRequest<'_> {
        SessCreateRequest {
            supi,
            psi,
            dnn: "internet",
            s_nssai: SNssai { sst: 1, sd: None },
            origination_ms,
        }
    }

    /// TS 29.512 §4.2.7: a create colliding with an existing association for the
    /// same SUPI and PDU session id is accepted only if more recent (or if
    /// either has no origination timestamp), replacing the old one locally with
    /// its AF app sessions handed back; an older one is refused; an equal one is
    /// the same request again.
    ///
    /// Revert-verified: without the older-timestamp refusal this test fails.
    #[test]
    fn a_colliding_create_follows_the_origination_timestamp() {
        let mut ctx = PcfContext::new();
        ctx.init(64, 64);
        let supi = "imsi-001010000000742";
        let first = ctx
            .sess_create_for_supi(&req(supi, 5, Some(1_000)))
            .expect("first");
        assert!(first.replaced.is_none() && !first.reused);
        let first = first.sess;
        let app = ctx.app_add(first.id).expect("app");

        // Older: refused, and the existing association is untouched.
        assert_eq!(
            ctx.sess_create_for_supi(&req(supi, 5, Some(999)))
                .unwrap_err(),
            SessCreateError::LateOverlapping
        );
        assert_eq!(
            ctx.sess_find_by_sm_policy_id(&first.sm_policy_id)
                .map(|s| s.id),
            Some(first.id)
        );
        assert_eq!(ctx.app_count(), 1);

        // Equal: the same request again; the same association, nothing replaced.
        let again = ctx
            .sess_create_for_supi(&req(supi, 5, Some(1_000)))
            .expect("equal");
        assert!(again.reused && again.replaced.is_none());
        assert_eq!(again.sess.id, first.id);

        // Newer: accepted, and the old one is gone with its app session.
        let newer = ctx
            .sess_create_for_supi(&req(supi, 5, Some(1_001)))
            .expect("newer");
        let (old, apps) = newer.replaced.expect("replaced");
        assert_eq!(old.id, first.id);
        assert_eq!(apps.iter().map(|a| a.id).collect::<Vec<_>>(), vec![app.id]);
        assert_ne!(newer.sess.id, first.id);
        assert_eq!(newer.sess.origination_ms, Some(1_001));
        assert!(ctx.sess_find_by_sm_policy_id(&first.sm_policy_id).is_none());
        assert_eq!(ctx.app_count(), 0);
        assert_eq!(ctx.sess_count(), 1);
        assert_eq!(ctx.ue_sm_count(), 1, "the UE SM stays for the new session");
        assert_eq!(
            ctx.ue_sm_find_by_supi(supi).map(|u| u.sess_ids),
            Some(vec![newer.sess.id])
        );

        // Either timestamp absent: accepted as more recent, both ways round.
        let no_new = ctx
            .sess_create_for_supi(&req(supi, 5, None))
            .expect("no new ts");
        assert_eq!(no_new.replaced.map(|(o, _)| o.id), Some(newer.sess.id));
        let no_old = ctx
            .sess_create_for_supi(&req(supi, 5, Some(1)))
            .expect("no stored ts");
        assert_eq!(no_old.replaced.map(|(o, _)| o.id), Some(no_new.sess.id));
        assert_eq!(ctx.sess_count(), 1);

        // Another PDU session id of the same UE never collides.
        let other = ctx
            .sess_create_for_supi(&req(supi, 6, Some(0)))
            .expect("psi 6");
        assert!(other.replaced.is_none());
        assert_eq!(ctx.sess_count(), 2);
    }

    /// #980 review: an equal timestamp is a retransmission only when the request
    /// is the same session: a different DNN or S-NSSAI is a new request, and
    /// replaces the association like a more recent one.
    #[test]
    fn an_equal_timestamp_with_a_different_body_is_a_new_request() {
        let mut ctx = PcfContext::new();
        ctx.init(64, 64);
        let supi = "imsi-001010000000745";
        let first = ctx
            .sess_create_for_supi(&req(supi, 5, Some(7)))
            .expect("first")
            .sess;
        assert_eq!(first.dnn.as_deref(), Some("internet"), "recorded at create");

        let other_dnn = SessCreateRequest {
            dnn: "ims",
            ..req(supi, 5, Some(7))
        };
        let created = ctx.sess_create_for_supi(&other_dnn).expect("other dnn");
        assert!(!created.reused);
        assert_eq!(created.replaced.map(|(o, _)| o.id), Some(first.id));

        let other_slice = SessCreateRequest {
            s_nssai: SNssai {
                sst: 1,
                sd: Some(0x010203),
            },
            ..other_dnn.clone()
        };
        let again = ctx.sess_create_for_supi(&other_slice).expect("other slice");
        assert!(!again.reused);
        assert_eq!(again.replaced.map(|(o, _)| o.id), Some(created.sess.id));

        let same = ctx.sess_create_for_supi(&other_slice).expect("same again");
        assert!(same.reused && same.replaced.is_none());
        assert_eq!(same.sess.id, again.sess.id);
    }

    /// §4.2.7 race-safety: concurrent colliding creates with distinct
    /// timestamps leave exactly one association, carrying the most recent
    /// timestamp, whatever the arrival order.
    #[test]
    fn concurrent_colliding_creates_keep_the_most_recent() {
        let mut ctx = PcfContext::new();
        ctx.init(64, 64);
        let ctx = std::sync::Arc::new(ctx);
        let clock = std::sync::Arc::new(std::sync::atomic::AtomicI64::new(1));
        let supi = "imsi-001010000000743";
        let threads: Vec<_> = (0..8)
            .map(|_| {
                let (ctx, clock) = (std::sync::Arc::clone(&ctx), std::sync::Arc::clone(&clock));
                std::thread::spawn(move || {
                    for _ in 0..200 {
                        let ts = clock.fetch_add(1, Ordering::SeqCst);
                        match ctx.sess_create_for_supi(&req(supi, 5, Some(ts))) {
                            Ok(_) | Err(SessCreateError::LateOverlapping) => {}
                            Err(e) => panic!("{e:?}"),
                        }
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().expect("thread");
        }
        let max = clock.load(Ordering::SeqCst) - 1;
        assert_eq!(ctx.sess_count(), 1);
        let ue = ctx.ue_sm_find_by_supi(supi).expect("ue sm");
        let sess = ctx.sess_find_by_psi(ue.id, 5).expect("the association");
        assert_eq!(sess.origination_ms, Some(max));
        assert_eq!(ue.sess_ids, vec![sess.id]);
    }

    /// #892: a UE SM goes with its last session, and only then; its SUPI index
    /// entry goes with it, and the SUPI gets a fresh UE SM on its next create.
    ///
    /// Revert-verified: without the removal in `sess_remove_inner` the count
    /// stays 1.
    #[test]
    fn a_ue_sm_goes_with_its_last_session() {
        let mut ctx = PcfContext::new();
        ctx.init(64, 64);
        let supi = "imsi-001010000000892";
        let s1 = ctx.sess_add_for_supi(supi, 5).expect("sess 1");
        let s2 = ctx.sess_add_for_supi(supi, 6).expect("sess 2");
        assert_eq!(s1.pcf_ue_sm_id, s2.pcf_ue_sm_id, "one UE SM per SUPI");
        let ue_id = s1.pcf_ue_sm_id;

        let _ = ctx.sess_remove_with_apps(s1.id).expect("s1");
        assert_eq!(ctx.ue_sm_count(), 1, "one session left: the UE SM stays");
        assert_eq!(
            ctx.ue_sm_find_by_supi(supi).map(|u| u.sess_ids),
            Some(vec![s2.id])
        );

        let _ = ctx.sess_remove_with_apps(s2.id).expect("s2");
        assert_eq!(ctx.ue_sm_count(), 0, "the last session took the UE SM");
        assert!(ctx.ue_sm_find_by_supi(supi).is_none());
        assert!(read_through_poison(&ctx.supi_sm_hash).is_empty());

        let again = ctx.sess_add_for_supi(supi, 5).expect("fresh session");
        assert_ne!(
            again.pcf_ue_sm_id, ue_id,
            "a removed UE SM id is not reused"
        );
        assert_eq!(ctx.ue_sm_count(), 1);
    }

    /// #892: a session is never added under a UE SM that is gone (a caller that
    /// resolved it before a concurrent delete took it), and a create refused at
    /// the session limit leaves no UE SM behind.
    #[test]
    fn sess_add_refuses_a_removed_ue_sm_and_a_refused_create_leaves_no_ue_sm() {
        let mut ctx = PcfContext::new();
        ctx.init(64, 1);
        let supi = "imsi-001010000000893";
        let s = ctx.sess_add_for_supi(supi, 5).expect("sess");
        assert_eq!(
            ctx.sess_add_for_supi(supi, 5).map(|r| r.id),
            Some(s.id),
            "a repeat create reuses the session"
        );
        let _ = ctx.sess_remove_with_apps(s.id).expect("removed");
        assert!(
            ctx.sess_add(s.pcf_ue_sm_id, 6).is_none(),
            "the UE SM went with its last session; no orphan session"
        );
        assert_eq!(ctx.sess_count(), 0);

        let _held = ctx
            .sess_add_for_supi("imsi-001010000000898", 5)
            .expect("fills the limit");
        assert!(ctx.sess_add_for_supi(supi, 5).is_none(), "session limit");
        assert!(
            ctx.ue_sm_find_by_supi(supi).is_none(),
            "the refused create took its new UE SM out again"
        );
        assert_eq!(ctx.ue_sm_count(), 1);
    }

    /// #892, race-safety: concurrent create/delete cycles for one SUPI never
    /// leave a session whose UE SM is gone, a UE SM with no session, or a SUPI
    /// index entry pointing at nothing, and no create is refused.
    #[test]
    fn concurrent_create_and_delete_for_one_supi_leave_a_consistent_context() {
        let mut ctx = PcfContext::new();
        ctx.init(64, 256);
        let ctx = std::sync::Arc::new(ctx);
        let supi = "imsi-001010000000894";
        let threads: Vec<_> = (0..8u8)
            .map(|t| {
                let ctx = std::sync::Arc::clone(&ctx);
                std::thread::spawn(move || {
                    for _ in 0..300 {
                        let sess = ctx
                            .sess_add_for_supi(supi, t + 1)
                            .expect("a create always lands, whatever deletes run beside it");
                        let _ = ctx.sess_remove_with_apps(sess.id).expect("own session");
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().expect("thread");
        }
        assert_eq!(ctx.sess_count(), 0);
        assert_eq!(ctx.ue_sm_count(), 0, "no UE SM outlived its sessions");
        assert!(read_through_poison(&ctx.supi_sm_hash).is_empty());
    }

    /// #892: a snapshot from before the fix kept a UE SM per SUPI ever served;
    /// restore drops the ones no session belongs to, and keeps their ids out
    /// of reuse.
    #[test]
    fn restore_drops_ue_sms_without_sessions() {
        let path = temp_state_path("ue-sm-prune");
        let (kept, dropped) = {
            let ctx = ctx_with_state(&path);
            let kept = ctx.ue_sm_add("imsi-001010000000895").expect("kept");
            ctx.sess_add(kept.id, 5).expect("sess");
            let dropped = ctx.ue_sm_add("imsi-001010000000896").expect("stale");
            (kept, dropped)
        };
        let r = ctx_with_state(&path);
        assert_eq!(r.ue_sm_count(), 1);
        assert_eq!(
            r.ue_sm_find_by_supi("imsi-001010000000895").map(|u| u.id),
            Some(kept.id)
        );
        assert!(r.ue_sm_find_by_supi("imsi-001010000000896").is_none());
        let fresh = r.ue_sm_add("imsi-001010000000897").expect("fresh");
        assert!(fresh.id > dropped.id, "a dropped id is not reused");
        let _ = std::fs::remove_file(&path);
    }

    /// **The substitution bug.** Every id allocator must resume above the restored
    /// maximum.
    ///
    /// Left at 1, the first association created after a restart takes an id a
    /// restored record already holds, and `HashMap::insert` SILENTLY REPLACES it —
    /// leaving the indexes pointing at a record for a different subscriber. That is
    /// data substitution rather than loss, and nothing logs it. Same class as
    /// #191's IP pool, once per allocator.
    ///
    /// Revert-verified: removing the allocator lift from `restore_from` fails this.
    #[test]
    fn id_allocators_do_not_collide_with_restored_records() {
        let path = temp_state_path("allocators");
        let (ue_am, ue_sm, sess, app) = {
            let ctx = ctx_with_state(&path);
            populate(&ctx)
        };

        let r = ctx_with_state(&path);

        // Each allocator, exercised by creating a fresh record of that kind.
        let new_am = r.ue_am_add("imsi-001010000000002").expect("new am");
        assert_ne!(new_am.id, ue_am.id, "UE AM id collided with a restored one");
        let new_sm = r.ue_sm_add("imsi-001010000000002").expect("new sm");
        assert_ne!(new_sm.id, ue_sm.id, "UE SM id collided");
        let new_sess = r.sess_add(new_sm.id, 6).expect("new sess");
        assert_ne!(new_sess.id, sess.id, "session id collided");
        let new_app = r.app_add(new_sess.id).expect("new app");
        assert_ne!(new_app.id, app.id, "app id collided");

        // Nothing restored was replaced, and both generations coexist.
        assert_eq!(r.ue_am_count(), 2);
        assert_eq!(r.ue_sm_count(), 2);
        assert_eq!(r.sess_count(), 2);
        assert_eq!(r.app_count(), 2);
        assert_eq!(
            r.ue_am_find_by_id(ue_am.id).map(|u| u.supi),
            Some("imsi-001010000000001".to_string()),
            "the restored association must still be itself, not the new subscriber"
        );
        assert_eq!(
            r.ue_am_find_by_supi("imsi-001010000000001").map(|u| u.id),
            Some(ue_am.id),
            "and its index entry must still resolve to it"
        );
        assert_eq!(
            r.sess_find_by_sm_policy_id(&sess.sm_policy_id)
                .map(|s| s.psi),
            Some(5)
        );

        let _ = std::fs::remove_file(&path);
    }

    /// The representation decision, pinned: the on-disk enum token is the TS
    /// 29.571 spelling, never the Rust variant name.
    ///
    /// A switch to `#[derive]` defaults would write `"NonThreeGppAccess"` and make
    /// every existing snapshot unreadable — and because the store refuses to
    /// overwrite what it cannot parse, that surfaces as pcfd FAILING STARTUP after
    /// an upgrade, at the operator's site rather than here.
    #[test]
    fn the_on_disk_enum_representation_is_the_ts_29571_token() {
        let path = temp_state_path("tokens");
        {
            let ctx = ctx_with_state(&path);
            populate(&ctx);
        }
        let raw = std::fs::read_to_string(&path).expect("snapshot written");
        let doc: serde_json::Value = serde_json::from_str(&raw).expect("valid JSON");

        assert_eq!(doc["ueAms"][0]["access_type"], "NON_3GPP_ACCESS");
        assert_eq!(doc["ueAms"][0]["rat_type"], "EUTRA");
        assert_eq!(doc["sessions"][0]["pdu_session_type"], "IPV4V6");
        assert_eq!(doc["version"], 1);
        for rust_name in [
            "NonThreeGppAccess",
            "ThreeGppAccess",
            "Eutra",
            "Ipv4v6",
            "Unstructured",
        ] {
            assert!(
                !raw.contains(rust_name),
                "{rust_name} is a Rust identifier and must not reach the snapshot"
            );
        }
        // The secondary indexes must NOT be in the document at all -- they are
        // derived, and persisting them is what allows index/list disagreement.
        for index in [
            "supi_am_hash",
            "association_id_hash",
            "supi_sm_hash",
            "sm_policy_id_hash",
            "ipv4addr_hash",
            "ipv6prefix_hash",
            "app_session_id_hash",
        ] {
            assert!(
                !raw.contains(index),
                "{index} is derived on restore and must not be persisted"
            );
        }

        let _ = std::fs::remove_file(&path);
    }

    /// The only test that can catch a representation change: every other one
    /// writes and reads with the same build, so it passes whatever the format is.
    /// This restores a snapshot literal committed in the source.
    ///
    /// If it fails, the format changed — restore compatibility, or bump
    /// `SNAPSHOT_VERSION` and accept that older snapshots stop loading. Do NOT
    /// regenerate this literal to make a failure go away; that IS the failure.
    #[test]
    fn a_committed_fixture_snapshot_still_loads() {
        const FIXTURE: &str = r#"{
          "version": 1,
          "ueAms": [{
            "id": 3,
            "association_id": "assoc-fixture",
            "supi": "imsi-001010000000001",
            "notification_uri": "http://amf/npcf-am-policy-notify",
            "gpsi": "msisdn-491700000001",
            "access_type": "NON_3GPP_ACCESS",
            "pei": null,
            "guami": {"plmn_id": {"mcc": "001", "mnc": "01"},
                      "amf_id": {"region": 1, "set": 2, "pointer": 3}},
            "rat_type": "EUTRA",
            "am_policy_control_features": 0,
            "subscribed_ue_ambr": {"uplink": "1 Gbps", "downlink": "2 Gbps"},
            "stream_id": null,
            "ursp_rules": [{
              "precedence": 1,
              "traffic_descriptors": [{
                "app_id": "ims", "ip_descriptor": null, "dnn": "ims",
                "s_nssai": {"sst": 1, "sd": null}, "connection_caps": "IMS"
              }],
              "route_selection_descriptors": [{
                "precedence": 1, "s_nssai": {"sst": 1, "sd": null}, "dnn": "ims",
                "pdu_session_type": "IPV4V6", "ssc_mode": 1,
                "access_type": ["3GPP_ACCESS"]
              }]
            }],
            "is_redcap": false,
            "snpn_nid": null
          }],
          "ueSms": [{"id": 4, "supi": "imsi-001010000000001",
                     "gpsi": null, "sess_ids": [7]}],
          "sessions": [{
            "id": 7,
            "sm_policy_id": "smpol-fixture",
            "binding": {"resource_uri": "http://bsf/pcfBindings/b1", "id": "b1"},
            "psi": 5,
            "pdu_session_type": "IPV4V6",
            "dnn": "internet",
            "full_dnn": null,
            "serving": {"presence": false, "plmn_id": {"mcc": "", "mnc": ""}},
            "home": {"presence": false, "plmn_id": {"mcc": "", "mnc": ""}},
            "notification_uri": null,
            "ipv4addr_string": "10.45.0.7",
            "ipv6prefix_string": "2001:db8::/64",
            "ipv4addr": 170721287,
            "ipv6prefix": null,
            "s_nssai": {"sst": 1, "sd": 703710},
            "smpolicycontrol_features": 0,
            "management_features": 0,
            "policyauthorization_features": 0,
            "subscribed_sess_ambr": null,
            "subscribed_default_qos": {"five_qi": 9, "priority_level": 8,
              "arp_priority_level": 7, "arp_preempt_cap": true,
              "arp_preempt_vuln": false},
            "app_ids": [9],
            "pcf_ue_sm_id": 4,
            "stream_id": null,
            "af_pcc_rules": [{
              "pcc_rule_id": "pcc-1",
              "precedence": 100,
              "flow_infos": [{"flow_description": "permit out ip from any to any",
                              "flow_direction": "BIDIRECTIONAL",
                              "pack_filt_id": "pf1"}],
              "qos_data": {"qos_id": "qos-1", "five_qi": 5, "maxbr_ul": null,
                           "maxbr_dl": null, "gbr_ul": null, "gbr_dl": null},
              "flow_status": "ENABLED_UPLINK"
            }]
          }],
          "apps": [{"id": 9, "app_session_id": "appsess-fixture",
                    "notif_uri": null, "sess_id": 7}],
          "nextIds": {"ueAm": 4, "ueSm": 5, "sess": 8, "app": 10}
        }"#;

        let path = temp_state_path("fixture");
        std::fs::write(&path, FIXTURE).expect("write fixture");
        let ctx = ctx_with_state(&path);

        let am = ctx
            .ue_am_find_by_id(3)
            .expect("the fixture UE AM must restore");
        assert_eq!(am.access_type, AccessType::NonThreeGppAccess);
        assert_eq!(am.rat_type, RatType::Eutra);
        assert_eq!(am.guami.amf_id.set, 2);
        assert_eq!(
            am.ursp_rules[0].traffic_descriptors[0].app_id.as_deref(),
            Some("ims")
        );
        assert_eq!(
            am.ursp_rules[0].route_selection_descriptors[0].access_type,
            Some(vec![AccessType::ThreeGppAccess])
        );

        let sess = ctx
            .sess_find_by_id(7)
            .expect("the fixture session must restore");
        assert_eq!(sess.pdu_session_type, PduSessionType::Ipv4v6);
        assert_eq!(
            sess.s_nssai,
            SNssai {
                sst: 1,
                sd: Some(703_710)
            }
        );
        assert_eq!(
            sess.af_pcc_rules.len(),
            1,
            "the AF PCC rule tree must restore"
        );
        assert_eq!(sess.af_pcc_rules[0].qos_data.five_qi, 5);
        assert_eq!(
            sess.af_pcc_rules[0].flow_status,
            crate::npcf_handler::FlowStatus::EnabledUplink,
            "FlowStatus round-trips through its own wire codec"
        );

        // Indexes rebuilt from the fixture, and allocators lifted clear of it.
        assert_eq!(
            ctx.sess_find_by_sm_policy_id("smpol-fixture").map(|s| s.id),
            Some(7)
        );
        assert_eq!(
            ctx.ue_am_find_by_association_id("assoc-fixture")
                .map(|u| u.id),
            Some(3)
        );
        assert_eq!(
            ctx.app_find_by_app_session_id("appsess-fixture")
                .map(|a| a.id),
            Some(9)
        );
        assert_eq!(
            ctx.sess_find_by_ipv4addr("10.45.0.7").map(|s| s.id),
            Some(7)
        );
        assert_ne!(ctx.ue_am_add("imsi-999").expect("new").id, 3);

        let _ = std::fs::remove_file(&path);
    }

    /// Removals are persisted, or a restart resurrects an association the peer
    /// explicitly deleted — and the PCF would then answer for a policy the SMF
    /// has torn down.
    ///
    /// Revert-verified: dropping the `persist()` from `sess_remove` fails the
    /// on-disk assertion below.
    #[test]
    fn a_deleted_association_is_not_resurrected_by_a_restart() {
        let path = temp_state_path("removal");
        let on_disk_ids = |key: &str| -> Vec<u64> {
            let raw = std::fs::read_to_string(&path).expect("snapshot exists");
            let doc: serde_json::Value = serde_json::from_str(&raw).expect("valid JSON");
            doc[key]
                .as_array()
                .expect("array")
                .iter()
                .map(|v| v["id"].as_u64().expect("id"))
                .collect()
        };

        let (keep_sess, drop_sess, ue_am) = {
            let ctx = ctx_with_state(&path);
            let ue_sm = ctx.ue_sm_add("imsi-001010000000001").expect("sm");
            let keep = ctx.sess_add(ue_sm.id, 1).expect("s1");
            let drop_s = ctx.sess_add(ue_sm.id, 2).expect("s2");
            let am = ctx.ue_am_add("imsi-001010000000001").expect("am");

            // Each removal must reach disk on its own -- checked immediately, so a
            // later write cannot cover for a missing persist.
            assert!(ctx.sess_remove(drop_s.id).is_some());
            assert_eq!(
                on_disk_ids("sessions"),
                vec![keep.id],
                "the session removal must reach disk by itself"
            );
            assert!(ctx.ue_am_remove(am.id).is_some());
            assert!(
                on_disk_ids("ueAms").is_empty(),
                "and likewise the AM association removal"
            );
            (keep, drop_s, am)
        };

        let r = ctx_with_state(&path);
        assert!(r.sess_find_by_id(keep_sess.id).is_some());
        assert!(
            r.sess_find_by_id(drop_sess.id).is_none(),
            "a deleted session must not come back"
        );
        assert!(r.ue_am_find_by_id(ue_am.id).is_none());
        assert!(
            r.sess_find_by_sm_policy_id(&drop_sess.sm_policy_id)
                .is_none(),
            "nor may its index entry be rebuilt from a resurrected record"
        );

        let _ = std::fs::remove_file(&path);
    }

    /// An unreadable snapshot is an error at startup, not a silent empty boot, and
    /// the file survives for recovery (issue #66/#190).
    #[test]
    fn a_corrupt_snapshot_fails_startup_and_survives() {
        let path = temp_state_path("corrupt");
        let original = r#"{"version": 1, "ueAms": [{"id": 1, "supi"#;
        std::fs::write(&path, original).expect("write");

        let mut ctx = PcfContext::new();
        ctx.init(100, 200);
        let err = ctx
            .set_state_file(path.clone())
            .expect_err("a corrupt snapshot must fail rather than boot empty");
        assert!(matches!(err, PcfStateError::Store(_)), "got {err:?}");
        assert_eq!(ctx.ue_am_count(), 0);

        // The store poisons itself, so a later mutation cannot overwrite the file.
        ctx.ue_am_add("imsi-001010000000009").expect("add");
        assert_eq!(
            std::fs::read_to_string(&path).expect("read"),
            original,
            "the unreadable snapshot must survive for recovery"
        );

        let _ = std::fs::remove_file(&path);
    }

    /// A snapshot from a NEWER build is refused rather than partially restored,
    /// and persisting is disabled even if the caller ignores the error.
    #[test]
    fn a_newer_snapshot_version_is_refused() {
        let path = temp_state_path("newer");
        let original = r#"{"version": 999, "ueAms": [], "somethingNew": 1}"#;
        std::fs::write(&path, original).expect("write");

        let mut ctx = PcfContext::new();
        ctx.init(100, 200);
        let err = ctx
            .set_state_file(path.clone())
            .expect_err("a newer snapshot must not be restored");
        assert!(
            matches!(
                err,
                PcfStateError::UnsupportedVersion {
                    found: 999,
                    supported: 1,
                    ..
                }
            ),
            "got {err:?}"
        );
        assert!(!ctx.state_is_enabled());
        ctx.ue_am_add("imsi-001010000000009").expect("add");
        assert_eq!(
            std::fs::read_to_string(&path).expect("read"),
            original,
            "the newer snapshot must survive untouched"
        );

        let _ = std::fs::remove_file(&path);
    }

    /// The shipped default: no state file means no file operations at all.
    #[test]
    fn without_a_state_file_nothing_is_persisted() {
        let mut ctx = PcfContext::new();
        ctx.init(100, 200);
        assert!(!ctx.state_is_enabled());
        let (_am, _sm, sess, app) = populate(&ctx);
        assert!(ctx.app_remove(app.id).is_some());
        assert!(ctx.sess_remove(sess.id).is_some());
        assert_eq!(ctx.sess_count(), 0);
    }

    /// **The shutdown trap.** `fini` clears every list, and pcfd runs background
    /// loops that can still reach a mutation during shutdown — so a persist
    /// reached after `fini` would write an empty snapshot over a good one and lose
    /// every live association.
    ///
    /// Revert-verified: removing the `StateStore::disabled()` from `fini` fails this.
    #[test]
    fn fini_cannot_overwrite_a_good_snapshot_with_an_empty_one() {
        let path = temp_state_path("fini");
        let mut ctx = ctx_with_state(&path);
        populate(&ctx);
        let good = std::fs::read_to_string(&path).expect("snapshot written");

        ctx.fini();
        assert_eq!(ctx.ue_am_count(), 0, "fini clears the lists");
        // Anything a background task might still reach must not write.
        ctx.ue_am_add("imsi-001010000000009");
        assert_eq!(
            std::fs::read_to_string(&path).expect("read"),
            good,
            "an emptied context must never be written over a good snapshot"
        );

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn test_analytics_policy_engine_no_adjustment() {
        let mut engine = AnalyticsPolicyEngine::new();
        let analytics = AnalyticsState {
            predicted_congestion: 0.3,
            qos_sustainability: 0.8,
            ..Default::default()
        };
        let result = engine.evaluate(&analytics, 9, 8);
        assert!(result.is_none());
        assert_eq!(engine.adjustment_count(), 0);
    }

    #[test]
    fn test_analytics_policy_engine_congestion() {
        let mut engine = AnalyticsPolicyEngine::new();
        let analytics = AnalyticsState {
            predicted_congestion: 0.85,
            traffic_class: TrafficClass::VideoStreaming,
            qos_sustainability: 0.7,
            ..Default::default()
        };
        let result = engine.evaluate(&analytics, 4, 5).unwrap();
        assert_eq!(result.reason, AdjustmentReason::CongestionAvoidance);
        assert_eq!(result.adjusted_5qi, 9); // downgraded to best-effort
        assert_eq!(result.adjusted_arp, 6); // priority lowered
    }

    #[test]
    fn test_analytics_policy_engine_anomaly() {
        let mut engine = AnalyticsPolicyEngine::new();
        let analytics = AnalyticsState {
            predicted_congestion: 0.2,
            qos_sustainability: 0.9,
            anomaly_alerts: vec![AnomalyAlert {
                alert_type: AnomalyAlertType::DdosPattern,
                severity: 0.95,
                affected_snssai: None,
                recommended_action: AnomalyAction::TightenAdmission,
            }],
            ..Default::default()
        };
        let result = engine.evaluate(&analytics, 9, 8).unwrap();
        assert_eq!(result.reason, AdjustmentReason::AnomalyDetected);
        assert_eq!(result.action, AnomalyAction::TightenAdmission);
    }

    #[test]
    fn test_analytics_policy_engine_qos_sustainability() {
        let mut engine = AnalyticsPolicyEngine::new();
        let analytics = AnalyticsState {
            predicted_congestion: 0.3,
            qos_sustainability: 0.3,
            ..Default::default()
        };
        let result = engine.evaluate(&analytics, 5, 3).unwrap();
        assert_eq!(result.reason, AdjustmentReason::QosSustainability);
        assert_eq!(result.action, AnomalyAction::ReRoute);
    }

    // ── #90: session dedupe and event-subscription durability ────────────────

    /// #90 criterion 6: `sess_add` deduplicates on `(ue_sm_id, psi)`.
    ///
    /// TS 29.512 §4.2.2.2 makes the SM policy association one-per-PDU-session, so
    /// a repeat create for the same pair is the SAME session. Before #90 every
    /// call minted a fresh id and a fresh `sm_policy_id`, so a retransmitted
    /// SmPolicyCreate grew `ue_sm.sess_ids` without bound and left the older
    /// session unreachable by `(ue_sm, psi)` while it still held an entry in
    /// `sm_policy_id_hash`.
    #[test]
    fn sess_add_deduplicates_on_ue_sm_and_psi() {
        let ctx = PcfContext::new();
        let mut c = ctx;
        c.init(100, 200);
        let ctx = c;

        let ue = ctx.ue_sm_add("imsi-001010000000920").expect("ue sm");
        let first = ctx.sess_add(ue.id, 5).expect("first session");
        let second = ctx.sess_add(ue.id, 5).expect("same session again");

        assert_eq!(
            first.id, second.id,
            "a repeat create for the same (ue_sm, psi) must reuse the session"
        );
        assert_eq!(
            first.sm_policy_id, second.sm_policy_id,
            "the sm_policy_id must be stable, or the first leaks in sm_policy_id_hash"
        );
        assert_eq!(ctx.sess_count(), 1, "exactly one session must exist");

        // The parent UE holds ONE reference, not two.
        let parent = ctx.ue_sm_find_by_id(ue.id).expect("ue sm back");
        assert_eq!(
            parent.sess_ids.len(),
            1,
            "ue_sm.sess_ids must not accumulate a duplicate per retransmission"
        );

        // A DIFFERENT PSI on the same UE is genuinely a different PDU session.
        let other = ctx.sess_add(ue.id, 6).expect("different psi");
        assert_ne!(other.id, first.id);
        assert_eq!(ctx.sess_count(), 2);

        // And the same PSI under a DIFFERENT UE is also distinct: the key is the
        // pair, not the PSI alone.
        let ue2 = ctx.ue_sm_add("imsi-001010000000921").expect("second ue sm");
        let third = ctx.sess_add(ue2.id, 5).expect("same psi, other ue");
        assert_ne!(third.id, first.id);
        assert_eq!(ctx.sess_count(), 3);
    }

    /// Npcf_EventExposure subscriptions survive a restart, are discoverable by
    /// the SAME `subscriptionId`, and keep their report count — otherwise a
    /// consumer could reset its own `maxReportNbr` budget by bouncing the PCF.
    #[test]
    fn event_subscriptions_survive_a_restart_with_their_report_count() {
        let path = temp_state_path("event-subs");

        let sub_id = {
            let ctx = ctx_with_state(&path);
            let stored = serde_json::json!({
                "id": 0, "subscription_id": "", "notif_uri": "http://127.0.0.1:9/cb",
                "notif_id": "n-restart", "event_subs": ["PLMN_CH", "AC_TY_CH"],
                "filter_dnns": ["internet"], "max_report_nbr": 3,
                "raw": { "notifId": "n-restart", "vendorExtra": 42 },
                "owner": "aaaaaaaa-1865-4000-8000-0000000000cc",
            });
            // As an older build wrote it: without the members of #2865 and #2866.
            let sub = ctx.event_sub_add(serde_json::from_value(stored).expect("read"));
            assert!(ctx.event_sub_claim_report(sub.id));
            sub.subscription_id
        };

        let restored = ctx_with_state(&path);
        let sub = restored
            .event_sub_find_by_subscription_id(&sub_id)
            .expect("the subscription must be found by the SAME id after a restart");

        assert_eq!(sub.notif_id, "n-restart");
        assert_eq!(sub.notif_uri, "http://127.0.0.1:9/cb");
        assert_eq!(sub.event_subs, vec!["PLMN_CH", "AC_TY_CH"]);
        assert_eq!(sub.filter_dnns, vec!["internet"]);
        assert_eq!(sub.max_report_nbr, Some(3));
        assert_eq!(
            sub.report_count, 1,
            "reportCount must survive, or maxReportNbr resets on every bounce"
        );
        // The verbatim document is what a GET echoes, so it must survive too.
        assert_eq!(sub.raw["vendorExtra"], 42);
        // #1865: so does its creator, or a restart would open it to every caller.
        assert_eq!(
            sub.owner.as_deref(),
            Some("aaaaaaaa-1865-4000-8000-0000000000cc")
        );

        // The subscription is still selectable by the matching rules.
        let internet = EventSubject {
            dnn: Some("internet".into()),
            ..Default::default()
        };
        assert_eq!(restored.event_subs_wanting("PLMN_CH", &internet).len(), 1);
        // One for a group, which an older build took, is about nobody.
        let group = PcEventSubscription {
            group_id: Some("group-1".into()),
            ..sub
        };
        assert!(!group.admits(&internet));

        // A deleted subscription is NOT resurrected by a restart.
        restored
            .event_sub_remove(&sub_id)
            .expect("remove the subscription");
        let after = ctx_with_state(&path);
        assert!(
            after.event_sub_find_by_subscription_id(&sub_id).is_none(),
            "a deleted subscription must not come back after a restart"
        );
        assert_eq!(after.event_sub_count(), 0);

        let _ = std::fs::remove_file(&path);
    }
}
