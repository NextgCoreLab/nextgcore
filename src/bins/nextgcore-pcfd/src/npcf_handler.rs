//! NPCF Handler Implementation
//!
//! Port of src/pcf/npcf-handler.c - Npcf request data types and the AF
//! media-component -> PCC rule mapping used by the live handlers in `app`.
//! The C port's FSM-routed `pcf_npcf_*_handle_*` handlers were unreachable and
//! re-took the PCF context lock they held (#655), so they were deleted.

use crate::context::{AccessType, Ambr, Guami, PcfSess, RatType, SNssai};

/// Policy Association Request data
#[derive(Debug, Clone, Default)]
pub struct PolicyAssociationRequest {
    pub notification_uri: Option<String>,
    pub supi: Option<String>,
    pub supp_feat: Option<String>,
    pub gpsi: Option<String>,
    pub access_type: AccessType,
    pub pei: Option<String>,
    pub guami: Option<Guami>,
    pub rat_type: RatType,
    pub ue_ambr: Option<Ambr>,
    pub allowed_snssais: Vec<SNssai>,
}

/// SM Policy Context Data
#[derive(Debug, Clone, Default)]
pub struct SmPolicyContextData {
    pub supi: Option<String>,
    pub pdu_session_id: Option<u8>,
    pub pdu_session_type: Option<String>,
    pub dnn: Option<String>,
    pub notification_uri: Option<String>,
    pub ipv4_address: Option<String>,
    pub ipv6_address_prefix: Option<String>,
    pub slice_info: Option<SNssai>,
    pub serving_network: Option<ServingNetwork>,
    pub gpsi: Option<String>,
    pub supp_feat: Option<String>,
    pub subs_sess_ambr: Option<Ambr>,
}

/// Serving Network info
#[derive(Debug, Clone, Default)]
pub struct ServingNetwork {
    pub mcc: String,
    pub mnc: String,
}

/// SM Policy Delete Data
#[derive(Debug, Clone, Default)]
pub struct SmPolicyDeleteData {
    pub user_location_info: Option<String>,
}

/// App Session Context Request Data
#[derive(Debug, Clone, Default)]
pub struct AscReqData {
    pub supp_feat: Option<String>,
    pub notif_uri: Option<String>,
    pub med_components: Vec<MediaComponent>,
    /// TS 29.514 `AppSessionContextReqData` UE-address identifiers. The schema is
    /// a `oneOf` over these three, so exactly one must be present — carried as
    /// three options rather than an enum so the parser can report "zero or more
    /// than one" rather than silently picking the first (#88).
    pub ue_ipv4: Option<String>,
    pub ue_ipv6: Option<String>,
    pub ue_mac: Option<String>,
    /// The TSC management containers a TSN AF / TSCTSF supplied (#321).
    pub tsc: TscManagementContainers,
}

/// One port's management information container (TS 29.512 / TS 29.514
/// `PortManagementContainer`), #321.
///
/// The schema marks BOTH members required, so neither is optional here: a
/// container with no port number cannot be applied to anything, and a port number
/// with no container configures nothing.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PortManagementContainer {
    /// `portManCont` — the PMIC as a TS 29.571 `Bytes`, i.e. base64.
    ///
    /// Kept base64 rather than decoded here: this PCF is a RELAY for it (TS 23.502
    /// Annex F puts the PCF between the TSCTSF and the SMF and gives it nothing to
    /// decide about the contents), and decoding then re-encoding an opaque octet
    /// string only adds a way to corrupt it.
    pub port_man_cont: String,
    /// `portNum` — TS 29.512 `TsnPortNumber`.
    pub port_num: u32,
}

/// The TSC management containers carried between the TSCTSF, the PCF and the SMF
/// (TS 29.514 `AppSessionContextReqData` → TS 29.512 `SmPolicyDecision`), #321.
///
/// The member names are IDENTICAL in both specs, which is why this one type serves
/// both the inbound parse and the outbound build.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TscManagementContainers {
    /// `tsnBridgeManCont.bridgeManCont` — the UMIC. Base64, for the same relay
    /// reason as `PortManagementContainer::port_man_cont`.
    pub bridge_man_cont: Option<String>,
    /// `tsnPortManContDstt` — the device-side (DS-TT) port's PMIC.
    pub port_man_cont_dstt: Option<PortManagementContainer>,
    /// `tsnPortManContNwtts` — one per network-side (NW-TT) port. `minItems: 1`
    /// in the schema, so an empty vector means "absent" and is not serialised.
    pub port_man_cont_nwtts: Vec<PortManagementContainer>,
    /// `tscNotifUri` — where TSC management notifications should be sent.
    pub notif_uri: Option<String>,
    /// `tscNotifCorreId`.
    pub notif_corre_id: Option<String>,
}

impl TscManagementContainers {
    /// Whether anything TSC-related was supplied at all.
    ///
    /// The whole set is optional: the overwhelming majority of app sessions are
    /// ordinary media authorisations with no TSC members, and those must not
    /// acquire a TSC leg just because the members are now parsed.
    pub fn is_empty(&self) -> bool {
        self.bridge_man_cont.is_none()
            && self.port_man_cont_dstt.is_none()
            && self.port_man_cont_nwtts.is_empty()
    }

    /// As the members of an `AppSessionContextReqData` (TS 29.514), which name the
    /// containers as the decision does, with the TSC notification address (#2842).
    pub fn to_service_info(&self) -> serde_json::Value {
        let mut out = self.to_decision_fragment();
        for (member, value) in [
            ("tscNotifUri", &self.notif_uri),
            ("tscNotifCorreId", &self.notif_corre_id),
        ] {
            if let Some(value) = value {
                out.insert(member.to_string(), serde_json::json!(value));
            }
        }
        serde_json::Value::Object(out)
    }

    /// Serialise to the TS 29.512 `SmPolicyDecision` fragment carrying these
    /// containers to the SMF. Returns the members to merge, empty when there is
    /// nothing to say.
    pub fn to_decision_fragment(&self) -> serde_json::Map<String, serde_json::Value> {
        let mut out = serde_json::Map::new();
        if let Some(umic) = &self.bridge_man_cont {
            out.insert(
                "tsnBridgeManCont".to_string(),
                serde_json::json!({ "bridgeManCont": umic }),
            );
        }
        if let Some(dstt) = &self.port_man_cont_dstt {
            out.insert(
                "tsnPortManContDstt".to_string(),
                serde_json::json!({
                    "portManCont": dstt.port_man_cont,
                    "portNum": dstt.port_num,
                }),
            );
        }
        if !self.port_man_cont_nwtts.is_empty() {
            out.insert(
                "tsnPortManContNwtts".to_string(),
                serde_json::Value::Array(
                    self.port_man_cont_nwtts
                        .iter()
                        .map(|p| {
                            serde_json::json!({
                                "portManCont": p.port_man_cont,
                                "portNum": p.port_num,
                            })
                        })
                        .collect(),
                ),
            );
        }
        if let Some(uri) = &self.notif_uri {
            out.insert("tscNotifUri".to_string(), serde_json::json!(uri));
        }
        if let Some(id) = &self.notif_corre_id {
            out.insert("tscNotifCorreId".to_string(), serde_json::json!(id));
        }
        out
    }
}

/// Media Component
#[derive(Debug, Clone, Default)]
pub struct MediaComponent {
    pub med_comp_n: u32,
    pub med_type: MediaType,
    pub mar_bw_dl: Option<String>,
    pub mar_bw_ul: Option<String>,
    pub mir_bw_dl: Option<String>,
    pub mir_bw_ul: Option<String>,
    pub rr_bw: Option<String>,
    pub rs_bw: Option<String>,
    /// Reference to a pre-provisioned QoS (TS 29.514 `qosReference`). When it
    /// parses to a numeric 5QI it overrides the media-type default 5QI.
    pub qos_ref: Option<String>,
    pub f_status: FlowStatus,
    pub med_sub_comps: Vec<MediaSubComponent>,
}

/// Media Type
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MediaType {
    #[default]
    Audio,
    Video,
    Control,
    Application,
    Message,
    Other,
}

impl MediaType {
    /// Parse the TS 29.514 `medType` enum string.
    pub fn from_wire(s: &str) -> Self {
        match s {
            "AUDIO" => MediaType::Audio,
            "VIDEO" => MediaType::Video,
            "CONTROL" => MediaType::Control,
            "APPLICATION" => MediaType::Application,
            "MESSAGE" => MediaType::Message,
            _ => MediaType::Other,
        }
    }

    /// Default 5QI applied by operator policy when the media component does not
    /// carry a numeric `qosReference` (TS 23.501 Table 5.7.4-1 standardised
    /// 5QIs): conversational voice/video are GBR, everything else maps to the
    /// non-GBR default bearer 5QI 9.
    pub fn default_5qi(self) -> u8 {
        match self {
            MediaType::Audio => 1,   // conversational voice (GBR)
            MediaType::Video => 2,   // conversational video / live (GBR)
            MediaType::Control => 5, // IMS signalling (non-GBR)
            MediaType::Application | MediaType::Message | MediaType::Other => 9,
        }
    }
}

/// Whether a standardised 5QI denotes a GBR / delay-critical-GBR resource type
/// (TS 23.501 Table 5.7.4-1). GBR rules carry a `gbr{Ul,Dl}` alongside `maxbr`.
pub fn is_gbr_5qi(qi: u8) -> bool {
    matches!(qi, 1..=4 | 65..=67 | 71..=76 | 82..=90)
}

/// Flow Status
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FlowStatus {
    #[default]
    Enabled,
    Disabled,
    EnabledUplink,
    EnabledDownlink,
    Removed,
}

impl FlowStatus {
    /// Parse the TS 29.514 `fStatus` enum string. The two with an underscore are what
    /// this PCF wrote into its state file before #2843.
    pub fn from_wire(s: &str) -> Self {
        match s {
            "DISABLED" => FlowStatus::Disabled,
            "ENABLED-UPLINK" | "ENABLED_UPLINK" => FlowStatus::EnabledUplink,
            "ENABLED-DOWNLINK" | "ENABLED_DOWNLINK" => FlowStatus::EnabledDownlink,
            "REMOVED" => FlowStatus::Removed,
            _ => FlowStatus::Enabled,
        }
    }

    /// TS 29.512 §5.6.2.10 `flowStatus` wire enum used in traffic-control data.
    pub fn as_wire(self) -> &'static str {
        match self {
            FlowStatus::Enabled => "ENABLED",
            FlowStatus::Disabled => "DISABLED",
            FlowStatus::EnabledUplink => "ENABLED-UPLINK",
            FlowStatus::EnabledDownlink => "ENABLED-DOWNLINK",
            FlowStatus::Removed => "REMOVED",
        }
    }
}

/// Durable representation (issue #66/#192): the TS 29.512 token, emitted by the
/// SAME codec the wire uses.
///
/// Delegates to [`FlowStatus::as_wire`] / [`FlowStatus::from_wire`] rather than
/// carrying `#[serde(rename)]` attributes, because those would be a second copy
/// of a token table that already exists here -- and nothing would catch the two
/// drifting apart. Contrast `AccessType` in `context.rs`, which has no existing
/// codec and so gets renames as its only table.
///
/// Note `from_wire` is lenient (an unknown token becomes `Enabled`, its TS 29.514
/// default). That is right for the wire, where a peer may send a newer value, and
/// it is also right here: a snapshot member this build does not recognise should
/// not cost the whole PCC rule.
impl serde::Serialize for FlowStatus {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_wire())
    }
}

impl<'de> serde::Deserialize<'de> for FlowStatus {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let token = <String as serde::Deserialize>::deserialize(deserializer)?;
        Ok(Self::from_wire(&token))
    }
}

/// Media Sub Component
#[derive(Debug, Clone, Default)]
pub struct MediaSubComponent {
    pub f_num: u32,
    /// Its own gate; that of the media component when absent.
    pub f_status: Option<FlowStatus>,
    pub mar_bw_ul: Option<String>,
    pub mar_bw_dl: Option<String>,
    pub flow_usage: FlowUsage,
    pub f_descs: Vec<String>,
    /// `ethfDescs`.
    pub eth_flows: Vec<crate::eth_flow::EthFlow>,
}

/// Flow Usage
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FlowUsage {
    #[default]
    NoInfo,
    Rtcp,
    Af,
}

impl FlowUsage {
    /// Parse the TS 29.514 `flowUsage` enum string.
    pub fn from_wire(s: &str) -> Self {
        match s {
            "RTCP" => FlowUsage::Rtcp,
            "AF_SIGNALLING" => FlowUsage::Af,
            _ => FlowUsage::NoInfo,
        }
    }
}

// ---------------------------------------------------------------------------
// AF media component → PCC rule mapping (TS 29.514 §4.2.2.2 → TS 29.512 §5.6.2)
// ---------------------------------------------------------------------------

/// A single flow-information entry inside a PCC rule
/// (TS 29.512 §5.6.2.9 FlowInformation).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct FlowInfo {
    /// IPFilterRule packet filter, as for the downlink. Empty for an Ethernet flow.
    pub flow_description: String,
    /// `ethFlowDescription`, as for the downlink.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eth_flow_description: Option<serde_json::Value>,
    /// "UPLINK" | "DOWNLINK" | "BIDIRECTIONAL".
    pub flow_direction: String,
    /// Packet filter identifier (unique within the rule).
    pub pack_filt_id: String,
}

impl FlowInfo {
    /// The TS 29.512 `FlowInformation`.
    pub fn to_json(&self) -> serde_json::Value {
        let (member, description) = match &self.eth_flow_description {
            Some(ethernet) => ("ethFlowDescription", ethernet.clone()),
            None => ("flowDescription", self.flow_description.clone().into()),
        };
        serde_json::json!({
            member: description,
            "flowDirection": self.flow_direction,
            "packFiltId": self.pack_filt_id,
        })
    }
}

/// TS 29.571 `Arp`: the priority level (1..15) and the pre-emption capability and
/// vulnerability, as `sm_policy_build::arp_json` writes them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct QosArp {
    pub priority_level: u8,
    /// MAY_PREEMPT when true.
    pub preempt_cap: bool,
    /// PREEMPTABLE when true.
    pub preempt_vuln: bool,
}

/// QoS decision derived from an AF media component
/// (TS 29.512 §5.6.2.8 QosData). Always emits the mandatory `qosId` (pcfd-01).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct QosData {
    pub qos_id: String,
    pub five_qi: u8,
    pub maxbr_ul: Option<String>,
    pub maxbr_dl: Option<String>,
    pub gbr_ul: Option<String>,
    pub gbr_dl: Option<String>,
    /// #2384: TS 29.512 Table 5.6.2.8-1, `arp` "shall be included" when the QoS data
    /// is initially provisioned. `None` only in a rule restored from a snapshot
    /// written before it was kept.
    #[serde(default)]
    pub arp: Option<QosArp>,
    /// #2875: whether the NG-RAN is to tell when it cannot keep the guaranteed rate;
    /// `None` when that was never asked for.
    #[serde(default)]
    pub qnc: Option<bool>,
}

impl QosData {
    /// Serialise to the TS 29.512 QosData JSON object. `qosId` is mandatory
    /// (Table 5.6.2.8-1) and equals the qosDecs map key.
    pub fn to_json(&self) -> serde_json::Value {
        let mut obj = serde_json::Map::new();
        obj.insert(
            "qosId".to_string(),
            serde_json::Value::String(self.qos_id.clone()),
        );
        obj.insert("5qi".to_string(), serde_json::json!(self.five_qi));
        if let Some(ref v) = self.maxbr_ul {
            obj.insert("maxbrUl".to_string(), serde_json::Value::String(v.clone()));
        }
        if let Some(ref v) = self.maxbr_dl {
            obj.insert("maxbrDl".to_string(), serde_json::Value::String(v.clone()));
        }
        if let Some(ref v) = self.gbr_ul {
            obj.insert("gbrUl".to_string(), serde_json::Value::String(v.clone()));
        }
        if let Some(ref v) = self.gbr_dl {
            obj.insert("gbrDl".to_string(), serde_json::Value::String(v.clone()));
        }
        if let Some(qnc) = self.qnc {
            obj.insert("qnc".to_string(), serde_json::json!(qnc));
        }
        if let Some(arp) = self.arp {
            obj.insert(
                "arp".to_string(),
                crate::sm_policy_build::arp_json(
                    arp.priority_level,
                    arp.preempt_cap,
                    arp.preempt_vuln,
                ),
            );
        }
        serde_json::Value::Object(obj)
    }
}

/// A PCC rule installed at the SMF for an AF media component
/// (TS 29.512 §5.6.2.6 PccRule). Carries flow filters, a QoS reference and the
/// AF-requested flow status. Named `AfPccRule` to distinguish it from the
/// subscription-sourced `nudr_handler::PccRule`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AfPccRule {
    pub pcc_rule_id: String,
    pub precedence: u32,
    pub flow_infos: Vec<FlowInfo>,
    pub qos_data: QosData,
    pub flow_status: FlowStatus,
    /// The charging key of a transfer policy (#2874).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rating_group: Option<u32>,
    /// It is for the AF's own signalling (#3866).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub signalling: bool,
}

impl AfPccRule {
    /// Serialise to the TS 29.512 PccRule JSON object. `refQosData` points at
    /// the companion QosData (keyed by its `qosId`). The gate is not in it
    /// ([`af_pcc_rules_to_decision`]).
    pub fn to_json(&self) -> serde_json::Value {
        let flows: Vec<serde_json::Value> = self.flow_infos.iter().map(FlowInfo::to_json).collect();
        let mut rule = serde_json::json!({
            "pccRuleId": self.pcc_rule_id,
            "precedence": self.precedence,
            "flowInfos": flows,
            "refQosData": [self.qos_data.qos_id.clone()],
        });
        if self.rating_group.is_some() {
            rule["refChgData"] = serde_json::json!([af_chg_id(&self.pcc_rule_id)]);
        }
        rule
    }

    /// The `ChargingData` it refers to, if any.
    fn charging(&self) -> Option<serde_json::Value> {
        Some(serde_json::json!({
            "chgId": af_chg_id(&self.pcc_rule_id),
            "ratingGroup": self.rating_group?,
        }))
    }
}

/// The `chgId` of the charging decision of AF rule `pcc_rule_id`.
pub fn af_chg_id(pcc_rule_id: &str) -> String {
    format!("ChgData-{pcc_rule_id}")
}

/// The `tcId` of the traffic control decision of AF rule `pcc_rule_id`.
pub fn af_tc_id(pcc_rule_id: &str) -> String {
    format!("TcData-{pcc_rule_id}")
}

/// Map an IPFilterRule action to a PCC `flowDirection` (TS 29.512). "permit
/// out" is network→UE (downlink); "permit in" is UE→network (uplink).
fn flow_direction_from_desc(desc: &str) -> &'static str {
    if desc.contains("permit out") {
        "DOWNLINK"
    } else if desc.contains("permit in") {
        "UPLINK"
    } else {
        "BIDIRECTIONAL"
    }
}

/// Resolve the 5QI for a media component: a numeric `qosReference` wins,
/// otherwise the media-type operator-policy default (TS 23.501 Table 5.7.4-1).
fn five_qi_for_component(mc: &MediaComponent) -> u8 {
    mc.qos_ref
        .as_deref()
        .and_then(|s| s.trim().parse::<u8>().ok())
        .unwrap_or_else(|| mc.med_type.default_5qi())
}

/// The id of the PCC rule for media component `med_comp_n` of app session `app_id`.
pub fn af_pcc_rule_id(psi: u8, app_id: u64, med_comp_n: u32) -> String {
    format!("PccRule-af-{psi}-{app_id}-{med_comp_n}")
}

/// The media component AF rule `pcc_rule_id` is for.
pub fn med_comp_n_of(pcc_rule_id: &str) -> Option<u32> {
    let id = af_rule_base_id(pcc_rule_id).strip_prefix("PccRule-af-")?;
    id.rsplit('-').next()?.parse().ok()
}

/// `pcc_rule_id` without what tells the rules of one media component apart (#2843).
pub fn af_rule_base_id(pcc_rule_id: &str) -> &str {
    pcc_rule_id.split('.').next().unwrap_or(pcc_rule_id)
}

/// #2843: the flows of `mc` with one gate, and whether they are all RTCP. The first are
/// those with the gate of the component itself.
///
/// A subcomponent's own `fStatus` goes before that of the component, and RTCP is always
/// enabled in both directions (TS 29.514 §4.2.2.3).
fn gates(mc: &MediaComponent) -> Vec<(FlowStatus, bool, Vec<(usize, &MediaSubComponent)>)> {
    let mut gates = vec![(mc.f_status, false, Vec::new())];
    for (i, sc) in mc.med_sub_comps.iter().enumerate() {
        let status = match sc.flow_usage {
            FlowUsage::Rtcp => FlowStatus::Enabled,
            _ => sc.f_status.unwrap_or(mc.f_status),
        };
        match gates.iter_mut().find(|g| g.0 == status) {
            Some(gate) => gate.2.push((i, sc)),
            None => gates.push((status, false, vec![(i, sc)])),
        }
    }
    if gates.len() > 1 {
        gates.retain(|g| !g.2.is_empty());
    }
    for (_, rtcp, flows) in &mut gates {
        *rtcp = !flows.is_empty() && flows.iter().all(|(_, s)| s.flow_usage == FlowUsage::Rtcp);
    }
    gates
}

/// The maximum rate of the RTCP flows `flows` of `mc` in one direction (TS 29.513
/// §7.3.3): their own, or the sum of `rsBw` and `rrBw`, or 5 % of the media's.
fn rtcp_rate(
    mc: &MediaComponent,
    flows: &[(usize, &MediaSubComponent)],
    own: fn(&MediaSubComponent) -> &Option<String>,
    media: &Option<String>,
) -> Option<String> {
    use crate::sm_policy_build::{format_bitrate, parse_bitrate};
    let bps = |rate: &Option<String>| rate.as_deref().and_then(parse_bitrate);
    let own: Vec<u64> = flows.iter().filter_map(|(_, s)| bps(own(s))).collect();
    let rate = match (bps(&mc.rs_bw), bps(&mc.rr_bw)) {
        _ if !own.is_empty() => own.into_iter().fold(0, u64::saturating_add),
        (Some(rs), Some(rr)) => rs.saturating_add(rr),
        (rs, rr) => (bps(media)? / 20).max(rs.or(rr).unwrap_or(0)),
    };
    Some(format_bitrate(rate))
}

/// #2269: the id an AF PCC rule for media component `med_comp_n` had before
/// #2263 keyed rules by app session: `PccRule-af-<psi>-<medCompN>`. A session
/// restored from a snapshot written before the upgrade can still hold one.
pub fn legacy_af_pcc_rule_id(psi: u8, med_comp_n: u32) -> String {
    format!("PccRule-af-{psi}-{med_comp_n}")
}

/// #2269: whether `id` is an AF PCC rule id of the pre-#2263 form
/// ([`legacy_af_pcc_rule_id`]): `PccRule-af-<psi>-<medCompN>`, two numbers, where
/// the current form has three (`<psi>-<appId>-<medCompN>`).
pub fn is_legacy_af_pcc_rule_id(id: &str) -> bool {
    id.strip_prefix("PccRule-af-").is_some_and(|rest| {
        let parts: Vec<&str> = rest.split('-').collect();
        parts.len() == 2
            && parts
                .iter()
                .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
    })
}

/// Convert AF media components to PCC rules (TS 29.514 §4.2.2.2). For each
/// component the flowDescriptions become flowInfos, `medType`/`marBw{Ul,Dl}`
/// and the resolved 5QI become a QosData (with `gbr` for GBR 5QIs), and
/// `fStatus` becomes the rule flow status. PCC rule ids are stable per
/// (session, app session, medCompN) so a modify replaces the same rule. Flows with a
/// gate other than the component's get a rule of their own, `<id>.<gate>` (#2843).
///
/// #2221 (R47 M1): the app session (`app_id`, its [`crate::context::PcfApp::id`])
/// is part of the key. Every AF numbers its media components from 1, so keyed by
/// (session, medCompN) alone two app sessions on one PDU session shared a rule:
/// the second overwrote the first's flows, and a QoS monitoring report on it
/// went to both AFs.
pub fn media_components_to_pcc(req: &AscReqData, sess: &PcfSess, app_id: u64) -> Vec<AfPccRule> {
    let mut rules = Vec::with_capacity(req.med_components.len());
    // #2384: no AF request member asks for another ARP here, so each rule has the
    // session's authorized default one.
    let arp = authorised_default_arp(sess);

    for mc in &req.med_components {
        let five_qi = five_qi_for_component(mc);
        let gbr = is_gbr_5qi(five_qi);
        for (flow_status, rtcp, flows) in gates(mc) {
            let mut rule_key = format!("af-{}-{app_id}-{}", sess.psi, mc.med_comp_n);
            let mut pcc_rule_id = af_pcc_rule_id(sess.psi, app_id, mc.med_comp_n);
            if flow_status != mc.f_status {
                let gate = format!(".{}", flow_status.as_wire());
                rule_key += &gate;
                pcc_rule_id += &gate;
            }

            // flowDescriptions from every media sub-component → flowInfos.
            let mut flow_infos = Vec::new();
            for (sc_idx, sc) in &flows {
                for (fd_idx, fd) in sc.f_descs.iter().enumerate() {
                    let as_downlink = crate::eth_flow::uplink_as_downlink(fd);
                    flow_infos.push(FlowInfo {
                        flow_description: as_downlink.unwrap_or_else(|| fd.clone()),
                        eth_flow_description: None,
                        flow_direction: flow_direction_from_desc(fd).to_string(),
                        pack_filt_id: format!("pf-{rule_key}-{sc_idx}-{fd_idx}"),
                    });
                }
                for (fd_idx, flow) in sc.eth_flows.iter().enumerate() {
                    flow_infos.push(FlowInfo {
                        flow_description: String::new(),
                        eth_flow_description: Some(flow.description.clone()),
                        flow_direction: flow.direction.as_wire().to_string(),
                        pack_filt_id: format!("pf-{rule_key}-{sc_idx}-{fd_idx}"),
                    });
                }
            }

            let (maxbr_ul, maxbr_dl) = if rtcp {
                (
                    rtcp_rate(mc, &flows, |s| &s.mar_bw_ul, &mc.mar_bw_ul),
                    rtcp_rate(mc, &flows, |s| &s.mar_bw_dl, &mc.mar_bw_dl),
                )
            } else {
                (mc.mar_bw_ul.clone(), mc.mar_bw_dl.clone())
            };
            // GBR resources carry a guaranteed bit rate; use the AF maximum
            // requested bandwidth as the guarantee when no separate min is given.
            let guaranteed = |min: &Option<String>, max: &Option<String>| {
                let min = min.clone().filter(|_| !rtcp);
                min.or_else(|| max.clone()).filter(|_| gbr)
            };
            let qos_data = QosData {
                qos_id: format!("QosData-{rule_key}"),
                five_qi,
                gbr_ul: guaranteed(&mc.mir_bw_ul, &maxbr_ul),
                gbr_dl: guaranteed(&mc.mir_bw_dl, &maxbr_dl),
                maxbr_ul,
                maxbr_dl,
                arp: Some(arp),
                qnc: None,
            };

            rules.push(AfPccRule {
                pcc_rule_id,
                // AF-installed dynamic rules take precedence over smfd's default
                // match-all PDRs (`n4_build::MATCH_ALL_PDR_PRECEDENCE`, u32::MAX, #2314).
                precedence: 100 + mc.med_comp_n,
                flow_infos,
                qos_data,
                flow_status,
                rating_group: None,
                signalling: false,
            });
        }
    }

    rules
}

/// #2384: the ARP of `sess`'s authorized default QoS, the `authDefQos.arp` of the
/// decision the SMF holds: `crate::sbi_path::decision_session_data` on the session
/// data that decision was built from (`PcfSess::authorised_session_data`, which
/// the create and each UpdateNotify store), or on the create's local default when
/// none is stored.
///
/// An AF rule with this ARP and the default 5QI binds to the default QoS flow (TS
/// 23.503 §6.1.3.2.4); without an ARP it binds to no flow, and the SMF cannot
/// enforce it.
pub fn authorised_default_arp(sess: &PcfSess) -> QosArp {
    let sd = sess
        .authorised_session_data
        .clone()
        .unwrap_or_else(crate::nudr_handler::SessionData::local_default);
    qos_arp_of(&crate::sbi_path::decision_session_data(sess, &sd))
}

/// #2384 review m8: `sd`'s ARP as an AF rule's QosData carries it (the
/// `authDefQos.arp` a decision built from `sd` gives).
pub fn qos_arp_of(sd: &crate::nudr_handler::SessionData) -> QosArp {
    QosArp {
        priority_level: sd.arp_priority_level,
        preempt_cap: sd.arp_preempt_cap,
        preempt_vuln: sd.arp_preempt_vuln,
    }
}

/// #2384 review m8: a TS 29.571 `Arp` as [`crate::sm_policy_build::arp_json`]
/// writes it; `None` when it is not one.
pub fn qos_arp_from_json(arp: &serde_json::Value) -> Option<QosArp> {
    Some(QosArp {
        priority_level: u8::try_from(arp.get("priorityLevel")?.as_u64()?).ok()?,
        preempt_cap: match arp.get("preemptCap")?.as_str()? {
            "MAY_PREEMPT" => true,
            "NOT_PREEMPT" => false,
            _ => return None,
        },
        preempt_vuln: match arp.get("preemptVuln")?.as_str()? {
            "PREEMPTABLE" => true,
            "NOT_PREEMPTABLE" => false,
            _ => return None,
        },
    })
}

/// #2384 review m8: `rules`, the AF rules a session holds, with `arp`, the
/// authorized default ARP of the decision about to be sent, and the `qosDecs`
/// entries of those whose ARP it changes.
///
/// An AF rule binds to the default QoS flow by the default 5QI and ARP (TS 23.503
/// §6.1.3.2.4), so a decision that changes the default ARP and leaves the AF rules'
/// QosData at the ARP of the AF session's creation makes them bind to no flow at the
/// SMF. The changed QosData go in the same decision (TS 29.512 §4.2.6.1: a modified
/// map entry is sent, an unmodified one is not).
pub fn af_rules_with_default_arp(
    rules: &[AfPccRule],
    arp: QosArp,
) -> (Vec<AfPccRule>, serde_json::Map<String, serde_json::Value>) {
    let mut changed = serde_json::Map::new();
    let rules = rules
        .iter()
        .cloned()
        .map(|mut rule| {
            if rule.qos_data.arp != Some(arp) {
                rule.qos_data.arp = Some(arp);
                changed.insert(rule.qos_data.qos_id.clone(), rule.qos_data.to_json());
            }
            rule
        })
        .collect();
    (rules, changed)
}

/// The `pccRules`, `qosDecs` and `traffContDecs` of a decision with these AF PCC rules
/// (TS 29.512 §5.6.2.4). The gate of a rule is the `flowStatus` of the traffic control
/// decision it refers to; the PccRule type has none (#2843).
pub fn af_pcc_rules_to_decision(rules: &[AfPccRule]) -> [serde_json::Value; 3] {
    let mut maps = [(); 3].map(|()| serde_json::json!({}));
    for rule in rules {
        let tc_id = af_tc_id(&rule.pcc_rule_id);
        let status = rule.flow_status.as_wire();
        maps[0][&rule.pcc_rule_id] = rule.to_json();
        maps[0][&rule.pcc_rule_id]["refTcData"] = serde_json::json!([tc_id]);
        maps[1][&rule.qos_data.qos_id] = rule.qos_data.to_json();
        maps[2][&tc_id] = serde_json::json!({ "tcId": tc_id, "flowStatus": status });
    }
    maps
}

/// Build the SmPolicyNotification body that pushes the AF-derived PCC rules
/// stored on a session to the SMF (TS 29.512 §4.2.3.2). Used by the outbound
/// `pcf_sbi_send_af_smpolicycontrol_update_notify` path.
///
/// #321: also carries the TSC management containers, which is the PCF → SMF hop of
/// 5GS-TSN. TS 29.512's `SmPolicyDecision` defines `tsnBridgeManCont`,
/// `tsnPortManContDstt` and `tsnPortManContNwtts` under exactly the names
/// TS 29.514 uses on the inbound PolicyAuthorization leg, so this is a copy and
/// not a translation — there is no mapping step in which they could be corrupted.
///
/// #2221: and the session's QoS monitoring policy (TS 29.512 §4.2.3.25.1):
/// `qosMonDecs`, each AF rule's `refQosMon`, and QOS_MONITORING among the
/// `policyCtrlReqTriggers` so the SMF reports to this PCF (§4.2.4.24). Once a
/// policy has been sent ([`PcfSess::qos_mon_provisioned`]) the rules' references
/// and the trigger list are always stated, a rule with none as `refQosMon: null`
/// (QoS monitoring disabled), so a withdrawn policy is withdrawn at the SMF; a
/// session that never had one is notified exactly as before.
pub fn build_af_sm_policy_notification(sess: &PcfSess) -> serde_json::Value {
    let [mut pcc_rules, mut qos_decs, tc_decs] = af_pcc_rules_to_decision(&sess.af_pcc_rules);
    let mut decision = serde_json::Map::new();
    // #2842: the SMF merges an entry into the one it holds (TS 29.512 §4.2.6.1), so a
    // rate the AF withdrew is withdrawn by name (`BitRateRm` is nullable).
    for rule in &sess.af_pcc_rules {
        if sess.rule_status.was_sent(&rule.pcc_rule_id) {
            if let Some(qos) = qos_decs[&rule.qos_data.qos_id].as_object_mut() {
                for rate in ["maxbrUl", "maxbrDl", "gbrUl", "gbrDl"] {
                    qos.entry(rate).or_insert(serde_json::Value::Null);
                }
            }
        }
    }
    if sess.qos_mon_provisioned {
        if let Some(rules) = pcc_rules.as_object_mut() {
            for (id, rule) in rules.iter_mut() {
                let refs: Vec<&str> = sess
                    .af_qos_mon
                    .iter()
                    .filter(|q| q.pcc_rule_ids.iter().any(|r| r == id))
                    .map(|q| q.qm_id.as_str())
                    .collect();
                rule["refQosMon"] = if refs.is_empty() {
                    serde_json::Value::Null
                } else {
                    serde_json::json!(refs)
                };
            }
        }
        let decs: serde_json::Map<String, serde_json::Value> = sess
            .af_qos_mon
            .iter()
            .map(|q| (q.qm_id.clone(), q.data.clone()))
            .collect();
        if !decs.is_empty() {
            decision.insert("qosMonDecs".to_string(), serde_json::Value::Object(decs));
        }
    }
    let qnc = sess.af_pcc_rules.iter().any(|r| r.qos_data.qnc.is_some());
    if sess.qos_mon_provisioned || sess.af_outcomes.trigger_provisioned() || qnc {
        decision.insert(
            "policyCtrlReqTriggers".to_string(),
            serde_json::json!(with_af_triggers(sess.policy_triggers.clone(), sess)),
        );
    }
    // #2269: TS 29.512 gives the maps minProperties 1, so an empty one is left out
    // rather than sent as `{}`.
    let maps = [
        ("pccRules", pcc_rules),
        ("qosDecs", qos_decs),
        ("traffContDecs", tc_decs),
    ];
    for (map, entries) in maps {
        if entries.as_object().is_some_and(|e| !e.is_empty()) {
            decision.insert(map.to_string(), entries);
        }
    }
    let mut chg_decs: serde_json::Map<_, _> = sess
        .af_pcc_rules
        .iter()
        .filter_map(|r| Some((af_chg_id(&r.pcc_rule_id), r.charging()?)))
        .collect();
    let policy_dnn_data = sess.policy_dnn_data.as_ref();
    for charging in chg_decs.values_mut() {
        crate::sbi_path::charge_as_the_dnn(charging, policy_dnn_data);
    }
    if !chg_decs.is_empty() {
        decision.insert("chgDecs".to_string(), chg_decs.into());
    }
    decision.extend(sess.tsc_containers.to_decision_fragment());
    serde_json::json!({
        "resourceUri": crate::sbi_path::pcf_resource_uri(&format!("/npcf-smpolicycontrol/v1/sm-policies/{}", sess.sm_policy_id)),
        "smPolicyDecision": serde_json::Value::Object(decision),
    })
}

/// UE_MAC_CH for an Ethernet session (TS 29.512 Table 5.6.3.6-1): a MAC address is the
/// only UE address it has, and the SMF reports none without the trigger (#2869).
pub fn add_mac_trigger(triggers: &mut Vec<String>, sess: &PcfSess) {
    if sess.is_ethernet() && !triggers.iter().any(|t| t == "UE_MAC_CH") {
        triggers.push("UE_MAC_CH".to_string());
    }
}

/// `triggers`, the SM policy's own `policyCtrlReqTriggers`, with those its AF sessions
/// need: QOS_MONITORING while a QoS monitoring policy is held (#2221), SUCC_RES_ALLO
/// while an AF wants to know of its resources (#2845), QOS_NOTIF while one wants to know
/// whether its guaranteed rate is kept (#2875). A decision carrying the list
/// replaces the SMF's (TS 29.512 §4.2.6.2.1), so it is always whole.
pub fn with_af_triggers(mut triggers: Vec<String>, sess: &PcfSess) -> Vec<String> {
    triggers.retain(|t| t != "QOS_MONITORING");
    if !sess.af_qos_mon.is_empty() {
        triggers.push("QOS_MONITORING".to_string());
    }
    sess.af_outcomes.add_trigger(&mut triggers);
    crate::usage_mon::add_trigger(&mut triggers, sess);
    add_mac_trigger(&mut triggers, sess);
    let mut rules = sess.af_pcc_rules.iter();
    if rules.any(|r| r.qos_data.qnc == Some(true)) && !triggers.iter().any(|t| t == "QOS_NOTIF") {
        triggers.push("QOS_NOTIF".to_string());
    }
    triggers
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_policy_association_request_default() {
        let req = PolicyAssociationRequest::default();
        assert!(req.notification_uri.is_none());
        assert!(req.supi.is_none());
        assert!(req.supp_feat.is_none());
    }

    #[test]
    fn test_sm_policy_context_data_default() {
        let req = SmPolicyContextData::default();
        assert!(req.supi.is_none());
        assert!(req.pdu_session_id.is_none());
        assert!(req.dnn.is_none());
    }

    #[test]
    fn test_media_type_default() {
        let mt = MediaType::default();
        assert_eq!(mt, MediaType::Audio);
    }

    #[test]
    fn test_flow_status_default() {
        let fs = FlowStatus::default();
        assert_eq!(fs, FlowStatus::Enabled);
    }

    /// #2269: a notification with no PCC rule to state or remove (only a QoS
    /// monitoring instance) leaves `pccRules` and `qosDecs` out: TS 29.512 gives both
    /// maps minProperties 1, so `{}` is not a valid value.
    ///
    /// REVERT-VERIFIED: inserting the maps unconditionally fails this.
    #[test]
    fn a_removal_with_no_rule_leaves_the_empty_maps_out_2269() {
        let mut sess = PcfSess::new(1, 1, 5);
        sess.sm_removals.add_qos_mon("qm-1".to_string());
        let body = build_af_sm_policy_notification(&sess);
        let body = crate::sm_notify::finish(&mut sess, body).body;
        let d = &body["smPolicyDecision"];
        assert!(d.get("pccRules").is_none(), "{d}");
        assert!(d.get("qosDecs").is_none(), "{d}");
        assert_eq!(d["qosMonDecs"], serde_json::json!({ "qm-1": null }));
    }

    /// #2384: the QosData of an AF rule carries the session's authorized default ARP
    /// (TS 29.512 Table 5.6.2.8-1: `arp` at initial provisioning), the one the
    /// decision's `authDefQos` gives: from the stored session data; bounded by the
    /// VPLMN's ARP when there is one; the create's local default when nothing is
    /// stored. Before, it had no `arp`, so the rule bound to no QoS flow (TS 23.503
    /// §6.1.3.2.4) and the SMF could not enforce it.
    #[test]
    fn an_af_rule_s_qos_data_carries_the_session_s_authorised_default_arp_2384() {
        let req = AscReqData {
            med_components: vec![MediaComponent {
                med_comp_n: 1,
                med_type: MediaType::Application,
                mar_bw_dl: Some("10 Mbps".to_string()),
                med_sub_comps: vec![MediaSubComponent {
                    f_num: 1,
                    flow_usage: FlowUsage::NoInfo,
                    f_descs: vec!["permit out ip from 192.0.2.1 to assigned".to_string()],
                    ..Default::default()
                }],
                ..Default::default()
            }],
            ..Default::default()
        };
        let sd = crate::nudr_handler::SessionData {
            qos_index: 9,
            arp_priority_level: 3,
            arp_preempt_cap: true,
            arp_preempt_vuln: false,
            ambr_uplink: 30_000_000,
            ambr_downlink: 70_000_000,
            pcc_rules: Vec::new(),
        };
        // The AF rule's `arp`, and the `authDefQos.arp` of the decision built for
        // the same session from the same session data.
        let both = |sess: &PcfSess, sd: &crate::nudr_handler::SessionData| {
            let rule = media_components_to_pcc(&req, sess, 7).remove(0);
            let parts = crate::sm_policy_build::build_sm_policy_decision(
                "p-2384",
                &crate::sbi_path::decision_session_data(sess, sd),
            );
            (
                rule.qos_data.to_json()["arp"].clone(),
                parts.sess_rules["SessRule-p-2384"]["authDefQos"]["arp"].clone(),
                rule.qos_data.arp,
            )
        };

        let mut sess = PcfSess::new(1, 1, 5);
        sess.authorised_session_data = Some(sd.clone());
        let (af, def, arp) = both(&sess, &sd);
        assert_eq!(
            af,
            serde_json::json!({
                "priorityLevel": 3,
                "preemptCap": "MAY_PREEMPT",
                "preemptVuln": "NOT_PREEMPTABLE",
            })
        );
        assert_eq!(af, def, "the authorized default ARP");
        assert_eq!(
            arp,
            Some(QosArp {
                priority_level: 3,
                preempt_cap: true,
                preempt_vuln: false
            })
        );

        // #1541: the VPLMN's bound applies to the default ARP, so to the AF rule's.
        sess.vplmn_qos = Some(crate::vplmn_qos::VplmnQosBound {
            arp: Some((5, false, true)),
            ..Default::default()
        });
        let (af, def, _) = both(&sess, &sd);
        assert_eq!(af["priorityLevel"], 5, "{af}");
        assert_eq!(af, def, "the bounded default ARP");

        // Nothing stored: the create's local default (ARP 8, NOT_PREEMPT, PREEMPTABLE).
        let bare = PcfSess::new(2, 1, 6);
        let local = crate::nudr_handler::SessionData::local_default();
        let (af, def, _) = both(&bare, &local);
        assert_eq!(af["priorityLevel"], 8, "{af}");
        assert_eq!(af, def, "the local default's ARP");
    }

    /// #2384: a QosData kept on a session by a snapshot written before `arp` was
    /// kept still loads, and is sent without one, as it was.
    #[test]
    fn a_qos_data_from_an_older_snapshot_loads_without_an_arp_2384() {
        let old: QosData = serde_json::from_value(serde_json::json!({
            "qos_id": "QosData-af-5-7-1",
            "five_qi": 9,
            "maxbr_ul": null,
            "maxbr_dl": "10 Mbps",
            "gbr_ul": null,
            "gbr_dl": null,
        }))
        .expect("an older snapshot's QosData");
        assert_eq!(old.arp, None);
        assert!(old.to_json().get("arp").is_none());
    }

    /// pcfd-02: TS 29.514 §4.2.2.2 — an AscReqData with one audio media
    /// component (flowDescriptions + marBwDl/Ul) maps to a PccRule with matching
    /// flowInfos and a QosData carrying the right maxbr and the mandatory qosId.
    #[test]
    fn test_media_components_to_pcc_audio_component() {
        let sess = PcfSess::new(1, 1, 5);
        let req = AscReqData {
            supp_feat: Some("0".to_string()),
            notif_uri: Some("http://af/notif".to_string()),
            med_components: vec![MediaComponent {
                med_comp_n: 1,
                med_type: MediaType::Audio,
                mar_bw_dl: Some("256 Kbps".to_string()),
                mar_bw_ul: Some("128 Kbps".to_string()),
                f_status: FlowStatus::Enabled,
                med_sub_comps: vec![MediaSubComponent {
                    f_num: 1,
                    flow_usage: FlowUsage::NoInfo,
                    f_descs: vec![
                        "permit out ip from 10.45.0.77 to any".to_string(),
                        "permit in ip from any to 10.45.0.77".to_string(),
                    ],
                    ..Default::default()
                }],
                ..Default::default()
            }],
            ..Default::default()
        };

        let rules = media_components_to_pcc(&req, &sess, 7);
        assert_eq!(rules.len(), 1);
        let rule = &rules[0];
        assert_eq!(rule.pcc_rule_id, "PccRule-af-5-7-1");
        assert_eq!(rule.precedence, 101);
        assert_eq!(rule.flow_status, FlowStatus::Enabled);

        // flowInfos mirror the media sub-component flow descriptions/directions.
        assert_eq!(rule.flow_infos.len(), 2);
        assert_eq!(
            rule.flow_infos[0].flow_description,
            "permit out ip from 10.45.0.77 to any"
        );
        assert_eq!(rule.flow_infos[0].flow_direction, "DOWNLINK");
        assert_eq!(rule.flow_infos[1].flow_direction, "UPLINK");

        // QosData: audio → GBR 5QI 1 with the AF-requested maxbr and a qosId.
        let qos = &rule.qos_data;
        assert_eq!(qos.five_qi, 1);
        assert_eq!(qos.maxbr_dl.as_deref(), Some("256 Kbps"));
        assert_eq!(qos.maxbr_ul.as_deref(), Some("128 Kbps"));
        assert_eq!(qos.gbr_dl.as_deref(), Some("256 Kbps")); // GBR 5QI
        assert!(!qos.qos_id.is_empty());

        // Serialised QosData carries the mandatory qosId (pcfd-01), no qosDecId.
        let qjson = qos.to_json();
        assert_eq!(qjson["qosId"], qos.qos_id);
        assert_eq!(qjson["5qi"], 1);
        assert_eq!(qjson["maxbrDl"], "256 Kbps");
        assert!(qjson.get("qosDecId").is_none());

        // PccRule JSON references the QosData by its qosId.
        let pjson = rule.to_json();
        assert_eq!(pjson["pccRuleId"], "PccRule-af-5-7-1");
        assert_eq!(pjson["refQosData"][0], qos.qos_id);
    }

    /// pcfd-02: a non-numeric qosReference falls back to the media-type default
    /// 5QI; a numeric qosReference overrides it; non-GBR media omit gbr.
    #[test]
    fn test_media_component_qos_ref_and_non_gbr() {
        let sess = PcfSess::new(1, 1, 7);
        let req = AscReqData {
            supp_feat: None,
            notif_uri: None,
            med_components: vec![MediaComponent {
                med_comp_n: 3,
                med_type: MediaType::Application, // default 5QI 9 (non-GBR)
                mar_bw_dl: Some("10 Mbps".to_string()),
                mar_bw_ul: Some("5 Mbps".to_string()),
                qos_ref: Some("6".to_string()), // numeric → overrides to 5QI 6
                f_status: FlowStatus::EnabledDownlink,
                med_sub_comps: vec![MediaSubComponent {
                    f_num: 1,
                    flow_usage: FlowUsage::NoInfo,
                    f_descs: vec!["permit out ip from any to assigned".to_string()],
                    ..Default::default()
                }],
                ..Default::default()
            }],
            ..Default::default()
        };
        let rules = media_components_to_pcc(&req, &sess, 7);
        let rule = &rules[0];
        assert_eq!(rule.qos_data.five_qi, 6); // numeric qosReference wins
        assert!(rule.qos_data.gbr_dl.is_none()); // 5QI 6 is non-GBR
        assert_eq!(rule.qos_data.maxbr_dl.as_deref(), Some("10 Mbps"));
        assert_eq!(rule.flow_status, FlowStatus::EnabledDownlink);
    }

    /// #3806: a rule with any GBR 5QI of TS 23.501 Table 5.7.4-1 has its guaranteed bit rates.
    #[test]
    fn a_rule_with_a_gbr_5qi_has_guaranteed_bit_rates_3806() {
        let sess = PcfSess::new(1, 1, 7);
        let guaranteed = |five_qi: u8| {
            let req = AscReqData {
                med_components: vec![MediaComponent {
                    med_comp_n: 1,
                    med_type: MediaType::Video,
                    mar_bw_dl: Some("10 Mbps".to_string()),
                    mar_bw_ul: Some("5 Mbps".to_string()),
                    qos_ref: Some(five_qi.to_string()),
                    med_sub_comps: vec![MediaSubComponent {
                        f_num: 1,
                        f_descs: vec!["permit out ip from any to assigned".to_string()],
                        ..Default::default()
                    }],
                    ..Default::default()
                }],
                ..Default::default()
            };
            let qos = media_components_to_pcc(&req, &sess, 7).remove(0).qos_data;
            assert_eq!(qos.five_qi, five_qi);
            qos.gbr_dl.is_some() && qos.gbr_ul.is_some()
        };
        for q in [
            1, 2, 3, 4, 65, 66, 67, 71, 72, 73, 74, 75, 76, 82, 83, 84, 85, 86, 87, 88, 89, 90,
        ] {
            assert!(guaranteed(q), "5QI {q}");
        }
        for q in [5, 6, 7, 8, 9, 10, 69, 70, 79, 80, 128] {
            assert!(!guaranteed(q), "5QI {q}");
        }
    }

    /// pcfd-02: the outbound SM policy update notify body carries the AF PCC
    /// rule and its QosData (captured/inspected directly).
    #[test]
    fn test_build_af_sm_policy_notification_carries_pcc_rule() {
        let mut sess = PcfSess::new(2, 1, 5);
        sess.notification_uri = Some("http://smf/cb".to_string());
        let req = AscReqData {
            supp_feat: Some("0".to_string()),
            notif_uri: Some("http://af".to_string()),
            med_components: vec![MediaComponent {
                med_comp_n: 1,
                med_type: MediaType::Video,
                mar_bw_dl: Some("2 Mbps".to_string()),
                mar_bw_ul: Some("1 Mbps".to_string()),
                f_status: FlowStatus::Enabled,
                med_sub_comps: vec![MediaSubComponent {
                    f_num: 1,
                    flow_usage: FlowUsage::NoInfo,
                    f_descs: vec!["permit out ip from any to assigned".to_string()],
                    ..Default::default()
                }],
                ..Default::default()
            }],
            ..Default::default()
        };
        sess.af_pcc_rules = media_components_to_pcc(&req, &sess, 7);

        let body = build_af_sm_policy_notification(&sess);
        assert!(body["resourceUri"]
            .as_str()
            .unwrap()
            .contains(&sess.sm_policy_id));
        let pcc = &body["smPolicyDecision"]["pccRules"]["PccRule-af-5-7-1"];
        assert_eq!(pcc["precedence"], 101);
        assert_eq!(
            pcc["flowInfos"][0]["flowDescription"],
            "permit out ip from any to assigned"
        );
        let qos_id = pcc["refQosData"][0].as_str().unwrap();
        let qos = &body["smPolicyDecision"]["qosDecs"][qos_id];
        assert_eq!(qos["qosId"], qos_id);
        assert_eq!(qos["5qi"], 2); // video → GBR 5QI 2
        assert_eq!(qos["maxbrDl"], "2 Mbps");
    }

    /// pcfd-10: VPLMN detection is driven by the serving PLMN vs. the configured
    /// local PLMN (default 001/01), not a hardcoded `false`. An empty serving
    /// PLMN is treated as home.
    #[test]
    fn test_tsc_containers_reach_the_sm_policy_decision() {
        let mut sess = PcfSess::new(7, 1, 5);
        let req = AscReqData {
            med_components: vec![MediaComponent {
                med_comp_n: 1,
                ..Default::default()
            }],
            ..Default::default()
        };
        sess.af_pcc_rules = media_components_to_pcc(&req, &sess, 7);
        sess.tsc_containers = TscManagementContainers {
            bridge_man_cont: Some("dW1pYw==".to_string()), // "umic"
            port_man_cont_dstt: Some(PortManagementContainer {
                port_man_cont: "ZHN0dA==".to_string(), // "dstt"
                port_num: 1,
            }),
            port_man_cont_nwtts: vec![PortManagementContainer {
                port_man_cont: "bnd0dA==".to_string(), // "nwtt"
                port_num: 7,
            }],
            notif_uri: Some("http://tsctsf.example/notify".to_string()),
            notif_corre_id: Some("corr-1".to_string()),
        };

        let body = build_af_sm_policy_notification(&sess);
        let dec = &body["smPolicyDecision"];

        assert_eq!(
            dec["tsnBridgeManCont"]["bridgeManCont"], "dW1pYw==",
            "the UMIC travels under tsnBridgeManCont.bridgeManCont"
        );
        assert_eq!(dec["tsnPortManContDstt"]["portManCont"], "ZHN0dA==");
        assert_eq!(
            dec["tsnPortManContDstt"]["portNum"], 1,
            "portNum is REQUIRED alongside portManCont (TS 29.512 PortManagementContainer)"
        );
        assert_eq!(dec["tsnPortManContNwtts"][0]["portManCont"], "bnd0dA==");
        assert_eq!(dec["tsnPortManContNwtts"][0]["portNum"], 7);
        assert_eq!(dec["tscNotifUri"], "http://tsctsf.example/notify");
        assert_eq!(dec["tscNotifCorreId"], "corr-1");

        // The PCC-rule half of the same decision is untouched, so a session with
        // both an AF media authorisation and a TSC one gets ONE notification
        // carrying both rather than two each missing half.
        assert!(dec.get("pccRules").is_some());
        assert!(dec.get("qosDecs").is_some());
    }

    /// A session with no TSC authorisation produces a decision with NO TSC members,
    /// so every ordinary AF notification is byte-identical to before #321.
    #[test]
    fn test_no_tsc_containers_adds_no_members() {
        let sess = PcfSess::new(8, 1, 5);
        let body = build_af_sm_policy_notification(&sess);
        let dec = &body["smPolicyDecision"];
        for member in [
            "tsnBridgeManCont",
            "tsnPortManContDstt",
            "tsnPortManContNwtts",
            "tscNotifUri",
            "tscNotifCorreId",
        ] {
            assert!(
                dec.get(member).is_none(),
                "{member} must be absent, not null: TS 29.512 members are optional \
                 and a null would be a value the SMF has to interpret"
            );
        }
    }

    #[test]
    fn test_tsc_containers_is_empty_ignores_notification_members_only() {
        // notifUri alone is not a configuration: a TSCTSF that sent only a callback
        // has authorised nothing to apply, so this must not count as TSC-carrying or
        // the SMF would be sent an empty modification.
        let notif_only = TscManagementContainers {
            notif_uri: Some("http://x/y".to_string()),
            ..Default::default()
        };
        assert!(notif_only.is_empty());

        let with_umic = TscManagementContainers {
            bridge_man_cont: Some("dW1pYw==".to_string()),
            ..Default::default()
        };
        assert!(!with_umic.is_empty());
    }
}
