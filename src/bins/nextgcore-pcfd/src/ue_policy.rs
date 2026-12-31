//! UE Policy Management for PCF (Rel-16, TS 23.503 §6.6)
//!
//! Implements URSP (UE Route Selection Policy) rule generation,
//! Traffic Descriptor matching, and Route Selection Descriptor provisioning.

use crate::ursp_components::{self, RouteComponents, TrafficComponents};
use std::collections::HashMap;

/// Traffic Descriptor component types (TS 24.526 §5.2)
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub enum TrafficDescriptorComponent {
    /// Application identifier (OSId + OSAppId)
    ///
    /// An OPAQUE operator string. TS 24.526 Table 5.2.1's "OS Id + OS App Id type"
    /// needs a structured 16-octet UUID plus a length-prefixed app id, which this
    /// cannot supply, so it remains unencodable -- use
    /// [`TrafficDescriptorComponent::OsIdOsAppId`] for anything that must reach the
    /// wire (#91).
    AppId(String),
    /// OS Id + OS App Id (TS 24.526 Table 5.2.1, type `0b00001000`): a 16-octet
    /// RFC 4122 UUID and an OS App Id.
    OsIdOsAppId { os_id: [u8; 16], app_id: String },
    /// IPv4 remote address + mask (type `0b00010000`).
    Ipv4RemoteAddress { addr: [u8; 4], mask: [u8; 4] },
    /// IPv6 remote address + prefix length (type `0b00100001`).
    Ipv6RemoteAddress { addr: [u8; 16], prefix_len: u8 },
    /// IPv4 protocol identifier / IPv6 next header (type `0b00110000`).
    ProtocolIdentifier(u8),
    /// Single remote port (type `0b01010000`).
    SingleRemotePort(u16),
    /// Remote port range, low limit first (type `0b01010001`).
    RemotePortRange { low: u16, high: u16 },
    /// IP 3-tuple: dest IP prefix, protocol, port range
    IpDesc {
        dest_ip_prefix: String, // e.g., "192.168.0.0/16"
        protocol: Option<u8>,
        dest_port_min: Option<u16>,
        dest_port_max: Option<u16>,
    },
    /// DNN (Data Network Name)
    Dnn(String),
    /// S-NSSAI (SST + SD)
    SNssai { sst: u8, sd: Option<u32> },
    /// Non-IP traffic (any non-IP)
    NonIp,
    /// Ethernet traffic
    Ethernet,
    /// Domain name pattern (wildcard DNS matching)
    DomainName(String),
}

/// Traffic Descriptor: a set of components (AND-logic within, OR across TDs per URSP rule)
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct TrafficDescriptor {
    pub components: Vec<TrafficDescriptorComponent>,
    /// The components that `components` has no type for (#3106).
    #[serde(default)]
    pub more: TrafficComponents,
}

impl TrafficDescriptor {
    pub fn new(components: Vec<TrafficDescriptorComponent>) -> Self {
        Self {
            components,
            more: TrafficComponents::default(),
        }
    }

    /// Creates a simple DNN-based descriptor
    pub fn for_dnn(dnn: impl Into<String>) -> Self {
        Self::new(vec![TrafficDescriptorComponent::Dnn(dnn.into())])
    }

    /// Creates an app-based descriptor
    pub fn for_app(app_id: impl Into<String>) -> Self {
        Self::new(vec![TrafficDescriptorComponent::AppId(app_id.into())])
    }
}

/// PDU session type for route selection
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum RouteSelectionPduType {
    Ipv4,
    Ipv6,
    Ipv4v6,
    Unstructured,
    Ethernet,
}

/// Route Selection Descriptor (RSD) — specifies which PDU session to use
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct RouteSelectionDescriptor {
    /// Route selection descriptor precedence (lower = higher priority)
    pub precedence: u8,
    /// DNN to use
    pub dnn: Option<String>,
    /// S-NSSAI for the PDU session
    pub snssai: Option<(u8, Option<u32>)>, // (SST, SD)
    /// PDU session type
    pub pdu_type: RouteSelectionPduType,
    /// SSC mode (1=steady, 2=break-before-make, 3=make-before-break)
    pub ssc_mode: u8,
    /// Preferred access type (3GPP or non-3GPP)
    pub access_type: Option<AccessType>,
    /// The components without a field above (#3106).
    #[serde(default)]
    pub more: RouteComponents,
}

/// Access type for PDU session
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum AccessType {
    ThreeGpp,
    NonThreeGpp,
}

impl RouteSelectionDescriptor {
    /// Default internet access descriptor
    pub fn default_internet() -> Self {
        Self {
            precedence: 255,
            dnn: Some("internet".into()),
            snssai: Some((1, None)), // eMBB SST=1
            pdu_type: RouteSelectionPduType::Ipv4v6,
            ssc_mode: 1,
            access_type: Some(AccessType::ThreeGpp),
            more: RouteComponents::default(),
        }
    }

    /// IMS voice descriptor
    pub fn ims_voice() -> Self {
        Self {
            precedence: 10,
            dnn: Some("ims".into()),
            snssai: Some((1, None)),
            pdu_type: RouteSelectionPduType::Ipv4v6,
            ssc_mode: 1,
            access_type: Some(AccessType::ThreeGpp),
            more: RouteComponents::default(),
        }
    }
}

/// URSP Rule: maps traffic descriptors to route selection descriptors
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct UrspRule {
    /// Rule precedence (lower = higher priority, evaluated first)
    pub precedence: u8,
    /// Traffic descriptors (evaluated as OR: any matching TD triggers this rule)
    pub traffic_descriptors: Vec<TrafficDescriptor>,
    /// Route selection descriptors (ordered by precedence)
    pub route_selection_descriptors: Vec<RouteSelectionDescriptor>,
    /// Whether the UE has to report that it enforced the rule
    /// (TS 24.526 Figure 5.2.4A). Only a UE that supports it gets the indication.
    #[serde(default)]
    pub report_enforcement: bool,
}

impl UrspRule {
    /// Creates a catch-all rule (matches all traffic, uses default internet)
    pub fn catch_all() -> Self {
        Self {
            precedence: 255,
            traffic_descriptors: vec![
                TrafficDescriptor::new(vec![]), // empty TD matches all
            ],
            route_selection_descriptors: vec![RouteSelectionDescriptor::default_internet()],
            report_enforcement: false,
        }
    }

    fn has_port_and_port_range(&self) -> bool {
        use TrafficDescriptorComponent::{RemotePortRange, SingleRemotePort};
        self.traffic_descriptors.iter().any(|td| {
            let has = |is: fn(&TrafficDescriptorComponent) -> bool| td.components.iter().any(is);
            has(|c| matches!(c, SingleRemotePort(_)))
                && has(|c| matches!(c, RemotePortRange { .. }))
        })
    }

    /// Creates an IMS voice rule
    pub fn ims_rule() -> Self {
        Self {
            precedence: 10,
            traffic_descriptors: vec![TrafficDescriptor::for_dnn("ims")],
            route_selection_descriptors: vec![RouteSelectionDescriptor::ims_voice()],
            report_enforcement: false,
        }
    }
}

/// PCF UE Policy context: manages URSP policies per UE
#[derive(Debug, Default)]
pub struct UePolicyContext {
    /// URSP rules per SUPI, sorted by precedence
    ursp_rules: HashMap<String, Vec<UrspRule>>,
}

impl UePolicyContext {
    pub fn new() -> Self {
        Self::default()
    }

    /// Provisions URSP rules for a UE
    pub fn provision_ursp(&mut self, supi: String, mut rules: Vec<UrspRule>) {
        // Sort by precedence (lowest number = highest priority)
        rules.sort_by_key(|r| r.precedence);
        self.ursp_rules.insert(supi, rules);
    }

    /// Returns the URSP rules for a UE, or empty slice
    pub fn get_ursp(&self, supi: &str) -> &[UrspRule] {
        self.ursp_rules
            .get(supi)
            .map(|v| v.as_slice())
            .unwrap_or(&[])
    }

    /// Returns the first matching rule for a given DNN (simplified matching)
    pub fn find_rule_for_dnn<'a>(&'a self, supi: &str, dnn: &str) -> Option<&'a UrspRule> {
        self.ursp_rules.get(supi)?.iter().find(|rule| {
            rule.traffic_descriptors.iter().any(|td| {
                td.components
                    .iter()
                    .any(|c| matches!(c, TrafficDescriptorComponent::Dnn(d) if d == dnn))
                    || td.components.is_empty() // catch-all
            })
        })
    }

    /// Returns total number of UEs with URSP policies
    pub fn policy_count(&self) -> usize {
        self.ursp_rules.len()
    }
}

// --- Wave-6 E3: process-global UE-policy context (the mapping target) --------

/// Process-global [`UePolicyContext`]: the per-SUPI URSP rule store the E3
/// delivery path provisions the resolved rules into (TS 23.503 §6.6.2.2 keeps
/// the applicable UE policy keyed by the UE). Written by
/// [`provision_context_ursp`] on each delivery and readable by SUPI via
/// [`context_ursp_for`] — E6 (delivery-result loop) reads it to correlate a
/// MANAGE UE POLICY COMPLETE/REJECT back to the rules that were sent.
fn ue_policy_context() -> &'static Mutex<UePolicyContext> {
    static CTX: OnceLock<Mutex<UePolicyContext>> = OnceLock::new();
    CTX.get_or_init(|| Mutex::new(UePolicyContext::new()))
}

/// Provision the resolved URSP rules for `supi` into the process-global
/// [`UePolicyContext`] (E3 step: `provision_ursp` keyed by SUPI). Delivery uses
/// these over the static defaults whenever a UDR-provisioned set was resolved.
pub fn provision_context_ursp(supi: &str, rules: Vec<UrspRule>) {
    if let Ok(mut ctx) = ue_policy_context().lock() {
        ctx.provision_ursp(supi.to_string(), rules);
    }
}

/// The URSP rules currently provisioned for `supi` in the process-global
/// context (sorted by precedence), or empty when none. Lets E6 / tests read
/// back what was delivered without re-querying UDR.
pub fn context_ursp_for(supi: &str) -> Vec<UrspRule> {
    ue_policy_context()
        .lock()
        .map(|ctx| ctx.get_ursp(supi).to_vec())
        .unwrap_or_default()
}

// --- Npcf_UEPolicyControl association store (TS 29.525 §5.6.2.2) ---
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Mutex, OnceLock};

use nextgcore_nas::fiveg::ue_policy as nas_updp;
use nextgcore_sbi::callback_auth::CallbackToken;

use crate::ue_policy_state::changed;

/// URSP-delivery outcome for one UE policy association (Wave-6 E4). The
/// transfer is NEVER reported `Delivered` on the `Namf_Communication`
/// N1N2MessageTransfer 200 alone — 200 only means the AMF accepted the
/// downlink; delivery is confirmed by a MANAGE UE POLICY COMPLETE from the UE
/// (item E6). Until then it stays `Pending` (fail-closed against fake success).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum DeliveryState {
    /// Command built and (attempted to be) transferred; awaiting the UE's
    /// MANAGE UE POLICY COMPLETE (TS 24.501 D.2.1.3, delivered by item E6).
    Pending,
    /// UE acknowledged with MANAGE UE POLICY COMPLETE (set by item E6).
    Delivered,
    /// Encode error, or the AMF rejected/could-not-reach the UE (504 etc.).
    /// Carries the human-readable cause for logs/tests. Fail-closed: a
    /// delivery that could not start is `Failed`, never silently `Delivered`.
    Failed(String),
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct UePolicyAssociation {
    pub pol_asso_id: String,
    pub supi: String,
    pub notification_uri: String,
    pub supp_feat: String,
    /// PCF-allocated procedure transaction identity for the UE-policy
    /// delivery procedure, 80H-FEH (TS 24.501 D.1.2). `0` until a delivery is
    /// configured (kill-switch off / no delivery attempted).
    pub pti: u8,
    /// UE policy section code assigned to the delivered section (Table
    /// D.6.2.1). Monotonic per association; the first section is `1`.
    pub upsc: u16,
    /// The PLMN (mcc, mnc) that names the UE policy sections: the home PLMN of
    /// the subscriber ([`crate::home_plmn`], #2855).
    pub plmn: Option<(String, String)>,
    /// The URSP rules assembled for this association (the pcfd model; encoded
    /// to wire via [`build_manage_ue_policy_command`]).
    pub rules: Vec<UrspRule>,
    /// Delivery outcome (see [`DeliveryState`]).
    pub delivery_state: DeliveryState,
    /// Wave-6 E6: the `n1n2NotifySubscriptionId` the AMF minted for this
    /// association's `N1N2MessageSubscribe` (n1MessageClass "UPDP"), so the
    /// association delete leg can `N1N2MessageUnSubscribe`. `None` until the
    /// delivery task subscribes (or when no AMF/self-identity is available).
    pub n1n2_subscription_id: Option<String>,
    /// Wave-6 E6: the UPSC the UE confirmed installed via MANAGE UE POLICY
    /// COMPLETE (D.2.1.3 — the section becomes an installed UPSI). `None` until
    /// a COMPLETE with the matching PTI arrives.
    pub installed_upsc: Option<u16>,
    /// Every section UPSC the delivered command carried (#91). `upsc` above stays
    /// the FIRST one, which is what the existing COMPLETE correlation uses; this is
    /// the whole set, so a multi-section delivery is not misreported as one section.
    pub delivered_upscs: Vec<u16>,
    /// What the command in flight does to each section (#2840), taken over into
    /// [`SectionRecord`] when the UE answers.
    pub command: Vec<SectionChange>,
    /// The request triggers the PCF subscribes to (TS 29.525 §5.6.2.2 / §5.6.2.5
    /// `triggers`). What a consumer reports it observed (§5.6.2.4) does not change
    /// them (#2858).
    pub triggers: Vec<String>,
    /// The UPSIs the UE reported as already installed, from the UE STATE INDICATION
    /// in its Registration Request's UE policy container, as `(mcc, mnc, upsc)`
    /// (#91, TS 24.501 §5.5.1.2.2 / D.6.4), and those that it has confirmed since
    /// (#4036), without the ones it has deleted.
    ///
    /// Empty means the UE reported nothing, which is NOT the same as reporting an
    /// empty list -- both lead to a full delivery, but only the second is a statement
    /// by the UE, and the log distinguishes them.
    pub reported_upsis: Vec<(String, String, u16)>,
    /// The SERVING AMF's GUAMI from the PolicyAssociationRequest (#92, TS 29.525
    /// §4.2.2.2). Before this, the create body's `guami` reached only
    /// `ue_policy_source_plmn`, which took the PLMN out of it and dropped the
    /// `amfId` -- so the three Namf legs (deliver / subscribe / unsubscribe) had
    /// nothing to target with and used the FIRST NRF-discovered `namf-comm`
    /// endpoint. In a multi-AMF deployment that is a downlink to an AMF which does
    /// not serve the UE, and it fails silently: the wrong AMF answers a
    /// well-formed 504 and the operator sees stale policy, not an error.
    ///
    /// `None` for an association created before #92 or by an AMF that sent no
    /// `guami`; the discovery fallback is then the pre-#92 first-endpoint choice,
    /// logged as such so "targeted" and "guessed" are distinguishable in an
    /// operator's log rather than only in the source.
    pub guami: Option<AmfGuami>,
    /// `servingNfId` from the PolicyAssociationRequest -- the serving AMF's NF
    /// instance id (#92). Stored alongside the GUAMI because it is the STRONGER
    /// identifier when present: an NF instance id selects one NRF profile exactly,
    /// whereas a GUAMI is matched against a candidate's `amfInfo.guamiList` and an
    /// AMF that registered no `amfInfo` cannot be matched at all. amfd does not
    /// currently send it, so this is normally `None`.
    pub serving_nf_id: Option<String>,
    /// The `Namf_EventExposure` subscription id armed to wake a delivery that failed
    /// because the UE was CM-IDLE (#92, `CONNECTIVITY_STATE_REPORT`). `None` until
    /// such a failure happens — the common case is a reachable UE, which needs no
    /// subscription. Held so the association delete leg can unsubscribe rather than
    /// leaving the AMF pushing CM-state reports at a PCF that no longer cares.
    pub connectivity_subscription_id: Option<String>,
    /// Which delivery procedure is current (#1261 review): bumped by every
    /// [`ue_policy_set_delivery`] and every [`ue_policy_park_pending_delivery`],
    /// which stops T3501 (#2861). A T3501 loop or a delivery task that belongs
    /// to an earlier one stops when it sees a newer value, so it neither
    /// retransmits a superseded MANAGE UE POLICY COMMAND nor fails the
    /// association while the newer delivery is in flight.
    pub delivery_generation: u64,
    /// The tokens in this association's three callback URIs (#1518), one per
    /// callback, minted with the association. See [`UePolicyCallback`].
    pub callback_tokens: UePolicyCallbackTokens,
    /// #1937: the verified identity of the AMF that created the association
    /// (`nextgcore_sbi::owner_binding`); only it may read, update or delete it.
    pub owner: Option<String>,
    /// The sections of the policy, when an operator has provisioned them in the UDR as
    /// they are (#2862); `rules` is empty then.
    #[serde(default)]
    pub sections: Vec<PolicySection>,
    /// The UE has confirmed sections that the UDR was not told of yet (#2862).
    #[serde(default)]
    pub store_pending: bool,
    /// The UE said in its UE policy classmark that it reports the enforcement of
    /// URSP rules (TS 24.501 Table D.6.5.1, SupportRURE).
    #[serde(default)]
    pub reports_enforcement: bool,
    /// #1992: when a restored association without an owner is removed.
    #[serde(default)]
    pub ownerless_until: Option<i64>,
}

/// The serving AMF's GUAMI as carried in a TS 29.525 `PolicyAssociationRequest`
/// (`{plmnId: {mcc, mnc}, amfId}`, TS 29.571 `Guami`) — #92.
///
/// A small typed struct rather than a retained `serde_json::Value`, because the
/// only thing the discovery leg does with it is COMPARE it against each candidate
/// AMF's `amfInfo.guamiList` entries, and a comparison wants the three fields
/// named. Keeping the raw JSON would also keep whatever else the consumer put in
/// the object, and then an equality test would be sensitive to members that do
/// not identify an AMF.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AmfGuami {
    /// GUAMI PLMN mcc, as the decimal-digit string TS 29.571 `PlmnId` uses.
    pub mcc: String,
    /// GUAMI PLMN mnc (2 or 3 digits; the width is significant — "01" and "010"
    /// are different PLMNs).
    pub mnc: String,
    /// `amfId`: AMF Region ID + Set ID + Pointer as 6 hex digits (TS 29.571
    /// `AmfId`). Compared case-insensitively, because the hex case is not part of
    /// the identity and amfd emits lowercase while the TS 29.510 examples are
    /// upper — a case-sensitive compare would silently never match.
    pub amf_id: String,
}

impl AmfGuami {
    /// Parse a TS 29.571 `Guami` JSON object, or `None` when any of the three
    /// identifying members is missing.
    ///
    /// All-or-nothing on purpose: a half-populated GUAMI cannot select an AMF, and
    /// storing one would make the discovery leg believe it has a target while
    /// matching nothing — which presents as the fallback path with a log line
    /// claiming a GUAMI was available.
    pub fn from_json(guami: &serde_json::Value) -> Option<Self> {
        Some(Self {
            mcc: guami.pointer("/plmnId/mcc")?.as_str()?.to_string(),
            mnc: guami.pointer("/plmnId/mnc")?.as_str()?.to_string(),
            amf_id: guami.get("amfId")?.as_str()?.to_string(),
        })
    }

    /// Whether this GUAMI identifies the same AMF as `other`.
    ///
    /// `amfId` is compared ASCII-case-insensitively (see the field doc); the PLMN
    /// digits are compared exactly, since their width carries meaning.
    pub fn same_amf(&self, other: &Self) -> bool {
        self.mcc == other.mcc
            && self.mnc == other.mnc
            && self.amf_id.eq_ignore_ascii_case(&other.amf_id)
    }

    /// Render as the TS 29.510 §6.2.3.2.3.1 `guami` discovery query parameter
    /// value: the JSON serialization of the `Guami` object (the caller
    /// percent-encodes it).
    pub fn to_query_json(&self) -> String {
        serde_json::json!({
            "plmnId": { "mcc": self.mcc, "mnc": self.mnc },
            "amfId": self.amf_id,
        })
        .to_string()
    }
}

/// The three callbacks the PCF hands the serving AMF for a UE-policy association
/// (#1518), each at `/npcf-ue-policy-control/v1/notify/{polAssoId}/{segment}/{token}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UePolicyCallback {
    /// `n1NotifyCallbackUri` of the UPDP N1N2MessageSubscribe (TS 29.518 §5.2.2.3.5):
    /// the UE's MANAGE UE POLICY COMPLETE/REJECT.
    N1MessageNotify,
    /// `eventNotifyUri` of the CONNECTIVITY_STATE_REPORT subscription (TS 29.518
    /// §5.3.2.2.2): the UE's CM state.
    ConnectivityState,
    /// `n1n2FailureTxfNotifURI` of the UPDP N1N2MessageTransfer (TS 29.518
    /// §6.1.6.2.8): the transfer's asynchronous failure.
    N1n2Failure,
}

impl UePolicyCallback {
    /// Every callback, in route order.
    pub const ALL: [UePolicyCallback; 3] = [
        UePolicyCallback::N1MessageNotify,
        UePolicyCallback::ConnectivityState,
        UePolicyCallback::N1n2Failure,
    ];

    /// The path segment before the token. Each is in
    /// `nextgcore_sbi::log_redact::CALLBACK_TOKEN_SEGMENTS`.
    pub fn segment(self) -> &'static str {
        match self {
            UePolicyCallback::N1MessageNotify => "n1-message-notify",
            UePolicyCallback::ConnectivityState => "connectivity-state-notify",
            UePolicyCallback::N1n2Failure => "n1n2-failure-notify",
        }
    }

    /// The callback whose segment is `segment`.
    pub fn from_segment(segment: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|c| c.segment() == segment)
    }
}

/// One token per callback of an association (#1518). Separate tokens, because the
/// callbacks are read by different parties: the CONNECTIVITY_STATE_REPORT
/// subscription travels with the UE context to the next AMF
/// (`UeContext.eventSubscriptionList`, TS 29.518 §6.1.6.2.25), the N1N2 ones do not.
/// Each token lives as long as the association, so a re-subscription or a further
/// transfer for the same association keeps the URI the AMF may still be holding,
/// except that a change of serving AMF replaces the two only that AMF held.
/// Debug output shows none of them ([`CallbackToken`]'s Debug is redacted).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct UePolicyCallbackTokens {
    n1_message_notify: CallbackToken,
    connectivity_state: CallbackToken,
    n1n2_failure: CallbackToken,
}

impl UePolicyCallbackTokens {
    fn mint() -> Self {
        Self {
            n1_message_notify: CallbackToken::mint(),
            connectivity_state: CallbackToken::mint(),
            n1n2_failure: CallbackToken::mint(),
        }
    }

    /// New tokens for the two callbacks only the serving AMF holds (#1518): N1 notify
    /// and N1N2 failure. See [`ue_policy_set_serving_amf`].
    fn rotate_amf_bound(&mut self) {
        self.n1_message_notify = CallbackToken::mint();
        self.n1n2_failure = CallbackToken::mint();
    }

    /// The token of `callback`.
    pub fn get(&self, callback: UePolicyCallback) -> &CallbackToken {
        match callback {
            UePolicyCallback::N1MessageNotify => &self.n1_message_notify,
            UePolicyCallback::ConnectivityState => &self.connectivity_state,
            UePolicyCallback::N1n2Failure => &self.n1n2_failure,
        }
    }
}

/// Whether `presented` is association `pol_asso_id`'s token for `callback` (#1518).
/// An unknown association admits nothing.
pub fn ue_policy_admits_callback(
    pol_asso_id: &str,
    callback: UePolicyCallback,
    presented: &str,
) -> bool {
    ue_policy_store()
        .lock()
        .ok()
        .and_then(|m| {
            m.get(pol_asso_id)
                .map(|a| a.callback_tokens.get(callback).matches(presented))
        })
        .unwrap_or(false)
}

pub(crate) fn ue_policy_store() -> &'static Mutex<HashMap<String, UePolicyAssociation>> {
    static STORE: OnceLock<Mutex<HashMap<String, UePolicyAssociation>>> = OnceLock::new();
    STORE.get_or_init(|| Mutex::new(HashMap::new()))
}
/// How many UE policy associations the PCF holds (#1334, `/metrics`).
pub fn ue_policy_count() -> usize {
    ue_policy_store().lock().map(|m| m.len()).unwrap_or(0)
}
/// #1937: bind association `id` to the verified identity of its creator.
pub fn ue_policy_set_owner(id: &str, owner: Option<String>) {
    if let Some(a) = ue_policy_store()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get_mut(id)
    {
        a.owner = owner;
        changed();
    }
}

pub fn ue_policy_add(supi: &str, notification_uri: &str, supp_feat: &str) -> UePolicyAssociation {
    let assoc = UePolicyAssociation {
        pol_asso_id: uuid::Uuid::new_v4().to_string(),
        supi: supi.to_string(),
        notification_uri: notification_uri.to_string(),
        supp_feat: supp_feat.to_string(),
        pti: 0,
        upsc: 0,
        plmn: None,
        rules: Vec::new(),
        delivery_state: DeliveryState::Pending,
        delivered_upscs: Vec::new(),
        command: Vec::new(),
        triggers: vec!["UE_POLICY".to_string()],
        reported_upsis: Vec::new(),
        n1n2_subscription_id: None,
        installed_upsc: None,
        // Populated by `ue_policy_set_serving_amf` from the create body right after
        // this returns (#92). Not a parameter, so every existing caller — and the
        // create path's own ordering — stays unchanged.
        guami: None,
        serving_nf_id: None,
        connectivity_subscription_id: None,
        delivery_generation: 0,
        owner: None,
        sections: Vec::new(),
        store_pending: false,
        reports_enforcement: false,
        ownerless_until: None,
        callback_tokens: UePolicyCallbackTokens::mint(),
    };
    if let Ok(mut m) = ue_policy_store().lock() {
        m.insert(assoc.pol_asso_id.clone(), assoc.clone());
        changed();
    }
    assoc
}
/// Every UE-policy association of `supi` (#1261): a PCF-initiated change of the
/// UE's policy data re-evaluates each of them (TS 29.513 §5.6.2.2.2 step 1).
pub fn ue_policy_find_by_supi(supi: &str) -> Vec<UePolicyAssociation> {
    ue_policy_store()
        .lock()
        .map(|m| m.values().filter(|a| a.supi == supi).cloned().collect())
        .unwrap_or_default()
}
/// The SUPIs that have a UE policy association.
pub(crate) fn ue_policy_supis() -> Vec<String> {
    let of = |a: &UePolicyAssociation| a.supi.clone();
    let store = ue_policy_store().lock();
    store
        .map(|m| m.values().map(of).collect())
        .unwrap_or_default()
}
pub fn ue_policy_find(pol_asso_id: &str) -> Option<UePolicyAssociation> {
    ue_policy_store().lock().ok()?.get(pol_asso_id).cloned()
}
pub fn ue_policy_remove(pol_asso_id: &str) -> bool {
    let removed = ue_policy_store()
        .lock()
        .map(|mut m| m.remove(pol_asso_id).is_some())
        .unwrap_or(false);
    if removed {
        changed();
    }
    removed
}

/// [`ue_policy_start_delivery`] for a policy made of URSP rules.
pub fn ue_policy_set_delivery(
    pol_asso_id: &str,
    pti: u8,
    upsc: u16,
    plmn: Option<(String, String)>,
    rules: Vec<UrspRule>,
) -> Option<u64> {
    ue_policy_start_delivery(pol_asso_id, pti, upsc, plmn, Policy::of_rules(rules))
}

/// Record the delivery parameters (PTI, UPSC, PLMN, policy) chosen for an
/// association, leaving `delivery_state = Pending`, and start a new delivery
/// generation, which it returns. No-op (`None`) if the association was already
/// deleted (cancel-on-delete).
///
/// A command parked for a CM-IDLE UE belongs to the delivery this one replaces,
/// so it is dropped (#1261 review): a later wake-up must not send it.
pub fn ue_policy_start_delivery(
    pol_asso_id: &str,
    pti: u8,
    upsc: u16,
    plmn: Option<(String, String)>,
    policy: Policy,
) -> Option<u64> {
    let generation = {
        let mut m = ue_policy_store().lock().ok()?;
        let a = m.get_mut(pol_asso_id)?;
        a.pti = pti;
        a.upsc = upsc;
        a.plmn = plmn;
        a.rules = policy.rules;
        a.sections = policy.sections;
        a.delivery_state = DeliveryState::Pending;
        a.command = Vec::new();
        a.delivery_generation += 1;
        changed();
        a.delivery_generation
    };
    ue_policy_drop_parked_delivery(pol_asso_id);
    Some(generation)
}

/// Whether `generation` is still the association's current delivery (#1261
/// review). `false` once the association is gone.
pub fn ue_policy_delivery_is_current(pol_asso_id: &str, generation: u64) -> bool {
    ue_policy_find(pol_asso_id).is_some_and(|a| a.delivery_generation == generation)
}

/// Update the delivery state of an association. No-op if the association was
/// deleted meanwhile — the async delivery task must not resurrect a
/// cancelled association (E4 risk note: "must not outlive association
/// deletion").
pub fn ue_policy_update_delivery_state(pol_asso_id: &str, state: DeliveryState) {
    let concluded = state != DeliveryState::Pending;
    if let Ok(mut m) = ue_policy_store().lock() {
        if let Some(a) = m.get_mut(pol_asso_id) {
            a.delivery_state = state;
            changed();
        }
    }
    if concluded {
        ue_policy_drop_parked_delivery(pol_asso_id);
        // Often on a task of its own, with no request whose answer waits for it.
        crate::ue_policy_state::save();
    }
}

/// Current delivery state of an association (clone-out), or `None` if it was
/// deleted. The T3501 driver reads this each expiry to decide whether to
/// retransmit — once the state leaves `Pending` (COMPLETE→Delivered,
/// REJECT/encode→Failed) or the association is gone, the driver stops.
pub fn ue_policy_delivery_state(pol_asso_id: &str) -> Option<DeliveryState> {
    ue_policy_store()
        .lock()
        .ok()?
        .get(pol_asso_id)
        .map(|a| a.delivery_state.clone())
}

/// Record the `N1N2MessageSubscribe` id the AMF minted for this association's
/// "UPDP" notify callback (Wave-6 E6), so the delete leg can unsubscribe. No-op
/// if the association was already deleted (cancel-on-delete).
pub fn ue_policy_set_subscription_id(pol_asso_id: &str, subscription_id: &str) {
    if let Ok(mut m) = ue_policy_store().lock() {
        if let Some(a) = m.get_mut(pol_asso_id) {
            a.n1n2_subscription_id = Some(subscription_id.to_string());
            changed();
        }
    }
}

/// Mark an association `Delivered` and record `upsc` as the installed UPSI
/// (TS 24.501 D.2.1.3), set on a MANAGE UE POLICY COMPLETE with the matching
/// PTI. No-op if the association was deleted meanwhile. The UE executed every
/// instruction of the command, so its sections are known from here on (#2840).
pub fn ue_policy_mark_delivered(pol_asso_id: &str, upsc: u16) {
    if let Ok(mut m) = ue_policy_store().lock() {
        if let Some(a) = m.get_mut(pol_asso_id) {
            a.delivery_state = DeliveryState::Delivered;
            a.installed_upsc = Some(upsc);
            a.store_pending = true;
            changed();
        }
    }
    record_command_result(pol_asso_id, &[]);
    ue_policy_drop_parked_delivery(pol_asso_id);
}

/// The UDR has the sections that delivery `generation` brought to the UE (#2862).
pub(crate) fn ue_policy_set_stored(pol_asso_id: &str, generation: u64) {
    if let Ok(mut m) = ue_policy_store().lock() {
        if let Some(a) = m
            .get_mut(pol_asso_id)
            .filter(|a| a.delivery_generation == generation)
        {
            a.store_pending = false;
            changed();
        }
    }
}

// --- Wave-6 E4: URSP delivery command builder (TS 24.501 Annex D / 24.526) ---

/// Whether the kill-switch `PCF_UE_POLICY_DELIVERY` leaves URSP delivery ON
/// (the default). Set it to `off`/`0`/`false`/`disabled` to restore the
/// pre-Wave-6 behaviour (association only, no N1N2 transfer) byte-for-byte.
/// Justification for the flag: E4 puts a new DL NAS message on the live
/// registration path; the matched-sim E2E (item E9) must sign it off before
/// it ships default-on.
pub fn delivery_enabled() -> bool {
    delivery_enabled_from(std::env::var(DELIVERY_ENV).ok().as_deref())
}

/// The environment variable [`delivery_enabled`] reads.
pub const DELIVERY_ENV: &str = "PCF_UE_POLICY_DELIVERY";

/// Process-wide lock for [`DELIVERY_ENV`] (#541). The variable is process-global, so a
/// test that sets it changes what every concurrently running test's create/update
/// handler does: a lifecycle test that created its association while a sibling had
/// delivery switched off saw no PTI allocated. Every test that sets the variable or
/// depends on its value holds this, through `test_support::ue_policy_delivery`. Declared
/// beside the reader, not in a `mod tests`, so tests in other modules and in the
/// integration-test crates serialise on the SAME lock.
pub static DELIVERY_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Whether a [`DELIVERY_ENV`] value leaves delivery ON: unset or any value other than
/// `off`/`0`/`false`/`disabled`/`no` (case-insensitive, trimmed). Pure, so the
/// kill-switch parsing is testable without touching the process environment.
pub fn delivery_enabled_from(value: Option<&str>) -> bool {
    match value {
        Some(v) => !matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "off" | "0" | "false" | "disabled" | "no"
        ),
        None => true,
    }
}

/// The PTI [`alloc_pti`] issues next. It continues over a restart (#2863), so that a
/// command sent again does not carry the PTI of the one before it, which the UE may
/// still answer (TS 24.501 §D.2.1.6).
pub(crate) static NEXT_PTI: AtomicU8 = AtomicU8::new(nas_updp::PCF_PTI_MIN);

/// PCF-initiated PTI allocator (TS 24.501 D.1.2: 80H-FEH). Monotonic, wrapping
/// within the PCF range so PTIs stay inside 0x80..=0xFE.
pub fn alloc_pti() -> u8 {
    // fetch_update keeps every issued value inside [MIN, MAX].
    NEXT_PTI
        .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |cur| {
            Some(if cur >= nas_updp::PCF_PTI_MAX {
                nas_updp::PCF_PTI_MIN
            } else {
                cur + 1
            })
        })
        .unwrap_or(nas_updp::PCF_PTI_MIN)
}

// --- Wave-6 E6: T3501 retransmission + delivery-result correlation ----------

/// Maximum number of MANAGE UE POLICY COMMAND retransmissions on T3501 expiry.
/// TS 24.501 §D.2.1.5 a): the retransmission of the SAME command (same PTI) "is
/// repeated four times, i.e. on the fifth expiry of timer T3501, the PCF shall
/// abort the procedure" (#2856).
pub const UE_POLICY_MAX_RETRANSMISSIONS: u8 = 4;

/// The waits before the attempts that follow a failure nothing will report the end
/// of (#2860): the UDR read of a delivery, and a UE that is away when the AMF took
/// no subscription to its return. `t3501` times 1, 2, 4, 8 and 16: about a quarter
/// of an hour in all with the default timer.
pub fn retry_delays(t3501: std::time::Duration) -> [std::time::Duration; 5] {
    [1, 2, 4, 8, 16].map(|n| t3501 * n)
}

/// T3501 default duration (TS 24.501 D.7). Env-tunable via `PCF_T3501_SECS`
/// (seconds); defaults to 30s. A zero/invalid value falls back to the default.
pub fn t3501_duration() -> std::time::Duration {
    t3501_duration_from(std::env::var("PCF_T3501_SECS").ok().as_deref())
}

/// [`t3501_duration`] for a given `PCF_T3501_SECS` value. Pure, so the parsing is
/// testable without mutating the process-global environment that every concurrently
/// running delivery reads.
pub fn t3501_duration_from(value: Option<&str>) -> std::time::Duration {
    let secs = value
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|&s| s > 0)
        .unwrap_or(30);
    std::time::Duration::from_secs(secs)
}

/// The action to take on a T3501 expiry given the number of retransmissions
/// already performed (TS 24.501 D.2.1.5). Pure state machine — unit-testable
/// without any timer/network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum T3501Expiry {
    /// Retransmit the SAME MANAGE UE POLICY COMMAND (same PTI) and restart T3501.
    Retransmit,
    /// Abort: no COMPLETE after the last retransmission → mark delivery Failed.
    Abort,
}

/// Decide the T3501 expiry action. `retransmissions_done` counts retransmits
/// already sent (0 on the first expiry). `Retransmit` while below the cap,
/// `Abort` once the last one was sent.
pub fn t3501_on_expiry(retransmissions_done: u8) -> T3501Expiry {
    if retransmissions_done < UE_POLICY_MAX_RETRANSMISSIONS {
        T3501Expiry::Retransmit
    } else {
        T3501Expiry::Abort
    }
}

/// Drive the T3501 retransmission loop for one association (Wave-6 E6). On each
/// expiry, if the association is still `Pending` it retransmits the command (via
/// `resend`), up to [`UE_POLICY_MAX_RETRANSMISSIONS`] times, then on the next
/// expiry aborts to `Failed`. It
/// stops immediately once the state leaves `Pending` (a COMPLETE flipped it to
/// `Delivered`, a REJECT to `Failed`) or the association was deleted — i.e. a
/// COMPLETE "stops T3501".
///
/// Generic over an async `resend` closure so it is unit-testable without the
/// SBI client (and to avoid a `sbi_path`↔`ue_policy` dependency cycle).
pub async fn run_t3501<F, Fut>(
    pol_asso_id: &str,
    generation: u64,
    duration: std::time::Duration,
    mut resend: F,
) where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    let mut retransmissions_done: u8 = 0;
    loop {
        tokio::time::sleep(duration).await;
        // #1261 review: the timer is the one of delivery `generation`. Once a newer
        // delivery has started, "Pending" is that one's state, and this loop
        // neither retransmits its own superseded command nor fails the newer one.
        if !ue_policy_delivery_is_current(pol_asso_id, generation) {
            log::info!(
                "[{pol_asso_id}] UE policy: T3501 of a superseded delivery stopped (a newer \
                 MANAGE UE POLICY COMMAND is in flight)"
            );
            return;
        }
        match ue_policy_delivery_state(pol_asso_id) {
            Some(DeliveryState::Pending) => match t3501_on_expiry(retransmissions_done) {
                T3501Expiry::Retransmit => {
                    retransmissions_done += 1;
                    log::info!(
                        "[{pol_asso_id}] UE policy: T3501 expired, retransmitting MANAGE UE \
                         POLICY COMMAND (attempt {retransmissions_done}, TS 24.501 D.2.1.5)"
                    );
                    resend().await;
                }
                T3501Expiry::Abort => {
                    log::warn!(
                        "[{pol_asso_id}] UE policy: T3501 expired after {UE_POLICY_MAX_RETRANSMISSIONS} \
                         retransmission(s); no MANAGE UE POLICY COMPLETE — marking delivery Failed"
                    );
                    ue_policy_update_delivery_state(
                        pol_asso_id,
                        DeliveryState::Failed(format!(
                            "T3501 expired: no MANAGE UE POLICY COMPLETE after \
                             {UE_POLICY_MAX_RETRANSMISSIONS} retransmissions (TS 24.501 D.2.1.5)"
                        )),
                    );
                    return;
                }
            },
            // Delivered / Failed / association deleted → stop the timer.
            _ => return,
        }
    }
}

/// Outcome of applying an uplink UE-policy container to an association
/// (Wave-6 E6, TS 24.501 D.2.1.3/D.2.1.4). Returned by
/// [`apply_ue_policy_ul_container`] so the callback route can log/answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UePolicyResultOutcome {
    /// MANAGE UE POLICY COMPLETE with the matching PTI → association Delivered,
    /// carries the installed UPSC.
    Delivered(u16),
    /// MANAGE UE POLICY COMMAND REJECT with the matching PTI → association
    /// Failed, carries the human-readable D.6.3 cause summary.
    Rejected(String),
    /// A COMPLETE/REJECT whose PTI does not match the association's (stale /
    /// duplicate command, D.2.1.6) — dropped, state unchanged (never panics).
    PtiMismatch { expected: u8, got: u8 },
    /// UE STATE INDICATION (0x04): the UE reported the UPSIs it already has
    /// installed. Recorded on the association so the next delivery can be a delta
    /// (#91); the delivery state itself is unchanged, since this is not a result.
    /// Carries how many UPSIs were reported.
    StateReported(usize),
    /// A decodable message that is not a COMPLETE/REJECT/UE STATE INDICATION —
    /// not part of this loop; state unchanged.
    Ignored(u8),
    /// The container did not decode as a UPDP message (malformed) — dropped,
    /// state unchanged (fail-closed, no crash).
    Undecodable,
    /// No association with the given id (deleted / unknown).
    UnknownAssociation,
}

/// Correlate an uplink UE-policy container (the verbatim N1 payload the AMF
/// relayed) against association `pol_asso_id` and update its delivery state
/// (Wave-6 E6). A MANAGE UE POLICY COMPLETE with the matching PTI flips it to
/// `Delivered` (recording the UPSC as installed UPSI, D.2.1.3); a MANAGE UE
/// POLICY COMMAND REJECT with the matching PTI flips it to `Failed` with the
/// decoded D.6.3 per-instruction cause(s) (D.2.1.4). A PTI mismatch, a non
/// COMPLETE/REJECT message, or an undecodable container leaves the state
/// unchanged (fail-closed — Delivered is reached ONLY via a matching COMPLETE).
pub fn apply_ue_policy_ul_container(pol_asso_id: &str, container: &[u8]) -> UePolicyResultOutcome {
    let Some(assoc) = ue_policy_find(pol_asso_id) else {
        return UePolicyResultOutcome::UnknownAssociation;
    };
    let Ok(msg_type) = nas_updp::peek_message_type(container) else {
        return UePolicyResultOutcome::Undecodable;
    };
    match msg_type {
        nas_updp::UPDP_MSG_MANAGE_UE_POLICY_COMPLETE => {
            let Ok(complete) = nas_updp::ManageUePolicyComplete::decode(container) else {
                return UePolicyResultOutcome::Undecodable;
            };
            if complete.pti != assoc.pti {
                log::warn!(
                    "[{pol_asso_id}] UE policy: MANAGE UE POLICY COMPLETE PTI {:#04x} != \
                     association PTI {:#04x}; dropping stale COMPLETE (TS 24.501 D.2.1.6)",
                    complete.pti,
                    assoc.pti
                );
                return UePolicyResultOutcome::PtiMismatch {
                    expected: assoc.pti,
                    got: complete.pti,
                };
            }
            ue_policy_mark_delivered(pol_asso_id, assoc.upsc);
            log::info!(
                "[{pol_asso_id}] UE policy Delivered (MANAGE UE POLICY COMPLETE, PTI={:#04x}, \
                 UPSC={} installed)",
                assoc.pti,
                assoc.upsc
            );
            UePolicyResultOutcome::Delivered(assoc.upsc)
        }
        nas_updp::UPDP_MSG_MANAGE_UE_POLICY_COMMAND_REJECT => {
            let Ok(reject) = nas_updp::ManageUePolicyCommandReject::decode(container) else {
                return UePolicyResultOutcome::Undecodable;
            };
            if reject.pti != assoc.pti {
                log::warn!(
                    "[{pol_asso_id}] UE policy: MANAGE UE POLICY COMMAND REJECT PTI {:#04x} != \
                     association PTI {:#04x}; dropping stale REJECT (TS 24.501 D.2.1.6)",
                    reject.pti,
                    assoc.pti
                );
                return UePolicyResultOutcome::PtiMismatch {
                    expected: assoc.pti,
                    got: reject.pti,
                };
            }
            let cause = summarize_reject_result(&reject.result);
            // §D.2.1.4: an instruction the result does not name was executed.
            let failed: Vec<u16> = reject
                .result
                .subresults
                .iter()
                .flat_map(|sub| sub.results.iter().map(|r| r.upsc))
                .collect();
            record_command_result(pol_asso_id, &failed);
            log::warn!(
                "[{pol_asso_id}] UE policy REJECTED (PTI={:#04x}): {cause}",
                reject.pti
            );
            ue_policy_update_delivery_state(
                pol_asso_id,
                DeliveryState::Failed(format!("MANAGE UE POLICY COMMAND REJECT: {cause}")),
            );
            UePolicyResultOutcome::Rejected(cause)
        }
        nas_updp::UPDP_MSG_UE_STATE_INDICATION => {
            // #91: this used to fall into the `other` arm and be logged-and-ignored, so
            // the UE's installed-UPSI list never reached the PCF and no delta was
            // possible. It is NOT a delivery result -- D.2.1.6's PTI correlation does
            // not apply -- so the PTI is recorded rather than matched, and the delivery
            // state is left alone.
            let Ok(indication) = nas_updp::UeStateIndication::decode(container) else {
                return UePolicyResultOutcome::Undecodable;
            };
            set_reports_enforcement(pol_asso_id, &indication.classmark);
            let reported = flatten_upsi_list(&indication.upsi_list);
            log::info!(
                "[{pol_asso_id}] UE policy: UE STATE INDICATION (PTI={:#04x}) reports {} \
                 installed UPSI(s): {reported:?}",
                indication.pti,
                reported.len()
            );
            ue_policy_set_reported_upsis(pol_asso_id, reported.clone());
            UePolicyResultOutcome::StateReported(reported.len())
        }
        other => {
            log::info!(
                "[{pol_asso_id}] UE policy: uplink UPDP message type {other:#04x} is not a \
                 COMPLETE/REJECT/UE STATE INDICATION; ignoring (not part of the \
                 delivery-result loop)"
            );
            UePolicyResultOutcome::Ignored(other)
        }
    }
}

/// Flatten a D.6.4 UPSI list into `(mcc, mnc, upsc)` triples.
///
/// The PLMN is carried per SUBLIST, so a UPSC on its own is ambiguous: the same code
/// means different content in different PLMNs (Table D.6.2.1). Keeping the PLMN with
/// each UPSC is what lets the delta be computed against the serving PLMN only.
pub fn flatten_upsi_list(list: &nas_updp::UpsiList) -> Vec<(String, String, u16)> {
    let mut out = Vec::new();
    for sublist in &list.sublists {
        let (mcc, mnc) = plmn_id_to_strings(&sublist.plmn_id);
        for upsc in &sublist.upscs {
            out.push((mcc.clone(), mnc.clone(), *upsc));
        }
    }
    out
}

/// Render a NAS [`PlmnId`](nextgcore_nas::common::types::PlmnId) back to decimal
/// MCC/MNC strings, so a reported UPSI can be compared with the association's
/// configured `plmn` pair.
fn plmn_id_to_strings(plmn: &nextgcore_nas::common::types::PlmnId) -> (String, String) {
    let digits = |ds: &[u8]| -> String {
        ds.iter()
            .filter(|d| **d <= 9)
            .map(|d| char::from(b'0' + d))
            .collect()
    };
    // MNC length comes from `mnc_len`, not from spotting the 0x0F filler: the BCD
    // decoder normalises the filler nibble to 0, so a 2-digit MNC "01" arrives as
    // `[0, 1, 0]` and filtering on the value alone would render it "010".
    let mnc_len = usize::from(plmn.mnc_len).clamp(2, 3);
    (digits(&plmn.mcc), digits(&plmn.mnc[..mnc_len.min(3)]))
}

/// Point an association's notifications at a new URI (#91, TS 29.525 §5.6.2.4).
pub fn ue_policy_set_notification_uri(pol_asso_id: &str, uri: &str) {
    if let Ok(mut m) = ue_policy_store().lock() {
        if let Some(a) = m.get_mut(pol_asso_id) {
            a.notification_uri = uri.to_string();
            changed();
        }
    }
}

/// Record the serving AMF's identity for an association from its
/// PolicyAssociationRequest (#92, TS 29.525 §4.2.2.2).
///
/// Called on create AND on update, because §5.6.2.4 lets an update carry the
/// members again and a UE whose serving AMF changed (inter-AMF mobility) is
/// precisely the case a stale GUAMI would send policy to the OLD AMF. A `None`
/// argument leaves the stored value ALONE rather than clearing it: an update that
/// simply omits the member is not a statement that the AMF became unknown, and
/// clearing it would silently downgrade a targeted association to the
/// first-endpoint fallback.
///
/// #1518 (#1715 review): when it replaces a recorded AMF with another one, the
/// N1 notify and N1N2 failure tokens are minted anew, so the AMF that served the
/// UE before can no longer post into this association. Those two URIs went only to
/// that AMF (N1N2 subscriptions and transfers are not part of the UE context a new
/// AMF takes over), and the next delivery hands the new AMF the new ones. The
/// connectivity token is kept: its subscription moves to the new AMF in
/// `UeContext.eventSubscriptionList`. Answers whether the AMF changed.
///
/// The AMF changed when a member that was recorded is re-sent with another value,
/// or when the update names the AMF only by the member that was never recorded
/// (#1717 review): nothing then shows it is the same AMF, so it is treated as
/// another one. An update that re-sends a recorded member unchanged identifies the
/// same AMF, whatever else it adds.
///
/// A delivery result still in flight from the previous AMF then answers 404 and is
/// lost to the N1 notify route. That AMF no longer serves the UE; the result can
/// still reach the PCF as the update's `uePolDelResult`, and an unconfirmed
/// delivery falls to T3501 as before.
pub fn ue_policy_set_serving_amf(
    pol_asso_id: &str,
    guami: Option<AmfGuami>,
    serving_nf_id: Option<String>,
) -> bool {
    let Ok(mut m) = ue_policy_store().lock() else {
        return false;
    };
    let Some(a) = m.get_mut(pol_asso_id) else {
        return false;
    };
    fn differs<T: PartialEq>(old: &Option<T>, new: &Option<T>) -> bool {
        matches!((old, new), (Some(o), Some(n)) if o != n)
    }
    fn unconfirmed<T, U>(
        old: &Option<T>,
        new: &Option<T>,
        old_other: &Option<U>,
        new_other: &Option<U>,
    ) -> bool {
        old.is_none() && new.is_some() && old_other.is_some() && new_other.is_none()
    }
    let changed = differs(&a.guami, &guami)
        || differs(&a.serving_nf_id, &serving_nf_id)
        || unconfirmed(&a.guami, &guami, &a.serving_nf_id, &serving_nf_id)
        || unconfirmed(&a.serving_nf_id, &serving_nf_id, &a.guami, &guami);
    if let Some(g) = guami {
        a.guami = Some(g);
    }
    if let Some(id) = serving_nf_id {
        a.serving_nf_id = Some(id);
    }
    if changed {
        a.callback_tokens.rotate_amf_bound();
    }
    self::changed();
    changed
}

/// The serving AMF's `(guami, servingNfId)` for an association, or `(None, None)`
/// when the association is gone (#92).
///
/// Returned as a pair rather than through `ue_policy_find` at the call sites so the
/// three Namf legs each read exactly what they target with, and so a deleted
/// association degrades to the documented fallback instead of erroring — the legs
/// run on async tasks that can outlive a delete.
pub fn ue_policy_serving_amf(pol_asso_id: &str) -> (Option<AmfGuami>, Option<String>) {
    let Ok(m) = ue_policy_store().lock() else {
        return (None, None);
    };
    match m.get(pol_asso_id) {
        Some(a) => (a.guami.clone(), a.serving_nf_id.clone()),
        None => (None, None),
    }
}

// --- #92: UE-reachability retry for a delivery to a CM-IDLE UE ---------------

/// Whether a `pcf_deliver_ue_policy` error means "the UE was not reachable"
/// (#92, TS 29.518 Table 6.1.7.3-1 `UE_NOT_REACHABLE`).
///
/// Classified from the error TEXT rather than a typed error, because the delivery
/// leg's contract is `Result<(), String>` and every one of its five callers already
/// treats it that way; introducing a typed error for one discriminant would be a
/// wider change than the behaviour needs. The two forms both appear: amfd answers
/// the synchronous 504 with cause `UE_NOT_REACHABLE`, and the transport-level
/// wrapper reports the status only, so `504` is matched as well.
///
/// Conservative on purpose: anything it does NOT recognise stays terminal. A
/// misclassification in the other direction would park a delivery that will never
/// succeed and leave the association `Pending` forever, which is worse than
/// failing it — `Pending` is what the T3501 loop and the E6 reporting both read.
pub fn is_ue_unreachable_failure(error: &str) -> bool {
    let e = error.to_ascii_uppercase();
    e.contains("UE_NOT_REACHABLE") || e.contains("STATUS 504")
}

/// A MANAGE UE POLICY COMMAND parked because the UE was CM-IDLE when it was first
/// transferred (#92): the SUPI it is for and the exact bytes to resend.
///
/// The SAME bytes, not a re-encode: the command carries the PTI the UE will answer
/// with, and re-encoding could pick up a rule set that changed meanwhile, making the
/// UE's COMPLETE correlate to a command the PCF no longer holds (TS 24.501 D.2.1.6).
#[derive(Debug, Clone)]
struct ParkedDelivery {
    supi: String,
    pdu: Vec<u8>,
    /// The delivery generation it was parked as.
    generation: u64,
}

/// Deliveries parked awaiting the UE's return to CM-CONNECTED, keyed by
/// association id (#92).
///
/// A second process-global beside [`ue_policy_store`] rather than a field on
/// `UePolicyAssociation`, because a parked delivery is not association STATE that a
/// GET should report — it is in-flight machinery, and putting a several-hundred-byte
/// PDU on a struct that is cloned out on every `ue_policy_find` would make every
/// read of the store more expensive for one rare path.
fn parked_delivery_store() -> &'static Mutex<HashMap<String, ParkedDelivery>> {
    static STORE: OnceLock<Mutex<HashMap<String, ParkedDelivery>>> = OnceLock::new();
    STORE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Park a delivery for retry when the UE becomes reachable (#92).
///
/// No-op (`None`) once the association is gone: a cancelled association must not be
/// resurrected by a retry, the same cancel-on-delete rule every setter here
/// follows. The association's `delivery_state` is deliberately LEFT at `Pending` —
/// a delivery awaiting reachability has not concluded, and marking it `Failed`
/// (the pre-#92 behaviour) is the defect.
///
/// It starts a new delivery generation, which it returns, so the T3501 of the
/// transfer that did not reach the UE stops (TS 24.501 §D.2.1.4: "Upon receipt of
/// the notification from the AMF that the UE is not reachable, the PCF shall stop
/// the T3501", #2861).
pub fn ue_policy_park_pending_delivery(pol_asso_id: &str, supi: &str, pdu: Vec<u8>) -> Option<u64> {
    let generation = {
        let mut m = ue_policy_store().lock().ok()?;
        let Some(a) = m.get_mut(pol_asso_id) else {
            log::debug!(
                "[{pol_asso_id}] UE policy: not parking a delivery for a deleted association"
            );
            return None;
        };
        a.delivery_generation += 1;
        changed();
        a.delivery_generation
    };
    ue_policy_drop_parked_delivery(pol_asso_id);
    parked_delivery_store().lock().ok()?.insert(
        pol_asso_id.to_string(),
        ParkedDelivery {
            supi: supi.to_string(),
            pdu,
            generation,
        },
    );
    Some(generation)
}

/// The commands handed to the AMF and not yet answered by the UE (#2861), keyed by
/// association id: the bytes to park when the AMF reports that it did not reach the
/// UE. Apart from [`parked_delivery_store`], whose entries wait for the UE.
fn in_flight_store() -> &'static Mutex<HashMap<String, (String, Vec<u8>)>> {
    static STORE: OnceLock<Mutex<HashMap<String, (String, Vec<u8>)>>> = OnceLock::new();
    STORE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Record that `pdu` is being transferred. No-op once the association is gone.
pub fn ue_policy_set_in_flight(pol_asso_id: &str, supi: &str, pdu: &[u8]) {
    if ue_policy_find(pol_asso_id).is_none() {
        return;
    }
    if let Ok(mut m) = in_flight_store().lock() {
        m.insert(pol_asso_id.to_string(), (supi.to_string(), pdu.to_vec()));
    }
}

/// Take the command in flight for `pol_asso_id`: `(supi, pdu)`. `None` when the UE
/// has answered, or the command is parked already.
pub fn ue_policy_take_in_flight(pol_asso_id: &str) -> Option<(String, Vec<u8>)> {
    in_flight_store().lock().ok()?.remove(pol_asso_id)
}

/// Whether an `N1N2MsgTxfrFailureNotification` cause (TS 29.518
/// N1N2MessageTransferCause) says that the UE could not be reached, so that the
/// command waits for its return (#2861). Another cause leaves T3501 running.
pub fn is_ue_unreachable_cause(cause: &str) -> bool {
    matches!(
        cause,
        "UE_NOT_RESPONDING"
            | "UE_NOT_REACHABLE_FOR_SESSION"
            | "REJECTION_DUE_TO_PAGING_RESTRICTION"
    )
}

/// Take (remove) the delivery parked for `pol_asso_id`, or `None` when there is
/// none (#92). Removing rather than reading means two wake-ups that race — a
/// `CONNECTIVITY_STATE_REPORT` and an `N1N2MsgTxfrFailureNotification` for the same
/// transfer, which is an ordinary pairing — retry ONCE, not twice. A second
/// transfer with the same PTI is a duplicate command (D.2.1.6), and the UE's single
/// COMPLETE would leave one of them apparently unanswered.
///
/// Returns `(supi, pdu, generation)`, the last as [`ue_policy_park_pending_delivery`]
/// gave it.
pub fn ue_policy_take_pending_delivery(pol_asso_id: &str) -> Option<(String, Vec<u8>, u64)> {
    let parked = parked_delivery_store().lock().ok()?.remove(pol_asso_id)?;
    Some((parked.supi, parked.pdu, parked.generation))
}

/// Whether a delivery is currently parked awaiting reachability (#92). Lets a test
/// assert the retry was armed, and the delete path drop the parked bytes.
pub fn ue_policy_has_parked_delivery(pol_asso_id: &str) -> bool {
    parked_delivery_store()
        .lock()
        .map(|m| m.contains_key(pol_asso_id))
        .unwrap_or(false)
}

/// Drop any parked or in-flight command of an association (#92) — when it is
/// deleted, its delivery has concluded or a newer one replaces it — so no late AMF
/// notification sends it again.
pub fn ue_policy_drop_parked_delivery(pol_asso_id: &str) {
    if let Ok(mut m) = parked_delivery_store().lock() {
        m.remove(pol_asso_id);
    }
    if let Ok(mut m) = in_flight_store().lock() {
        m.remove(pol_asso_id);
    }
}

/// Record the `Namf_EventExposure` subscription id armed for an association's
/// UE-reachability retry (#92), so the delete leg can unsubscribe. No-op once the
/// association is gone, like every other setter here.
pub fn ue_policy_set_connectivity_subscription_id(pol_asso_id: &str, subscription_id: &str) {
    if let Ok(mut m) = ue_policy_store().lock() {
        if let Some(a) = m.get_mut(pol_asso_id) {
            a.connectivity_subscription_id = Some(subscription_id.to_string());
            changed();
        }
    }
    crate::ue_policy_state::save();
}

/// Forget the subscription of [`ue_policy_set_connectivity_subscription_id`].
pub(crate) fn ue_policy_clear_connectivity_subscription_id(pol_asso_id: &str) {
    if let Ok(mut m) = ue_policy_store().lock() {
        if let Some(a) = m.get_mut(pol_asso_id) {
            a.connectivity_subscription_id = None;
            changed();
        }
    }
}

fn set_reports_enforcement(pol_asso_id: &str, classmark: &nas_updp::UePolicyClassmark) {
    if let Ok(mut m) = ue_policy_store().lock() {
        if let Some(a) = m.get_mut(pol_asso_id) {
            a.reports_enforcement = classmark.rure_supported;
            changed();
        }
    }
}

/// Record the UPSIs a UE reported as installed. No-op once the association is gone,
/// like every other setter here. The list is complete, so a section it does not name
/// is no longer at the UE.
pub fn ue_policy_set_reported_upsis(pol_asso_id: &str, upsis: Vec<(String, String, u16)>) {
    let supi = {
        let Ok(mut m) = ue_policy_store().lock() else {
            return;
        };
        let Some(a) = m.get_mut(pol_asso_id) else {
            return;
        };
        a.reported_upsis = upsis.clone();
        a.supi.clone()
    };
    with_section_record(&supi, |record| {
        let known = std::mem::take(record);
        *record = upsis
            .into_iter()
            .map(|upsi| {
                let content = known.get(&upsi).cloned().flatten();
                (upsi, content)
            })
            .collect();
    });
}

/// The UE policy section contents of TS 24.501 Figure D.6.2.6. Base64 in JSON.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct SectionContent(pub Vec<u8>);

impl From<SectionContent> for String {
    fn from(content: SectionContent) -> Self {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD.encode(content.0)
    }
}

impl TryFrom<String> for SectionContent {
    type Error = base64::DecodeError;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD
            .decode(text)
            .map(Self)
    }
}

/// A section of a UE policy, ready to be sent.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PolicySection {
    pub upsc: u16,
    pub content: SectionContent,
}

/// The policy to deliver to a UE: the URSP rules this PCF makes sections of, or the
/// sections an operator has provisioned (#2862). One of the two is empty.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Policy {
    pub rules: Vec<UrspRule>,
    pub sections: Vec<PolicySection>,
}

impl Policy {
    /// A policy of these rules.
    pub fn of_rules(rules: Vec<UrspRule>) -> Self {
        Self {
            rules,
            sections: Vec::new(),
        }
    }

    /// The policy for a UE that does, or does not, report the enforcement of rules.
    pub fn for_ue(mut self, reports_enforcement: bool) -> Self {
        for rule in &mut self.rules {
            rule.report_enforcement &= reports_enforcement;
        }
        self
    }

    /// The code of its first section. Sections made of rules are numbered from 1.
    pub fn first_upsc(&self) -> u16 {
        self.sections.first().map_or(1, |s| s.upsc)
    }
}

/// What a command does to one section (#2840): writes `content`, or deletes the
/// section (`None`).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SectionChange {
    pub upsc: u16,
    pub content: Option<SectionContent>,
}

/// The sections a UE holds, by UPSI `(mcc, mnc, upsc)` (#2840). `None`: the section
/// is there, but with contents this PCF does not know: it did not send them, or the
/// UE has not answered the command that did.
pub type SectionRecord = std::collections::BTreeMap<(String, String, u16), Option<SectionContent>>;

/// The [`SectionRecord`] of each subscriber. It outlives the association, because
/// the UE keeps its sections over a deregistration (TS 24.501 §D.2.1.2) and reports
/// only their codes. Without a state file the contents are unknown after a restart
/// and the next delivery is a full one.
pub(crate) fn section_records() -> &'static Mutex<HashMap<String, SectionRecord>> {
    static STORE: OnceLock<Mutex<HashMap<String, SectionRecord>>> = OnceLock::new();
    STORE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn with_section_record<T>(supi: &str, change: impl FnOnce(&mut SectionRecord) -> T) -> T {
    let mut records = section_records().lock().unwrap_or_else(|e| e.into_inner());
    let record = records.entry(supi.to_string()).or_default();
    let out = change(record);
    if record.is_empty() {
        records.remove(supi);
    }
    changed();
    out
}

/// The sections of PLMN `mcc`-`mnc` the UE of `pol_asso_id` holds (#2840), each with
/// its contents when they are known for sure: this PCF wrote them, the UE confirmed
/// them, and it has done so or reported the section in this association. UPSCs of another PLMN
/// name different content and are not among them.
pub fn ue_policy_held_sections(
    pol_asso_id: &str,
    mcc: &str,
    mnc: &str,
) -> std::collections::BTreeMap<u16, Option<SectionContent>> {
    let Some(assoc) = ue_policy_find(pol_asso_id) else {
        return Default::default();
    };
    let records = section_records().lock().unwrap_or_else(|e| e.into_inner());
    records
        .get(&assoc.supi)
        .into_iter()
        .flatten()
        .filter(|((m, n, _), _)| m == mcc && n == mnc)
        .map(|(upsi, content)| {
            let reported = assoc.reported_upsis.contains(upsi);
            (upsi.2, content.clone().filter(|_| reported))
        })
        .collect()
}

/// The sections of PLMN `mcc`-`mnc` that `supi`'s UE has, by the last command it
/// confirmed and what it reported; `None`: the contents are not known.
pub(crate) fn sections_at_ue(
    supi: &str,
    mcc: &str,
    mnc: &str,
) -> std::collections::BTreeMap<u16, Option<SectionContent>> {
    let records = section_records().lock().unwrap_or_else(|e| e.into_inner());
    records
        .get(supi)
        .into_iter()
        .flatten()
        .filter(|((m, n, _), _)| m == mcc && n == mnc)
        .map(|(upsi, content)| (upsi.2, content.clone()))
        .collect()
}

/// Record the command about to be sent. Until the UE answers, what its sections
/// hold is not known.
pub fn ue_policy_set_command(pol_asso_id: &str, command: Vec<SectionChange>) {
    let (supi, plmn) = {
        let Ok(mut m) = ue_policy_store().lock() else {
            return;
        };
        let Some(a) = m.get_mut(pol_asso_id) else {
            return;
        };
        a.delivered_upscs = command
            .iter()
            .filter(|c| c.content.is_some())
            .map(|c| c.upsc)
            .collect();
        a.command = command.clone();
        changed();
        (a.supi.clone(), a.plmn.clone())
    };
    let Some((mcc, mnc)) = plmn else { return };
    with_section_record(&supi, |record| {
        for change in &command {
            record.insert((mcc.clone(), mnc.clone(), change.upsc), None);
        }
    });
}

/// Take over what the UE did with the command in flight; `failed` are the sections
/// whose instruction it did not execute, and what they hold is not known then.
fn record_command_result(pol_asso_id: &str, failed: &[u16]) {
    let command = ue_policy_store().lock().ok().and_then(|mut m| {
        let a = m.get_mut(pol_asso_id)?;
        let (mcc, mnc) = a.plmn.clone()?;
        let command = a.command.iter();
        let command = command.map(|c| ((mcc.clone(), mnc.clone(), c.upsc), c.content.clone()));
        let command: Vec<_> = command.collect();
        // As if it had reported them: the next delivery needs only what differs.
        for (upsi, content) in command.iter().filter(|(upsi, _)| !failed.contains(&upsi.2)) {
            a.reported_upsis.retain(|known| known != upsi);
            if content.is_some() {
                a.reported_upsis.push(upsi.clone());
            }
        }
        Some((a.supi.clone(), command))
    });
    let Some((supi, command)) = command else {
        return;
    };
    with_section_record(&supi, |record| {
        for (upsi, content) in command {
            if failed.contains(&upsi.2) {
                record.insert(upsi, None);
            } else if content.is_some() {
                record.insert(upsi, content);
            } else {
                record.remove(&upsi);
            }
        }
    });
}

/// Decode a base64 `uePolReq` from a PolicyAssociation(Update)Request and, when it is
/// a UE STATE INDICATION, record the reported UPSIs on the association (#91).
///
/// Returns how many UPSIs were recorded, `None` when it is no such message. An empty
/// list is a report too: the UE holds no section. A `uePolReq` that is not base64, or not a UPDP
/// message, or a UPDP message of some other type, records nothing and says why -- the
/// association create must not fail on it, since TS 29.525 makes the member optional
/// and a malformed one is the consumer's mistake, not a reason to refuse policy.
pub fn ingest_ue_policy_request(pol_asso_id: &str, ue_pol_req_b64: &str) -> Option<usize> {
    use base64::Engine as _;
    let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(ue_pol_req_b64) else {
        log::warn!("[{pol_asso_id}] uePolReq is not valid base64; ignoring");
        return None;
    };
    match nas_updp::peek_message_type(&bytes) {
        Ok(nas_updp::UPDP_MSG_UE_STATE_INDICATION) => {}
        Ok(other) => {
            log::warn!(
                "[{pol_asso_id}] uePolReq carries UPDP message type {other:#04x}, not a UE \
                 STATE INDICATION; no UPSI list to record"
            );
            return None;
        }
        Err(e) => {
            log::warn!("[{pol_asso_id}] uePolReq is not a decodable UPDP message ({e}); ignoring");
            return None;
        }
    }
    let Ok(indication) = nas_updp::UeStateIndication::decode(&bytes) else {
        log::warn!("[{pol_asso_id}] uePolReq UE STATE INDICATION did not decode; ignoring");
        return None;
    };
    set_reports_enforcement(pol_asso_id, &indication.classmark);
    let reported = flatten_upsi_list(&indication.upsi_list);
    log::info!(
        "[{pol_asso_id}] uePolReq: UE reports {} installed UPSI(s) {reported:?}; the next \
         delivery leaves out what it is known to have",
        reported.len()
    );
    let n = reported.len();
    ue_policy_set_reported_upsis(pol_asso_id, reported);
    Some(n)
}

/// Summarize a decoded D.6.3 UE policy section management result into a
/// grep-able, human-readable per-instruction failure string for logs/tests.
fn summarize_reject_result(result: &nas_updp::UePolicySectionManagementResult) -> String {
    let mut parts = Vec::new();
    for sub in &result.subresults {
        for r in &sub.results {
            parts.push(format!(
                "UPSC={:#06x} instr#{} cause={:#04x}",
                r.upsc, r.failed_instruction_order, r.cause
            ));
        }
    }
    if parts.is_empty() {
        "no per-instruction results".to_string()
    } else {
        parts.join("; ")
    }
}

/// The default URSP rule set delivered when no operator provisioning is
/// present (item E3 upgrades the source to UDR). A SINGLE catch-all rule that
/// maps byte-exactly to TS 24.526 golden vector (a) — i.e. it produces the
/// complete MANAGE UE POLICY COMMAND golden vector (f) when built with
/// PTI 0x80 / UPSC 1 / PLMN 001-01. Preferred-access is intentionally omitted
/// (vector (a) has none); `PCF_URSP_RULES` (JSON) overrides this whole set.
pub fn default_wire_rules() -> Vec<UrspRule> {
    if let Ok(json) = std::env::var("PCF_URSP_RULES") {
        match parse_ursp_rules_json(&json) {
            Ok(rules) if !rules.is_empty() => return rules,
            Ok(_) => log::warn!(
                "PCF_URSP_RULES parsed to an empty rule set; using the built-in catch-all default"
            ),
            Err(e) => log::warn!(
                "PCF_URSP_RULES is not valid URSP-rule JSON ({e}); using the built-in \
                 catch-all default"
            ),
        }
    }
    vec![UrspRule {
        precedence: 255,
        traffic_descriptors: vec![TrafficDescriptor::new(vec![])], // empty TD => match-all
        route_selection_descriptors: vec![RouteSelectionDescriptor {
            precedence: 255,
            dnn: Some("internet".into()),
            snssai: Some((1, None)),
            pdu_type: RouteSelectionPduType::Ipv4v6,
            ssc_mode: 1,
            access_type: None, // vector (a) has no preferred-access component
            more: RouteComponents::default(),
        }],
        report_enforcement: false,
    }]
}

// --- Wave-6 E3: UDR ue-policy-set as the URSP rule source -------------------

/// Operator provisioning convention for URSP rules inside the TS 29.519
/// UePolicySet document (`GET /nudr-dr/v2/policy-data/ues/{supi}/ue-policy-set`).
///
/// TS 29.519 §5.4 models the standardized UE policy section contents
/// (`subscPolicySections`/`uePolicySections`) as OPAQUE octet strings — hand
/// provisioning binary URSP is impractical and error-prone. This deployment
/// therefore carries a structured, self-describing extension member,
/// **`urspRules`**, alongside the 3GPP fields: a JSON array of rule objects in
/// exactly the [`parse_ursp_rules_json`] shape. pcfd compiles it to the
/// TS 24.501 Annex D / TS 24.526 wire bytes via the E2 codec, so the WIRE
/// artifact stays fully spec-conformant while provisioning stays operator
/// friendly. `urspRules` is a provisioning-side convention only — it never
/// appears on any 3GPP interface.
const URSP_RULES_PROVISIONING_KEY: &str = "urspRules";

/// Map a provisioned TS 29.519 UePolicySet document to pcfd URSP rules by
/// reading the `URSP_RULES_PROVISIONING_KEY` extension array. Returns:
/// - `Ok(Some(rules))` when the doc carries a valid, non-empty `urspRules`;
/// - `Ok(None)` when the doc has no `urspRules` (caller falls back to static);
/// - `Err(msg)` when `urspRules` is present but malformed / unrepresentable /
///   has duplicate precedences — fail-closed against a half-parsed set (the
///   caller then WARNs with `msg` naming the offending component and falls back
///   to the static default rather than delivering a partial policy).
pub fn map_ue_policy_set_to_rules(
    doc: &serde_json::Value,
) -> Result<Option<Vec<UrspRule>>, String> {
    let Some(rules_json) = doc.get(URSP_RULES_PROVISIONING_KEY) else {
        return Ok(None);
    };
    let rules = parse_ursp_rules_value(rules_json)
        .map_err(|e| format!("UePolicySet.{URSP_RULES_PROVISIONING_KEY}: {e}"))?;
    if rules.is_empty() {
        return Ok(None);
    }
    Ok(Some(rules))
}

/// Resolve the URSP rule set to deliver for an association (E3). Prefers the
/// operator-provisioned rules from the UDR UePolicySet (`doc`) when present and
/// valid; otherwise falls back to the static default set ([`default_wire_rules`]):
/// - `doc == None` (no UDR / 404 / unreachable) → static default;
/// - `doc` present without `urspRules` → static default;
/// - `doc` present with valid `urspRules` → the provisioned rules;
/// - `doc` present with MALFORMED `urspRules` → static default, and a WARN that
///   names the offending component (grep-able; fail-closed — never delivers a
///   half-parsed provisioned set).
pub fn resolve_ursp_rules(doc: Option<&serde_json::Value>) -> Vec<UrspRule> {
    match doc.map(map_ue_policy_set_to_rules) {
        Some(Ok(Some(rules))) => {
            log::info!(
                "UE policy: using {} operator-provisioned URSP rule(s) from UDR ue-policy-set",
                rules.len()
            );
            rules
        }
        Some(Err(e)) => {
            log::warn!(
                "UE policy: provisioned URSP rules rejected ({e}); falling back to static default"
            );
            default_wire_rules()
        }
        // No doc, or a doc without the urspRules extension: static default.
        Some(Ok(None)) | None => default_wire_rules(),
    }
}

/// Map one pcfd [`UrspRule`] to the nextgcore-nas UPDP codec model
/// ([`nas_updp::UrspRule`]). Fail-closed (returns `Err`, never drops a
/// component): a URSP rule has exactly one traffic descriptor per TS 24.526
/// Figure 5.2.2, and RSD components are emitted in the canonical order
/// SSC mode / S-NSSAI / DNN / PDU-session-type / preferred-access.
pub fn map_pcfd_rule_to_wire(rule: &UrspRule) -> Result<nas_updp::UrspRule, String> {
    // TS 24.526 Figure 5.2.2: one URSP rule carries exactly ONE traffic
    // descriptor (a set of components). pcfd's model allows several; only a
    // single descriptor is representable on the wire.
    let td = match rule.traffic_descriptors.as_slice() {
        [only] => only,
        [] => return Err("URSP rule has no traffic descriptor (TS 24.526 Figure 5.2.2)".into()),
        many => {
            return Err(format!(
                "URSP rule has {} traffic descriptors; TS 24.526 Figure 5.2.2 allows exactly one",
                many.len()
            ))
        }
    };

    let more = td.more.to_wire()?;
    let traffic_descriptor = if td.components.is_empty() && more.is_empty() {
        // Empty component set == "match all" (TS 24.526 Table 5.2.1 match-all).
        vec![nas_updp::TrafficDescriptorComponent::MatchAll]
    } else {
        let mut out = Vec::with_capacity(td.components.len());
        for c in &td.components {
            out.push(map_td_component(c)?);
        }
        out.extend(more);
        out
    };

    let mut route_selection_descriptors =
        Vec::with_capacity(rule.route_selection_descriptors.len());
    for rsd in &rule.route_selection_descriptors {
        route_selection_descriptors.push(map_rsd(rsd)?);
    }

    Ok(nas_updp::UrspRule {
        precedence: rule.precedence,
        traffic_descriptor,
        route_selection_descriptors,
        ureri: rule.report_enforcement.then_some(true),
    })
}

fn map_td_component(
    c: &TrafficDescriptorComponent,
) -> Result<nas_updp::TrafficDescriptorComponent, String> {
    use nas_updp::TrafficDescriptorComponent as N;
    Ok(match c {
        // Match-all is represented by an empty component set (handled above);
        // an explicit match-all component here would still be valid.
        TrafficDescriptorComponent::Dnn(d) => N::Dnn(d.clone()),
        TrafficDescriptorComponent::DomainName(fqdn) => N::DestinationFqdn(fqdn.clone()),
        // #91: the structured components. Each maps 1:1 onto a Table 5.2.1 type,
        // which is exactly why they were added to the pcfd model -- the pre-#91
        // `AppId(String)` and `IpDesc { dest_ip_prefix: String, .. }` could not, and
        // fail-closing on them was correct rather than lazy.
        TrafficDescriptorComponent::OsIdOsAppId { os_id, app_id } => N::OsIdOsAppId {
            os_id: *os_id,
            os_app_id: app_id.as_bytes().to_vec(),
        },
        TrafficDescriptorComponent::Ipv4RemoteAddress { addr, mask } => N::Ipv4RemoteAddress {
            addr: *addr,
            mask: *mask,
        },
        TrafficDescriptorComponent::Ipv6RemoteAddress { addr, prefix_len } => {
            N::Ipv6RemoteAddress {
                addr: *addr,
                prefix_len: *prefix_len,
            }
        }
        TrafficDescriptorComponent::ProtocolIdentifier(p) => N::ProtocolIdentifier(*p),
        TrafficDescriptorComponent::SingleRemotePort(p) => N::SingleRemotePort(*p),
        TrafficDescriptorComponent::RemotePortRange { low, high } => {
            if low > high {
                return Err(format!(
                    "remote port range {low}-{high} is inverted; Table 5.2.1 transmits the LOW \
                     limit first, so an inverted range matches nothing"
                ));
            }
            N::RemotePortRange {
                low: *low,
                high: *high,
            }
        }
        // Still unrepresentable, fail-closed rather than silently dropped:
        //
        // - `AppId` is an opaque operator string where Table 5.2.1 needs a 16-octet
        //   UUID + length-prefixed app id (use `OsIdOsAppId`);
        // - `IpDesc` is a CIDR string where the table needs an explicit address+mask
        //   (use `Ipv4RemoteAddress`/`Ipv6RemoteAddress` + `ProtocolIdentifier` +
        //   `SingleRemotePort`/`RemotePortRange`, which is what an IP 3-tuple
        //   decomposes into);
        // - `SNssai` has NO traffic-descriptor component identifier at all.
        //   #91's criterion 6 asks for one, but TS 24.526 V18.5.0 Table 5.2.1 lists
        //   none and says "all other values are spare"
        //   (`specs/24526-i50.txt:2467-2498`). S-NSSAI is a ROUTE SELECTION
        //   descriptor component, which `map_rsd` already emits. That part of the
        //   criterion is void, not unimplemented;
        // - `NonIp`/`Ethernet` likewise have no component identifier.
        other => {
            return Err(format!(
                "traffic descriptor component {other:?} is not representable on the wire \
                 (TS 24.526 Table 5.2.1); refusing to emit"
            ))
        }
    })
}

fn map_rsd(rsd: &RouteSelectionDescriptor) -> Result<nas_updp::RouteSelectionDescriptor, String> {
    use nas_updp::RouteSelectionDescriptorComponent as C;
    if let Some(offload) = rsd.more.offload() {
        return Ok(nas_updp::RouteSelectionDescriptor {
            precedence: rsd.precedence,
            components: vec![offload],
        });
    }
    let ssc = match rsd.ssc_mode {
        1 => nextgcore_nas::fiveg::ie::SscMode::SscMode1,
        2 => nextgcore_nas::fiveg::ie::SscMode::SscMode2,
        3 => nextgcore_nas::fiveg::ie::SscMode::SscMode3,
        other => return Err(format!("invalid SSC mode {other} (TS 24.501 §9.11.4.16)")),
    };
    // Canonical component order (matches the TS 24.526 golden vectors):
    // SSC mode, S-NSSAI, DNN, PDU session type, preferred access type.
    let mut components = vec![C::SscMode(ssc)];
    if let Some((sst, sd)) = rsd.snssai {
        let sd = sd.map(|v| [(v >> 16) as u8, (v >> 8) as u8, v as u8]);
        components.push(C::SNssai { sst, sd });
    }
    if let Some(dnn) = &rsd.dnn {
        components.push(C::Dnn(dnn.clone()));
    }
    let pdu = match rsd.pdu_type {
        RouteSelectionPduType::Ipv4 => nextgcore_nas::fiveg::ie::PduSessionType::Ipv4,
        RouteSelectionPduType::Ipv6 => nextgcore_nas::fiveg::ie::PduSessionType::Ipv6,
        RouteSelectionPduType::Ipv4v6 => nextgcore_nas::fiveg::ie::PduSessionType::Ipv4v6,
        RouteSelectionPduType::Unstructured => {
            nextgcore_nas::fiveg::ie::PduSessionType::Unstructured
        }
        RouteSelectionPduType::Ethernet => nextgcore_nas::fiveg::ie::PduSessionType::Ethernet,
    };
    components.push(C::PduSessionType(pdu));
    if let Some(at) = rsd.access_type {
        components.push(C::PreferredAccessType(match at {
            AccessType::ThreeGpp => nas_updp::PreferredAccessType::ThreeGpp,
            AccessType::NonThreeGpp => nas_updp::PreferredAccessType::NonThreeGpp,
        }));
    }
    components.extend(rsd.more.to_wire()?);
    Ok(nas_updp::RouteSelectionDescriptor {
        precedence: rsd.precedence,
        components,
    })
}

/// Build the MANAGE UE POLICY COMMAND (TS 24.501 Table D.5.1.1.1) carried in
/// the "UE policy container" (0x05) of the DL NAS TRANSPORT: PTI + message
/// type + a UE policy section management list of ONE PLMN sublist
/// (`mcc`/`mnc`) → ONE instruction (`upsc`) → ONE URSP part built from
/// `rules`. Fail-closed: any unrepresentable rule/component or over-length
/// container returns `Err` (never Ok-with-holes).
/// The largest UE policy part CONTENTS a single section can carry.
///
/// Figure D.6.2.7's contents length is a 2-octet field, and Table D.6.2.1 NOTE 2 makes
/// it cover the part-type octet as well, so the URSP bytes themselves get one less than
/// `u16::MAX`. This is the bound the encoder fails closed on, and therefore the bound
/// [`build_manage_ue_policy_command`] partitions against.
pub const MAX_UE_POLICY_PART_CONTENTS: usize = u16::MAX as usize - 1;

/// Build a MANAGE UE POLICY COMMAND, partitioning the rules across as many UE policy
/// sections as they need (#91, TS 23.502 §4.2.4.3 / TS 24.501 Annex D).
///
/// Returns the PDU and the UPSCs of the sections it contains, first section first.
///
/// This used to build exactly ONE section with ONE part and `Err` when the result was
/// over-length -- so a policy larger than one section was undeliverable rather than
/// split, and the UPSC was a hard-coded `1`. Sections are numbered from `first_upsc`
/// upward; each is its own instruction inside the PLMN sublist, which is how D.6.2.4
/// expresses more than one section for one PLMN.
pub fn build_manage_ue_policy_command_sections(
    pti: u8,
    first_upsc: u16,
    mcc: &str,
    mnc: &str,
    rules: &[UrspRule],
    max_part_contents: usize,
) -> Result<(Vec<u8>, Vec<u16>), String> {
    let (pdu, changes) = build_manage_ue_policy_delta(
        pti,
        first_upsc,
        mcc,
        mnc,
        rules,
        max_part_contents,
        &Default::default(),
    )?
    .ok_or_else(|| "no sections to deliver".to_string())?;
    Ok((pdu, changes.into_iter().map(|c| c.upsc).collect()))
}

/// The same partitioning, as the change from what the UE holds (#91, #2840, TS 23.503
/// §6.1.2.2.2). `held` is [`ue_policy_held_sections`]:
///
/// - a section it holds with the same contents is left out. The code alone does not
///   tell: the operator may have changed the rules since;
/// - a section it holds and the policy no longer has is deleted, by an instruction
///   without contents (TS 24.501 §D.2.1.2 c).
///
/// Returns the PDU and what it does to each section. `Ok(None)` means that the UE has
/// the policy, so there is nothing to send at all. Distinguished from `Ok(Some(..))` rather than returned as an empty PDU, because
/// a MANAGE UE POLICY COMMAND whose sublist has no instructions is not a conformant
/// message (D.6.2.3 requires at least one) and would also start a T3501 the UE has no
/// reason to answer.
pub fn build_manage_ue_policy_delta(
    pti: u8,
    first_upsc: u16,
    mcc: &str,
    mnc: &str,
    rules: &[UrspRule],
    max_part_contents: usize,
    held: &std::collections::BTreeMap<u16, Option<SectionContent>>,
) -> Result<Option<(Vec<u8>, Vec<SectionChange>)>, String> {
    let sections = sections_of_rules(first_upsc, rules, max_part_contents)?;
    build_delta(pti, mcc, mnc, sections, held)
}

/// [`build_manage_ue_policy_delta`] for a [`Policy`], whatever it is made of.
pub fn build_policy_delta(
    pti: u8,
    mcc: &str,
    mnc: &str,
    policy: &Policy,
    held: &std::collections::BTreeMap<u16, Option<SectionContent>>,
) -> Result<Option<(Vec<u8>, Vec<SectionChange>)>, String> {
    let sections = if policy.sections.is_empty() {
        sections_of_rules(
            policy.first_upsc(),
            &policy.rules,
            MAX_UE_POLICY_PART_CONTENTS,
        )?
    } else {
        policy
            .sections
            .iter()
            .map(|s| nas_updp::Instruction::from_section_contents(s.upsc, &s.content.0))
            .collect::<Result<_, _>>()
            .map_err(|e| e.to_string())?
    };
    build_delta(pti, mcc, mnc, sections, held)
}

/// The sections that hold `rules`, each with a code from `first_upsc` upward.
fn sections_of_rules(
    first_upsc: u16,
    rules: &[UrspRule],
    max_part_contents: usize,
) -> Result<Vec<nas_updp::Instruction>, String> {
    if rules.is_empty() {
        return Err("no URSP rules to deliver".into());
    }
    let mut wire_rules = Vec::with_capacity(rules.len());
    for r in rules {
        wire_rules.push(map_pcfd_rule_to_wire(r)?);
    }

    // Partition on ENCODED size, one rule at a time, because a rule's encoded length
    // depends on its components and cannot be predicted from the count. Encoding each
    // candidate group is the only way to know it fits.
    let mut groups: Vec<Vec<nas_updp::UrspRule>> = Vec::new();
    let mut current: Vec<nas_updp::UrspRule> = Vec::new();
    for rule in wire_rules {
        let mut candidate = current.clone();
        candidate.push(rule.clone());
        let size = nas_updp::encode_ursp_rules(&candidate)
            .map_err(|e| e.to_string())?
            .len();
        if size <= max_part_contents {
            current = candidate;
            continue;
        }
        // The candidate is too big. If the group already holds something, close it and
        // start a new one with this rule. If it does not, this SINGLE rule exceeds a
        // whole section on its own -- there is nothing left to split, so it is a real
        // error rather than an infinite loop.
        if current.is_empty() {
            return Err(format!(
                "a single URSP rule encodes to {size} octets, which exceeds the \
                 {max_part_contents}-octet UE policy part limit (TS 24.501 Figure D.6.2.7); \
                 it cannot be split across sections"
            ));
        }
        groups.push(std::mem::take(&mut current));
        current = vec![rule];
    }
    if !current.is_empty() {
        groups.push(current);
    }

    let mut sections = Vec::with_capacity(groups.len());
    for (i, group) in groups.iter().enumerate() {
        // A distinct UPSC per section, which is what makes them separately
        // installable, separately confirmable and separately deletable (D.2.1.3).
        //
        // Numbered from `first_upsc` over ALL sections, including skipped ones, so a
        // section's code does not shift when a neighbour is already installed -- a
        // shifting code would make the UE's reported UPSI list refer to different
        // content on the next delivery, which is worse than re-pushing.
        let upsc = first_upsc
            .checked_add(u16::try_from(i).map_err(|_| "too many UE policy sections")?)
            .ok_or("UE policy section codes would wrap past 65535")?;
        let part = nas_updp::UePolicyPart::ursp(group).map_err(|e| e.to_string())?;
        sections.push(nas_updp::Instruction {
            upsc,
            parts: vec![part],
        });
    }
    Ok(sections)
}

/// The command that brings a UE with the sections `held` to `sections`.
fn build_delta(
    pti: u8,
    mcc: &str,
    mnc: &str,
    sections: Vec<nas_updp::Instruction>,
    held: &std::collections::BTreeMap<u16, Option<SectionContent>>,
) -> Result<Option<(Vec<u8>, Vec<SectionChange>)>, String> {
    let plmn_id = parse_plmn(mcc, mnc)?;
    let policy: Vec<u16> = sections.iter().map(|s| s.upsc).collect();
    let mut instructions = Vec::with_capacity(sections.len());
    let mut changes = Vec::with_capacity(sections.len());
    for instruction in sections {
        let upsc = instruction.upsc;
        let content = Some(SectionContent(
            instruction.section_contents().map_err(|e| e.to_string())?,
        ));
        if held.get(&upsc) == Some(&content) {
            log::info!(
                "UE policy: the UE has section UPSC={upsc} with the same contents; left out"
            );
            continue;
        }
        instructions.push(instruction);
        changes.push(SectionChange { upsc, content });
    }
    for upsc in held.keys().filter(|upsc| !policy.contains(upsc)) {
        log::info!("UE policy: section UPSC={upsc} is no longer in the policy; deleted");
        instructions.push(nas_updp::Instruction {
            upsc: *upsc,
            parts: Vec::new(),
        });
        changes.push(SectionChange {
            upsc: *upsc,
            content: None,
        });
    }

    if instructions.is_empty() {
        return Ok(None);
    }

    let list = nas_updp::UePolicySectionManagementList {
        sublists: vec![nas_updp::PlmnSublist {
            plmn_id,
            instructions,
        }],
    };
    let pdu = nas_updp::ManageUePolicyCommand { pti, list }
        .encode()
        .map_err(|e| e.to_string())?;
    Ok(Some((pdu, changes)))
}

/// [`build_manage_ue_policy_command_sections`] against the spec's own section bound,
/// keeping the single-PDU signature the delivery path and the golden vectors use.
pub fn build_manage_ue_policy_command(
    pti: u8,
    upsc: u16,
    mcc: &str,
    mnc: &str,
    rules: &[UrspRule],
) -> Result<Vec<u8>, String> {
    build_manage_ue_policy_command_sections(pti, upsc, mcc, mnc, rules, MAX_UE_POLICY_PART_CONTENTS)
        .map(|(pdu, _)| pdu)
}

/// Parse an MCC/MNC decimal string pair into a NAS [`PlmnId`] (MCC is always 3
/// digits; MNC is 2 or 3 digits, TS 23.003 §2.2).
pub(crate) fn parse_plmn(
    mcc: &str,
    mnc: &str,
) -> Result<nextgcore_nas::common::types::PlmnId, String> {
    fn digits<const N: usize>(s: &str, label: &str) -> Result<[u8; N], String> {
        let ds: Vec<u8> = s
            .chars()
            .map(|c| c.to_digit(10).map(|d| d as u8))
            .collect::<Option<Vec<u8>>>()
            .ok_or_else(|| format!("{label} '{s}' is not decimal"))?;
        let mut out = [0u8; N];
        if ds.len() > N {
            return Err(format!("{label} '{s}' has more than {N} digits"));
        }
        out[..ds.len()].copy_from_slice(&ds);
        Ok(out)
    }
    if mcc.len() != 3 {
        return Err(format!("MCC '{mcc}' must be 3 digits"));
    }
    if mnc.len() != 2 && mnc.len() != 3 {
        return Err(format!("MNC '{mnc}' must be 2 or 3 digits"));
    }
    let mcc_arr = digits::<3>(mcc, "MCC")?;
    let mnc_arr = digits::<3>(mnc, "MNC")?;
    Ok(nextgcore_nas::common::types::PlmnId::new(
        mcc_arr,
        mnc_arr,
        mnc.len() as u8,
    ))
}

/// Documented `PCF_URSP_RULES` provisioning JSON (item E4 static-config
/// fallback; item E3 upgrades the source to UDR). A JSON array of rule
/// objects:
/// ```json
/// [{
///   "precedence": 255,
///   "trafficDescriptor": { "matchAll": true },        // or {"dnn":"ims"} / {"fqdn":"example.com"}
///   "routeSelectionDescriptors": [{
///     "precedence": 255, "sscMode": 1, "snssai": {"sst": 1},
///     "dnn": "internet", "pduSessionType": "ipv4v6", "preferredAccess": "3gpp"
///   }]
/// }]
/// ```
/// Maps to the pcfd [`UrspRule`] model (then to wire via
/// [`map_pcfd_rule_to_wire`]). A wrong value is an error, so a half-parsed rule
/// set never reaches the wire; an unknown member is named in a warning. The
/// members of [`crate::ursp_components`] can be used too.
pub fn parse_ursp_rules_json(json: &str) -> Result<Vec<UrspRule>, String> {
    let v: serde_json::Value =
        serde_json::from_str(json).map_err(|e| format!("invalid JSON: {e}"))?;
    parse_ursp_rules_value(&v)
}

/// Parse a JSON *array* of URSP rule objects (already deserialized) into the
/// pcfd model. Shared by the `PCF_URSP_RULES` static config
/// ([`parse_ursp_rules_json`]) and the UDR `urspRules` provisioning extension
/// ([`map_ue_policy_set_to_rules`]). Strict throughout: an unknown field/value
/// is an `Err` (never a half-parsed rule set), and the assembled set is
/// validated for precedence uniqueness (TS 23.503 §6.6.2.1).
pub fn parse_ursp_rules_value(v: &serde_json::Value) -> Result<Vec<UrspRule>, String> {
    let arr = v
        .as_array()
        .ok_or("URSP rules must be a JSON array of rule objects")?;
    let mut rules = Vec::with_capacity(arr.len());
    for (i, r) in arr.iter().enumerate() {
        let rule = parse_one_rule(r).map_err(|e| format!("rule[{i}]: {e}"))?;
        // TS 24.526 Table 5.2.1 NOTE 6: the UE ignores such a rule.
        if rule.has_port_and_port_range() {
            log::warn!(
                "URSP rule[{i}] (precedence {}) is left out: it has a remotePort and a \
                 remotePortRange",
                rule.precedence
            );
            continue;
        }
        rules.push(rule);
    }
    validate_rule_precedences(&rules)?;
    Ok(rules)
}

/// Reject a URSP rule set with duplicate rule precedences. TS 23.503 §6.6.2.1
/// requires each URSP rule to have a distinct precedence value so the UE can
/// order them unambiguously; a duplicate is a fail-closed error (never a
/// silently ambiguous set on the wire).
fn validate_rule_precedences(rules: &[UrspRule]) -> Result<(), String> {
    let mut seen = std::collections::HashSet::with_capacity(rules.len());
    for r in rules {
        if !seen.insert(r.precedence) {
            return Err(format!(
                "duplicate URSP rule precedence {} (TS 23.503 §6.6.2.1 requires unique \
                 rule precedences)",
                r.precedence
            ));
        }
    }
    Ok(())
}

fn parse_one_rule(v: &serde_json::Value) -> Result<UrspRule, String> {
    let precedence = v
        .get("precedence")
        .and_then(|p| p.as_u64())
        .and_then(|p| u8::try_from(p).ok())
        .ok_or("missing/invalid u8 'precedence'")?;
    let td = v
        .get("trafficDescriptor")
        .ok_or("missing 'trafficDescriptor'")?;
    let td = parse_td(td)?;
    let rsds_json = v
        .get("routeSelectionDescriptors")
        .and_then(|r| r.as_array())
        .ok_or("missing 'routeSelectionDescriptors' array")?;
    if rsds_json.is_empty() {
        return Err(
            "'routeSelectionDescriptors' must be non-empty (TS 24.526 Figure 5.2.3)".into(),
        );
    }
    let mut route_selection_descriptors = Vec::with_capacity(rsds_json.len());
    for rsd in rsds_json {
        route_selection_descriptors.push(parse_rsd(rsd)?);
    }
    let report_enforcement = match v.get("reportEnforcement") {
        None => false,
        Some(report) => report
            .as_bool()
            .ok_or("'reportEnforcement' must be true or false")?,
    };
    warn_of_unknown_members(
        v,
        "rule",
        &[&[
            "precedence",
            "trafficDescriptor",
            "routeSelectionDescriptors",
            "reportEnforcement",
        ]],
    );
    let newer = report_enforcement
        || td.more != TrafficComponents::default()
        || route_selection_descriptors
            .iter()
            .any(|rsd| rsd.more != RouteComponents::default());
    let rule = UrspRule {
        precedence,
        traffic_descriptors: vec![td],
        route_selection_descriptors,
        report_enforcement,
    };
    if newer {
        // What the codec refuses is found here, not at each delivery.
        let wire = map_pcfd_rule_to_wire(&rule)?;
        nas_updp::encode_ursp_rules(std::slice::from_ref(&wire)).map_err(|e| e.to_string())?;
    }
    Ok(rule)
}

/// One warning with the members of `object` that no rule has, such as a typing
/// error: without its component the rule matches other traffic than intended.
fn warn_of_unknown_members(object: &serde_json::Value, what: &str, known: &[&[&str]]) {
    let unknown = unknown_members(object, known);
    if !unknown.is_empty() {
        log::warn!("URSP {what}: unknown members {unknown:?} are ignored");
    }
}

pub(crate) fn unknown_members<'a>(
    object: &'a serde_json::Value,
    known: &[&[&str]],
) -> Vec<&'a str> {
    let names = object.as_object().into_iter().flat_map(|o| o.keys());
    names
        .map(String::as_str)
        .filter(|name| !known.iter().any(|names| names.contains(name)))
        .collect()
}

/// Parse a provisioned traffic descriptor into the pcfd model.
///
/// #91: this used to accept `matchAll`/`dnn`/`fqdn` only, and to RETURN ON THE FIRST
/// MATCH -- so a descriptor naming two components silently became one. TS 24.526 §5.2
/// gives the components of one traffic descriptor AND semantics, so every recognised
/// key now contributes and the descriptor carries all of them.
///
/// `matchAll` is exclusive by rule, not by convenience: Table 5.2.1 says "if the
/// match-all type traffic descriptor component is included in a traffic descriptor,
/// there shall be no traffic descriptor component with a type other than match-all".
/// A descriptor combining them is rejected rather than silently narrowed.
fn parse_td(v: &serde_json::Value) -> Result<TrafficDescriptor, String> {
    let match_all = v.get("matchAll").and_then(|m| m.as_bool()) == Some(true);
    let mut components = Vec::new();

    if let Some(dnn) = v.get("dnn").and_then(|d| d.as_str()) {
        components.push(TrafficDescriptorComponent::Dnn(dnn.to_string()));
    }
    if let Some(fqdn) = v.get("fqdn").and_then(|d| d.as_str()) {
        components.push(TrafficDescriptorComponent::DomainName(fqdn.to_string()));
    }
    if let Some(os) = v.get("osAppId") {
        let os_id_str = os
            .get("osId")
            .and_then(|s| s.as_str())
            .ok_or("osAppId.osId is required and must be a UUID string")?;
        let app_id = os
            .get("appId")
            .and_then(|s| s.as_str())
            .ok_or("osAppId.appId is required and must be a string")?;
        components.push(TrafficDescriptorComponent::OsIdOsAppId {
            os_id: parse_uuid_bytes(os_id_str)?,
            app_id: app_id.to_string(),
        });
    }
    if let Some(ip) = v.get("ipv4RemoteAddress") {
        let addr = ip
            .get("addr")
            .and_then(|s| s.as_str())
            .ok_or("ipv4RemoteAddress.addr is required")?;
        // The MASK is required, not defaulted to /32: Table 5.2.1 transmits address
        // then mask, and guessing a mask changes which traffic the rule matches.
        let mask = ip
            .get("mask")
            .and_then(|s| s.as_str())
            .ok_or("ipv4RemoteAddress.mask is required (Table 5.2.1 encodes address + mask)")?;
        components.push(TrafficDescriptorComponent::Ipv4RemoteAddress {
            addr: parse_ipv4_octets(addr)?,
            mask: parse_ipv4_octets(mask)?,
        });
    }
    if let Some(ip) = v.get("ipv6RemoteAddress") {
        let addr = ip
            .get("addr")
            .and_then(|s| s.as_str())
            .ok_or("ipv6RemoteAddress.addr is required")?;
        let prefix_len = ip
            .get("prefixLength")
            .and_then(|p| p.as_u64())
            .ok_or("ipv6RemoteAddress.prefixLength is required")?;
        if prefix_len > 128 {
            return Err(format!(
                "ipv6RemoteAddress.prefixLength {prefix_len} exceeds 128"
            ));
        }
        components.push(TrafficDescriptorComponent::Ipv6RemoteAddress {
            addr: parse_ipv6_octets(addr)?,
            prefix_len: prefix_len as u8,
        });
    }
    if let Some(p) = v.get("protocol") {
        let p = p.as_u64().ok_or("protocol must be a number")?;
        let p = u8::try_from(p).map_err(|_| format!("protocol {p} exceeds one octet"))?;
        components.push(TrafficDescriptorComponent::ProtocolIdentifier(p));
    }
    if let Some(p) = v.get("remotePort") {
        let p = p.as_u64().ok_or("remotePort must be a number")?;
        let p = u16::try_from(p).map_err(|_| format!("remotePort {p} exceeds two octets"))?;
        components.push(TrafficDescriptorComponent::SingleRemotePort(p));
    }
    if let Some(r) = v.get("remotePortRange") {
        let low = r
            .get("low")
            .and_then(|p| p.as_u64())
            .ok_or("remotePortRange.low is required")?;
        let high = r
            .get("high")
            .and_then(|p| p.as_u64())
            .ok_or("remotePortRange.high is required")?;
        let low = u16::try_from(low).map_err(|_| format!("remotePortRange.low {low} too large"))?;
        let high =
            u16::try_from(high).map_err(|_| format!("remotePortRange.high {high} too large"))?;
        if low > high {
            return Err(format!(
                "remotePortRange {low}-{high} is inverted (Table 5.2.1 sends the low limit first)"
            ));
        }
        components.push(TrafficDescriptorComponent::RemotePortRange { low, high });
    }

    let more = ursp_components::read::<TrafficComponents>(v, &TrafficComponents::MEMBERS)
        .map_err(|e| format!("trafficDescriptor: {e}"))?;
    warn_of_unknown_members(
        v,
        "trafficDescriptor",
        &[&TRAFFIC_MEMBERS, &TrafficComponents::MEMBERS],
    );

    if match_all {
        if !components.is_empty() || more.is_some() {
            return Err(
                "trafficDescriptor combines matchAll with other components; Table 5.2.1 \
                 forbids it"
                    .into(),
            );
        }
        // An EMPTY component set is how this module represents match-all, which
        // `map_pcfd_rule_to_wire` turns into the explicit match-all component.
        return Ok(TrafficDescriptor::new(vec![]));
    }
    if components.is_empty() && more.is_none() {
        return Err(format!(
            "unknown trafficDescriptor (expected matchAll, or one or more of {} / {})",
            TRAFFIC_MEMBERS[1..].join(" / "),
            TrafficComponents::MEMBERS.join(" / ")
        ));
    }
    Ok(TrafficDescriptor {
        components,
        more: more.unwrap_or_default(),
    })
}

/// The members of a `trafficDescriptor` that [`parse_td`] reads itself.
const TRAFFIC_MEMBERS: [&str; 9] = [
    "matchAll",
    "dnn",
    "fqdn",
    "osAppId",
    "ipv4RemoteAddress",
    "ipv6RemoteAddress",
    "protocol",
    "remotePort",
    "remotePortRange",
];

/// The members of a route selection descriptor that [`parse_rsd`] reads itself.
const ROUTE_MEMBERS: [&str; 6] = [
    "precedence",
    "sscMode",
    "snssai",
    "dnn",
    "pduSessionType",
    "preferredAccess",
];

/// Parse an RFC 4122 UUID string into its 16 octets.
///
/// Hyphens are optional so both `PCF_URSP_RULES` hand-authoring styles work; anything
/// that is not 32 hex digits is an error rather than a zero-padded guess, since a
/// wrong OS Id matches a different application.
fn parse_uuid_bytes(s: &str) -> Result<[u8; 16], String> {
    let hex: String = s.chars().filter(|c| *c != '-').collect();
    if hex.len() != 32 {
        return Err(format!(
            "osId '{s}' is not a 16-octet UUID (expected 32 hex digits, got {})",
            hex.len()
        ));
    }
    nextgcore_core::conv::hex_decode(&hex)
        .and_then(|bytes| <[u8; 16]>::try_from(bytes).ok())
        .ok_or_else(|| format!("osId '{s}' is not hexadecimal"))
}

/// Parse a dotted-quad into four octets. Used for both address and mask, since
/// Table 5.2.1 encodes the mask as a full four-octet field rather than a prefix length.
fn parse_ipv4_octets(s: &str) -> Result<[u8; 4], String> {
    s.parse::<std::net::Ipv4Addr>()
        .map(|a| a.octets())
        .map_err(|_| format!("'{s}' is not a dotted-quad IPv4 address"))
}

/// Parse an IPv6 literal into sixteen octets.
fn parse_ipv6_octets(s: &str) -> Result<[u8; 16], String> {
    s.parse::<std::net::Ipv6Addr>()
        .map(|a| a.octets())
        .map_err(|_| format!("'{s}' is not an IPv6 address"))
}

fn parse_rsd(v: &serde_json::Value) -> Result<RouteSelectionDescriptor, String> {
    let precedence = v
        .get("precedence")
        .and_then(|p| p.as_u64())
        .and_then(|p| u8::try_from(p).ok())
        .ok_or("RSD missing/invalid u8 'precedence'")?;
    let ssc_mode = v
        .get("sscMode")
        .and_then(|s| s.as_u64())
        .and_then(|s| u8::try_from(s).ok())
        .unwrap_or(1);
    let snssai = match v.get("snssai") {
        None => None,
        Some(s) => {
            let sst = s
                .get("sst")
                .and_then(|x| x.as_u64())
                .and_then(|x| u8::try_from(x).ok())
                .ok_or("snssai missing/invalid u8 'sst'")?;
            let sd = match s.get("sd") {
                None => None,
                Some(sd) => Some(
                    sd.as_u64()
                        .and_then(|x| u32::try_from(x).ok())
                        .ok_or("snssai 'sd' must be a u32")?,
                ),
            };
            Some((sst, sd))
        }
    };
    let dnn = v.get("dnn").and_then(|d| d.as_str()).map(str::to_string);
    let pdu_type = match v.get("pduSessionType").and_then(|p| p.as_str()) {
        None | Some("ipv4v6") => RouteSelectionPduType::Ipv4v6,
        Some("ipv4") => RouteSelectionPduType::Ipv4,
        Some("ipv6") => RouteSelectionPduType::Ipv6,
        Some("unstructured") => RouteSelectionPduType::Unstructured,
        Some("ethernet") => RouteSelectionPduType::Ethernet,
        Some(other) => return Err(format!("unknown pduSessionType '{other}'")),
    };
    let access_type = match v.get("preferredAccess").and_then(|a| a.as_str()) {
        None => None,
        Some("3gpp") => Some(AccessType::ThreeGpp),
        Some("non-3gpp") => Some(AccessType::NonThreeGpp),
        Some(other) => return Err(format!("unknown preferredAccess '{other}'")),
    };
    let more = ursp_components::read::<RouteComponents>(v, &RouteComponents::MEMBERS)
        .map_err(|e| format!("route selection descriptor: {e}"))?
        .unwrap_or_default();
    warn_of_unknown_members(
        v,
        "route selection descriptor",
        &[&ROUTE_MEMBERS, &RouteComponents::MEMBERS],
    );
    if more.offload().is_some() {
        let alone = RouteComponents {
            non_seamless_non3gpp_offload: more.non_seamless_non3gpp_offload,
            prose_layer3_relay_offload: !more.non_seamless_non3gpp_offload,
            ..RouteComponents::default()
        };
        if more != alone || ROUTE_MEMBERS[1..].iter().any(|name| v.get(name).is_some()) {
            return Err("an offload indication has only 'precedence' beside it".into());
        }
    }
    Ok(RouteSelectionDescriptor {
        precedence,
        dnn,
        snssai,
        pdu_type,
        ssc_mode,
        access_type,
        more,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_uuid_bytes_refuses_a_multi_byte_character_without_panicking() {
        // osId comes from the AMF / UDR (#765): 32 octets, cut inside the e-acute.
        let bad = format!("a\u{e9}{}", "0".repeat(29));
        assert!(parse_uuid_bytes(&bad).is_err());
        assert_eq!(
            parse_uuid_bytes("00112233-4455-6677-8899-aabbccddeeff").unwrap()[15],
            0xff
        );
    }

    #[test]
    fn test_traffic_descriptor_for_dnn() {
        let td = TrafficDescriptor::for_dnn("internet");
        assert_eq!(
            td.components[0],
            TrafficDescriptorComponent::Dnn("internet".into())
        );
    }

    #[test]
    fn test_ursp_rule_catch_all() {
        let rule = UrspRule::catch_all();
        assert_eq!(rule.precedence, 255);
        assert_eq!(rule.traffic_descriptors.len(), 1);
    }

    #[test]
    fn test_ue_policy_provision_and_find() {
        let mut ctx = UePolicyContext::new();
        ctx.provision_ursp(
            "imsi-001011234567890".into(),
            vec![UrspRule::ims_rule(), UrspRule::catch_all()],
        );
        let rule = ctx
            .find_rule_for_dnn("imsi-001011234567890", "ims")
            .unwrap();
        assert_eq!(rule.precedence, 10);
    }

    #[test]
    fn test_find_catch_all_for_unknown_dnn() {
        let mut ctx = UePolicyContext::new();
        ctx.provision_ursp("imsi-001011234567890".into(), vec![UrspRule::catch_all()]);
        let rule = ctx
            .find_rule_for_dnn("imsi-001011234567890", "foobar")
            .unwrap();
        assert_eq!(rule.precedence, 255);
    }

    #[test]
    fn test_policy_count() {
        let mut ctx = UePolicyContext::new();
        assert_eq!(ctx.policy_count(), 0);
        ctx.provision_ursp("ue1".into(), vec![UrspRule::catch_all()]);
        ctx.provision_ursp("ue2".into(), vec![UrspRule::catch_all()]);
        assert_eq!(ctx.policy_count(), 2);
    }

    #[test]
    fn test_rules_sorted_by_precedence() {
        let mut ctx = UePolicyContext::new();
        ctx.provision_ursp(
            "ue1".into(),
            vec![
                UrspRule::catch_all(), // precedence 255
                UrspRule::ims_rule(),  // precedence 10
            ],
        );
        let rules = ctx.get_ursp("ue1");
        assert_eq!(rules[0].precedence, 10); // lowest number first
        assert_eq!(rules[1].precedence, 255);
    }

    #[test]
    fn test_rsd_default_internet() {
        let rsd = RouteSelectionDescriptor::default_internet();
        assert_eq!(rsd.dnn.as_deref(), Some("internet"));
        assert_eq!(rsd.ssc_mode, 1);
    }

    // --- Wave-6 E4 delivery-command tests -------------------------------------

    /// Wave-6 E1 golden vector (f) — complete MANAGE UE POLICY COMMAND for the
    /// default catch-all rule set, re-cited verbatim from
    /// `nextgcore-nas/tests/ue_policy_golden_vectors/data.rs`
    /// (`VEC_F_MANAGE_UE_POLICY_COMMAND`, TS 24.501 Table D.5.1.1.1 /
    /// TS 24.526 §5.2). PTI 0x80, PLMN 001-01, UPSC 0x0001, one URSP part =
    /// catch-all rule. The independent cross-check that pcfd's builder emits
    /// exactly these bytes is item E4's golden gate.
    const VEC_F_MANAGE_UE_POLICY_COMMAND: &[u8] = &[
        0x80, 0x01, // PTI 0x80, message type = MANAGE UE POLICY COMMAND
        0x00, 0x2B, // section management list contents length = 43
        0x00, 0x29, 0x00, 0xF1, 0x10, // sublist: len 41, PLMN 001/01
        0x00, 0x24, 0x00, 0x01, // instruction: contents len 36, UPSC 0x0001
        0x00, 0x20, 0x01, // part: contents len 32, type URSP (0001)
        0x00, 0x1D, 0xFF, 0x00, 0x01, 0x01, 0x00, 0x17, // URSP rule == VEC_A
        0x00, 0x15, 0xFF, 0x00, 0x12, //
        0x01, 0x01, // SSC mode 1
        0x02, 0x01, 0x01, // S-NSSAI SST=1
        0x04, 0x09, 0x08, 0x69, 0x6E, 0x74, 0x65, 0x72, 0x6E, 0x65, 0x74, // DNN internet
        0x08, 0x03, // PDU session type IPv4v6
    ];

    /// Wave-6 E3 golden vector — complete MANAGE UE POLICY COMMAND for a
    /// UDR-*provisioned* rule set (a single DNN "ims" rule; distinct from the
    /// default catch-all so the test proves the provisioned DNN/S-NSSAI is
    /// reflected on the wire). PTI 0x80, PLMN 001-01, UPSC 0x0001, one URSP part
    /// = the E1 vector (b) DNN-ims rule (`VEC_B_URSP_RULE_DNN_IMS`, 33 octets).
    ///
    /// Hand-derived from the E1 provenance (TS 24.501 Table D.5.1.1.1 framing +
    /// Table D.6.2.1 NOTE 2 length convention, TS 24.526 §5.2 rule contents),
    /// swapping VEC_A→VEC_B into the vector (f) skeleton and recomputing the
    /// four nested length fields:
    ///   part contents      = 1 (type octet) + 33 (rule) = 34 = 0x22
    ///   instruction contents = 2 (UPSC) + (2 + 34) part field = 38 = 0x26
    ///   sublist contents   = 3 (MCC/MNC) + (2 + 38) instr field = 43 = 0x2B
    ///   list contents      = (2 + 43) sublist field           = 45 = 0x2D
    const VEC_IMS_MANAGE_UE_POLICY_COMMAND: &[u8] = &[
        0x80, 0x01, // PTI 0x80, message type = MANAGE UE POLICY COMMAND
        0x00, 0x2D, // section management list contents length = 45
        0x00, 0x2B, 0x00, 0xF1, 0x10, // sublist: len 43, PLMN 001/01
        0x00, 0x26, 0x00, 0x01, // instruction: contents len 38, UPSC 0x0001
        0x00, 0x22, 0x01, // part: contents len 34, type URSP (0001)
        // URSP rule == VEC_B_URSP_RULE_DNN_IMS (E1 vector (b), 33 octets):
        0x00, 0x1F, 0x0A, 0x00, 0x06, // rule len 31, precedence 10, TD len 6
        0x88, 0x04, 0x03, 0x69, 0x6D, 0x73, // TD: DNN type, len 4, APN "ims"
        0x00, 0x14, 0x00, 0x12, 0x0A, 0x00, 0x0F, // RSD list 20, RSD 18, prec 10, contents 15
        0x01, 0x01, // SSC mode 1
        0x02, 0x01, 0x01, // S-NSSAI SST=1
        0x04, 0x04, 0x03, 0x69, 0x6D, 0x73, // DNN type, len 4, APN "ims"
        0x08, 0x03, // PDU session type IPv4v6
        0x10, 0x01, // preferred access type: 3GPP
    ];

    /// The documented `urspRules` provisioning array that maps to the DNN "ims"
    /// rule (== pcfd `UrspRule::ims_rule()`), used by the E3 tests and the
    /// strict-peer integration test (`tests/strict_peer_udr_ue_policy.rs`).
    fn provisioned_ims_ursp_rules_json() -> serde_json::Value {
        serde_json::json!([{
            "precedence": 10,
            "trafficDescriptor": { "dnn": "ims" },
            "routeSelectionDescriptors": [{
                "precedence": 10, "sscMode": 1, "snssai": {"sst": 1},
                "dnn": "ims", "pduSessionType": "ipv4v6", "preferredAccess": "3gpp"
            }]
        }])
    }

    /// E4 golden gate (falsifiable): the exact bytes pcfd hands to the N1N2
    /// multipart binary part for the default (catch-all) rule set MUST equal
    /// the E1 golden command vector (f).
    #[test]
    fn build_default_command_matches_golden_vector_f() {
        std::env::remove_var("PCF_URSP_RULES");
        let rules = default_wire_rules();
        let bytes = build_manage_ue_policy_command(0x80, 1, "001", "01", &rules)
            .expect("catch-all command encodes");
        assert_eq!(
            bytes, VEC_F_MANAGE_UE_POLICY_COMMAND,
            "default catch-all MANAGE UE POLICY COMMAND must be byte-exact E1(f)"
        );
    }

    /// The pcfd `UrspRule::ims_rule()` model — "finally serialized" via the
    /// wire mapping — maps to a valid, decodable URSP rule (DNN "ims" TD with a
    /// preferred-access RSD). Guards the pcfd-model→nas-codec mapping.
    #[test]
    fn ims_rule_maps_and_round_trips() {
        let wire = map_pcfd_rule_to_wire(&UrspRule::ims_rule()).expect("ims rule maps");
        assert_eq!(wire.precedence, 10);
        let bytes = nas_updp::encode_ursp_rules(std::slice::from_ref(&wire)).expect("encode");
        let back = nas_updp::decode_ursp_rules(&bytes).expect("decode");
        assert_eq!(back, vec![wire]);
    }

    /// Fail-closed: a traffic descriptor component with no wire representation
    /// (opaque `AppId` string) returns `Err`, never a silently-dropped rule.
    #[test]
    fn unrepresentable_td_component_is_err() {
        let rule = UrspRule {
            precedence: 5,
            traffic_descriptors: vec![TrafficDescriptor::for_app("com.example.app")],
            route_selection_descriptors: vec![RouteSelectionDescriptor::default_internet()],
            report_enforcement: false,
        };
        assert!(map_pcfd_rule_to_wire(&rule).is_err());
        assert!(build_manage_ue_policy_command(0x80, 1, "001", "01", &[rule]).is_err());
    }

    /// A URSP rule with more than one traffic descriptor is unrepresentable
    /// (TS 24.526 Figure 5.2.2: exactly one per rule) — fail-closed.
    #[test]
    fn multiple_traffic_descriptors_is_err() {
        let rule = UrspRule {
            precedence: 5,
            traffic_descriptors: vec![
                TrafficDescriptor::for_dnn("ims"),
                TrafficDescriptor::for_dnn("internet"),
            ],
            route_selection_descriptors: vec![RouteSelectionDescriptor::default_internet()],
            report_enforcement: false,
        };
        assert!(map_pcfd_rule_to_wire(&rule).is_err());
    }

    /// The PTI allocator stays inside the PCF-initiated range 80H-FEH
    /// (TS 24.501 D.1.2) across many allocations.
    #[test]
    fn pti_allocator_stays_in_pcf_range() {
        for _ in 0..1000 {
            let pti = alloc_pti();
            assert!(
                (0x80..=0xFE).contains(&pti),
                "PTI {pti:#04x} left the PCF range"
            );
        }
    }

    /// `PCF_URSP_RULES` JSON parses to the pcfd model; a catch-all config maps
    /// byte-exactly to vector (f) (the "catch-all config" of the golden gate).
    #[test]
    fn ursp_rules_json_catch_all_matches_golden() {
        let json = r#"[{
            "precedence": 255,
            "trafficDescriptor": { "matchAll": true },
            "routeSelectionDescriptors": [{
                "precedence": 255, "sscMode": 1, "snssai": {"sst": 1},
                "dnn": "internet", "pduSessionType": "ipv4v6"
            }]
        }]"#;
        let rules = parse_ursp_rules_json(json).expect("valid URSP JSON");
        let bytes =
            build_manage_ue_policy_command(0x80, 1, "001", "01", &rules).expect("encode config");
        assert_eq!(bytes, VEC_F_MANAGE_UE_POLICY_COMMAND);
    }

    /// Strict config parsing: an unknown component value is an error (never a
    /// half-parsed rule set reaching the wire).
    #[test]
    fn ursp_rules_json_rejects_unknown_values() {
        let json = r#"[{
            "precedence": 1,
            "trafficDescriptor": { "dnn": "ims" },
            "routeSelectionDescriptors": [{ "precedence": 1, "pduSessionType": "carrier-pigeon" }]
        }]"#;
        assert!(parse_ursp_rules_json(json).is_err());
    }

    /// The kill-switch restores association-only behaviour when disabled.
    #[test]
    fn delivery_kill_switch() {
        // The parsing, on values rather than on the process environment (#541): setting
        // the variable here switched delivery off for every handler running alongside.
        for off in ["off", "0", "false", "disabled", "no", " OFF ", "No"] {
            assert!(
                !delivery_enabled_from(Some(off)),
                "{off:?} disables delivery"
            );
        }
        for on in ["on", "1", "true", "", "yes"] {
            assert!(delivery_enabled_from(Some(on)), "{on:?} leaves delivery on");
        }
        assert!(delivery_enabled_from(None), "unset leaves delivery on");

        // And `delivery_enabled` reads the variable, under the variable's own lock.
        {
            let _off = crate::test_support::ue_policy_delivery(false);
            assert!(!delivery_enabled());
        }
        let _on = crate::test_support::ue_policy_delivery(true);
        assert!(delivery_enabled());
    }

    // --- Wave-6 E3: UDR ue-policy-set rule source ----------------------------

    /// E3 primary acceptance: a provisioned UePolicySet doc carrying our
    /// `urspRules` extension (DNN "ims" rule) compiles byte-exactly to the E3
    /// golden command vector — i.e. the delivered MANAGE UE POLICY COMMAND
    /// reflects the provisioned DNN/S-NSSAI, not the static catch-all default.
    #[test]
    fn provisioned_ue_policy_set_maps_and_matches_golden() {
        let doc = serde_json::json!({
            "subscPolicySections": {},
            "urspRules": provisioned_ims_ursp_rules_json(),
        });
        let rules = map_ue_policy_set_to_rules(&doc)
            .expect("provisioned doc maps")
            .expect("urspRules present");
        assert_eq!(rules.len(), 1);
        let bytes = build_manage_ue_policy_command(0x80, 1, "001", "01", &rules)
            .expect("provisioned command encodes");
        assert_eq!(
            bytes, VEC_IMS_MANAGE_UE_POLICY_COMMAND,
            "provisioned DNN-ims command must be byte-exact E3 golden vector"
        );
        // ...and must differ from the static catch-all default (proves the
        // provisioned source actually changed the wire artifact).
        assert_ne!(bytes, VEC_F_MANAGE_UE_POLICY_COMMAND);
    }

    /// `resolve_ursp_rules` prefers the provisioned rules when present and valid,
    /// and delivers the static default (catch-all == E1(f)) when the doc is
    /// absent.
    #[test]
    fn resolve_prefers_provisioned_else_default() {
        std::env::remove_var("PCF_URSP_RULES");
        // Provisioned → ims command.
        let doc = serde_json::json!({ "urspRules": provisioned_ims_ursp_rules_json() });
        let rules = resolve_ursp_rules(Some(&doc));
        let bytes = build_manage_ue_policy_command(0x80, 1, "001", "01", &rules).expect("encode");
        assert_eq!(bytes, VEC_IMS_MANAGE_UE_POLICY_COMMAND);

        // No doc → static default (catch-all) == E1(f).
        let default_rules = resolve_ursp_rules(None);
        let default_bytes =
            build_manage_ue_policy_command(0x80, 1, "001", "01", &default_rules).expect("encode");
        assert_eq!(default_bytes, VEC_F_MANAGE_UE_POLICY_COMMAND);
    }

    /// Fail-closed: a doc whose `urspRules` carries an unrepresentable component
    /// (unknown pduSessionType) makes `map_*` err, and `resolve_ursp_rules`
    /// falls back to the static default rather than delivering a partial policy.
    #[test]
    fn resolve_malformed_provisioning_falls_back_to_default() {
        std::env::remove_var("PCF_URSP_RULES");
        let doc = serde_json::json!({
            "urspRules": [{
                "precedence": 1,
                "trafficDescriptor": { "dnn": "ims" },
                "routeSelectionDescriptors": [{ "precedence": 1, "pduSessionType": "carrier-pigeon" }]
            }]
        });
        // map errors and names the offending component (grep-able WARN source).
        let err = map_ue_policy_set_to_rules(&doc).expect_err("malformed urspRules must err");
        assert!(
            err.contains("carrier-pigeon"),
            "error must name the component: {err}"
        );
        // resolve falls back to the static default (E1(f)).
        let rules = resolve_ursp_rules(Some(&doc));
        let bytes = build_manage_ue_policy_command(0x80, 1, "001", "01", &rules).expect("encode");
        assert_eq!(bytes, VEC_F_MANAGE_UE_POLICY_COMMAND);
    }

    /// A UePolicySet with no `urspRules` extension → `Ok(None)` (caller uses the
    /// static default); duplicate rule precedences are rejected
    /// (TS 23.503 §6.6.2.1).
    #[test]
    fn map_none_without_extension_and_rejects_duplicate_precedence() {
        // No urspRules extension.
        let bare = serde_json::json!({ "subscPolicySections": { "01": { "upsi": [] } } });
        assert!(map_ue_policy_set_to_rules(&bare).expect("maps").is_none());

        // Duplicate precedences → Err (TS 23.503 §6.6.2.1 uniqueness).
        let dup = serde_json::json!({
            "urspRules": [
                { "precedence": 5, "trafficDescriptor": {"dnn":"ims"},
                  "routeSelectionDescriptors": [{"precedence":1,"pduSessionType":"ipv4v6"}] },
                { "precedence": 5, "trafficDescriptor": {"matchAll":true},
                  "routeSelectionDescriptors": [{"precedence":1,"pduSessionType":"ipv4v6"}] }
            ]
        });
        let err = map_ue_policy_set_to_rules(&dup).expect_err("duplicate precedence must err");
        assert!(
            err.contains("precedence"),
            "error must mention precedence: {err}"
        );
    }

    /// E3 step: resolved rules are provisioned into the process-global
    /// UePolicyContext keyed by SUPI and read back (the mapping target that
    /// E6 correlates COMPLETE/REJECT against).
    #[test]
    fn context_provision_round_trips_by_supi() {
        std::env::remove_var("PCF_URSP_RULES");
        let supi = "imsi-001019900000e3a";
        assert!(
            context_ursp_for(supi).is_empty(),
            "unprovisioned SUPI is empty"
        );
        let doc = serde_json::json!({ "urspRules": provisioned_ims_ursp_rules_json() });
        let rules = resolve_ursp_rules(Some(&doc));
        provision_context_ursp(supi, rules);
        let back = context_ursp_for(supi);
        assert_eq!(back.len(), 1, "provisioned rule readable by SUPI");
        assert_eq!(
            back[0].precedence, 10,
            "the provisioned ims rule (precedence 10)"
        );
    }

    // --- Wave-6 E6: T3501 + delivery-result correlation ----------------------

    /// Seed a Pending association carrying a fixed PTI/UPSC, return its id. Each is of its
    /// own UE: what a UE holds is kept by SUPI, and the tests run at the same time.
    fn seed_pending_assoc(pti: u8) -> String {
        static UE: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let ue = UE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let supi = format!("imsi-0010100006e6{ue:03}");
        let assoc = ue_policy_add(&supi, "http://127.0.0.1:9/notify", "");
        ue_policy_set_delivery(
            &assoc.pol_asso_id,
            pti,
            1,
            Some(("001".into(), "01".into())),
            default_wire_rules(),
        );
        assoc.pol_asso_id
    }

    /// A UE STATE INDICATION reporting `upscs` installed for PLMN 001-01.
    fn ue_state_indication(pti: u8, upscs: &[u16]) -> Vec<u8> {
        let plmn = nextgcore_nas::common::types::PlmnId {
            mcc: [0, 0, 1],
            mnc: [0, 1, 0x0F],
            mnc_len: 2,
        };
        let sublists = if upscs.is_empty() {
            Vec::new()
        } else {
            vec![nas_updp::UpsiSublist {
                plmn_id: plmn,
                upscs: upscs.to_vec(),
            }]
        };
        nas_updp::UeStateIndication {
            pti,
            upsi_list: nas_updp::UpsiList { sublists },
            classmark: nas_updp::UePolicyClassmark::default(),
            os_ids: Vec::new(),
        }
        .encode()
        .expect("encode UE STATE INDICATION")
    }

    /// #91 criterion 3: a UE STATE INDICATION is DECODED and its UPSI list recorded,
    /// where it used to be logged-and-ignored.
    #[test]
    fn ue_state_indication_records_the_reported_upsi_list() {
        let id = seed_pending_assoc(0x88);
        let container = ue_state_indication(0x01, &[1, 7]);

        assert_eq!(
            apply_ue_policy_ul_container(&id, &container),
            UePolicyResultOutcome::StateReported(2),
            "the UE reported two installed UPSIs; Ignored(0x04) is the pre-#91 answer"
        );

        let assoc = ue_policy_find(&id).expect("assoc");
        assert_eq!(
            assoc.reported_upsis,
            vec![
                ("001".to_string(), "01".to_string(), 1),
                ("001".to_string(), "01".to_string(), 7),
            ],
            "the PLMN must travel with each UPSC: the same code means different content \
             in a different PLMN"
        );
        // A UE STATE INDICATION is not a delivery result, so the state must not move.
        assert_eq!(assoc.delivery_state, DeliveryState::Pending);

        // And the PLMN filter is a filter: a UPSC reported for 001-01 is not installed
        // for 002-02.
        assert_eq!(held_codes(&id, "001", "01"), vec![1, 7]);
        assert!(held_codes(&id, "002", "02").is_empty());
    }

    /// #3105: the E802CSTAG bit (TS 24.501 Table D.6.5.1), and a bit that is still spare,
    /// do not cost the UE its list, in either way that an indication comes.
    #[test]
    fn an_indication_with_a_new_classmark_bit_is_recorded() {
        for octet in [0x10, 0x80] {
            let mut container = ue_state_indication(0x01, &[1, 7]);
            *container.last_mut().expect("the classmark") = octet;

            let id = seed_pending_assoc(0x8b);
            assert_eq!(
                apply_ue_policy_ul_container(&id, &container),
                UePolicyResultOutcome::StateReported(2)
            );
            assert_eq!(held_codes(&id, "001", "01"), vec![1, 7]);

            let id = seed_pending_assoc(0x8c);
            use base64::Engine;
            let encoded = base64::engine::general_purpose::STANDARD.encode(&container);
            assert_eq!(ingest_ue_policy_request(&id, &encoded), Some(2));
            assert_eq!(held_codes(&id, "001", "01"), vec![1, 7]);
        }
    }

    /// The codes of the sections the PCF knows the UE to hold in one PLMN.
    fn held_codes(id: &str, mcc: &str, mnc: &str) -> Vec<u16> {
        ue_policy_held_sections(id, mcc, mnc).into_keys().collect()
    }

    /// #91 criterion 3, #2840: a section is left out only when the UE holds the same
    /// contents, and one the policy no longer has is deleted.
    #[test]
    fn the_delta_compares_contents_and_deletes_what_is_gone_2840() {
        use std::collections::BTreeMap;
        let rules = two_rule_set();
        let delta = |rules: &[UrspRule], held: BTreeMap<u16, Option<SectionContent>>| {
            build_manage_ue_policy_delta(0x80, 1, "001", "01", rules, ONE_RULE_FITS, &held)
                .expect("delta builds")
        };
        let (_, all) = delta(&rules, BTreeMap::new()).expect("a full delivery");
        let [first, second] = &all[..] else {
            panic!("the fixture must really produce two sections: {all:?}")
        };
        assert_eq!((first.upsc, second.upsc), (1, 2));

        // The first is the same at the UE: only the second goes out, under its code.
        let (_, changes) = delta(&rules, BTreeMap::from([(1, first.content.clone())]))
            .expect("one section missing");
        assert_eq!(changes, vec![second.clone()]);

        // Both are the same: nothing to send.
        let both = BTreeMap::from([(1, first.content.clone()), (2, second.content.clone())]);
        assert!(delta(&rules, both.clone()).is_none());

        // The same codes with contents that are not known, or another's: sent.
        let (_, changes) = delta(
            &rules,
            BTreeMap::from([(1, None), (2, first.content.clone())]),
        )
        .expect("the code alone does not tell");
        assert_eq!(changes, all);

        // The policy has shrunk to its first rule: the second section is deleted, by an
        // instruction without contents.
        let (pdu, changes) = delta(&rules[..1], both).expect("a deletion");
        assert_eq!(
            changes,
            vec![SectionChange {
                upsc: 2,
                content: None
            }]
        );
        let command = nas_updp::ManageUePolicyCommand::decode(&pdu).expect("decodes");
        let instructions = &command.list.sublists[0].instructions;
        assert_eq!(instructions.len(), 1);
        assert_eq!(instructions[0].upsc, 2);
        assert!(instructions[0].parts.is_empty());
    }

    /// #2840: what a UE holds is known from its answers and its reports, over the
    /// associations of the subscriber.
    #[test]
    fn the_record_of_the_sections_follows_the_ue_2840() {
        let supi = "imsi-001010000028401";
        let plmn = || Some(("001".to_string(), "01".to_string()));
        let known = |content: u8| Some(SectionContent(vec![content]));
        let written = |upsc, content| SectionChange {
            upsc,
            content: known(content),
        };
        let held = |id: &str| ue_policy_held_sections(id, "001", "01");
        let report = |id: &str, upscs: &[u16]| {
            apply_ue_policy_ul_container(id, &ue_state_indication(0, upscs))
        };
        let send = |id: &str, command: Vec<SectionChange>| {
            ue_policy_set_delivery(id, 0x85, 1, plmn(), default_wire_rules());
            ue_policy_set_command(id, command);
        };
        let complete = nas_updp::ManageUePolicyComplete { pti: 0x85 }
            .encode()
            .expect("encodes");

        let first = ue_policy_add(supi, "http://127.0.0.1:9/notify", "").pol_asso_id;
        send(&first, vec![written(1, 11), written(2, 22)]);
        report(&first, &[1, 2]);
        assert_eq!(held(&first), [(1, None), (2, None)].into(), "no answer yet");
        apply_ue_policy_ul_container(&first, &complete);
        assert_eq!(held(&first), [(1, known(11)), (2, known(22))].into());
        ue_policy_remove(&first);

        // The next registration. Nothing is taken for granted before the UE reports.
        let second = ue_policy_add(supi, "http://127.0.0.1:9/notify", "").pol_asso_id;
        assert_eq!(held(&second), [(1, None), (2, None)].into());
        report(&second, &[1, 2]);
        assert_eq!(held(&second), [(1, known(11)), (2, known(22))].into());

        // A reject names the instructions that failed; the others were executed.
        send(
            &second,
            vec![
                written(1, 12),
                SectionChange {
                    upsc: 2,
                    content: None,
                },
            ],
        );
        let reject = nas_updp::ManageUePolicyCommandReject {
            pti: 0x85,
            result: nas_updp::UePolicySectionManagementResult {
                subresults: vec![nas_updp::UePolicySectionManagementSubresult {
                    plmn_id: nextgcore_nas::common::types::PlmnId::new([0, 0, 1], [0, 1, 0xf], 2),
                    results: vec![nas_updp::UePolicyResult {
                        upsc: 1,
                        failed_instruction_order: 1,
                        cause: nas_updp::UE_POLICY_CAUSE_PROTOCOL_ERROR_UNSPECIFIED,
                    }],
                }],
            },
        }
        .encode()
        .expect("encodes");
        apply_ue_policy_ul_container(&second, &reject);
        assert_eq!(held(&second), [(1, None)].into());

        // A report that names none: the UE has lost them.
        report(&second, &[]);
        assert!(held(&second).is_empty());
        ue_policy_remove(&second);
    }

    /// #4036: a section that the UE has confirmed is not sent to it again in the same
    /// association, whether it is made of a rule or provisioned. What differs is sent alone.
    #[test]
    fn a_confirmed_section_is_not_sent_again_4036() {
        let supi = "imsi-001010000040361";
        let plmn = || Some(("001".to_string(), "01".to_string()));
        let id = ue_policy_add(supi, "http://127.0.0.1:9/notify", "").pol_asso_id;
        let delta = |policy: &Policy| {
            let held = ue_policy_held_sections(&id, "001", "01");
            let built = build_policy_delta(0x85, "001", "01", policy, &held);
            built.expect("encodes").map(|(_, command)| command)
        };
        let confirm = |policy: &Policy, command: &[SectionChange]| {
            ue_policy_start_delivery(&id, 0x85, 1, plmn(), policy.clone());
            ue_policy_set_command(&id, command.to_vec());
            assert_eq!(delta(policy).as_deref(), Some(command), "no answer yet");
            let complete = nas_updp::ManageUePolicyComplete { pti: 0x85 };
            apply_ue_policy_ul_container(&id, &complete.encode().expect("encodes"));
            assert_eq!(delta(policy), None, "the UE has it");
        };
        let of_rules = Policy::of_rules(default_wire_rules());
        let first = delta(&of_rules).expect("a command");
        confirm(&of_rules, &first);

        // The same section, provisioned, and with another one beside it.
        let section = |change: &SectionChange, upsc| PolicySection {
            upsc,
            content: change.content.clone().expect("written"),
        };
        let provisioned = |upscs: &[u16]| Policy {
            rules: Vec::new(),
            sections: upscs.iter().map(|&n| section(&first[0], n)).collect(),
        };
        assert_eq!(delta(&provisioned(&[1])), None);
        let two = provisioned(&[1, 2]);
        let second = delta(&two).expect("a command");
        let upscs = |command: &[SectionChange]| -> Vec<(u16, bool)> {
            let is_written = |c: &SectionChange| (c.upsc, c.content.is_some());
            command.iter().map(is_written).collect()
        };
        assert_eq!(upscs(&second), [(2, true)]);
        confirm(&two, &second);

        let third = delta(&of_rules).expect("a command");
        assert_eq!(upscs(&third), [(2, false)]);
        confirm(&of_rules, &third);
        let codes = ue_policy_held_sections(&id, "001", "01");
        assert_eq!(codes.into_keys().collect::<Vec<_>>(), [1]);
        ue_policy_remove(&id);
    }

    /// #91 criterion 5: an over-length policy is PARTITIONED into ≥2 sections with
    /// distinct UPSCs instead of failing closed.
    #[test]
    fn an_over_length_policy_is_partitioned_into_multiple_sections() {
        let rules = two_rule_set();

        // Against the spec's own bound both rules fit one section.
        let (_, upscs) = build_manage_ue_policy_command_sections(
            0x80,
            1,
            "001",
            "01",
            &rules,
            MAX_UE_POLICY_PART_CONTENTS,
        )
        .expect("one section");
        assert_eq!(upscs, vec![1], "nothing to partition at the real limit");

        // With a limit that one rule fits and two do not, the policy is SPLIT rather
        // than refused -- which is the behaviour change. Before #91 this was `Err`.
        let (pdu, upscs) =
            build_manage_ue_policy_command_sections(0x80, 1, "001", "01", &rules, ONE_RULE_FITS)
                .expect("partitioned, not refused");
        assert_eq!(upscs, vec![1, 2], "two sections, distinct UPSCs");

        // The PDU really carries two instructions, read back through the decoder.
        let decoded = nas_updp::ManageUePolicyCommand::decode(&pdu).expect("decode");
        assert_eq!(decoded.pti, 0x80);
        assert_eq!(decoded.list.sublists.len(), 1, "one PLMN sublist");
        let instructions = &decoded.list.sublists[0].instructions;
        assert_eq!(instructions.len(), 2, "two sections in one command");
        assert_eq!(instructions[0].upsc, 1);
        assert_eq!(instructions[1].upsc, 2);
        assert!(
            instructions.iter().all(|i| i.parts.len() == 1),
            "one URSP part per section"
        );

        // A single rule that cannot fit a section at all is still an honest error:
        // there is nothing left to split.
        let err = build_manage_ue_policy_command_sections(0x80, 1, "001", "01", &rules, 20)
            .expect_err("one rule alone exceeds a 4-octet part");
        assert!(
            err.contains("cannot be split across sections"),
            "unexpected error: {err}"
        );
    }

    /// A part limit that fits exactly ONE rule of [`two_rule_set`] and not two.
    ///
    /// Measured rather than guessed: one rule of that set encodes to 41 octets, so 60
    /// admits one and refuses two. A hard-coded 40 would refuse even one and the
    /// partitioning tests would fail for the wrong reason.
    const ONE_RULE_FITS: usize = 60;

    #[test]
    fn the_partition_fixture_limit_really_fits_exactly_one_rule() {
        let rules = two_rule_set();
        let wire: Vec<_> = rules
            .iter()
            .map(|r| map_pcfd_rule_to_wire(r).expect("map"))
            .collect();
        let one = nas_updp::encode_ursp_rules(&wire[..1])
            .expect("encode one")
            .len();
        let both = nas_updp::encode_ursp_rules(&wire)
            .expect("encode both")
            .len();
        assert!(
            one <= ONE_RULE_FITS && both > ONE_RULE_FITS,
            "the partitioning tests depend on this: one rule is {one} octets and both are \
             {both}, against a limit of {ONE_RULE_FITS}"
        );
    }

    /// Two distinct URSP rules, used by the partitioning tests. Distinct precedences so
    /// they are not deduplicated, and distinct DNNs so they encode differently.
    fn two_rule_set() -> Vec<UrspRule> {
        vec![
            UrspRule {
                precedence: 10,
                traffic_descriptors: vec![TrafficDescriptor::for_dnn("internet")],
                route_selection_descriptors: vec![RouteSelectionDescriptor {
                    precedence: 1,
                    dnn: Some("internet".into()),
                    snssai: Some((1, None)),
                    pdu_type: RouteSelectionPduType::Ipv4v6,
                    ssc_mode: 1,
                    access_type: None,
                    more: RouteComponents::default(),
                }],
                report_enforcement: false,
            },
            UrspRule {
                precedence: 20,
                traffic_descriptors: vec![TrafficDescriptor::for_dnn("ims")],
                route_selection_descriptors: vec![RouteSelectionDescriptor {
                    precedence: 1,
                    dnn: Some("ims".into()),
                    snssai: Some((1, None)),
                    pdu_type: RouteSelectionPduType::Ipv4v6,
                    ssc_mode: 1,
                    access_type: None,
                    more: RouteComponents::default(),
                }],
                report_enforcement: false,
            },
        ]
    }

    /// #91 criterion 6: every TS 24.526 Table 5.2.1 component the issue names, except
    /// the one the table does not define.
    ///
    /// A round trip through `parse_td` and the wire encoder, since the criterion is
    /// about both halves: parsing the provisioned JSON and emitting the component.
    #[test]
    fn traffic_descriptor_components_cover_table_5_2_1() {
        let json = serde_json::json!({
            "osAppId": { "osId": "97a498e3-fc92-5c94-8986-0333d06e4e47", "appId": "com.example" },
            "ipv4RemoteAddress": { "addr": "192.0.2.1", "mask": "255.255.255.0" },
            "ipv6RemoteAddress": { "addr": "2001:db8::1", "prefixLength": 64 },
            "protocol": 6,
            "remotePort": 443,
            "remotePortRange": { "low": 1000, "high": 2000 },
            "dnn": "internet",
            "fqdn": "example.com",
        });
        let td = parse_td(&json).expect("all components parse");
        assert_eq!(
            td.components.len(),
            8,
            "TS 24.526 §5.2 gives the components of ONE descriptor AND semantics, so every \
             recognised key must contribute -- the pre-#91 parser returned on the first match"
        );

        // Every one of them reaches the wire.
        for c in &td.components {
            map_td_component(c).unwrap_or_else(|e| panic!("{c:?} must encode: {e}"));
        }

        // The structured OS Id really is the 16 octets of the UUID.
        let os = td
            .components
            .iter()
            .find_map(|c| match c {
                TrafficDescriptorComponent::OsIdOsAppId { os_id, .. } => Some(*os_id),
                _ => None,
            })
            .expect("OsIdOsAppId present");
        assert_eq!(os[0], 0x97);
        assert_eq!(os[15], 0x47);

        // S-NSSAI is the void half of criterion 6: Table 5.2.1 defines no traffic
        // descriptor component identifier for it (specs/24526-i50.txt:2467-2498), so it
        // must still fail closed rather than be silently dropped.
        let err = map_td_component(&TrafficDescriptorComponent::SNssai { sst: 1, sd: None })
            .expect_err("S-NSSAI has no traffic-descriptor component type");
        assert!(err.contains("not representable"), "unexpected error: {err}");

        // matchAll is exclusive by rule, not by convenience.
        let err = parse_td(&serde_json::json!({ "matchAll": true, "dnn": "internet" }))
            .expect_err("matchAll cannot be combined");
        assert!(err.contains("matchAll"), "unexpected error: {err}");
        // And alone it is the empty component set this module uses for match-all.
        assert!(parse_td(&serde_json::json!({ "matchAll": true }))
            .expect("matchAll alone")
            .components
            .is_empty());

        // A required sub-member missing is an error, not a default: guessing an IPv4
        // mask changes which traffic the rule matches.
        let err = parse_td(&serde_json::json!({ "ipv4RemoteAddress": { "addr": "192.0.2.1" } }))
            .expect_err("mask is required");
        assert!(err.contains("mask is required"), "unexpected error: {err}");
    }

    /// #91: `uePolReq` is base64 UPDP. A UE STATE INDICATION in it moves the installed
    /// baseline; anything else is ignored without failing the association.
    #[test]
    fn ue_pol_req_ingest_records_only_a_ue_state_indication() {
        use base64::Engine as _;
        let b64 = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);

        let id = seed_pending_assoc(0x89);
        assert_eq!(
            ingest_ue_policy_request(&id, &b64(&ue_state_indication(0x00, &[3]))),
            Some(1)
        );
        assert_eq!(held_codes(&id, "001", "01"), vec![3]);

        // Not base64 → 0, and the previously recorded baseline is untouched.
        assert_eq!(ingest_ue_policy_request(&id, "not base64!!"), None);
        assert_eq!(held_codes(&id, "001", "01"), vec![3]);

        // A MANAGE UE POLICY COMPLETE (0x02) is a delivery result, not an installed-set
        // report, so it records nothing here.
        assert_eq!(ingest_ue_policy_request(&id, &b64(&[0x89, 0x02])), None);
        assert_eq!(held_codes(&id, "001", "01"), vec![3]);
    }

    /// T3501 state machine (TS 24.501 D.2.1.5): the first four expiries retransmit,
    /// the fifth aborts (#2856).
    #[test]
    fn t3501_retransmits_four_times_then_aborts_2856() {
        for sent in 0..4 {
            assert_eq!(t3501_on_expiry(sent), T3501Expiry::Retransmit, "{sent}");
        }
        assert_eq!(t3501_on_expiry(4), T3501Expiry::Abort);
        assert_eq!(t3501_on_expiry(5), T3501Expiry::Abort);
    }

    /// `PCF_T3501_SECS` overrides the 30s default; a zero/invalid value falls
    /// back to the default.
    #[test]
    fn t3501_duration_env_tunable() {
        // On values, not the process environment: every delivery running alongside
        // reads `PCF_T3501_SECS`, so setting it here moved their timers.
        assert_eq!(
            t3501_duration_from(Some("5")),
            std::time::Duration::from_secs(5)
        );
        assert_eq!(
            t3501_duration_from(Some(" 7 ")),
            std::time::Duration::from_secs(7)
        );
        assert_eq!(
            t3501_duration_from(Some("0")),
            std::time::Duration::from_secs(30)
        );
        assert_eq!(
            t3501_duration_from(Some("x")),
            std::time::Duration::from_secs(30)
        );
        assert_eq!(
            t3501_duration_from(None),
            std::time::Duration::from_secs(30)
        );
    }

    /// A UE that never answers yields four retransmissions then Failed at
    /// 5 x T3501.
    #[tokio::test]
    async fn t3501_driver_retransmits_four_times_then_fails() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        let id = seed_pending_assoc(0x81);
        let sends = Arc::new(AtomicUsize::new(0));
        let s = sends.clone();
        let generation = ue_policy_find(&id).unwrap().delivery_generation;
        run_t3501(
            &id,
            generation,
            std::time::Duration::from_millis(1),
            move || {
                let s = s.clone();
                async move {
                    s.fetch_add(1, Ordering::SeqCst);
                }
            },
        )
        .await;
        assert_eq!(
            sends.load(Ordering::SeqCst),
            4,
            "four retransmissions before abort"
        );
        assert!(
            matches!(
                ue_policy_delivery_state(&id),
                Some(DeliveryState::Failed(_))
            ),
            "association aborts to Failed at 5 x T3501"
        );
    }

    /// #1261 review: a T3501 loop of a superseded delivery stops at its next
    /// expiry. It neither retransmits the old command nor fails the association
    /// while the newer delivery is Pending.
    #[tokio::test]
    async fn t3501_of_a_superseded_delivery_stops() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        let id = seed_pending_assoc(0x83);
        let old = ue_policy_find(&id).unwrap().delivery_generation;
        let sends = Arc::new(AtomicUsize::new(0));
        let s = sends.clone();
        let loop_id = id.clone();
        let timer = tokio::spawn(async move {
            run_t3501(
                &loop_id,
                old,
                std::time::Duration::from_millis(50),
                move || {
                    let s = s.clone();
                    async move {
                        s.fetch_add(1, Ordering::SeqCst);
                    }
                },
            )
            .await;
        });
        // A PCF-initiated re-delivery starts inside the old T3501.
        let new = ue_policy_set_delivery(&id, 0x84, 1, Some(("001".into(), "01".into())), vec![])
            .expect("association exists");
        assert!(new > old);
        timer.await.expect("timer task");
        assert_eq!(
            sends.load(Ordering::SeqCst),
            0,
            "the old command is not retransmitted"
        );
        assert_eq!(
            ue_policy_delivery_state(&id),
            Some(DeliveryState::Pending),
            "the newer delivery is not failed by the old timer"
        );
        assert!(ue_policy_delivery_is_current(&id, new));
        assert!(!ue_policy_delivery_is_current(&id, old));
        ue_policy_remove(&id);
    }

    /// A COMPLETE stops T3501: once the association is Delivered the driver
    /// returns immediately without retransmitting.
    #[tokio::test]
    async fn t3501_driver_stops_when_delivered() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        let id = seed_pending_assoc(0x82);
        ue_policy_mark_delivered(&id, 1); // COMPLETE arrived before the first expiry
        let sends = Arc::new(AtomicUsize::new(0));
        let s = sends.clone();
        let generation = ue_policy_find(&id).unwrap().delivery_generation;
        run_t3501(
            &id,
            generation,
            std::time::Duration::from_millis(1),
            move || {
                let s = s.clone();
                async move {
                    s.fetch_add(1, Ordering::SeqCst);
                }
            },
        )
        .await;
        assert_eq!(
            sends.load(Ordering::SeqCst),
            0,
            "a Delivered association triggers no retransmission (COMPLETE stops T3501)"
        );
    }

    /// A MANAGE UE POLICY COMPLETE with the matching PTI flips Pending→Delivered
    /// and records the UPSC as installed (D.2.1.3).
    #[test]
    fn apply_complete_matching_pti_delivers() {
        let id = seed_pending_assoc(0x83);
        let complete = nas_updp::ManageUePolicyComplete { pti: 0x83 }
            .encode()
            .expect("complete encodes");
        let outcome = apply_ue_policy_ul_container(&id, &complete);
        assert_eq!(outcome, UePolicyResultOutcome::Delivered(1));
        let a = ue_policy_find(&id).expect("assoc");
        assert_eq!(a.delivery_state, DeliveryState::Delivered);
        assert_eq!(a.installed_upsc, Some(1));
    }

    /// A COMPLETE with a NON-matching PTI is dropped (stale/duplicate command,
    /// D.2.1.6) — Delivered is reached ONLY via a matching PTI.
    #[test]
    fn apply_complete_wrong_pti_dropped() {
        let id = seed_pending_assoc(0x84);
        let complete = nas_updp::ManageUePolicyComplete { pti: 0x8A }
            .encode()
            .expect("complete encodes");
        let outcome = apply_ue_policy_ul_container(&id, &complete);
        assert_eq!(
            outcome,
            UePolicyResultOutcome::PtiMismatch {
                expected: 0x84,
                got: 0x8A
            }
        );
        assert_eq!(
            ue_policy_find(&id).expect("assoc").delivery_state,
            DeliveryState::Pending,
            "PTI mismatch must NOT deliver"
        );
    }

    /// A MANAGE UE POLICY COMMAND REJECT with the matching PTI flips
    /// Pending→Failed and logs the decoded D.6.3 cause(s) (D.2.1.4).
    #[test]
    fn apply_reject_matching_pti_fails_with_cause() {
        let id = seed_pending_assoc(0x85);
        let reject = nas_updp::ManageUePolicyCommandReject {
            pti: 0x85,
            result: nas_updp::UePolicySectionManagementResult {
                subresults: vec![nas_updp::UePolicySectionManagementSubresult {
                    plmn_id: nextgcore_nas::common::types::PlmnId::new([0, 0, 1], [0, 1, 0xf], 2),
                    results: vec![nas_updp::UePolicyResult {
                        upsc: 0x0001,
                        failed_instruction_order: 1,
                        cause: nas_updp::UE_POLICY_CAUSE_PROTOCOL_ERROR_UNSPECIFIED,
                    }],
                }],
            },
        }
        .encode()
        .expect("reject encodes");
        let outcome = apply_ue_policy_ul_container(&id, &reject);
        match outcome {
            UePolicyResultOutcome::Rejected(cause) => {
                assert!(
                    cause.contains("UPSC"),
                    "cause names the failed UPSC: {cause}"
                );
            }
            other => panic!("expected Rejected, got {other:?}"),
        }
        assert!(matches!(
            ue_policy_find(&id).expect("assoc").delivery_state,
            DeliveryState::Failed(_)
        ));
    }

    /// A truncated / non-UPDP container is dropped (fail-closed, no panic) and
    /// leaves the association Pending.
    #[test]
    fn apply_undecodable_container_dropped() {
        let id = seed_pending_assoc(0x86);
        assert_eq!(
            apply_ue_policy_ul_container(&id, &[0x86]),
            UePolicyResultOutcome::Undecodable
        );
        // #91: a TRUNCATED UE STATE INDICATION (PTI + type, no UPSI list) is
        // Undecodable, not Ignored. It used to be Ignored because 0x04 fell into the
        // catch-all arm and was never decoded at all -- so a malformed one and a valid
        // one were indistinguishable.
        assert_eq!(
            apply_ue_policy_ul_container(&id, &[0x00, 0x04]),
            UePolicyResultOutcome::Undecodable
        );
        // A UPDP type that really is outside this loop is still Ignored.
        assert_eq!(
            apply_ue_policy_ul_container(&id, &[0x00, 0x09]),
            UePolicyResultOutcome::Ignored(0x09)
        );
        assert_eq!(
            ue_policy_find(&id).expect("assoc").delivery_state,
            DeliveryState::Pending
        );
    }

    /// An unknown association id yields `UnknownAssociation` (no panic).
    #[test]
    fn apply_unknown_association() {
        let complete = nas_updp::ManageUePolicyComplete { pti: 0x80 }
            .encode()
            .unwrap();
        assert_eq!(
            apply_ue_policy_ul_container("does-not-exist", &complete),
            UePolicyResultOutcome::UnknownAssociation
        );
    }
}
