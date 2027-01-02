//! AMF SBI Path Functions
//!
//! Port of src/amf/sbi-path.c - SBI service discovery and message routing

use base64::Engine;
use nextgcore_sbi::client::SbiClient;
use nextgcore_sbi::constants::content_type;
use nextgcore_sbi::context::{global_context, NfInstance, NfService};
use nextgcore_sbi::delegated::{Factor, Producer};
use nextgcore_sbi::log_redact::log_ue;
use nextgcore_sbi::message::{SbiPart, SbiRequest, SbiResponse};
use nextgcore_sbi::oauth::TokenPlmns;
use nextgcore_sbi::restoration_run::Place;
use nextgcore_sbi::search_again::SearchAgain;
use nextgcore_sbi::subscriber::Subscriber;

use crate::context::{AmfSess, AmfUe, RanUe};

// ============================================================================
// Constants
// ============================================================================

/// SBI service names
pub mod service_name {
    pub const NAMF_COMM: &str = "namf-comm";
    pub const NAMF_EVTS: &str = "namf-evts";
    pub const NAMF_MT: &str = "namf-mt";
    pub const NAMF_LOC: &str = "namf-loc";
    pub const NAMF_MBS_COMM: &str = "namf-mbs-comm";
    pub const NAMF_MBS_BC: &str = "namf-mbs-bc";
    pub const NAUSF_AUTH: &str = "nausf-auth";
    pub const NUDM_UECM: &str = "nudm-uecm";
    pub const NUDM_SDM: &str = "nudm-sdm";
    pub const NSMF_PDUSESSION: &str = "nsmf-pdusession";
    pub const NNSSF_NSSELECTION: &str = "nnssf-nsselection";
    pub const NNSSF_NSSAIAVAILABILITY: &str = "nnssf-nssaiavailability";
    pub const NPCF_AM_POLICY_CONTROL: &str = "npcf-am-policy-control";
    pub const NNSACF_NSAC: &str = "nnsacf-nsac";
    pub const NNRF_NFM: &str = "nnrf-nfm";
    pub const NNRF_DISC: &str = "nnrf-disc";
}

/// SBI API versions
pub mod api_version {
    pub const V1: &str = "v1";
    pub const V1_0_0: &str = "1.0.0";
}

/// SBI resource names
pub mod resource_name {
    pub const UE_CONTEXTS: &str = "ue-contexts";
    pub const N1_N2_MESSAGES: &str = "n1-n2-messages";
    pub const SM_CONTEXTS: &str = "sm-contexts";
    pub const SUBSCRIPTIONS: &str = "subscriptions";
    pub const NF_INSTANCES: &str = "nf-instances";
}

/// AMF association IDs for SBI transactions
pub mod assoc_id {
    pub const RAN_UE_ID: usize = 0;
}

/// AMF SM context states
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SmContextState {
    #[default]
    NoState,
    /// Creating SM context
    Creating,
    /// Created SM context
    Created,
    /// Updating SM context
    Updating,
    /// Releasing SM context
    Releasing,
    /// Released SM context
    Released,
}

/// AMF session release states
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SessionReleaseState {
    #[default]
    NoState,
    /// N1 released
    N1Released,
    /// N2 released
    N2Released,
    /// Both N1 and N2 released
    BothReleased,
}

/// SMF selection states
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SmfSelectionState {
    #[default]
    NoState,
    /// SMF selection in VPLMN for non-roaming or LBO
    InVplmnNonRoamingOrLbo,
    /// SMF selection in VPLMN for home-routed
    InVplmnHomeRouted,
    /// SMF selection in HPLMN for home-routed
    InHplmnHomeRouted,
}

// ============================================================================
// SBI Error Types
// ============================================================================

/// SBI error types
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SbiError {
    /// Service not found
    ServiceNotFound(String),
    /// NF instance not found
    NfInstanceNotFound,
    /// Request failed
    RequestFailed(String),
    /// The SMF answered an SM Context Create with an error status (#1101), with
    /// the ProblemDetails `cause` when its body carried one (TS 29.500 §5.2.7.2).
    /// Kept apart from [`SbiError::RequestFailed`] so the AMF can tell an SMF
    /// that asks to be re-selected (NF_FAILOVER, 503) from one that refused.
    ///
    /// `producer` (#2312) is the NF instance ID the answer's
    /// `3gpp-Sbi-Producer-Id` named, lowercased, when it named one: the SMF that
    /// answered, by its own account.
    SmfRefused {
        status: u16,
        cause: Option<String>,
        producer: Option<String>,
        /// The `n1SmMsg` of the answer, for the UE.
        n1: Option<Vec<u8>>,
    },
    /// Response parse error
    ResponseParseError(String),
    /// Timeout
    Timeout,
    /// Gateway timeout
    GatewayTimeout,
    /// Invalid state
    InvalidState,
    /// A peer answered a serving-AMF update (#1329: the SMF, UECM and PCF updates of a
    /// takeover or a restart restore) or a request of a registration (#3201: AUSF, UDM,
    /// PCF) with a non-success `status`, and the
    /// `Retry-After` it sent, if any (delta-seconds, RFC 9110 §10.2.3). Kept
    /// structured so `retry_peer_update` can tell a definitive 4xx from a 5xx, a
    /// 429 or a 503 (#1329 review). Displayed as the `RequestFailed` text it replaced,
    /// "Request failed: {what} returned status {status}", with the `cause` after it.
    PeerStatus {
        what: String,
        status: u16,
        /// The `cause` of the answer's ProblemDetails, if it has one.
        cause: Option<String>,
        retry_after: Option<std::time::Duration>,
    },
    /// The peer's OAuth2 gate refused this AMF's access token for `what`: a 401, or
    /// since #1766 a 403 for a scope or audience mismatch, carrying a `Bearer`
    /// challenge (TS 29.500 §6.7.3, [`SbiResponse::is_bearer_refusal`]).
    ///
    /// #1779 review M1: kept apart from a service's own refusal because a 403 is
    /// also how the UDM, the PCF or the SMF says "this UE may not", which the AMF
    /// answers with 5GMM #7. A token misconfiguration must not read as that: #7 has
    /// the UE treat its USIM as invalid for 5GS until switched off (TS 24.501
    /// §5.5.1.2.5).
    TokenRefused { what: String, status: u16 },
    /// SMFs are known, and none of them serves the new PDU session (#2813). `dnn`: one
    /// serves its S-NSSAI, but none serves its DNN there. An SCP that found none does not
    /// tell that.
    NoSmfServes { dnn: bool },
    /// The SCP chose the NF that made a context, and its answer does not name it (#2931). No
    /// later request about the context can get there.
    ProducerNotNamed(nextgcore_sbi::types::NfType),
}

impl std::fmt::Display for SbiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SbiError::ServiceNotFound(s) => write!(f, "Service not found: {s}"),
            SbiError::NfInstanceNotFound => write!(f, "NF instance not found"),
            SbiError::NoSmfServes { dnn: true } => {
                write!(
                    f,
                    "no known SMF serves the DNN in the S-NSSAI of the session"
                )
            }
            SbiError::NoSmfServes { dnn: false } => {
                write!(
                    f,
                    "no known SMF serves the S-NSSAI, DNN and TAI of the session"
                )
            }
            SbiError::ProducerNotNamed(nf) => {
                write!(
                    f,
                    "the answer does not name the {} that gave it",
                    nf.to_str()
                )
            }
            SbiError::RequestFailed(s) => write!(f, "Request failed: {s}"),
            SbiError::SmfRefused { status, cause, .. } => match cause {
                Some(c) => write!(f, "Request failed: SMF returned status {status} ({c})"),
                None => write!(f, "Request failed: SMF returned status {status}"),
            },
            SbiError::ResponseParseError(s) => write!(f, "Response parse error: {s}"),
            SbiError::Timeout => write!(f, "Timeout"),
            SbiError::GatewayTimeout => write!(f, "Gateway timeout"),
            SbiError::InvalidState => write!(f, "Invalid state"),
            SbiError::PeerStatus {
                what,
                status,
                cause,
                ..
            } => match cause {
                Some(c) => write!(f, "Request failed: {what} returned status {status} ({c:?})"),
                None => write!(f, "Request failed: {what} returned status {status}"),
            },
            SbiError::TokenRefused { what, status } => write!(
                f,
                "Request failed: {what}: the peer refused this AMF's access token (HTTP {status})"
            ),
        }
    }
}

impl std::error::Error for SbiError {}

/// SBI result type
pub type SbiResult<T> = Result<T, SbiError>;

// ============================================================================
// SBI Service Types
// ============================================================================

/// SBI service type enumeration
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SbiServiceType {
    /// NAUSF authentication
    NausfAuth,
    /// NUDM UE context management
    NudmUecm,
    /// NUDM subscription data management
    NudmSdm,
    /// NSMF PDU session
    NsmfPdusession,
    /// NNSSF NS selection
    NnssfNsselection,
    /// NNSSF NSSAI availability
    NnssfNssaiavailability,
    /// NPCF AM policy control
    NpcfAmPolicyControl,
    /// NNSACF network slice admission control
    NnsacfNsac,
    /// NNRF NF management
    NnrfNfm,
    /// NNRF discovery
    NnrfDisc,
    /// Namf_Communication on a PEER AMF (#352).
    ///
    /// The AMF is both producer and consumer of this service: a target AMF calls
    /// `UEContextTransfer` / `RegistrationStatusUpdate` on the *source* AMF during
    /// inter-AMF mobility (TS 29.518 §5.2.2.2.1.1, TS 23.502 §4.2.2.2.2 step 4).
    /// This variant names the consumer direction — every other variant here names
    /// a different NF type, so this is the first where target and requester are
    /// both `AMF`.
    NamfComm,
}

impl SbiServiceType {
    /// Get service name string
    pub fn service_name(&self) -> &'static str {
        match self {
            Self::NamfComm => service_name::NAMF_COMM,
            Self::NausfAuth => service_name::NAUSF_AUTH,
            Self::NudmUecm => service_name::NUDM_UECM,
            Self::NudmSdm => service_name::NUDM_SDM,
            Self::NsmfPdusession => service_name::NSMF_PDUSESSION,
            Self::NnssfNsselection => service_name::NNSSF_NSSELECTION,
            Self::NnssfNssaiavailability => service_name::NNSSF_NSSAIAVAILABILITY,
            Self::NpcfAmPolicyControl => service_name::NPCF_AM_POLICY_CONTROL,
            Self::NnsacfNsac => service_name::NNSACF_NSAC,
            Self::NnrfNfm => service_name::NNRF_NFM,
            Self::NnrfDisc => service_name::NNRF_DISC,
        }
    }
}

// ============================================================================
// SBI Discovery Option
// ============================================================================

/// SBI discovery option for NF selection
#[derive(Debug, Clone, Default)]
pub struct SbiDiscoveryOption {
    /// Target PLMN list
    pub target_plmn_list: Vec<String>,
    /// Requester PLMN list
    pub requester_plmn_list: Vec<String>,
    /// S-NSSAI list
    pub snssai_list: Vec<(u8, Option<u32>)>,
    /// DNN
    pub dnn: Option<String>,
    /// TAI
    pub tai: Option<(String, u32)>,
}

impl SbiDiscoveryOption {
    /// Create new discovery option
    pub fn new() -> Self {
        Self::default()
    }

    /// Add target PLMN
    pub fn add_target_plmn(&mut self, plmn_id: &str) {
        self.target_plmn_list.push(plmn_id.to_string());
    }

    /// Add requester PLMN
    pub fn add_requester_plmn(&mut self, plmn_id: &str) {
        self.requester_plmn_list.push(plmn_id.to_string());
    }

    /// Add S-NSSAI
    pub fn add_snssai(&mut self, sst: u8, sd: Option<u32>) {
        self.snssai_list.push((sst, sd));
    }

    /// Set DNN
    pub fn set_dnn(&mut self, dnn: &str) {
        self.dnn = Some(dnn.to_string());
    }

    /// Set TAI
    pub fn set_tai(&mut self, plmn_id: &str, tac: u32) {
        self.tai = Some((plmn_id.to_string(), tac));
    }
}

// ============================================================================
// SBI Transaction
// ============================================================================

/// SBI transaction for tracking requests
#[derive(Debug, Clone)]
pub struct SbiXact {
    /// Transaction ID
    pub id: u64,
    /// Service type
    pub service_type: SbiServiceType,
    /// Discovery option
    pub discovery_option: Option<SbiDiscoveryOption>,
    /// State
    pub state: i32,
    /// Associated IDs
    pub assoc_ids: [u64; 4],
    /// SBI object ID (UE or session)
    pub sbi_object_id: u64,
}

impl SbiXact {
    /// Create new transaction
    pub fn new(id: u64, service_type: SbiServiceType, sbi_object_id: u64) -> Self {
        Self {
            id,
            service_type,
            discovery_option: None,
            state: 0,
            assoc_ids: [0; 4],
            sbi_object_id,
        }
    }
}

// ============================================================================
// SBI Path Functions
// ============================================================================

/// Every Namf service this AMF serves, with the NF types allowed to consume it
/// (TS 29.510 §6.1.6.2.3 `NFService.allowedNfTypes`).
///
/// ONE table, consumed by both [`build_amf_nf_instance`] (the typed self
/// instance) and [`amf_nf_profile_json`] (the NFProfile PUT to the NRF), so the
/// two cannot drift. Before #392 the self instance carried `namf-comm` and
/// `namf-evts` under a comment claiming four services, while the registered
/// profile carried `namf-comm` alone — and the NRF filters discovery strictly on
/// `nfServices[].serviceName` (`nrfd/src/nnrf_handler.rs`: a profile that offers
/// none of the requested services is dropped from the `SearchResult`). So five of
/// the six services this AMF really routes were undiscoverable.
///
/// Each entry is routed by `namf_server::namf_request_handler` with a handler that
/// does real work; a service answered only by a 404/501 arm is deliberately NOT
/// listed, because advertising it makes a consumer discover it, dial it and fail
/// where it would otherwise have found no producer and said so.
const AMF_SERVICES: &[(nextgcore_sbi::types::SbiServiceType, &[&str])] = &[
    // TS 29.518 Namf_Communication (TS 23.501 Table 7.2.2-1). UE contexts,
    // N1N2 message transfer, EBI assignment, and the inter-AMF context transfer.
    (
        nextgcore_sbi::types::SbiServiceType::NamfComm,
        &[
            "SMF", "AUSF", "UDM", "PCF", "NSSF", "LMF", "AMF", "SMSF", "SCP",
        ],
    ),
    // TS 29.518 Namf_EventExposure. The DCCF selects an event-exposure producer
    // by matching `serviceName` against `evts`/`eventexposure`, so an AMF that
    // does not advertise this is invisible to data collection. The UDM subscribes for
    // the events of its own event exposure (TS 29.518 Table 5.1-1); the NRF leaves a
    // service out of the answer to a type its list does not have.
    (
        nextgcore_sbi::types::SbiServiceType::NamfEvts,
        &["NWDAF", "DCCF", "NEF", "SMF", "PCF", "UDM", "SCP"],
    ),
    // TS 29.518 Namf_MT: reachability and domain-selection info, consumed by the
    // SMSF/UDM for mobile-terminated traffic.
    (
        nextgcore_sbi::types::SbiServiceType::NamfMt,
        &["UDM", "SMSF", "SCP"],
    ),
    // TS 29.518 Namf_Location: ProvidePositioningInfo, consumed by the LMF/GMLC.
    (
        nextgcore_sbi::types::SbiServiceType::NamfLoc,
        &["LMF", "GMLC", "SCP"],
    ),
    // TS 29.518 Namf_MBSCommunication (TS 23.247 §7.2.5.2): the MB-SMF's N2
    // message transfer toward the NG-RAN.
    (
        nextgcore_sbi::types::SbiServiceType::NamfMbsComm,
        &["MB_SMF", "SCP"],
    ),
    // TS 29.518 Namf_MBSBroadcast (TS 23.247 §7.3.1). #392: `mbsmfd` discovers
    // the AMF with `service-names=namf-mbs-bc` (`mbsmfd/src/namf_client.rs`), and
    // because this was absent the NRF returned no AMF and mbsmfd logged "no AMF
    // advertises namf-mbs-bc" — a correct report of a defect in THIS profile.
    (
        nextgcore_sbi::types::SbiServiceType::NamfMbsBc,
        &["MB_SMF", "SCP"],
    ),
];

/// The NF types allowed to consume `service_name`, or an empty slice for a
/// service this AMF does not serve.
fn allowed_nf_types_for(service_name: &str) -> &'static [&'static str] {
    AMF_SERVICES
        .iter()
        .find(|(t, _)| t.to_name() == service_name)
        .map(|(_, allowed)| *allowed)
        .unwrap_or(&[])
}

/// Build this AMF's typed self NF instance from [`AMF_SERVICES`].
fn build_amf_nf_instance(nf_instance_id: &str, sbi_addr: &str, sbi_port: u16) -> NfInstance {
    let mut nf_instance = NfInstance::new(nf_instance_id, nextgcore_sbi::types::NfType::Amf);
    nextgcore_sbi::nf_addressing::set_instance_host(&mut nf_instance, sbi_addr);
    nf_instance.heartbeat_interval = 10;

    for (service_type, _allowed) in AMF_SERVICES {
        let mut svc = NfService::new(service_type.to_name(), *service_type);
        svc.versions = vec![api_version::V1.to_string()];
        svc.port = sbi_port;
        nextgcore_sbi::nf_addressing::set_service_host(&mut svc, sbi_addr);
        nf_instance.add_service(svc);
    }

    nf_instance
}

/// Serialise the AMF's NFProfile for NRF registration (TS 29.510 §6.1.6.2.2).
///
/// Split out of [`amf_nrf_register`] so a test can assert what this AMF
/// advertises without standing up an NRF. Each service carries its own
/// `ipEndPoints` (without which a consumer that discovers the service has no
/// port to dial) and `allowedNfTypes`; the NF-level `allowedNfTypes` is the
/// UNION over the services, since a consumer type barred at NF level can never
/// reach any service.
pub fn amf_nf_profile_json(
    nf_instance_id: &str,
    sbi_addr: &str,
    sbi_port: u16,
) -> serde_json::Value {
    let services: Vec<serde_json::Value> = AMF_SERVICES
        .iter()
        .map(|(service_type, allowed)| {
            let name = service_type.to_name();
            serde_json::json!({
                "serviceInstanceId": format!("{nf_instance_id}-{name}"),
                "serviceName": name,
                "versions": [{
                    "apiVersionInUri": api_version::V1,
                    "apiFullVersion": api_version::V1_0_0,
                }],
                // Issue #63 criterion 2: follows the listener, never hardcoded.
                "scheme": advertised_sbi_scheme(),
                "nfServiceStatus": "REGISTERED",
                "ipEndPoints": [{
                    "ipv4Address": sbi_addr,
                    "port": sbi_port
                }],
                "allowedNfTypes": allowed,
            })
        })
        .collect();

    // NF-level union over the per-service sets, de-duplicated and order-stable.
    let mut nf_allowed: Vec<&str> = Vec::new();
    for (_, allowed) in AMF_SERVICES {
        for t in *allowed {
            if !nf_allowed.contains(t) {
                nf_allowed.push(t);
            }
        }
    }

    let mut nf_profile = nextgcore_sbi::nf_addressing::classify_profile_host(
        serde_json::json!({
            "nfInstanceId": nf_instance_id,
            "nfType": "AMF",
            "nfStatus": "REGISTERED",
            "ipv4Addresses": [sbi_addr],
            "nfServices": services,
            "allowedNfTypes": nf_allowed,
            "heartBeatTimer": 10
        }),
        sbi_addr,
    );

    // #92: publish `amfInfo.guamiList` (TS 29.510 §6.1.6.2.4 `AmfInfo`), the GUAMIs
    // this AMF serves. Without it there is nothing in the AMF's registered profile
    // that identifies WHICH AMF it is, so a PCF holding a UE's serving-AMF GUAMI has
    // no way to pick the right instance out of a multi-AMF SearchResult and must fall
    // back to the first one — the #92 defect, from the other end. The PLMN/AMF-ID are
    // the configured `served_guami`, i.e. the same values the AMF puts in its
    // `Nudm_UECM` registration and its `PolicyAssociationRequest`, so the PCF's
    // client-side check compares like with like.
    //
    // Omitted rather than faked when no GUAMI is configured: an `amfInfo` with an
    // empty `guamiList` would claim this AMF serves nothing, and a PCF would exclude
    // it from every GUAMI match instead of falling back to it.
    //
    // #2035: with the AMF Region and Set (`amfRegionId`, `amfSetId`, mandatory in
    // `AmfInfo`), the ones the GUAMIs' AMF IDs encode. An NRF refuses a GUAMI that
    // does not encode the profile's region and set (TS 23.003 §2.10.1), so GUAMIs
    // of another set than the first are left out, with a WARN: one `AmfInfo`
    // describes one AMF Set.
    let plmns = served_plmns();
    if !plmns.is_empty() {
        let plmns = plmns.iter().map(plmn_json).collect::<Vec<_>>();
        nf_profile["plmnList"] = plmns.into();
    }
    if let Some(slices) = served_slices_json() {
        nf_profile["perPlmnSnssaiList"] = slices;
    }
    if let Some(amf_info) = amf_info_json() {
        if let Some(obj) = nf_profile.as_object_mut() {
            obj.insert("amfInfo".to_string(), amf_info);
        }
    } else {
        log::warn!(
            "AMF NRF registration carries no amfInfo.guamiList (no GUAMI configured). A PCF \
             cannot identify this AMF as a UE's serving AMF and will fall back to whichever \
             AMF the NRF lists first (#92)."
        );
    }

    // #3567: the UDMs tell this AMF of a data loss. #3274: other AMFs pass registrations on.
    let mut notified = vec![nextgcore_sbi::data_restoration::default_subscription(
        &data_loss_uri(),
    )];
    notified.extend(crate::namf_server::amf_reallocation::default_subscription());
    nf_profile["defaultNotificationSubscriptions"] = notified.into();

    nf_profile
}

/// The PLMNs that this AMF serves (`plmnList`, TS 29.510 Table 6.1.6.2.2-1), each once: those
/// of its GUAMIs, the first one before all, of its slices and of its tracking areas.
fn served_plmns() -> Vec<crate::context::PlmnId> {
    let ctx = crate::context::amf_self();
    let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
    let of_guamis = ctx.served_guami.iter().map(|guami| &guami.plmn_id);
    let of_slices = ctx.plmn_support.iter().map(|support| &support.plmn_id);
    let of_areas = ctx.served_tai.iter().flat_map(|served| {
        let first = (!served.list0.tac.is_empty()).then_some(&served.list0.plmn_id);
        let others = served.list2.tai.iter().map(|tai| &tai.plmn_id);
        first.into_iter().chain(others)
    });
    let mut plmns: Vec<crate::context::PlmnId> = Vec::new();
    for plmn in of_guamis.chain(of_slices).chain(of_areas) {
        if !plmns.contains(plmn) {
            plmns.push(plmn.clone());
        }
    }
    plmns
}

fn plmn_json(plmn: &crate::context::PlmnId) -> serde_json::Value {
    serde_json::json!({ "mcc": plmn.mcc(), "mnc": plmn.mnc() })
}

/// The PLMN to name in the token request for a UE that `serving` serves, when this AMF has
/// more than one: "this IE shall contain the PLMN ID on behalf of which service requests using
/// the requested access token will be sent" (TS 29.510 Table 6.3.5.2.2-1, `requesterPlmn`).
/// `None` also for one that this AMF does not have: the NRF gives no token for it.
fn plmn_to_name(serving: &crate::context::PlmnId) -> Option<nextgcore_sbi::message::PlmnId> {
    let served = served_plmns();
    if served.len() < 2 || !served.contains(serving) {
        return None;
    }
    serde_json::from_value(plmn_json(serving)).ok()
}

/// `perPlmnSnssaiList` (TS 29.510 Table 6.1.6.2.2-1): the slices that this AMF serves, for an AMF
/// that looks for one of them. `None` when none is configured: it serves any then.
fn served_slices_json() -> Option<serde_json::Value> {
    let ctx = crate::context::amf_self();
    let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
    let list: Vec<serde_json::Value> = ctx
        .plmn_support
        .iter()
        .filter(|p| !p.s_nssai.is_empty())
        .map(|p| {
            let slices = p.s_nssai.iter().map(crate::slice_selection::snssai_to_json);
            serde_json::json!({
                "plmnId": { "mcc": p.plmn_id.mcc(), "mnc": p.plmn_id.mnc() },
                "sNssaiList": slices.collect::<Vec<_>>(),
            })
        })
        .collect();
    (!list.is_empty()).then(|| list.into())
}

/// The token in [`data_loss_uri`]. A new one for each process: the NRF gets the profile again.
static DATA_LOSS_TOKEN: std::sync::LazyLock<String> = std::sync::LazyLock::new(new_callback_token);

/// Whether `token` is that of [`data_loss_uri`], compared in constant time.
pub(crate) fn holds_data_loss_token(token: &str) -> bool {
    nextgcore_sbi::callback_auth::token_eq(&DATA_LOSS_TOKEN, token)
}

/// Where the UDMs notify a data loss at the UDR (#3567), routed by `namf_server`.
pub(crate) fn data_loss_uri() -> String {
    let base = advertised_sbi_base();
    format!(
        "{base}{}/{}",
        crate::namf_server::DATA_LOSS_PATH,
        *DATA_LOSS_TOKEN
    )
}

/// Initialize AMF SBI - build self NF instance and store in SBI context
pub async fn amf_sbi_open() -> SbiResult<()> {
    log::info!("AMF SBI opening...");

    // Build self NF instance for AMF
    let nf_instance_id =
        nextgcore_sbi::nf_instance_id::nf_instance_id(nextgcore_sbi::types::NfType::Amf)
            .to_string();
    let (sbi_addr, sbi_port) = advertised_sbi_host_port();

    // From the SHARED table, so the self instance advertises exactly what the
    // NRF profile does (#392).
    let nf_instance = build_amf_nf_instance(&nf_instance_id, &sbi_addr, sbi_port);

    // Store self NF instance in global SBI context, and the NRF_URI override.
    // #1479: awaited, not spawned, so both are in place when this returns. A
    // spawned write raced every reader after `init`: the NRF registration and
    // the OAuth2/security profile read the NRF URI, and an NRF_URI-only
    // deployment whose write had not run yet skipped registration altogether.
    let sbi_ctx = global_context();
    sbi_ctx.set_self_instance(nf_instance).await;
    if let Ok(nrf_uri) = std::env::var("NRF_URI") {
        sbi_ctx.set_nrf_uri(nrf_uri).await;
    }

    log::info!("AMF SBI opened (nf_instance_id={nf_instance_id}, addr={sbi_addr}:{sbi_port})");
    Ok(())
}

/// Serialises the amfd unit tests that empty the process discovery cache
/// ([`amf_sbi_close_async`]) against the ones that assert on entries in it
/// (#668). Declared beside the code that clears the cache, not in a test module.
///
/// Lock order (#1711): this lock comes before `SmfEnvGuard`'s SMF-env lock and before
/// `context::DEREG_QUEUE_TEST_LOCK`; take it first.
#[doc(hidden)]
pub fn nf_cache_test_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

/// Close AMF SBI, and wait for the teardown: the client pool and the discovery
/// cache are empty when this returns (#673).
pub async fn amf_sbi_close_async() {
    log::info!("AMF SBI closing...");
    let sbi_ctx = global_context();
    sbi_ctx.clear_clients().await;
    sbi_ctx.clear_nf_instances().await;
    log::info!("AMF SBI closed");
}

/// Close AMF SBI from a sync caller: the teardown runs on a spawned task and
/// may still be running when this returns. Async callers use
/// [`amf_sbi_close_async`].
pub fn amf_sbi_close() {
    log::info!("AMF SBI closing...");
    let sbi_ctx = global_context();
    if let Ok(_handle) = tokio::runtime::Handle::try_current() {
        tokio::spawn(async move {
            sbi_ctx.clear_clients().await;
            sbi_ctx.clear_nf_instances().await;
        });
    }
    log::info!("AMF SBI closed");
}

/// Register AMF NF instance with NRF
///
/// Sends PUT /nnrf-nfm/v1/nf-instances/{nfInstanceId} to NRF.
/// Returns the NF instance ID on success so the caller can start a heartbeat worker.
pub async fn amf_nrf_register(sbi_addr: &str, sbi_port: u16) -> Result<String, String> {
    let sbi_ctx = global_context();

    let nrf_uri = sbi_ctx.get_nrf_uri().await;
    let nrf_uri = match nrf_uri {
        Some(uri) => uri,
        None => {
            log::debug!("No NRF URI configured, skipping NRF registration");
            return Ok(String::new());
        }
    };

    log::info!("Registering AMF with NRF at {nrf_uri}");

    let client = capped_nrf_client(&nrf_uri, MAX_NRF_RESPONSE_BODY).ok_or("Invalid NRF URI")?;

    let nf_instance_id =
        nextgcore_sbi::nf_instance_id::nf_instance_id(nextgcore_sbi::types::NfType::Amf)
            .to_string();

    // #392: built by `amf_nf_profile_json` from the shared `AMF_SERVICES` table,
    // so the registered profile advertises every Namf service `namf_server`
    // actually routes. It was an inline literal here advertising `namf-comm`
    // alone, which made five routed services undiscoverable.
    let nf_profile = amf_nf_profile_json(&nf_instance_id, sbi_addr, sbi_port);

    let path = format!("/nnrf-nfm/v1/nf-instances/{nf_instance_id}");
    log::debug!("NRF registration: PUT {path}");

    let response = client
        .put_json(&path, &nf_profile)
        .await
        .map_err(|e| format!("NRF registration failed: {e}"))?;

    match response.status {
        200 | 201 => {
            log::info!("AMF registered with NRF (id={nf_instance_id})");
            // #434: what a 404 heartbeat re-registers if the NRF loses us.
            nextgcore_sbi::heartbeat::set_registered_profile(&nf_profile);

            // Refresh the self instance from the SAME table the profile came
            // from: it used to be rebuilt here with `namf-comm` only, which
            // silently narrowed what `amf_sbi_open` had published.
            sbi_ctx
                .set_self_instance(build_amf_nf_instance(&nf_instance_id, sbi_addr, sbi_port))
                .await;

            Ok(nf_instance_id)
        }
        _ => Err(format!(
            "NRF registration returned status {}",
            response.status
        )),
    }
}

/// The NF types whose discovered profiles [`amf_nrf_discover`] keeps in the
/// discovery cache, which is exactly the set this AMF subscribes to at the NRF
/// for NF status changes (#668, TS 29.510 §5.2.2.5). The NRF itself is cached
/// too but is not a subscription target: it is not discovered through itself.
pub const CACHED_PEER_NF_TYPES: [&str; 10] = [
    "AUSF", "UDM", "SMF", "PCF", "NSSF", "NSACF", "UCMF", "LMF", "NWDAF", "SMSF",
];

/// The cache type of a discovered profile's `nfType`, or `None` for a type
/// [`amf_nrf_discover`] drops.
pub(crate) fn cached_peer_nf_type(nf_type_str: &str) -> Option<nextgcore_sbi::types::NfType> {
    Some(match nf_type_str {
        "AUSF" => nextgcore_sbi::types::NfType::Ausf,
        "UDM" => nextgcore_sbi::types::NfType::Udm,
        "SMF" => nextgcore_sbi::types::NfType::Smf,
        "PCF" => nextgcore_sbi::types::NfType::Pcf,
        "NSSF" => nextgcore_sbi::types::NfType::Nssf,
        "NRF" => nextgcore_sbi::types::NfType::Nrf,
        "SMSF" => nextgcore_sbi::types::NfType::Smsf,
        // NSAC (TS 23.501 §5.15.11): without this arm a discovered
        // NSACF profile was silently DROPPED here, so UE admission
        // always fell back to degrade-open.
        "NSACF" => nextgcore_sbi::types::NfType::Nsacf,
        // RACS (#570): the UCMF, so `racs::resolve_ucmf_endpoint` can use
        // what discovery found instead of every profile being dropped here.
        "UCMF" => nextgcore_sbi::types::NfType::Ucmf,
        // LCS (#938): the LMF. `resolve_lmf_endpoint` asks discovery for
        // `target-nf-type=LMF` and then reads the cache, so without this arm
        // every discovered LMF profile was dropped here, the subsequent
        // `replace_nf_instances(LMF, [])` emptied the type, and AMF→LMF
        // positioning always fell through to the configured `LMF_SBI_ADDR` —
        // or failed outright where that is unset, in a deployment whose NRF
        // does list an LMF (TS 23.273 §5.1, TS 29.510 §6.1.6.2.2 `lmfInfo`).
        "LMF" => nextgcore_sbi::types::NfType::Lmf,
        // Paging analytics (#1504): the NWDAF. `nwdaf_mobility::
        // resolve_nwdaf_endpoint` asks discovery for `target-nf-type=NWDAF`
        // and then reads the cache, so without this arm every discovered NWDAF
        // profile was dropped here and `paging.strategy: nwdaf-mobility` failed
        // open on every page, in a deployment whose NRF does list an NWDAF
        // (TS 23.501 §6.3.13: consumers discover the NWDAF through the NRF).
        "NWDAF" => nextgcore_sbi::types::NfType::Nwdaf,
        _ => return None,
    })
}

/// Discover NF services from NRF
///
/// Queries GET /nnrf-disc/v1/nf-instances?target-nf-type={type}&service-names={svc}
pub async fn amf_nrf_discover(target_nf_type: &str, service_name: &str) -> Result<(), String> {
    amf_nrf_discover_qualified(target_nf_type, service_name, &[]).await
}

/// [`amf_nrf_discover`] with extra discovery query parameters `extra` (already
/// percent-encoded values), e.g. `tai` (TS 29.510 §6.2.3.2.3.1).
///
/// With no extra parameter the answer REPLACES the cache's profiles of the target
/// type (#664). A qualified answer is only the part of the type that matches the
/// query (the LMFs serving one TAI, #997), so it is MERGED: replacing would drop
/// every LMF serving another area.
pub(crate) async fn amf_nrf_discover_qualified(
    target_nf_type: &str,
    service_name: &str,
    extra: &[(&str, String)],
) -> Result<(), String> {
    amf_nrf_discover_qualified_at(None, target_nf_type, service_name, extra).await
}

/// [`amf_nrf_discover_qualified`] against `nrf_uri`, or the AMF's NRF when `None`.
async fn amf_nrf_discover_qualified_at(
    nrf_uri: Option<String>,
    target_nf_type: &str,
    service_name: &str,
    extra: &[(&str, String)],
) -> Result<(), String> {
    // #1617: an NRF named here, or the context's, is dialled with the NRF client
    // TLS; #1674: its answer is capped like every NRF answer.
    let of_this_amf = nrf_uri.is_none();
    let nrf_uri = match nrf_uri {
        Some(uri) => uri,
        None => match global_context().get_nrf_uri().await {
            Some(uri) => uri,
            None => return Ok(()),
        },
    };
    let client = capped_nrf_client(&nrf_uri, MAX_NRF_RESPONSE_BODY).ok_or("Invalid NRF URI")?;
    let found = amf_nrf_discover_with(&client, target_nf_type, service_name, extra).await?;
    if of_this_amf && target_nf_type == "SMF" {
        crate::smf_selection::own_nrf_gave(found).await;
    }
    Ok(())
}

/// [`amf_nrf_discover_qualified`] at the NRF of `client`. The IDs of the instances it found.
pub(crate) async fn amf_nrf_discover_with(
    client: &SbiClient,
    target_nf_type: &str,
    service_name: &str,
    extra: &[(&str, String)],
) -> Result<Vec<String>, String> {
    let sbi_ctx = global_context();
    let mut path = format!(
        "/nnrf-disc/v1/nf-instances?target-nf-type={target_nf_type}&requester-nf-type=AMF&service-names={service_name}"
    );
    for (name, value) in extra {
        path.push_str(&format!("&{name}={value}"));
    }

    let response = client
        .get(&path)
        .await
        .map_err(|e| format!("NRF discovery failed: {e}"))?;

    if response.status != 200 {
        return Err(format!("NRF discovery returned status {}", response.status));
    }

    let body = response
        .http
        .content
        .ok_or("Empty NRF discovery response")?;
    let json: serde_json::Value =
        serde_json::from_str(&body).map_err(|e| format!("Invalid NRF discovery response: {e}"))?;

    // #235: the SearchResult's validityPeriod bounds how long these profiles may
    // be selected. Read once for the whole result, which is where TS 29.510 puts
    // it — it is a property of the answer, not of an individual profile.
    let validity = nextgcore_sbi::context::search_result_validity(&json);

    // #664: the answer REPLACES what the cache holds for the target type. A
    // merge kept a profile the NRF had dropped (a restarted pod registers under a
    // new random instance id) selectable next to its replacement for the whole
    // validity period.
    let mut fresh: Vec<NfInstance> = Vec::new();
    if let Some(nf_instances) = json.get("nfInstances").and_then(|v| v.as_array()) {
        for nf_json in nf_instances {
            let nf_id = nf_json
                .get("nfInstanceId")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown");
            let nf_type_str = nf_json.get("nfType").and_then(|v| v.as_str()).unwrap_or("");

            let Some(nf_type) = cached_peer_nf_type(nf_type_str) else {
                continue;
            };

            let mut instance = NfInstance::new(nf_id, nf_type);

            // #1324: IPv4, IPv6 and FQDN alike; with `priority` and `capacity`, the
            // selection inputs of #997 and #2919.
            nextgcore_sbi::nf_addressing::read_instance_addresses(&mut instance, nf_json);
            instance.lmf_info = nf_json.get("lmfInfo").cloned();
            instance.smf_info = crate::smf_selection::of_profile(nf_json);
            instance.subscriber_info = nextgcore_sbi::subscriber::of_profile(nf_json);
            // #2256: where an LMF takes uplink positioning messages it has no
            // subscription for (TS 29.518 §5.2.2.3.5.3, §5.2.2.3.6.3).
            instance.default_notification_subscriptions = nf_json
                .get("defaultNotificationSubscriptions")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();

            if let Some(services) = nf_json.get("nfServices").and_then(|v| v.as_array()) {
                for svc_json in services {
                    let svc_name = svc_json
                        .get("serviceName")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    if let Some(svc_type) =
                        nextgcore_sbi::types::SbiServiceType::from_name(svc_name)
                    {
                        let mut svc = NfService::new(svc_name, svc_type);
                        nextgcore_sbi::nf_addressing::read_service_addresses(&mut svc, svc_json);
                        // #2256: a service instance's own defaults (TS 29.518
                        // §5.2.2.3.5.3 step 1).
                        svc.service_instance_id = svc_json
                            .get("serviceInstanceId")
                            .and_then(|v| v.as_str())
                            .map(str::to_string);
                        svc.default_notification_subscriptions = svc_json
                            .get("defaultNotificationSubscriptions")
                            .and_then(|v| v.as_array())
                            .cloned()
                            .unwrap_or_default();
                        instance.add_service(svc);
                    }
                }
            }

            log::info!(
                "Discovered {nf_type_str} instance: {nf_id} (valid for {}s)",
                validity.as_secs()
            );
            fresh.push(instance);
        }
    }
    let found = fresh.iter().map(|instance| instance.id.clone()).collect();
    let replace_target = if extra.is_empty() {
        nextgcore_sbi::types::NfType::from_name(target_nf_type)
    } else {
        None
    };
    if let Some(target) = replace_target {
        let (mine, other): (Vec<_>, Vec<_>) = fresh.into_iter().partition(|i| i.nf_type == target);
        sbi_ctx.replace_nf_instances(target, mine, validity).await;
        for instance in other {
            sbi_ctx
                .add_nf_instance_with_validity(instance, validity)
                .await;
        }
    } else {
        for instance in fresh {
            sbi_ctx
                .add_nf_instance_with_validity(instance, validity)
                .await;
        }
    }

    Ok(found)
}

/// Register [`amf_nrf_discover`] as the SBI client's re-discovery (#664), so a
/// request that could not reach a cached peer is resent to whatever the NRF
/// lists now instead of failing the procedure.
pub fn register_rediscovery_hook() {
    global_context().set_rediscovery_hook(std::sync::Arc::new(|nf_type, service| {
        Box::pin(async move {
            let found = amf_nrf_discover(nf_type.to_str(), &service).await;
            if let Err(e) = &found {
                log::warn!(
                    "Re-discovery of {} ({service}) failed: {e}",
                    nf_type.to_str()
                );
            }
            found.is_ok()
        })
    }));
}

/// Parse host and port from a URI string (e.g., "http://localhost:7777")
pub(crate) fn parse_host_port(uri: &str) -> Option<(String, u16)> {
    let without_scheme = uri
        .strip_prefix("https://")
        .or_else(|| uri.strip_prefix("http://"))
        .unwrap_or(uri);
    let (host_port, _path) = without_scheme
        .split_once('/')
        .unwrap_or((without_scheme, ""));
    if let Some((host, port_str)) = host_port.rsplit_once(':') {
        let port: u16 = port_str.parse().ok()?;
        Some((host.to_string(), port))
    } else {
        let default_port = if uri.starts_with("https://") { 443 } else { 80 };
        Some((host_port.to_string(), default_port))
    }
}

/// Send SBI request to NF instance
pub fn amf_sbi_send_request(_nf_instance_id: &str, _xact: &SbiXact) -> SbiResult<()> {
    // Note: Implement actual SBI request sending
    // HTTP/2 request transmission handled by nextgcore_sbi client module
    Ok(())
}

/// Discover NF endpoint for the given service type using SbiContext cache + env var fallback
fn resolve_nf_endpoint(service_type: SbiServiceType) -> SbiResult<(String, u16)> {
    // #1974: the AUSF endpoint is process-global; see `test_support::AUSF_ENV_LOCK`.
    #[cfg(test)]
    if matches!(service_type, SbiServiceType::NausfAuth) {
        crate::test_support::assert_ausf_env_lock_held();
    }
    // Map AMF SbiServiceType to nextgcore_sbi SbiServiceType and env var names
    let (nextgcore_service_type, env_addr, env_port, default_port) = match service_type {
        SbiServiceType::NausfAuth => (
            nextgcore_sbi::types::SbiServiceType::NausfAuth,
            "AUSF_SBI_ADDR",
            "AUSF_SBI_PORT",
            7777u16,
        ),
        SbiServiceType::NudmUecm => (
            nextgcore_sbi::types::SbiServiceType::NudmUecm,
            "UDM_SBI_ADDR",
            "UDM_SBI_PORT",
            7777,
        ),
        SbiServiceType::NudmSdm => (
            nextgcore_sbi::types::SbiServiceType::NudmSdm,
            "UDM_SBI_ADDR",
            "UDM_SBI_PORT",
            7777,
        ),
        SbiServiceType::NsmfPdusession => (
            nextgcore_sbi::types::SbiServiceType::NsmfPdusession,
            "SMF_SBI_ADDR",
            "SMF_SBI_PORT",
            7777,
        ),
        SbiServiceType::NnssfNsselection => (
            nextgcore_sbi::types::SbiServiceType::NnssfNsselection,
            "NSSF_SBI_ADDR",
            "NSSF_SBI_PORT",
            7777,
        ),
        SbiServiceType::NpcfAmPolicyControl => (
            nextgcore_sbi::types::SbiServiceType::NpcfAmPolicyControl,
            "PCF_SBI_ADDR",
            "PCF_SBI_PORT",
            7777,
        ),
        _ => {
            return Err(SbiError::ServiceNotFound(format!("{service_type:?}")));
        }
    };

    // Try SbiContext cache first (non-blocking check using try_read on tokio runtime)
    // Use a blocking approach since callers may not be async
    let sbi_ctx = global_context();
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        // We're inside a tokio runtime, spawn a blocking task
        let svc_type = nextgcore_service_type;
        let ctx = sbi_ctx.clone();
        if let Ok(result) = handle.block_on(async {
            let instances = ctx.find_nf_instances_by_service(svc_type).await;
            instances
                .first()
                .and_then(|i| i.endpoint_for(svc_type))
                .ok_or(())
        }) {
            return Ok(result);
        }
    }

    // Fallback: use env vars
    let host = std::env::var(env_addr).map_err(|_| SbiError::NfInstanceNotFound)?;
    let port = std::env::var(env_port)
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(default_port);
    log::info!("Using env var fallback for {service_type:?}: {host}:{port}");
    Ok((host, port))
}

/// Resolve the SMF SBI endpoint (host, port).
///
/// Convenience wrapper for the SMF service type used from ngap_handler.
pub fn resolve_smf_endpoint() -> SbiResult<(String, u16)> {
    resolve_nf_endpoint(SbiServiceType::NsmfPdusession)
}

/// Discover and send SBI request for UE
pub fn amf_ue_sbi_discover_and_send(
    service_type: SbiServiceType,
    discovery_option: Option<SbiDiscoveryOption>,
    amf_ue: &AmfUe,
    state: i32,
) -> SbiResult<()> {
    log::debug!(
        "UE SBI discover and send: service={:?}, ue_id={}, state={}",
        service_type,
        amf_ue.id,
        state
    );

    let mut xact = SbiXact::new(0, service_type, amf_ue.id);
    xact.discovery_option = discovery_option;
    xact.state = state;

    // Resolve the target NF endpoint
    let (host, port) = resolve_nf_endpoint(service_type)?;
    log::info!(
        "UE SBI resolved {:?} -> {host}:{port} for ue_id={}",
        service_type,
        amf_ue.id
    );

    Ok(())
}

/// Discover and send SBI request for session
pub fn amf_sess_sbi_discover_and_send(
    service_type: SbiServiceType,
    discovery_option: Option<SbiDiscoveryOption>,
    ran_ue: Option<&RanUe>,
    sess: &AmfSess,
    state: i32,
) -> SbiResult<()> {
    log::debug!(
        "Session SBI discover and send: service={:?}, sess_id={}, state={}",
        service_type,
        sess.id,
        state
    );

    let mut xact = SbiXact::new(0, service_type, sess.id);
    xact.discovery_option = discovery_option;
    xact.state = state;

    if let Some(ran_ue) = ran_ue {
        xact.assoc_ids[assoc_id::RAN_UE_ID] = ran_ue.id;
    }

    // Resolve the target NF endpoint
    let (host, port) = resolve_nf_endpoint(service_type)?;
    log::info!(
        "Session SBI resolved {:?} -> {host}:{port} for sess_id={}",
        service_type,
        sess.id
    );

    Ok(())
}

/// Send activating session request
pub fn amf_sbi_send_activating_session(
    ran_ue: Option<&RanUe>,
    sess: &AmfSess,
    state: i32,
) -> SbiResult<()> {
    log::debug!(
        "Send activating session: sess_id={}, state={}",
        sess.id,
        state
    );
    amf_sess_sbi_discover_and_send(SbiServiceType::NsmfPdusession, None, ran_ue, sess, state)
}

/// Send deactivate session request
pub fn amf_sbi_send_deactivate_session(
    ran_ue: Option<&RanUe>,
    sess: &AmfSess,
    state: i32,
    _cause_group: u8,
    _cause_value: i64,
) -> SbiResult<()> {
    log::debug!(
        "Send deactivate session: sess_id={}, state={}",
        sess.id,
        state
    );
    amf_sess_sbi_discover_and_send(SbiServiceType::NsmfPdusession, None, ran_ue, sess, state)
}

/// Send release session request
pub fn amf_sbi_send_release_session(
    ran_ue: Option<&RanUe>,
    sess: &AmfSess,
    state: i32,
) -> SbiResult<()> {
    log::debug!("Send release session: sess_id={}, state={}", sess.id, state);
    amf_sess_sbi_discover_and_send(SbiServiceType::NsmfPdusession, None, ran_ue, sess, state)
}

/// Check if UE has pending session release
pub fn amf_ue_have_session_release_pending(_amf_ue: &AmfUe) -> bool {
    // Note: Check all sessions for pending release
    // Session release state tracked in AmfSess and aggregated at UE level
    false
}

/// Check if session has pending release
pub fn amf_sess_have_session_release_pending(_sess: &AmfSess) -> bool {
    // Note: Check session state for pending release
    // Release state tracked via n1_released/n2_released flags and resource_status
    false
}

// ============================================================================
// SMF SBI Client Functions
// ============================================================================

/// SM Context Create response from SMF
#[derive(Debug, Default)]
pub struct SmContextCreateResponse {
    /// N1 SM message (NAS PDU Session Establishment Accept). Empty, as `n2_sm_info` then,
    /// when the SMF has not decided yet.
    pub n1_sm_msg: Vec<u8>,
    /// N2 SM Information (UPF tunnel endpoint)
    pub n2_sm_info: Vec<u8>,
    /// SM Context reference
    pub sm_context_ref: String,
    /// The SMF that created the context, as `host:port` (#669): the one the
    /// request was sent to, or the one the SBI client resent it to (#664). Every
    /// later Update/Release for this context must go to it.
    pub smf_authority: Option<String>,
    /// #2309: that SMF's NF instance ID, the "SMF ID" the AMF stores with the
    /// session (TS 23.502 §4.3.2.2.1 step 2). #2330: the one the 201's
    /// `3gpp-Sbi-Producer-Id` names. For an SMF that names none, the one SMF the
    /// discovery cache holds at `smf_authority`, and `None` for an SMF reached
    /// through `SMF_SBI_ADDR`, which no profile describes (`sm_context_creator`).
    pub smf_instance_id: Option<String>,
    /// #2309 (R1 M1 on #2311): the 201 named no producer, and two or more
    /// discovered SMFs were at `smf_authority`, so which one holds the context is
    /// unknown.
    pub smf_shared: bool,
    /// #2385: the apiRoot of the 201's Location, where later requests for the context
    /// go first (TS 29.500 §6.12.1); `None` when it addresses the context where it
    /// was created ([`SmContextApiRoot::of_location`]).
    pub api_root: Option<SmContextApiRoot>,
    /// #2385: the 201's `3gpp-Sbi-Binding`, the context's Binding Indication (TS
    /// 29.500 §6.12.2).
    pub binding: Option<String>,
    /// #3628: the SMF has the AMF-RESYNCHED feature.
    pub amf_resynched: bool,
}

/// #2309: the SMF holding a PDU session's SM context (#669). `endpoint` is where
/// the context was created (or where its instance was last found); `instance` is
/// that SMF's NF instance ID, when known.
///
/// The endpoint alone is not enough. An SMF pod that is re-created registers
/// under the same (pinned) instance ID at a new pod IP. The old pod's NRF
/// deregistration has already dropped its cached profile, so nothing is cached at
/// the old endpoint and the SBI client's failover (#664) finds no replacement for
/// it. Every exchange for the session then waited out a connect timeout to the
/// dead IP.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct SessionSmf {
    pub endpoint: (String, u16),
    pub instance: Option<String>,
    /// R1 M1 on #2311: no instance is recorded because two or more discovered
    /// SMFs were at `endpoint` at Create. Nothing ties an answer from there to the
    /// SMF that holds the context, so no 404 from it is trusted.
    pub shared: bool,
    /// #2385: the apiRoot of the context's resource URI, from its 201's Location,
    /// where every request for the context goes first (TS 29.500 §6.12.1). `None`
    /// when the Location gave none (a relative one with no prefix), after the SMF
    /// instance moved (its apiRoot replaced, §6.5.3.3 bullet 5), or for a session
    /// recorded before #2385.
    pub api_root: Option<SmContextApiRoot>,
    /// #2385: the context's Binding Indication, the value of the producer's
    /// `3gpp-Sbi-Binding` (TS 29.500 §5.2.3.2.6), stored as §6.12.2 requires and sent
    /// back as a Routing Binding on every request for the context. Replaced by a
    /// later answer or notification that carries one; one without it leaves it as it
    /// was (§6.12.1).
    pub binding: Option<String>,
    /// #3628: the SMF said that it has the AMF-RESYNCHED feature, so it is told when this AMF
    /// registered the UE at the UDM again (TS 23.527 §6.7.4).
    pub amf_resynched: bool,
}

impl From<(String, u16)> for SessionSmf {
    fn from(endpoint: (String, u16)) -> Self {
        Self {
            endpoint,
            ..Default::default()
        }
    }
}

/// #2385: the apiRoot of an SM context's resource URI (TS 29.501 §4.4.1), as the
/// context's 201 Location gave it: `{apiRoot}/nsmf-pdusession/<apiVersion>/sm-contexts/
/// {smContextRef}` (TS 29.502 Table 6.1.3.2.3.1-4). TS 29.500 §6.12.1: a request
/// targeting the context uses this resource URI first.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SmContextApiRoot {
    /// `http` or `https`.
    pub scheme: String,
    /// The authority's host, an IPv6 address without its brackets.
    pub host: String,
    pub port: u16,
    /// The path before `/nsmf-pdusession`, `""` for none (TS 29.501 §4.4.1
    /// "apiPrefix").
    pub prefix: String,
}

/// #2385: what a 201 creating SM context `sm_ref` says of where later requests for it
/// go: the apiRoot of its Location ([`SmContextApiRoot::of_location`], a relative
/// one resolved against `answered`) and its `3gpp-Sbi-Binding` (TS 29.500 §6.12).
fn created_location(
    response: &SbiResponse,
    sm_ref: &str,
    answered: Option<&str>,
) -> (Option<SmContextApiRoot>, Option<String>) {
    let api_root = response
        .http
        .headers
        .get("location")
        .and_then(|location| SmContextApiRoot::of_location(location, sm_ref, answered));
    if let Some(root) = &api_root {
        let ours = nextgcore_sbi::security::sbi_peer_client_config(&root.host, root.port).scheme;
        if root.scheme != ours.as_str() {
            log::warn!(
                "SM context {sm_ref}: its Location is {}, and this AMF dials its SMFs with \
                 {ours}; its requests go there with {ours}",
                root.resource_uri(sm_ref)
            );
        }
    }
    (api_root, response.http.binding().cloned())
}

/// The part of an SM context's resource URI after its apiRoot, up to its reference.
pub(crate) const SM_CONTEXTS_PATH: &str = "/nsmf-pdusession/v1/sm-contexts/";

impl SmContextApiRoot {
    /// The apiRoot of `location`, when it is the resource URI of SM context `sm_ref`
    /// (its last segment) with TS 29.502's structure. A relative Location (RFC 9110
    /// §10.2.2) is resolved against `answered`, the authority of the request it
    /// answered; one with no prefix gives `None`, which addresses the context where it
    /// was created, as before #2385. A missing port is the scheme's (RFC 3986 §3.2.3).
    pub fn of_location(location: &str, sm_ref: &str, answered: Option<&str>) -> Option<Self> {
        let location = location.trim();
        let (scheme, authority, path) = match location.split_once("://") {
            Some((scheme, rest)) => {
                let (authority, path) = rest.split_at(rest.find('/')?);
                (scheme.to_ascii_lowercase(), authority, path)
            }
            None if location.starts_with('/') => ("http".to_string(), answered?, location),
            None => return None,
        };
        let port = match scheme.as_str() {
            "http" => 80,
            "https" => 443,
            _ => return None,
        };
        let path = path.split(['?', '#']).next().unwrap_or_default();
        let at = path.rfind(SM_CONTEXTS_PATH)?;
        let prefix = &path[..at];
        if sm_ref.is_empty() || path[at + SM_CONTEXTS_PATH.len()..] != *sm_ref {
            return None;
        }
        if !location.contains("://") && prefix.is_empty() {
            return None;
        }
        let (host, port) = match authority.strip_prefix('[') {
            Some(v6) => {
                let (host, rest) = v6.split_once(']')?;
                match rest.strip_prefix(':') {
                    Some(p) => (host, p.parse().ok()?),
                    None if rest.is_empty() => (host, port),
                    None => return None,
                }
            }
            None => match authority.split_once(':') {
                Some((host, p)) => (host, p.parse().ok()?),
                None => (authority, port),
            },
        };
        if host.is_empty() {
            return None;
        }
        Some(Self {
            scheme,
            host: host.to_string(),
            port,
            prefix: prefix.to_string(),
        })
    }

    /// The resource URI of SM context `sm_ref` under this apiRoot.
    pub fn resource_uri(&self, sm_ref: &str) -> String {
        format!(
            "{}://{}{}{SM_CONTEXTS_PATH}{sm_ref}",
            self.scheme,
            authority_of(&(self.host.clone(), self.port)),
            self.prefix
        )
    }

    /// Its authority as `(host, port)`.
    pub fn endpoint(&self) -> (String, u16) {
        (self.host.clone(), self.port)
    }
}

/// `host:port`, an IPv6 host in brackets (RFC 3986 §3.2.2).
pub(crate) fn authority_of((host, port): &(String, u16)) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// Where an exchange for a session goes (#2309), and whether that endpoint is
/// known to be the session's own SMF.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DialledSmf {
    pub host: String,
    pub port: u16,
    /// #2312: the SMF instance recorded for the session, if any. A 404
    /// CONTEXT_NOT_FOUND means its context is lost only when the answer's
    /// `3gpp-Sbi-Producer-Id` names this instance (`sm_context_lost_at`).
    pub instance: Option<String>,
    /// R1 M1 on #2311: the endpoint is the session's own SMF. Either its instance
    /// was found there, in the discovery cache or at the NRF, or no instance is
    /// recorded and the endpoint is the configured `SMF_SBI_ADDR` target, which
    /// neither the session's record nor the discovery cache shows several SMFs at
    /// (#2312, R1's n1 on #2311). A fallback to the recorded endpoint of an
    /// instance nobody lists is not verified: another SMF may have the IP by now.
    /// Only an instance-less session's 404 is decided by this; a session with an
    /// instance is decided by the answer's producer (`sm_context_lost_at`).
    pub verified: bool,
    /// #2385: the path before `/nsmf-pdusession`, the context's apiRoot prefix when
    /// `host:port` is its Location's authority (TS 29.500 §6.12.1); `""` otherwise.
    pub prefix: String,
    /// #2385: the `3gpp-Sbi-Routing-Binding` every request for the context carries
    /// (TS 29.500 §6.12.2), from its stored Binding Indication.
    pub routing_binding: Option<String>,
    /// #2385: where the request goes when `host:port`, the context's Location, is not
    /// reachable: the binding entity, the session's SMF instance at its endpoint
    /// (§6.12.1), at the standard resource path. `None` when that is where the
    /// Location points anyway.
    pub fallback: Option<(String, u16)>,
}

impl DialledSmf {
    /// An SMF the AMF dials with no context of its own recorded: `SMF_SBI_ADDR`, or
    /// the one it selected (no Location, no binding).
    pub fn at(endpoint: (String, u16)) -> Self {
        Self {
            host: endpoint.0,
            port: endpoint.1,
            ..Default::default()
        }
    }

    /// Where the exchange goes, as `(host, port)`.
    pub(crate) fn endpoint(&self) -> (String, u16) {
        (self.host.clone(), self.port)
    }

    /// The path of SM context `sm_context_ref`'s custom operation `op` (`modify`,
    /// `release`, `retrieve`) under this target's apiRoot prefix.
    pub(crate) fn path(&self, sm_context_ref: &str, op: &str) -> String {
        format!("{}{SM_CONTEXTS_PATH}{sm_context_ref}/{op}", self.prefix)
    }
}

impl SessionSmf {
    /// #2385: an exchange for the context at `endpoint`, with the context's Routing
    /// Binding (TS 29.500 §6.12.2) and no apiRoot prefix.
    fn at_endpoint(&self, (host, port): (String, u16), verified: bool) -> DialledSmf {
        DialledSmf {
            host,
            port,
            instance: self.instance.clone(),
            verified,
            routing_binding: self
                .binding
                .as_deref()
                .and_then(nextgcore_sbi::binding::routing_binding_of),
            ..Default::default()
        }
    }

    /// #2385: an exchange for the context at its Location, the apiRoot of its resource
    /// URI, first (TS 29.500 §6.12.1), with `endpoint`, where the SMF instance is, as
    /// the binding entity to fall back to; at `endpoint` when there is no Location.
    pub(crate) fn located(&self, endpoint: (String, u16), verified: bool) -> DialledSmf {
        match &self.api_root {
            Some(root) => {
                let fallback = (root.endpoint() != endpoint).then_some(endpoint);
                DialledSmf {
                    prefix: root.prefix.clone(),
                    fallback,
                    ..self.at_endpoint(root.endpoint(), verified)
                }
            }
            None => self.at_endpoint(endpoint, verified),
        }
    }

    /// #2385: the SM context's resource URI, `{apiRoot}/nsmf-pdusession/v1/sm-contexts/
    /// {sm_ref}` (TS 29.502 Table 6.1.3.2.3.1-4): its Location, else under the
    /// endpoint the SMF is at, with this AMF's SBI scheme.
    pub(crate) fn resource_uri(&self, sm_ref: &str) -> String {
        match &self.api_root {
            Some(root) => root.resource_uri(sm_ref),
            None => format!(
                "{}{SM_CONTEXTS_PATH}{sm_ref}",
                nextgcore_sbi::security::sbi_peer_client_config(&self.endpoint.0, self.endpoint.1)
                    .base_uri()
            ),
        }
    }

    /// #2385: the SMF of a session a UE context transfer gave this AMF (TS 29.518
    /// Table 6.1.6.2.19-1): its `smContextRef` resource URI, `hsmfId` and
    /// `smfBindingInfo`. `None` when `resource_uri` is not the absolute URI of SM
    /// context `sm_ref`.
    pub(crate) fn of_transferred(
        resource_uri: &str,
        sm_ref: &str,
        instance: Option<String>,
        binding: Option<String>,
    ) -> Option<Self> {
        if !resource_uri.contains("://") {
            return None;
        }
        let root = SmContextApiRoot::of_location(resource_uri, sm_ref, None)?;
        Some(Self {
            endpoint: root.endpoint(),
            instance,
            shared: false,
            api_root: (!root.prefix.is_empty()).then_some(root),
            binding,
            // The SMF says it in its answer to the new AMF.
            amf_resynched: false,
        })
    }

    /// #2385: where the context is, as recorded, with no cache lookup: its Location,
    /// else its endpoint. For exchanges that follow the create within one procedure
    /// (an EPS→5GS handover's steps, the release of a context created for an
    /// abandoned establishment). Unverified: no 404 from it releases anything.
    pub(crate) fn session_target(&self) -> DialledSmf {
        self.located(self.endpoint.clone(), false)
    }

    /// Where the session's next exchange goes: [`Self::dial_checked`].
    pub(crate) async fn dial(&self) -> DialledSmf {
        self.dial_checked().await
    }

    /// Where the session's next exchange goes: the SMF instance's Nsmf_PDUSession
    /// endpoint in the discovery cache, else the recorded `endpoint`. An instance
    /// missing from the cache (evicted on a failure, or this AMF restarted and
    /// restored the session) is looked up at the NRF once, which refreshes the
    /// cache's SMF profiles. Only that same instance is ever followed. A move it
    /// finds is noted for the NGAP task, which re-pins the instance's sessions
    /// ([`smf_moves_since`]). Runs inside the off-task exchange (#922), never on
    /// the NGAP task.
    ///
    /// #2385: with no move, the exchange goes to the context's Location, its apiRoot
    /// authority and prefix, first (TS 29.500 §6.12.1), with the SMF's endpoint as the
    /// fallback for when it is not reachable. A move is a producer change the AMF
    /// learned of from the NRF (§6.5.3.3 bullet 3): the new endpoint replaces the
    /// apiRoot (bullet 5), so no prefix applies there. Every exchange carries the
    /// context's Routing Binding (§6.12.2).
    pub(crate) async fn dial_checked(&self) -> DialledSmf {
        let at = |endpoint: (String, u16), verified| self.at_endpoint(endpoint, verified);
        let located = |endpoint: (String, u16), verified| self.located(endpoint, verified);
        let Some(id) = self.instance.as_deref() else {
            // #2312 (R1's n1 on #2311): an instance-less session is trusted only at
            // the configured SMF_SBI_ADDR target, the one-SMF topology. A session
            // restored from a store record written before #2309 has a pod IP and
            // no instance; another SMF may have taken that IP. Its `smf_shared`
            // defaulted to false, so the discovery cache is asked again: several
            // SMFs at the address now leave it unverified too. #2385: the rule holds
            // for the authority dialled, the Location's when there is one.
            let dialled = self
                .api_root
                .as_ref()
                .map_or_else(|| self.endpoint.clone(), SmContextApiRoot::endpoint);
            let verified = !self.shared
                && is_smf_sbi_target(&dialled)
                && smfs_at(&dialled.0, dialled.1).await != SmfsAt::Several;
            return located(self.endpoint.clone(), verified);
        };
        let current = match cached_smf_endpoint(id).await {
            Some(ep) => Some(ep),
            None => match amf_nrf_discover("SMF", service_name::NSMF_PDUSESSION).await {
                Ok(()) => cached_smf_endpoint(id).await,
                Err(e) => {
                    log::warn!("SMF instance {id} is not cached and the NRF lookup failed: {e}");
                    None
                }
            },
        };
        match current {
            Some(ep) => {
                if ep != self.endpoint {
                    log::info!(
                        "SMF instance {id} moved from {}:{} to {}:{}; the session's exchange \
                         goes to the new endpoint",
                        self.endpoint.0,
                        self.endpoint.1,
                        ep.0,
                        ep.1
                    );
                    note_smf_move(id, &ep);
                    return at(ep, true);
                }
                located(ep, true)
            }
            None => located(self.endpoint.clone(), false),
        }
    }
}

/// R1 m1 on #2311: the SMF instances found at a new endpoint, in the order found:
/// `(sequence, move)`. Written off the NGAP task by
/// [`SessionSmf::dial_checked`]; each NGAP task applies the entries past the last
/// sequence it applied ([`smf_moves_since`]), so the store records the current
/// endpoint and later exchanges dial it directly. Bounded: an NGAP task that fell
/// more than [`SMF_MOVES_KEPT`] moves behind re-reads the cache on its next
/// exchange anyway.
struct SmfMoves {
    next: u64,
    log: std::collections::VecDeque<(u64, SmfMove)>,
}

/// R1 m1 on #2311: an SMF instance found at a new endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SmfMove {
    pub instance: String,
    pub endpoint: (String, u16),
    /// #2385: found because the context Location at this authority was not reachable
    /// and the instance answered at `endpoint` (TS 29.500 §6.12.1). Only the sessions
    /// whose Location is there move; `None` for a move the discovery cache showed,
    /// which moves every session of the instance elsewhere.
    pub unreachable_location: Option<(String, u16)>,
}

const SMF_MOVES_KEPT: usize = 256;

static SMF_MOVES: std::sync::Mutex<SmfMoves> = std::sync::Mutex::new(SmfMoves {
    next: 1,
    log: std::collections::VecDeque::new(),
});

impl SmfMoves {
    /// Note `found`, unless it is the last move noted.
    fn note(&mut self, found: SmfMove) {
        if self.log.back().is_some_and(|(_, last)| {
            // #2385: an NF instance ID compares without regard to case (TS 29.571
            // Table 5.3.2-1); the same instance in another spelling is the same move.
            last.instance.eq_ignore_ascii_case(&found.instance)
                && last.endpoint == found.endpoint
                && last.unreachable_location == found.unreachable_location
        }) {
            return;
        }
        let seq = self.next;
        self.next += 1;
        self.log.push_back((seq, found));
        if self.log.len() > SMF_MOVES_KEPT {
            self.log.pop_front();
        }
    }
}

pub(crate) fn note_smf_move(id: &str, endpoint: &(String, u16)) {
    note_smf_found(SmfMove {
        instance: id.to_string(),
        endpoint: endpoint.clone(),
        unreachable_location: None,
    });
}

fn note_smf_found(found: SmfMove) {
    SMF_MOVES
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .note(found);
}

/// R1 m1 on #2311: the SMF moves noted after sequence `after`, oldest first, and
/// the sequence to pass next time.
pub(crate) fn smf_moves_since(after: u64) -> (u64, Vec<SmfMove>) {
    let moves = SMF_MOVES.lock().unwrap_or_else(|e| e.into_inner());
    let newer = moves
        .log
        .iter()
        .filter(|(seq, _)| *seq > after)
        .map(|(_, found)| found.clone())
        .collect();
    (moves.next - 1, newer)
}

/// #2385: a Binding Indication an SMF gave for an SM context after its 201: on an
/// answer to a request for it (TS 29.500 §6.12.1 bullet 1, "a service response ...
/// modifying a resource"), or on a status notification (bullet 6; TS 29.502
/// §5.2.2.5.1, an anchor change). Written off the NGAP task; the NGAP task stores it
/// with the session ([`sm_context_bindings_since`]), as it re-pins SMF moves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SmContextBinding {
    pub of: BindingOf,
    /// The `3gpp-Sbi-Binding` value.
    pub binding: String,
}

/// Which session an [`SmContextBinding`] is for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum BindingOf {
    /// The context `sm_ref` at the SMF `smf`: its instance ID, else the `host:port` the
    /// request went to.
    Context { sm_ref: String, smf: String },
    /// PDU session `psi` of the UE `supi`, as a status notification's URI names it.
    Session { supi: String, psi: u8 },
    /// PDU session `psi` of the UE `ue` (AMF UE NGAP ID), which has no SUPI (#2730).
    EmergencySession { ue: u64, psi: u8 },
}

struct SmContextBindings {
    next: u64,
    log: std::collections::VecDeque<(u64, SmContextBinding)>,
}

static SM_CONTEXT_BINDINGS: std::sync::Mutex<SmContextBindings> =
    std::sync::Mutex::new(SmContextBindings {
        next: 1,
        log: std::collections::VecDeque::new(),
    });

pub(crate) fn note_sm_context_binding(update: SmContextBinding) {
    let mut bindings = SM_CONTEXT_BINDINGS
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if bindings.log.back().is_some_and(|(_, last)| *last == update) {
        return;
    }
    let seq = bindings.next;
    bindings.next += 1;
    bindings.log.push_back((seq, update));
    if bindings.log.len() > SMF_MOVES_KEPT {
        bindings.log.pop_front();
    }
}

/// #2385: the Binding Indications noted after sequence `after`, oldest first, and the
/// sequence to pass next time.
pub(crate) fn sm_context_bindings_since(after: u64) -> (u64, Vec<SmContextBinding>) {
    let bindings = SM_CONTEXT_BINDINGS
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let newer = bindings
        .log
        .iter()
        .filter(|(seq, _)| *seq > after)
        .map(|(_, update)| update.clone())
        .collect();
    (bindings.next - 1, newer)
}

/// #2385: send `request`, built for SM context `sm_context_ref` at `smf.path(..)`, to
/// the SMF that holds the context.
///
/// - It carries the context's Routing Binding (TS 29.500 §6.12.2).
/// - It goes to the context's Location first (§6.12.1). When that is not reachable,
///   the request provably undelivered ([`SbiError::is_undelivered`], the #664 rule),
///   it is resent once to the binding entity, the session's SMF at `smf.fallback`, at
///   the standard resource path. An instance that answers there is noted as moved from
///   the Location, so the NGAP task drops the stale Location and later exchanges go
///   there directly. A failure after the request was sent (a reset stream, a request
///   timeout) is returned as is: the SMF may have processed it (TS 29.500 §5.2.8).
///
/// [`SbiError::is_undelivered`]: nextgcore_sbi::error::SbiError::is_undelivered
/// - A Binding Indication on the answer is noted for the session (§6.12.1).
async fn send_sm_context_request(
    smf: &DialledSmf,
    mut request: SbiRequest,
) -> nextgcore_sbi::error::SbiResult<SbiResponse> {
    let sm_ref = request
        .header
        .uri
        .strip_prefix(&smf.prefix)
        .and_then(|p| p.strip_prefix(SM_CONTEXTS_PATH))
        .and_then(|p| p.split('/').next())
        .unwrap_or_default()
        .to_string();
    if let Some(routing) = &smf.routing_binding {
        request.http.set_routing_binding(routing.clone());
    }
    let retry = smf.fallback.clone().map(|ep| (ep, request.clone()));
    let mut result = smf_client(&smf.host, smf.port).send_request(request).await;
    let mut answered = (smf.host.clone(), smf.port);
    // Only a request that never left (`is_undelivered`: the connection to the Location
    // was not set up) is resent: one the SMF may have processed is not (TS 29.500 §5.2.8).
    let retry = retry.filter(|_| {
        result
            .as_ref()
            .is_err_and(nextgcore_sbi::error::SbiError::is_undelivered)
    });
    if let (Err(e), Some((ep, mut request))) = (&result, retry) {
        log::warn!(
            "SM context {sm_ref}: its Location {} is not reachable ({e}); resending once \
             to its SMF at {} (TS 29.500 §6.12.1)",
            authority_of(&answered),
            authority_of(&ep)
        );
        if let Some(standard) = request.header.uri.strip_prefix(&smf.prefix) {
            request.header.uri = standard.to_string();
        }
        result = smf_client(&ep.0, ep.1).send_request(request).await;
        if let (Ok(response), Some(id)) = (&result, smf.instance.as_deref()) {
            if response.header.authority.is_none() {
                note_smf_found(SmfMove {
                    instance: id.to_string(),
                    endpoint: ep.clone(),
                    unreachable_location: Some(answered.clone()),
                });
            }
        }
        answered = ep;
    }
    if let Ok(response) = &result {
        if let Some(binding) = response.http.binding() {
            if smf.routing_binding.as_deref()
                != nextgcore_sbi::binding::routing_binding_of(binding).as_deref()
            {
                note_sm_context_binding(SmContextBinding {
                    of: BindingOf::Context {
                        sm_ref,
                        smf: smf
                            .instance
                            .clone()
                            .unwrap_or_else(|| authority_of(&answered)),
                    },
                    binding: binding.clone(),
                });
            }
        }
    }
    result
}

/// #2309: the Nsmf_PDUSession endpoint of the cached SMF instance `id`.
async fn cached_smf_endpoint(id: &str) -> Option<(String, u16)> {
    cached_smf(id)
        .await?
        .endpoint_for(nextgcore_sbi::types::SbiServiceType::NsmfPdusession)
}

/// The cached SMF instance `id`. #2330: an NF instance ID is a UUID (TS 29.571
/// `NfInstanceId`), which compares without regard to case (RFC 9562 §4). A session
/// recorded under its 201's producer has the ID lowercased
/// (`producer_nf_instance_id`), while the NRF may list the instance in upper case.
async fn cached_smf(id: &str) -> Option<NfInstance> {
    cached_instance(nextgcore_sbi::types::NfType::Smf, id).await
}

/// The cached instance `id` of type `nf`.
async fn cached_instance(nf: nextgcore_sbi::types::NfType, id: &str) -> Option<NfInstance> {
    let ctx = global_context();
    match ctx.get_nf_instance(id).await {
        Some(i) => Some(i).filter(|i| i.nf_type == nf),
        None => ctx
            .find_nf_instances_by_type(nf)
            .await
            .into_iter()
            .find(|i| i.id.eq_ignore_ascii_case(id)),
    }
}

/// #2309: the cached SMFs whose Nsmf_PDUSession endpoint is an address.
#[derive(Debug, Clone, PartialEq, Eq)]
enum SmfsAt {
    /// None: an address no discovered SMF names (`SMF_SBI_ADDR`).
    None,
    /// Exactly one: its NF instance ID.
    One(String),
    /// Two or more: a shared address says nothing about which one answered.
    Several,
}

/// #2309: which cached SMFs have their Nsmf_PDUSession endpoint at `host:port`.
async fn smfs_at(host: &str, port: u16) -> SmfsAt {
    let service = nextgcore_sbi::types::SbiServiceType::NsmfPdusession;
    let mut at = global_context()
        .find_nf_instances_by_service(service)
        .await
        .into_iter()
        .filter(|i| {
            i.nf_type == nextgcore_sbi::types::NfType::Smf
                && i.endpoint_for(service)
                    .is_some_and(|(h, p)| h == host && p == port)
        })
        .map(|i| i.id);
    match (at.next(), at.next()) {
        (None, _) => SmfsAt::None,
        (Some(id), None) => SmfsAt::One(id),
        (Some(_), Some(_)) => SmfsAt::Several,
    }
}

/// `host:port` -> (host, port); `None` when the port is missing or invalid.
pub(crate) fn split_authority(authority: &str) -> Option<(String, u16)> {
    let (host, port) = authority.rsplit_once(':')?;
    Some((
        host.trim_matches(['[', ']']).to_string(),
        port.parse().ok()?,
    ))
}

/// Extract an N1/N2 binary payload referenced from the JSON root of an SMF
/// response, accepting BOTH the conformant multipart/related form and the
/// legacy base64-in-JSON form.
///
/// Per TS 29.502 §6.1.2.2.2 / §6.1.2.4 the JSON attribute is a RefToBinaryData
/// pointer (`{ "contentId": "<id>" }`) whose bytes live in the multipart binary
/// part with the matching `Content-Id` (decoded by `SbiClient` into
/// `response.http.parts`). When no matching part is present the attribute is
/// read as a base64 string, so a legacy SMF still interoperates.
fn extract_binary_ref(
    response: &SbiResponse,
    root: &serde_json::Value,
    field: &str,
) -> Option<Vec<u8>> {
    let attr = &root[field];
    if let Some(content_id) = attr["contentId"].as_str() {
        if let Some(part) = response
            .http
            .parts
            .iter()
            .find(|p| p.content_id.as_deref() == Some(content_id))
        {
            return Some(part.data.to_vec());
        }
    }
    if let Some(b64) = attr.as_str() {
        return base64::engine::general_purpose::STANDARD.decode(b64).ok();
    }
    None
}

/// Build the multipart/related `Nsmf_PDUSession_CreateSMContext` request: the
/// JSON root carries the SmContextCreateData with the N1 container as a
/// RefToBinaryData pointer, and the UE's PDU Session Establishment Request
/// travels as a 5gnas binary part (TS 29.502 §6.1.2.2.2). The `SbiClient`
/// serializes the attached part into the multipart/related body.
/// The UE and serving-network identity the AMF must convey on N11
/// (TS 29.502 §6.1.6.2.2 `SmContextCreateData`) — issue #73.
///
/// Before this, `build_create_sm_context_request` emitted none of it, so `smfd`
/// fabricated `imsi-unknown` for every PDU session and every subscriber presented
/// identically to policy, charging and NSAC. `servingNetwork` was hardcoded
/// `001/01`, misrepresenting the serving network to SMF/PCF/CHF and breaking
/// roaming decisions.
///
/// Grouped into a struct rather than added as six more positional parameters:
/// `call_smf_create_sm_context` already took eight, and a positional `Option<String>`
/// soup is how a caller silently passes `pei` where `gpsi` belongs.
#[derive(Debug, Clone, Default)]
pub struct SmContextIdentity {
    /// `supi` — conditional-mandatory for every non-emergency session.
    pub supi: Option<String>,
    /// `pei` — the UE's equipment identity (`imei-`/`imeisv-`).
    pub pei: Option<String>,
    /// `guami` — the serving AMF's GUAMI.
    pub guami: Option<serde_json::Value>,
    /// `servingNetwork` — the REAL serving PLMN, as (mcc, mnc).
    pub serving_plmn: Option<(String, String)>,
    /// `servingNfId` — this AMF's NF instance ID.
    pub serving_nf_id: Option<String>,
    /// `ueLocation` — TS 29.571 `UserLocation`, built from the serving TAI.
    pub ue_location: Option<serde_json::Value>,
    /// `ratType` ([`AmfUe::rat_type`]).
    pub rat_type: Option<&'static str>,
    /// `gpsi` — the UE's external identity, from the `gpsis` array of the
    /// `am-data` the AMF already retrieves (TS 29.503 §5.2.2.2.1). `None` when
    /// the subscription carries none, in which case the member is omitted
    /// (issue #205).
    pub gpsi: Option<String>,
    /// `3gpp-Sbi-Origination-Timestamp` (TS 29.502 §6.1.2.3.2): the AMF is the
    /// originating entity of a PDU session establishment's CreateSMContext. It
    /// is set ONCE per establishment attempt and sent unchanged on every
    /// retransmission of that request, so the PCF's collision rule
    /// (TS 29.512 §4.2.7, after the SMF forwards it per §4.2.2.2) sees a
    /// retried create as the same request and reuses its association (#980
    /// review). `None` omits the header.
    pub origination_timestamp: Option<String>,
    /// #1222: `requestType` (TS 29.502 Table 6.1.6.2.2-1), from the Request type the UE
    /// sent in the UL NAS TRANSPORT ([`request_type_for_smf`]). `None` omits it.
    pub request_type: Option<&'static str>,
    /// #1222: `3gpp-Sbi-Message-Priority` (TS 29.500 §5.2.3.2.2) for a UE with a
    /// priority establishment cause or subscription ([`priority_message_priority`]).
    /// `None` omits the header: the SMF then applies the default priority 24.
    pub message_priority: Option<u8>,
    /// #1518: the UE's `sm_context_status_key`, from which the session's
    /// `smContextStatusUri` token is derived ([`sm_context_status_token`]). `None`
    /// sends the token-less URI.
    pub sm_context_status_key: Option<String>,
    /// #1518: the establishment's `sm_context_status_nonce` (one per new PDU
    /// session). The token is sent only with both the key and the nonce.
    pub sm_context_status_nonce: Option<String>,
    /// `hplmnSnssai`: the S-NSSAI of the home PLMN that the session's one stands for, for a UE
    /// of another PLMN (#4011). `None` omits it.
    pub home_s_nssai: Option<crate::context::SNssai>,
}

/// #1222: the `RequestType` of SmContextCreateData (TS 29.502 §6.1.6.3.5) for the
/// value of the UE's Request type IE (TS 24.501 §9.11.3.47).
///
/// - Values 1-4 map one to one.
/// - "modification request" (5) and "MA PDU request" (6) have no counterpart, and the
///   IE "shall not be included for a MA-PDU session establishment request". They map
///   to `None`.
/// - Every other value "shall be interpreted as 'initial request'" (§9.11.3.47).
///
/// Table 6.1.6.2.2-1 makes the IE mandatory for an existing (emergency) PDU session
/// and optional otherwise. It is sent whenever the UE gave one. The SMF reads an
/// emergency request from it: TS 24.501 §6.4.1.4.1 exempts such a request from the
/// Back-off timer (#1188).
pub fn request_type_for_smf(nas_request_type: u8) -> Option<&'static str> {
    match nas_request_type {
        2 => Some("EXISTING_PDU_SESSION"),
        3 => Some("INITIAL_EMERGENCY_REQUEST"),
        4 => Some("EXISTING_EMERGENCY_PDU_SESSION"),
        5 | 6 => None,
        _ => Some("INITIAL_REQUEST"),
    }
}

/// #1222: the SBI Message Priority this AMF gives a priority UE's requests by default.
///
/// TS 29.500 §6.8.4 has an AMF that received an RRC Establishment Cause associated
/// with priority service, or found an MPS/MCX subscription in the UDM, "select an SMP
/// value appropriate for the priority service". Values run from 0 (highest) to 31,
/// and a request without the header has the default 24. MPS and MCX "should have
/// higher priorities than Emergency calls". The ranking itself is regulatory and
/// operator policy, so `AMF_PRIORITY_MESSAGE_PRIORITY` (0-31) overrides this default.
pub const DEFAULT_PRIORITY_MESSAGE_PRIORITY: u8 = 8;

/// #1222: the `3gpp-Sbi-Message-Priority` for a UE's requests. `None` for a UE that
/// neither connected with a priority establishment cause nor holds an MPS/MCX
/// subscription.
///
/// TS 23.502 §4.3.2.2.1 step 3: the AMF includes a Message Priority header, and "the
/// SMF uses the Message Priority header to determine if the UE request is subject to
/// exemption from NAS level congestion control".
pub fn priority_message_priority(ue: &crate::context::AmfUe) -> Option<u8> {
    if !(ue.priority_access_cause || ue.priority_subscription) {
        return None;
    }
    static CONFIGURED: std::sync::OnceLock<u8> = std::sync::OnceLock::new();
    Some(*CONFIGURED.get_or_init(|| {
        message_priority_env(
            "AMF_PRIORITY_MESSAGE_PRIORITY",
            DEFAULT_PRIORITY_MESSAGE_PRIORITY,
        )
    }))
}

/// The SBI Message Priority of emergency procedures by default: after that of the priority
/// services, and before the default 24 (TS 29.500 §6.8.4: "Emergency call related messages
/// should have higher priority than the rest of the messages"). The operator's value is in
/// `AMF_EMERGENCY_MESSAGE_PRIORITY`.
pub const DEFAULT_EMERGENCY_MESSAGE_PRIORITY: u8 = 16;

/// The `3gpp-Sbi-Message-Priority` of an emergency registration, session or call.
pub fn emergency_message_priority() -> u8 {
    static CONFIGURED: std::sync::OnceLock<u8> = std::sync::OnceLock::new();
    *CONFIGURED.get_or_init(|| {
        message_priority_env(
            "AMF_EMERGENCY_MESSAGE_PRIORITY",
            DEFAULT_EMERGENCY_MESSAGE_PRIORITY,
        )
    })
}

/// The higher one of two priorities, which is the lower value.
pub fn higher_priority(a: Option<u8>, b: Option<u8>) -> Option<u8> {
    a.into_iter().chain(b).min()
}

fn message_priority_env(name: &str, default: u8) -> u8 {
    message_priority_from(name, std::env::var(name).ok().as_deref(), default)
}

/// The value of the setting `name`: 0-31, else the default, with a warning for a value that
/// is set but unusable (#1222 review).
fn message_priority_from(name: &str, value: Option<&str>, default: u8) -> u8 {
    let Some(value) = value else {
        return default;
    };
    match value.trim().parse::<u8>() {
        Ok(v) if v <= 31 => v,
        _ => {
            log::warn!(
                "{name}={value:?} is not an SBI message priority (0-31, TS 29.500 §6.8.4); \
                 using {default}"
            );
            default
        }
    }
}

/// Tests (#1222): the CreateSMContext request the create path sends for `identity`, with
/// fixed session parameters.
#[cfg(test)]
pub(crate) fn build_create_sm_context_request_for_test(identity: &SmContextIdentity) -> SbiRequest {
    build_create_sm_context_request(5, 1, None, None, &[0x2E], false, identity)
}

/// TS 29.502 §6.1.2.3.2 custom header.
pub const ORIGINATION_TIMESTAMP_HEADER: &str = "3gpp-Sbi-Origination-Timestamp";

fn build_create_sm_context_request(
    pdu_session_id: u8,
    sst: u8,
    sd: Option<u32>,
    dnn: Option<&str>,
    n1_sm_msg_from_ue: &[u8],
    redcap_indication: bool,
    identity: &SmContextIdentity,
) -> SbiRequest {
    let mut body = serde_json::json!({
        "pduSessionId": pdu_session_id,
        "anType": "3GPP_ACCESS",
        "sNssai": {
            "sst": sst,
            "sd": sd.map(|v| format!("{v:06x}"))
        },
        "n1SmMsg": { "contentId": "n1SmMsg" },
        "redcapIndication": redcap_indication,
        "supportedFeatures": PDU_SESSION_FEATURES,
    });
    let obj = body.as_object_mut().expect("json! built an object");

    // Issue #204: `dnn` is OPTIONAL in SmContextCreateData (TS 29.502
    // §6.1.6.2.2) and is emitted only when the UE actually supplied a DNN IE.
    // This used to substitute the literal `"internet"`, so a subscriber whose
    // subscription names a different default attached to the WRONG data network
    // -- silently, since the session established fine against it. The SMF now
    // selects the SUBSCRIBED default from SM subscription data when the member is
    // absent (TS 23.501 §5.6.1), which is the NF that owns that decision.
    if let Some(dnn) = dnn {
        obj.insert("dnn".to_string(), serde_json::json!(dnn));
    }

    if let Some(home) = &identity.home_s_nssai {
        let home = crate::slice_selection::snssai_to_json(home);
        obj.insert("hplmnSnssai".to_string(), home);
    }

    // Issue #73: the serving PLMN comes from the GUAMI/TAI, not a literal. When
    // it is genuinely unknown the member is OMITTED rather than filled with a
    // placeholder -- a wrong serving network is worse than an absent one, because
    // the SMF cannot tell the difference between "001/01" the test PLMN and
    // "001/01" meaning "the AMF did not know".
    if let Some((mcc, mnc)) = &identity.serving_plmn {
        obj.insert(
            "servingNetwork".to_string(),
            serde_json::json!({ "mcc": mcc, "mnc": mnc }),
        );
    }
    // Each identity member is emitted only when the AMF actually holds it. The
    // SMF now rejects a non-emergency create with no `supi` (issue #73), so an
    // absent SUPI surfaces as a refused session rather than a phantom subscriber.
    if let Some(supi) = &identity.supi {
        obj.insert("supi".to_string(), serde_json::json!(supi));
    }
    // The UE of an emergency session can have no SUPI: its PEI stands for it (TS 23.502
    // §4.3.2.2.1 step 3, TS 29.518 §6.1.3.2.2), here and in what the SMF sends back (#2730).
    if let Some(ue) = identity.supi.as_ref().or(identity.pei.as_ref()) {
        // #540: `smContextStatusUri` is mandatory in SmContextCreateData (TS
        // 29.502 §6.1.6.2.2). Without it the SMF had no address for this AMF:
        // status notifications were skipped and -- what #540 found -- a
        // Downlink Data Report could not page the UE ("no serving-AMF callback
        // URI"), because the SMF reaches Namf through this callback root.
        obj.insert(
            "smContextStatusUri".to_string(),
            serde_json::json!(sm_context_status_uri(
                ue,
                pdu_session_id,
                identity
                    .sm_context_status_key
                    .as_deref()
                    .zip(identity.sm_context_status_nonce.as_deref())
                    .map(|(key, nonce)| sm_context_status_token(key, pdu_session_id, nonce))
                    .as_deref()
            )),
        );
    }
    if let Some(pei) = &identity.pei {
        obj.insert("pei".to_string(), serde_json::json!(pei));
    }
    if let Some(guami) = &identity.guami {
        obj.insert("guami".to_string(), guami.clone());
    }
    if let Some(nf_id) = &identity.serving_nf_id {
        obj.insert("servingNfId".to_string(), serde_json::json!(nf_id));
    }
    if let Some(loc) = &identity.ue_location {
        obj.insert("ueLocation".to_string(), loc.clone());
    }
    if let Some(rat_type) = identity.rat_type {
        obj.insert("ratType".to_string(), serde_json::json!(rat_type));
    }
    // `gpsi` — the UE's EXTERNAL identity, so that the SMF (and through it the
    // CHF and any AF-facing exposure) has something to correlate on other than
    // the SUPI, which is internal and is not what a billing system keys on
    // (issue #205, TS 23.501 §5.9.8). It follows the same omit-never-placehold
    // rule as the members above: it is emitted only when the `am-data`
    // subscription actually supplied a well-formed one.
    if let Some(gpsi) = &identity.gpsi {
        obj.insert("gpsi".to_string(), serde_json::json!(gpsi));
    }
    if let Some(request_type) = identity.request_type {
        obj.insert("requestType".to_string(), serde_json::json!(request_type));
    }
    let request = SbiRequest::post("/nsmf-pdusession/v1/sm-contexts")
        .with_body(body.to_string(), content_type::APPLICATION_JSON)
        .with_part(SbiPart::with_content(
            "n1SmMsg",
            content_type::APPLICATION_5GNAS,
            bytes::Bytes::copy_from_slice(n1_sm_msg_from_ue),
        ));
    let request = match &identity.message_priority {
        Some(priority) => request.with_header(
            nextgcore_sbi::constants::custom_header::MESSAGE_PRIORITY,
            priority.to_string(),
        ),
        None => request,
    };
    match &identity.origination_timestamp {
        Some(ts) => request.with_header(ORIGINATION_TIMESTAMP_HEADER, ts.as_str()),
        None => request,
    }
}

/// Call SMF to create SM context (POST /nsmf-pdusession/v1/sm-contexts)
///
/// Returns the N1 SM message (PDU Session Accept), N2 SM Info (UPF TEID/addr),
/// and SM Context reference for subsequent updates.
pub async fn call_smf_create_sm_context(
    smf: &crate::smf_selection::SelectedSmf,
    pdu_session_id: u8,
    sst: u8,
    sd: Option<u32>,
    dnn: Option<&str>,
    n1_sm_msg_from_ue: &[u8],
    redcap_indication: bool,
    identity: &SmContextIdentity,
) -> SbiResult<SmContextCreateResponse> {
    let to = match &smf.producer {
        Producer::At(host, port) => format!("{host}:{port}"),
        Producer::Delegated(_) => "one that the SCP finds".to_string(),
    };
    log::info!(
        "Calling SMF SM Context Create: {to}, PSI={pdu_session_id}, SST={sst}, \
         DNN={}, redcap={redcap_indication}",
        dnn.unwrap_or("<omitted: SMF selects the subscribed default>")
    );

    let mut client = producer_client(&smf.producer, nextgcore_sbi::types::NfType::Smf);
    if let Some(session) = smf.serves.clone() {
        // Not to an SMF that serves another slice, DNN or area.
        client = client.with_failover_among(std::sync::Arc::new(move |other| {
            crate::smf_selection::serves(other.smf_info.as_ref(), &session)
        }));
    }

    // redcapIndication propagates the UE's Reduced-Capability status to the SMF
    // (TS 29.502 SmContextCreateData) so the SMF can apply a reduced
    // session-AMBR for RedCap devices (Rel-17). The N1 container is sent as a
    // multipart/related 5gnas binary part (smfd-01).
    let request = build_create_sm_context_request(
        pdu_session_id,
        sst,
        sd,
        dnn,
        n1_sm_msg_from_ue,
        redcap_indication,
        identity,
    );

    let mut result = client.send_request(request.clone()).await;
    if let (Err(nextgcore_sbi::SbiError::NoProducer(why)), Some(other)) = (&result, &smf.or_else) {
        log::warn!(
            "No SMF serves the slice and DNN of the PDU session ({why}): any other is asked"
        );
        let client = producer_client(other, nextgcore_sbi::types::NfType::Smf);
        result = client.send_request(request).await;
    }
    let response = result.map_err(|e| match e {
        nextgcore_sbi::SbiError::NoProducer(_) => SbiError::NoSmfServes { dnn: false },
        e => SbiError::RequestFailed(format!("SMF request failed: {e}")),
    })?;

    if response.is_bearer_refusal() {
        return Err(token_refused("SMF", &response));
    }
    if !response.is_success() {
        // An SmContextCreateError (TS 29.502 §5.2.2.2.1 step 2b), or a bare ProblemDetails.
        let content = response.http.content.as_deref();
        let error: Option<serde_json::Value> = content.and_then(|c| serde_json::from_str(c).ok());
        return Err(SbiError::SmfRefused {
            status: response.status,
            cause: problem_cause(content),
            producer: response.http.producer_nf_instance_id(),
            n1: error.and_then(|e| extract_binary_ref(&response, &e, "n1SmMsg")),
        });
    }

    let response_body: serde_json::Value = match &response.http.content {
        Some(content) => serde_json::from_str(content)
            .map_err(|e| SbiError::ResponseParseError(format!("Invalid JSON: {e}")))?,
        None => {
            return Err(SbiError::ResponseParseError(
                "Empty response body".to_string(),
            ))
        }
    };

    // Extract SM Context ref from Location header or response body
    let sm_context_ref = response
        .http
        .headers
        .get("location")
        .and_then(|loc| loc.rsplit('/').next().map(|s| s.to_string()))
        .or_else(|| {
            response_body["smContextRef"]
                .as_str()
                .map(|s| s.to_string())
        })
        .unwrap_or_else(|| "1".to_string());

    // Extract N1 SM message (PDU Session Accept) and N2 SM Information (UPF
    // tunnel info) from the SMF response: multipart 5gnas/ngap binary parts
    // (smfd-01) or, from a legacy SMF, base64-in-JSON. `extract_binary_ref`
    // accepts both.
    // Without both, the accept or the reject comes later (TS 23.502 §4.3.2.2.1 steps 5, 11).
    let decided = ["n1SmMsg", "n2SmInfo"]
        .iter()
        .any(|name| !response_body[*name].is_null());
    let binary = |name: &str| {
        if !decided {
            return Ok(Vec::new());
        }
        extract_binary_ref(&response, &response_body, name)
            .ok_or_else(|| SbiError::ResponseParseError(format!("SMF response missing {name}")))
    };
    let n1_sm_msg = binary("n1SmMsg")?;
    let n2_sm_info = binary("n2SmInfo")?;

    log::info!(
        "SMF SM Context Created: ref={}, n1_len={}, n2_len={}",
        sm_context_ref,
        n1_sm_msg.len(),
        n2_sm_info.len()
    );

    let smf_authority = match response.header.authority.clone() {
        Some(authority) => Some(authority),
        None => {
            let service = nextgcore_sbi::types::SbiServiceType::NsmfPdusession;
            let nf = nextgcore_sbi::types::NfType::Smf;
            let (host, port) = made_at(&smf.producer, &response, nf, service).await?;
            Some(format!("{host}:{port}"))
        }
    };
    let (smf_instance_id, smf_shared) = sm_context_creator(
        response.http.producer_nf_instance_id(),
        smf_authority.as_deref(),
    )
    .await;
    let (api_root, binding) =
        created_location(&response, &sm_context_ref, smf_authority.as_deref());
    Ok(SmContextCreateResponse {
        n1_sm_msg,
        n2_sm_info,
        sm_context_ref,
        smf_authority,
        smf_instance_id,
        smf_shared,
        api_root,
        binding,
        amf_resynched: takes_amf_resynched(&response_body),
    })
}

/// #2330: the SMF instance that created an SM context, recorded as the session's "SMF
/// ID" (TS 23.502 §4.3.2.2.1 step 2), and whether the context's endpoint is shared.
/// `producer` is the `nfinst` of the 201's `3gpp-Sbi-Producer-Id` (TS 29.500
/// §5.2.3.2.8); `authority` is where the 201 came from.
///
/// The producer names the instance that answered (an SCP that selected it adds the
/// header, §6.10.3.4), so it is the session's instance even where the discovery cache
/// names another at `authority`: a stale entry, or one the NRF changed while the
/// create was in flight. Before #2330 the cache alone decided, read after the 201,
/// so that other instance was recorded, and its 404s decided the session's release
/// (#2312). An ID the cache lists is recorded as the cache spells it.
///
/// A 201 without a producer (an smfd from before #2312, another vendor's SMF) falls
/// back to the cache, as before: the one SMF it has at `authority` (#2309), none for
/// an address no profile names (`SMF_SBI_ADDR`), and none, shared, for an address
/// several SMFs serve (R1 M1 on #2311).
async fn sm_context_creator(
    producer: Option<String>,
    authority: Option<&str>,
) -> (Option<String>, bool) {
    let at = match authority.and_then(split_authority) {
        Some((host, port)) => smfs_at(&host, port).await,
        None => SmfsAt::None,
    };
    let Some(producer) = producer else {
        return match at {
            SmfsAt::One(id) => (Some(id), false),
            SmfsAt::None => (None, false),
            SmfsAt::Several => (None, true),
        };
    };
    if let SmfsAt::One(cached) = &at {
        if !cached.eq_ignore_ascii_case(&producer) {
            log::info!(
                "SM context created at {}: the answer names SMF instance {producer}, where \
                 the discovery cache has {cached}; the session is recorded under {producer}",
                authority.unwrap_or_default()
            );
        }
    }
    let instance = match cached_smf(&producer).await {
        Some(smf) => smf.id,
        None => producer,
    };
    (Some(instance), false)
}

/// The `cause` of an error answer's ProblemDetails (TS 29.571 §5.2.4.1), at the top
/// level of a `application/problem+json` body or under `error` in an
/// SmContextCreateError (TS 29.502 §6.1.6.2.6). `None` when there is none (#1101).
pub(crate) fn problem_cause(content: Option<&str>) -> Option<String> {
    let body: serde_json::Value = serde_json::from_str(content?).ok()?;
    body.get("cause")
        .or_else(|| body.get("error").and_then(|e| e.get("cause")))
        .and_then(|c| c.as_str())
        .map(str::to_string)
}

/// Ask the SMF to deactivate a session's user plane on AN release (#540):
/// Nsmf_PDUSession_UpdateSMContext with `upCnxState: DEACTIVATED` (TS 29.502
/// §5.2.2.3.2.2, TS 23.502 §4.2.6 step 5).
pub async fn call_smf_deactivate_up_connection(
    smf: &DialledSmf,
    sm_context_ref: &str,
) -> SbiResult<()> {
    let body = serde_json::json!({ "upCnxState": "DEACTIVATED" });
    let path = smf.path(sm_context_ref, "modify");
    let request =
        SbiRequest::post(&path).with_body(body.to_string(), content_type::APPLICATION_JSON);
    let response = send_sm_context_request(smf, request)
        .await
        .map_err(|e| SbiError::RequestFailed(format!("SMF UP deactivation failed: {e}")))?;
    if !response.is_success() {
        return Err(sm_context_update_failure("SMF UP deactivation", &response));
    }
    Ok(())
}

/// Have the SMF release a PDU session that the subscription does not allow any more, and tell
/// the UE (TS 29.502 §5.2.2.3.20, TS 23.502 §4.3.4.2 step 1f).
pub async fn call_smf_release_by_subscription(
    smf: &DialledSmf,
    sm_context_ref: &str,
) -> SbiResult<()> {
    let body = serde_json::json!({ "release": true, "cause": "REL_DUE_TO_SUBSCRIPTION_CHANGE" });
    let path = smf.path(sm_context_ref, "modify");
    let request =
        SbiRequest::post(&path).with_body(body.to_string(), content_type::APPLICATION_JSON);
    let response = send_sm_context_request(smf, request)
        .await
        .map_err(|e| SbiError::RequestFailed(format!("SMF release request failed: {e}")))?;
    if !response.is_success() {
        return Err(sm_context_update_failure("SMF release request", &response));
    }
    Ok(())
}

/// Have the SMF take the EPS bearer identities `ebis` off the QoS flows of a PDU session
/// (`revokeEbiList`, TS 29.502 §5.2.2.3.1, TS 23.502 §4.11.1.4.1 step 3). What it answers for the
/// UE and the NG-RAN.
///
/// An answer with `upCnxState` is an error. It belongs to a request about the user plane
/// (§6.1.6.2.5); an smfd before 0.2.0, which ignores the list, answers with it.
pub(crate) async fn call_smf_revoke_ebis(
    smf: &DialledSmf,
    sm_context_ref: &str,
    ebis: &[u8],
) -> SbiResult<SmContextUpdateResponse> {
    let body = serde_json::json!({ "revokeEbiList": ebis });
    let path = smf.path(sm_context_ref, "modify");
    let request =
        SbiRequest::post(&path).with_body(body.to_string(), content_type::APPLICATION_JSON);
    let response = send_sm_context_request(smf, request)
        .await
        .map_err(|e| SbiError::RequestFailed(format!("SMF EBI revocation failed: {e}")))?;
    if !response.is_success() {
        return Err(sm_context_update_failure("SMF EBI revocation", &response));
    }
    let content = response.http.content.as_deref().unwrap_or("null");
    let body: serde_json::Value = serde_json::from_str(content).unwrap_or_default();
    if !body["upCnxState"].is_null() {
        let why = "the SMF answered about the user plane; it does not know revokeEbiList";
        return Err(SbiError::RequestFailed(why.into()));
    }
    Ok(SmContextUpdateResponse {
        n1_sm_msg: extract_binary_ref(&response, &body, "n1SmMsg").unwrap_or_default(),
        n2_sm_info: extract_binary_ref(&response, &body, "n2SmInfo").unwrap_or_default(),
        n2_sm_info_type: body["n2SmInfoType"].as_str().map(str::to_owned),
    })
}

/// #2309: the error for an SMF's non-success `response` to the SM context update
/// `what`: [`sm_context_lost`]'s, else [`status_failure`].
fn sm_context_update_failure(what: &str, response: &SbiResponse) -> SbiError {
    sm_context_lost(response).unwrap_or_else(|| status_failure(what, response))
}

/// #2309: a 404 CONTEXT_NOT_FOUND answer to an SM context update, as
/// [`SbiError::SmfRefused`]: the SMF holds no context under that reference (TS
/// 29.502 §6.1.3.3.4.2.2, §6.1.7.3), which [`sm_context_not_found`] tells apart from
/// a failure. `None` for any other answer.
///
/// Only an answer from the endpoint the AMF dialled counts, the session's own SMF
/// instance ([`SessionSmf::dial`]). When the SBI client resent the request to
/// another instance of the service (#664, `authority` set), that instance may be
/// another SMF, which never held the context: its 404 says nothing about the
/// session, which may still live at its own SMF.
fn sm_context_lost(response: &SbiResponse) -> Option<SbiError> {
    if response.status != 404 || response.header.authority.is_some() {
        return None;
    }
    let cause = problem_cause(response.http.content.as_deref());
    (cause.as_deref() == Some("CONTEXT_NOT_FOUND")).then(|| SbiError::SmfRefused {
        status: 404,
        cause,
        producer: response.http.producer_nf_instance_id(),
        n1: None,
    })
}

/// #2309 (R1 M1 on #2311): how an SMF exchange's failure `e` at `at` is logged. A
/// 404 CONTEXT_NOT_FOUND that is not taken as a lost context says why.
pub(crate) fn smf_failure_text(e: &SbiError, at: &DialledSmf) -> String {
    if !sm_context_not_found(e) || sm_context_lost_at(e, at) {
        return e.to_string();
    }
    match (at.instance.as_deref(), sm_context_producer(e)) {
        (Some(id), Some(producer)) => format!(
            "{e}; not taken as a lost context: the answer from {}:{} names SMF instance \
             {producer}, not the session's {id}",
            at.host, at.port
        ),
        (Some(id), None) => format!(
            "{e}; not taken as a lost context: the answer from {}:{} names no producer \
             (3gpp-Sbi-Producer-Id), so nothing shows it is the session's SMF instance {id}",
            at.host, at.port
        ),
        (None, _) => format!(
            "{e}; not taken as a lost context: {}:{} is not known to be the session's SMF",
            at.host, at.port
        ),
    }
}

/// #2312: the SMF instance a 404 CONTEXT_NOT_FOUND names as its producer.
fn sm_context_producer(e: &SbiError) -> Option<&str> {
    match e {
        SbiError::SmfRefused { producer, .. } => producer.as_deref(),
        _ => None,
    }
}

/// #2312: whether the SMF's answer `e` at `at` means the session's SM context is
/// lost, so the AMF releases the session locally.
///
/// It must be a 404 CONTEXT_NOT_FOUND ([`sm_context_not_found`]), and it must come
/// from the session's own SMF:
/// - a session with a recorded SMF instance: the answer's `3gpp-Sbi-Producer-Id`
///   names that instance. Only the producer can rule out another SMF that took
///   the address while the AMF's discovery cache still named the session's
///   instance there (a re-created pod's IP reused before the NRF reported the
///   move). A missing or different producer leaves it a re-activation failure,
///   as does every answer from an SMF that does not send the header;
/// - a session without one: the endpoint is the configured `SMF_SBI_ADDR`
///   target, and neither the session's record nor the discovery cache shows
///   several SMFs there ([`DialledSmf::verified`]).
pub(crate) fn sm_context_lost_at(e: &SbiError, at: &DialledSmf) -> bool {
    if !sm_context_not_found(e) {
        return false;
    }
    match at.instance.as_deref() {
        Some(id) => sm_context_producer(e).is_some_and(|p| p.eq_ignore_ascii_case(id)),
        None => at.verified,
    }
}

/// The SMF an AMF without NRF discovery dials (`SMF_SBI_ADDR`, `SMF_SBI_PORT`),
/// and the only endpoint where #2312 trusts a session without a recorded SMF
/// instance.
pub(crate) fn smf_sbi_target() -> (String, u16) {
    let host = std::env::var("SMF_SBI_ADDR").unwrap_or_else(|_| "127.0.0.1".to_string());
    let port: u16 = std::env::var("SMF_SBI_PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(7777);
    (host, port)
}

/// #2312: whether `endpoint`, as a session records it, is [`smf_sbi_target`]. The
/// host is compared case-insensitively (RFC 3986 §3.2.2) and without IPv6 brackets,
/// which [`split_authority`] drops when the endpoint is recorded.
fn is_smf_sbi_target(endpoint: &(String, u16)) -> bool {
    let (host, port) = smf_sbi_target();
    let bare = |h: &str| h.trim().trim_matches(['[', ']']).to_ascii_lowercase();
    endpoint.1 == port && bare(&endpoint.0) == bare(&host)
}

/// #2309: whether the SMF answered that it holds no such SM context (404
/// CONTEXT_NOT_FOUND). The session is gone at the SMF: an SMF that lost its state
/// (a stateless pod replacing a durable one, an `emptyDir` lost with its pod)
/// answers this for every context it held.
pub(crate) fn sm_context_not_found(e: &SbiError) -> bool {
    matches!(
        e,
        SbiError::SmfRefused { status: 404, cause: Some(c), .. } if c == "CONTEXT_NOT_FOUND"
    )
}

/// How many times a peer update (#1329: the serving-AMF updates of a takeover or a
/// restart restore) is tried before it is given up and logged.
pub(crate) const PEER_UPDATE_ATTEMPTS: u32 = 5;

/// The wait before the first retry, doubled for each further one: 1 + 2 + 4 + 8 s, so a
/// peer that is restarting itself (as the AMF's SMFs may be after a node loss) is given
/// about 15 s. Short in tests.
#[cfg(not(test))]
pub(crate) const PEER_UPDATE_FIRST_BACKOFF: std::time::Duration = std::time::Duration::from_secs(1);
#[cfg(test)]
pub(crate) const PEER_UPDATE_FIRST_BACKOFF: std::time::Duration =
    std::time::Duration::from_millis(20);

/// The longest a peer's `Retry-After` is honoured for (#1329 review): a 429 or 503
/// asking for more is retried after this, so one answer cannot park the update.
#[cfg(not(test))]
pub(crate) const PEER_UPDATE_RETRY_AFTER_CAP: std::time::Duration =
    std::time::Duration::from_secs(10);
#[cfg(test)]
pub(crate) const PEER_UPDATE_RETRY_AFTER_CAP: std::time::Duration =
    std::time::Duration::from_millis(300);

/// #1779 review M1: the error for a peer's non-success `response` to `what`,
/// [`SbiError::TokenRefused`] when the peer's OAuth2 gate refused the token.
fn token_refused(what: &str, response: &SbiResponse) -> SbiError {
    SbiError::TokenRefused {
        what: what.to_string(),
        status: response.status,
    }
}

/// The error for a peer's non-success `response` to the request `what`:
/// `"{what} returned status {status}"`, or [`SbiError::TokenRefused`] when the
/// peer's OAuth2 gate refused this AMF's token (#1779 review M1).
fn status_failure(what: &str, response: &SbiResponse) -> SbiError {
    if response.is_bearer_refusal() {
        return token_refused(what, response);
    }
    SbiError::RequestFailed(format!("{what} returned status {}", response.status))
}

/// The error for a peer's non-success `response` to the request `what`, with its
/// status, its `cause` and its `Retry-After` (delta-seconds; an HTTP-date is not parsed).
pub(crate) fn peer_status(what: &str, response: &SbiResponse) -> SbiError {
    if response.is_bearer_refusal() {
        return token_refused(what, response);
    }
    SbiError::PeerStatus {
        what: what.to_string(),
        status: response.status,
        cause: problem_cause(response.http.content.as_deref()),
        retry_after: response
            .http
            .get_header("Retry-After")
            .and_then(|v| v.trim().parse::<u64>().ok())
            .map(std::time::Duration::from_secs),
    }
}

/// How long to wait before trying a peer update again after its attempt `n`
/// (1-based) failed with `e`; `None` when it is not tried again (#1329 review):
/// - a 5xx, a 429 or a 503, and a transport failure (no answer, a timeout, no
///   endpoint) are retried, up to [`PEER_UPDATE_ATTEMPTS`] tries, after the backoff
///   (1, 2, 4, 8 s from [`PEER_UPDATE_FIRST_BACKOFF`]);
/// - a 429 or a 503 with a `Retry-After` waits that long instead, at most
///   [`PEER_UPDATE_RETRY_AFTER_CAP`];
/// - any other status (a definitive 4xx: a 404 for an SM context the SMF no longer
///   has does not change by asking again) and an answer that does not parse are not.
pub(crate) fn peer_update_retry_wait(n: u32, e: &SbiError) -> Option<std::time::Duration> {
    if n >= PEER_UPDATE_ATTEMPTS {
        return None;
    }
    let backoff = PEER_UPDATE_FIRST_BACKOFF * 2u32.saturating_pow(n.saturating_sub(1));
    let retryable_status = |status: u16| status == 429 || (500..=599).contains(&status);
    match e {
        SbiError::PeerStatus {
            status,
            retry_after,
            ..
        } => {
            if !retryable_status(*status) {
                return None;
            }
            match retry_after {
                Some(after) if matches!(status, 429 | 503) => {
                    Some((*after).min(PEER_UPDATE_RETRY_AFTER_CAP))
                }
                _ => Some(backoff),
            }
        }
        SbiError::SmfRefused { status, .. } => retryable_status(*status).then_some(backoff),
        // A 401/403 status was never retried (#1779 review M1 keeps that).
        SbiError::ResponseParseError(_)
        | SbiError::InvalidState
        | SbiError::ProducerNotNamed(_)
        | SbiError::TokenRefused { .. } => None,
        SbiError::RequestFailed(_)
        | SbiError::Timeout
        | SbiError::GatewayTimeout
        | SbiError::NfInstanceNotFound
        | SbiError::NoSmfServes { .. }
        | SbiError::ServiceNotFound(_) => Some(backoff),
    }
}

/// Log why a failed peer update `what` is not tried again after attempt `n`.
pub(crate) fn log_peer_update_given_up(what: &str, n: u32, e: &SbiError) {
    if n >= PEER_UPDATE_ATTEMPTS {
        log::warn!("{what} failed (attempt {n} of {PEER_UPDATE_ATTEMPTS}): {e}; giving up");
    } else {
        log::warn!("{what} refused definitively (attempt {n}): {e}; not retried");
    }
}

/// Run `attempt` until it succeeds, at most [`PEER_UPDATE_ATTEMPTS`] times, waiting
/// as [`peer_update_retry_wait`] says between tries (#1329 review: a failed peer
/// update is retried, not dropped, but a definitive refusal is not asked again).
/// Returns the last error.
pub(crate) async fn retry_peer_update<T, F, Fut>(what: &str, mut attempt: F) -> SbiResult<T>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = SbiResult<T>>,
{
    let mut n = 1;
    loop {
        match attempt().await {
            Ok(v) => return Ok(v),
            Err(e) => match peer_update_retry_wait(n, &e) {
                None => {
                    log_peer_update_given_up(what, n, &e);
                    return Err(e);
                }
                Some(wait) => {
                    log::warn!(
                        "{what} failed (attempt {n} of {PEER_UPDATE_ATTEMPTS}): {e}; retrying \
                         in {wait:?}"
                    );
                    tokio::time::sleep(wait).await;
                    n += 1;
                }
            },
        }
    }
}

/// #686 PR 2, an AMF change (TS 29.502 §5.2.2.3.1, Table 6.1.6.2.2-1): tell the SMF that
/// this AMF now serves the SM context. The UpdateSMContext carries the new AMF's
/// `servingNfId`, with the `smContextStatusUri`, `guami` and `servingNetwork` the table
/// makes conditional on it. The SMF's notifications and N1N2 transfers then come here
/// rather than to the AMF that failed (TS 23.501 §5.21.2.3: the new AMF updates the
/// peers).
///
/// Whether the SMF has the AMF-RESYNCHED feature.
pub async fn call_smf_update_serving_amf(
    smf: &DialledSmf,
    sm_context_ref: &str,
    serving: &serde_json::Value,
) -> SbiResult<bool> {
    let path = smf.path(sm_context_ref, "modify");
    let request =
        SbiRequest::post(&path).with_body(serving.to_string(), content_type::APPLICATION_JSON);
    let response = send_sm_context_request(smf, request)
        .await
        .map_err(|e| SbiError::RequestFailed(format!("SMF serving-AMF update failed: {e}")))?;
    if !response.is_success() {
        let what = "SMF serving-AMF update";
        return Err(sm_context_lost(&response).unwrap_or_else(|| peer_status(what, &response)));
    }
    let answer = response.http.content.as_deref().unwrap_or_default();
    let answer = serde_json::from_str(answer).unwrap_or_default();
    Ok(takes_amf_resynched(&answer))
}

/// The AMF-RESYNCHED feature of Nsmf_PDUSession (TS 29.502 Table 6.1.8-1).
const AMF_RESYNCHED: u32 = 39;

/// The features of Nsmf_PDUSession that this AMF tells an SMF: AMF-RESYNCHED.
pub(crate) const PDU_SESSION_FEATURES: &str = "4000000000";

/// Whether `answer`, the body in which an SMF names the features that it has in common with
/// this AMF, has AMF-RESYNCHED.
fn takes_amf_resynched(answer: &serde_json::Value) -> bool {
    let common = answer["supportedFeatures"].as_str().unwrap_or_default();
    nextgcore_sbi::service_list::has_feature(common, AMF_RESYNCHED)
}

/// Tell the SMF that this AMF registered the UE at the UDM again after a data loss at the UDR
/// (#3628, TS 23.527 §6.7.4, TS 29.502 §5.2.2.3.29). Should the UE wait for that at the SMF as
/// well, it has its turn there now.
pub async fn call_smf_amf_resynched(smf: &DialledSmf, sm_context_ref: &str) -> SbiResult<()> {
    let body = serde_json::json!({ "amfResynchedInd": true }).to_string();
    let request = SbiRequest::post(smf.path(sm_context_ref, "modify"))
        .with_body(body, content_type::APPLICATION_JSON);
    let response = send_sm_context_request(smf, request)
        .await
        .map_err(|e| SbiError::RequestFailed(format!("AMF-resynchronized update failed: {e}")))?;
    match response.is_success() {
        true => Ok(()),
        false => Err(peer_status("SMF AMF-resynchronized update", &response)),
    }
}

/// Tell the SMF that the UE is on another RAT type now, and where (TS 29.502 Table
/// 6.1.6.2.3-1 `ratType`).
pub(crate) async fn call_smf_rat_change(
    smf: &DialledSmf,
    sm_context_ref: &str,
    rat_type: &str,
    ue_location: Option<serde_json::Value>,
) -> SbiResult<()> {
    let mut body = serde_json::json!({ "ratType": rat_type });
    if let Some(location) = ue_location {
        body["ueLocation"] = location;
    }
    let request = SbiRequest::post(smf.path(sm_context_ref, "modify"))
        .with_body(body.to_string(), content_type::APPLICATION_JSON);
    let response = send_sm_context_request(smf, request)
        .await
        .map_err(|e| SbiError::RequestFailed(format!("RAT type update failed: {e}")))?;
    match response.is_success() {
        true => Ok(()),
        false => Err(peer_status("SMF RAT type update", &response)),
    }
}

/// Ask the SMF to re-activate a session's user plane (#518): Nsmf_PDUSession_
/// UpdateSMContext with `upCnxState: ACTIVATING` (TS 29.502 §5.2.2.3.2.2, TS 23.502
/// §4.2.3.2 step 4). Returns the `n2SmInfo` the SMF answers with -- the
/// PDUSessionResourceSetupRequestTransfer for the Initial Context Setup -- or an
/// error when the SMF refuses or answers with no N2 SM information, which the
/// caller reports in the Service Accept as a failed re-activation.
pub async fn call_smf_activate_up_connection(
    smf: &DialledSmf,
    sm_context_ref: &str,
) -> SbiResult<Vec<u8>> {
    let body = serde_json::json!({ "upCnxState": "ACTIVATING" });
    let path = smf.path(sm_context_ref, "modify");
    let request =
        SbiRequest::post(&path).with_body(body.to_string(), content_type::APPLICATION_JSON);
    let response = send_sm_context_request(smf, request)
        .await
        .map_err(|e| SbiError::RequestFailed(format!("SMF UP activation failed: {e}")))?;
    if !response.is_success() {
        return Err(sm_context_update_failure("SMF UP activation", &response));
    }
    let response_body: serde_json::Value = response
        .http
        .content
        .as_deref()
        .and_then(|c| serde_json::from_str(c).ok())
        .unwrap_or(serde_json::Value::Null);
    match extract_binary_ref(&response, &response_body, "n2SmInfo") {
        Some(n2) if !n2.is_empty() => Ok(n2),
        _ => Err(SbiError::RequestFailed(
            "SMF UP activation answered with no N2 SM information".to_string(),
        )),
    }
}

/// The largest SMF answer body the AMF reads (#1636): an N1 SM message can be at
/// most 65 535 octets (a DL NAS TRANSPORT payload container, TS 24.501
/// §9.11.3.39). An N2 SM transfer and the JSON and multipart framing around them
/// fit comfortably in the rest. A larger body is refused as an invalid response
/// while it is being read, before it is buffered whole.
pub const MAX_SMF_RESPONSE_BODY: usize = 256 * 1024;

/// The largest answer the AMF reads from a peer AMF (#1674). A UEContextTransfer
/// answer (TS 29.518 §6.1.6.2.25 `UeContextTransferRspData`) is the biggest: the
/// JSON `UeContext` (security context, MM contexts, every PDU session, event
/// subscriptions, policy associations) plus binary parts for the UE's REGISTRATION
/// REQUEST (a NAS message, at most 65 535 octets) and its UE radio capability (an
/// NGAP IE the AMF receives in an NGAP message of at most `MAX_NGAP_MSG_SIZE`).
/// 1 MiB leaves several times that for the JSON.
pub const MAX_AMF_RESPONSE_BODY: usize = 1024 * 1024;

/// The largest UDM answer the AMF reads (#1674). The biggest is the SDM
/// `AccessAndMobilitySubscriptionData` (TS 29.503 §6.1.6.2.4): S-NSSAIs (at most
/// 16 configured), RAT and core-network restrictions, and service-area and
/// forbidden-area lists of TAs, all bounded small. UECM and SDM-subscription
/// answers echo a request-sized body.
pub const MAX_UDM_RESPONSE_BODY: usize = 256 * 1024;

/// The largest PCF answer the AMF reads (#1674). An AM or UE policy association
/// (TS 29.507 §5.6.2.2 `PolicyAssociation`, TS 29.525 §5.6.2.2) is small apart from
/// its presence reporting areas, each a list of TAs, NCGIs, ECGIs or RAN nodes.
/// At about 60 octets per NCGI, 1 MiB admits more than 15 000 cells.
pub const MAX_PCF_RESPONSE_BODY: usize = 1024 * 1024;

/// The largest NRF answer the AMF reads (#1674). A discovery `SearchResult`
/// (TS 29.510 §6.2.6.2.2) with no `limit` lists every matching NF profile, each a
/// few KiB with its services. 4 MiB admits about a thousand of them.
pub const MAX_NRF_RESPONSE_BODY: usize = 4 * 1024 * 1024;

/// The largest UCMF answer the AMF reads (#1674). A `DicEntryData` (TS 29.675
/// §6.1.6.2.2) carries a UE radio capability as a binary part, which can be larger
/// than the NGAP-delivered one the AMF itself assigns from; 1 MiB.
pub const MAX_UCMF_RESPONSE_BODY: usize = 1024 * 1024;

/// The largest NWDAF answer the AMF reads (#1674). A UE mobility `AnalyticsData`
/// (TS 29.520 §5.1.6.2.2) is a list of time slots, each with a list of locations
/// and ratios; 1 MiB.
pub const MAX_NWDAF_RESPONSE_BODY: usize = 1024 * 1024;

/// The largest answer the AMF reads from every other peer (#1674): AUSF, LMF,
/// NSACF, and the consumers it notifies. Each answer is a small JSON object: a 5G
/// AKA vector or an EAP packet (at most 1 500 octets in NAS, TS 24.501 §9.11.2.2),
/// a location estimate, an admission result per S-NSSAI, or a 204 to a
/// notification.
pub const MAX_SMALL_RESPONSE_BODY: usize = 64 * 1024;

/// The response-body cap for answers from a peer of type `nf` (#1674).
pub(crate) fn max_response_body_for(nf: nextgcore_sbi::types::NfType) -> usize {
    use nextgcore_sbi::types::NfType;
    match nf {
        NfType::Smf => MAX_SMF_RESPONSE_BODY,
        NfType::Amf => MAX_AMF_RESPONSE_BODY,
        NfType::Udm => MAX_UDM_RESPONSE_BODY,
        NfType::Pcf => MAX_PCF_RESPONSE_BODY,
        NfType::Nrf => MAX_NRF_RESPONSE_BODY,
        NfType::Ucmf => MAX_UCMF_RESPONSE_BODY,
        NfType::Nwdaf => MAX_NWDAF_RESPONSE_BODY,
        _ => MAX_SMALL_RESPONSE_BODY,
    }
}

/// A client for `host:port` with the peer SBI profile and response bodies capped
/// at `max_response_body` (#1636, #1674). No OAuth2: for the NRF itself and for
/// callers that attach their own.
pub(crate) fn capped_client(host: &str, port: u16, max_response_body: usize) -> SbiClient {
    SbiClient::new(
        nextgcore_sbi::security::sbi_peer_client_config(host, port)
            .with_max_response_body(max_response_body),
    )
}

/// A client for this AMF's NRF at `nrf_uri`: the NRF client TLS (https + this
/// AMF's certificate for an https NRF URI or the production profile, #1617),
/// with response bodies capped at `max_response_body` (#1674). `None` for an
/// unparseable URI.
pub(crate) fn capped_nrf_client(nrf_uri: &str, max_response_body: usize) -> Option<SbiClient> {
    nextgcore_sbi::nrf_tls::nrf_client_config_for_uri(nrf_uri)
        .map(|config| SbiClient::new(config.with_max_response_body(max_response_body)))
}

/// A client for a peer NF of type `nf` (#1674): the peer SBI profile, OAuth2 scoped
/// to `nf` when configured, and response bodies capped at
/// [`max_response_body_for`]`(nf)`. A larger body is refused while it is read.
pub(crate) fn peer_client(nf: nextgcore_sbi::types::NfType, host: &str, port: u16) -> SbiClient {
    crate::attach_oauth2(capped_client(host, port, max_response_body_for(nf)), nf)
}

/// [`peer_client`] whose connection attempts end after `connect`.
pub(crate) fn peer_client_within(
    nf: nextgcore_sbi::types::NfType,
    host: &str,
    port: u16,
    connect: std::time::Duration,
) -> SbiClient {
    let config = nextgcore_sbi::security::sbi_peer_client_config(host, port)
        .with_max_response_body(max_response_body_for(nf))
        .with_connect_timeout(connect);
    crate::attach_oauth2(SbiClient::new(config), nf)
}

/// [`peer_client`] for a `producer`, which may be one that the SCP finds (#2931).
pub(crate) fn producer_client(producer: &Producer, nf: nextgcore_sbi::types::NfType) -> SbiClient {
    match producer {
        Producer::At(host, port) => peer_client(nf, host, *port),
        Producer::Delegated(wanted) => {
            // The host is not used.
            let config = nextgcore_sbi::security::sbi_peer_client_config("producer.invalid", 0)
                .with_max_response_body(max_response_body_for(nf));
            crate::attach_oauth2(SbiClient::delegated_with(config, wanted.clone()), nf)
        }
    }
}

/// [`producer_client`] for an AUSF or a UDM. A request that does not reach it goes only to
/// another one that serves `ue_id`, a SUPI or a SUCI (#3511).
fn client_for(producer: &Producer, nf: nextgcore_sbi::types::NfType, ue_id: &str) -> SbiClient {
    let subscriber = Subscriber::named(ue_id).at_a_udm();
    producer_client(producer, nf).with_failover_among(subscriber.instances())
}

/// `client`, of an AUSF, for the authentication of a UE that `serving` serves: the AUSF
/// compares the PLMN in the access token with the serving network name (TS 33.501 §6.1.2).
fn on_behalf_of(client: SbiClient, serving: &crate::context::PlmnId) -> SbiClient {
    client.with_token_plmns(plmn_to_name(serving).map(TokenPlmns::on_behalf_of))
}

/// `producer`, asked for by the SCP as [`on_behalf_of`] does: the SCP requests the token.
pub(crate) fn found_on_behalf_of(
    producer: &Producer,
    serving: &crate::context::PlmnId,
) -> Producer {
    match (producer, plmn_to_name(serving)) {
        (Producer::Delegated(wanted), Some(_)) => {
            let list = serde_json::json!([plmn_json(serving)]).to_string();
            Producer::Delegated(wanted.clone().with(Factor::RequesterPlmnList, list))
        }
        _ => producer.clone(),
    }
}

/// Where the producer is that gave `response`: `None` when the SCP found it and does not
/// name it.
fn answered_at(producer: &Producer, response: &SbiResponse) -> Option<(String, u16)> {
    match producer.of_answer(response) {
        Producer::At(host, port) => Some((host, port)),
        Producer::Delegated(_) => None,
    }
}

/// Where the NF of type `nf` is that made the resource of `response`. When the SCP found it,
/// the answer names it: by its address, or by its instance alone (TS 29.500 §6.10.3.4), which
/// the NRF then knows.
pub(crate) async fn made_at(
    producer: &Producer,
    response: &SbiResponse,
    nf: nextgcore_sbi::types::NfType,
    service: nextgcore_sbi::types::SbiServiceType,
) -> SbiResult<(String, u16)> {
    if let Some(at) = answered_at(producer, response) {
        return Ok(at);
    }
    if let Some(id) = response.http.producer_nf_instance_id() {
        let cached = || async { cached_instance(nf, &id).await?.endpoint_for(service) };
        if let Some(at) = cached().await {
            return Ok(at);
        }
        let wanted = [(
            "target-nf-instance-id",
            nextgcore_sbi::uri_encode::encode_query_value(&id),
        )];
        match amf_nrf_discover_qualified(nf.to_str(), service.to_name(), &wanted).await {
            Ok(()) => {
                if let Some(at) = cached().await {
                    return Ok(at);
                }
            }
            Err(e) => log::warn!("The NRF was asked for the {} {id}: {e}", nf.to_str()),
        }
    }
    log::warn!(
        "The SCP chose a {} for {}, and the answer does not name it: what it made there is lost",
        nf.to_str(),
        service.to_name()
    );
    crate::metrics::global().inc(crate::metrics::GlobalMetric::ProducerNotNamed);
    Err(SbiError::ProducerNotNamed(nf))
}

/// An SMF client: the peer's SBI profile, OAuth2 when configured, and response
/// bodies capped at [`MAX_SMF_RESPONSE_BODY`] (#1636).
fn smf_client(smf_host: &str, smf_port: u16) -> SbiClient {
    peer_client(nextgcore_sbi::types::NfType::Smf, smf_host, smf_port)
}

/// SM Context Update response from SMF (with optional N1/N2 info)
#[derive(Debug)]
pub struct SmContextUpdateResponse {
    /// N1 SM message (NAS PDU Session Modification Command) - optional
    pub n1_sm_msg: Vec<u8>,
    /// N2 SM Information (updated QoS/tunnel info for gNB) - optional
    pub n2_sm_info: Vec<u8>,
    /// The `n2SmInfoType` the SMF gave its N2 SM information (TS 29.502
    /// §6.1.6.3.12), e.g. `PDU_RES_MOD_CFM` or `PDU_RES_MOD_IND_FAIL`.
    pub n2_sm_info_type: Option<String>,
}

/// A UE-requested modification the SMF did not answer with a 2xx (#1590).
#[derive(Debug)]
pub struct SmContextUpdateRefusal {
    /// Why: the SMF unreachable, or its status.
    pub reason: String,
    /// The N1 SM information of the SMF's SmContextUpdateError (TS 29.502 §5.2.2.3.1
    /// step 2b, Table 6.1.6.2.36-1 `n1SmMsg`): its PDU SESSION MODIFICATION REJECT,
    /// with its own 5GSM cause, for the AMF to forward to the UE. `None` when the
    /// SMF gave none.
    pub n1_sm_msg: Option<Vec<u8>>,
}

/// Call SMF to update SM context with N1 SM info (UE-initiated modification)
///
/// Call the SMF with an N2 SM transfer and return what it answers (#70).
///
/// Every N2 SM container the AMF relays goes through here with its own
/// `n2SmInfoType` (#525): the removed `call_smf_update_sm_context` labelled all
/// of them `PDU_RES_SETUP_RSP`, so the SMF decoded a Modify Response, a Notify or
/// a Release Response as a Setup Response Transfer. The answer is returned
/// because some exchanges exist for it, e.g. the
/// `PathSwitchRequestAcknowledgeTransfer` or the Modify Confirm Transfer
/// (TS 29.502 §5.2.2.3.3). Before #70 the AMF never made this call at all and echoed the
/// gNB's own request transfer back to it instead.
///
/// Returns the response's `n2SmInfo` binary part, empty when the SMF sent none — which is
/// the caller's cue that it has nothing conformant to put in the acknowledge.
pub async fn call_smf_update_sm_context_n2(
    smf: &DialledSmf,
    sm_context_ref: &str,
    n2_sm_info_type: &str,
    n2_sm_info: &[u8],
    ue_location: Option<serde_json::Value>,
) -> SbiResult<SmContextUpdateResponse> {
    log::info!(
        "Calling SMF SM Context Update ({n2_sm_info_type}): ref={sm_context_ref}, \
         n2_len={}",
        n2_sm_info.len()
    );

    let mut body = serde_json::json!({
        "n2SmInfo": { "contentId": "n2SmInfo" },
        "n2SmInfoType": n2_sm_info_type,
    });
    if let Some(location) = ue_location {
        body["ueLocation"] = location;
    }

    let path = smf.path(sm_context_ref, "modify");
    let request = SbiRequest::post(&path)
        .with_body(body.to_string(), content_type::APPLICATION_JSON)
        .with_part(SbiPart::with_content(
            "n2SmInfo",
            content_type::APPLICATION_NGAP,
            bytes::Bytes::copy_from_slice(n2_sm_info),
        ));
    let response = send_sm_context_request(smf, request)
        .await
        .map_err(|e| SbiError::RequestFailed(format!("SMF update failed: {e}")))?;

    if !response.is_success() {
        return Err(sm_context_lost(&response).unwrap_or_else(|| {
            SbiError::RequestFailed(format!(
                "SMF update ({n2_sm_info_type}) returned status {}",
                response.status
            ))
        }));
    }

    let response_body: serde_json::Value = response
        .http
        .content
        .as_deref()
        .and_then(|c| serde_json::from_str(c).ok())
        .unwrap_or(serde_json::Value::Null);
    let n2_sm_info = extract_binary_ref(&response, &response_body, "n2SmInfo").unwrap_or_default();
    // #582: an answer may carry an N1 SM container too -- a PDU Session Release Command
    // for a session the NG-RAN reported released (TS 23.502 §4.3.4.2 step 3a). It was
    // dropped here, so the AMF could never deliver it.
    let n1_sm_msg = extract_binary_ref(&response, &response_body, "n1SmMsg").unwrap_or_default();

    log::info!(
        "SMF SM Context Updated ({n2_sm_info_type}): ref={sm_context_ref}, \
         answered n1_len={} n2_len={}",
        n1_sm_msg.len(),
        n2_sm_info.len()
    );
    let n2_sm_info_type = response_body["n2SmInfoType"].as_str().map(str::to_owned);
    Ok(SmContextUpdateResponse {
        n1_sm_msg,
        n2_sm_info,
        n2_sm_info_type,
    })
}

/// #582: relay a UE's 5GSM message that answers an SMF procedure -- a PDU Session
/// Release Complete (TS 23.502 §4.3.4.2 step 10) -- as an UpdateSMContext carrying ONLY
/// the N1 container (TS 29.502 §5.2.2.3.2), which the SMF dispatches on the 5GSM type.
pub async fn call_smf_update_sm_context_n1_only(
    smf: &DialledSmf,
    sm_context_ref: &str,
    n1_sm_msg: &[u8],
) -> SbiResult<()> {
    call_smf_update_sm_context_n1_at(smf, sm_context_ref, n1_sm_msg, None)
        .await
        .map(|_| ())
}

/// [`call_smf_update_sm_context_n1_only`] with the UE's User Location Information as
/// `ueLocation` (TS 29.502 SmContextUpdateData), when the AMF has it: TS 23.502
/// §4.3.3.2 step 11 forwards the N1 SM container "and User Location Information
/// received from the AN" (#1465).
///
/// Returns the `n1SmMsg` the SMF answered with, empty when it sent none (#1471: a
/// 5GSM STATUS or a REMOTE UE REPORT RESPONSE for the UE).
pub async fn call_smf_update_sm_context_n1_at(
    smf: &DialledSmf,
    sm_context_ref: &str,
    n1_sm_msg: &[u8],
    ue_location: Option<serde_json::Value>,
) -> SbiResult<Vec<u8>> {
    let mut body = serde_json::json!({ "n1SmMsg": { "contentId": "n1SmMsg" } });
    if let Some(loc) = ue_location {
        body["ueLocation"] = loc;
    }
    let path = smf.path(sm_context_ref, "modify");
    let request = SbiRequest::post(&path)
        .with_body(body.to_string(), content_type::APPLICATION_JSON)
        .with_part(SbiPart::with_content(
            "n1SmMsg",
            content_type::APPLICATION_5GNAS,
            bytes::Bytes::copy_from_slice(n1_sm_msg),
        ));
    let response = send_sm_context_request(smf, request)
        .await
        .map_err(|e| SbiError::RequestFailed(format!("SMF update (N1) failed: {e}")))?;
    if !response.is_success() {
        return Err(status_failure("SMF update (N1)", &response));
    }
    let response_body: serde_json::Value = response
        .http
        .content
        .as_deref()
        .and_then(|c| serde_json::from_str(c).ok())
        .unwrap_or_else(|| serde_json::json!({}));
    let n1_answer = extract_binary_ref(&response, &response_body, "n1SmMsg").unwrap_or_default();
    log::info!(
        "SMF SM Context Updated (N1 only): ref={sm_context_ref}, status {}, n1_len={}",
        response.status,
        n1_answer.len()
    );
    Ok(n1_answer)
}

/// Sends POST /nsmf-pdusession/v1/sm-contexts/{ref}/modify with N1 SM info
/// from UE's PDU Session Modification Request. Returns updated N1+N2 from SMF.
pub async fn call_smf_update_sm_context_with_n1(
    smf: &DialledSmf,
    sm_context_ref: &str,
    n1_sm_msg: &[u8],
) -> Result<SmContextUpdateResponse, SmContextUpdateRefusal> {
    log::info!(
        "Calling SMF SM Context Update (N1): ref={}, n1_len={}",
        sm_context_ref,
        n1_sm_msg.len()
    );
    // UE-initiated modification: the UE's N1 container is carried as a
    // multipart/related 5gnas binary part referenced by RefToBinaryData
    // (smfd-02).
    let body = serde_json::json!({
        "n1SmMsg": { "contentId": "n1SmMsg" },
        "n2SmInfoType": "PDU_RES_MOD_REQ"
    });
    update_sm_context_with_ue_n1(smf, sm_context_ref, n1_sm_msg, body).await
}

/// Forward a UE's PDU SESSION RELEASE REQUEST to its SMF (#1637): an
/// Nsmf_PDUSession_UpdateSMContext with the N1 SM container and the User Location
/// Information (TS 23.502 §4.3.4.2 step 1a, `23502-k20.txt`; TS 29.502 §5.2.2.3.1).
/// The SMF answers the PDU SESSION RELEASE COMMAND, and, when the user plane is
/// active, the N2 PDU Session Resource Release Command Transfer (`PDU_RES_REL_CMD`,
/// step 3a). A refusal carries its PDU SESSION RELEASE REJECT (TS 24.501 §6.4.3.4).
pub async fn call_smf_update_sm_context_release_request(
    smf: &DialledSmf,
    sm_context_ref: &str,
    n1_sm_msg: &[u8],
    ue_location: Option<serde_json::Value>,
) -> Result<SmContextUpdateResponse, SmContextUpdateRefusal> {
    log::info!(
        "Calling SMF SM Context Update (UE release request): ref={sm_context_ref}, n1_len={}",
        n1_sm_msg.len()
    );
    let mut body = serde_json::json!({ "n1SmMsg": { "contentId": "n1SmMsg" } });
    if let Some(loc) = ue_location {
        body["ueLocation"] = loc;
    }
    update_sm_context_with_ue_n1(smf, sm_context_ref, n1_sm_msg, body).await
}

/// POST `/sm-contexts/{ref}/modify` with `body` and the UE's `n1_sm_msg` as its
/// `n1SmMsg` part. The answer's N1 and N2 SM information on a 2xx; on a 4xx/5xx,
/// the SmContextUpdateError's N1, if any (#1590).
async fn update_sm_context_with_ue_n1(
    smf: &DialledSmf,
    sm_context_ref: &str,
    n1_sm_msg: &[u8],
    body: serde_json::Value,
) -> Result<SmContextUpdateResponse, SmContextUpdateRefusal> {
    let path = smf.path(sm_context_ref, "modify");
    let request = SbiRequest::post(&path)
        .with_body(body.to_string(), content_type::APPLICATION_JSON)
        .with_part(SbiPart::with_content(
            "n1SmMsg",
            content_type::APPLICATION_5GNAS,
            bytes::Bytes::copy_from_slice(n1_sm_msg),
        ));
    let response =
        send_sm_context_request(smf, request)
            .await
            .map_err(|e| SmContextUpdateRefusal {
                reason: format!("SMF update failed: {e}"),
                n1_sm_msg: None,
            })?;

    let response_body: serde_json::Value = response
        .http
        .content
        .as_deref()
        .and_then(|c| serde_json::from_str(c).ok())
        .unwrap_or_else(|| serde_json::json!({}));

    if !response.is_success() {
        // #1590, TS 29.502 §5.2.2.3.1 step 2b: a 4xx/5xx SmContextUpdateError carries
        // "N1 SM information, if the SMF needs and can return a response to the UE":
        // its reject, whose 5GSM cause is the SMF's to set.
        let n1_sm_msg =
            extract_binary_ref(&response, &response_body, "n1SmMsg").filter(|n1| !n1.is_empty());
        return Err(SmContextUpdateRefusal {
            reason: format!("SMF update returned status {}", response.status),
            n1_sm_msg,
        });
    }

    // The SMF's N1 and N2: multipart binary parts or legacy base64-in-JSON.
    let n1_sm_msg = extract_binary_ref(&response, &response_body, "n1SmMsg").unwrap_or_default();
    let n2_sm_info = extract_binary_ref(&response, &response_body, "n2SmInfo").unwrap_or_default();

    log::info!(
        "SMF SM Context Updated (N1): ref={sm_context_ref}, n1_len={}, n2_len={}",
        n1_sm_msg.len(),
        n2_sm_info.len()
    );

    let n2_sm_info_type = response_body["n2SmInfoType"].as_str().map(str::to_owned);
    Ok(SmContextUpdateResponse {
        n1_sm_msg,
        n2_sm_info,
        n2_sm_info_type,
    })
}

/// Release an SM context via SMF SBI
///
/// Sends POST /nsmf-pdusession/v1/sm-contexts/{ref}/release to SMF,
/// which triggers PFCP Session Deletion to UPF.
pub async fn call_smf_release_sm_context(smf: &DialledSmf, sm_context_ref: &str) -> SbiResult<()> {
    call_smf_release_sm_context_for(smf, sm_context_ref, "REL_DUE_TO_UE_REQUEST").await
}

/// [`call_smf_release_sm_context`] with the `cause` of the release (TS 29.502 §6.1.6.3.8).
pub async fn call_smf_release_sm_context_for(
    smf: &DialledSmf,
    sm_context_ref: &str,
    cause: &str,
) -> SbiResult<()> {
    log::info!("Calling SMF SM Context Release: ref={sm_context_ref}, cause={cause}");
    release_sm_context(smf, sm_context_ref, serde_json::json!({ "cause": cause })).await
}

/// Release the SM context at the I-SMF or V-SMF that another one replaces, or that is not
/// needed any more, and nothing beyond it (TS 29.502 §5.2.2.4.1): the PDU session goes on.
pub async fn call_smf_release_replaced_sm_context(
    smf: &DialledSmf,
    sm_context_ref: &str,
) -> SbiResult<()> {
    log::info!("Calling SMF SM Context Release: ref={sm_context_ref}, this SMF only");
    // Which of the two it is, the AMF does not record: each applies to its own kind.
    let body = serde_json::json!({ "vsmfReleaseOnly": true, "ismfReleaseOnly": true });
    release_sm_context(smf, sm_context_ref, body).await
}

async fn release_sm_context(
    smf: &DialledSmf,
    sm_context_ref: &str,
    body: serde_json::Value,
) -> SbiResult<()> {
    let path = smf.path(sm_context_ref, "release");
    let response = send_sm_context_request(
        smf,
        SbiRequest::post(&path).with_body(body.to_string(), content_type::APPLICATION_JSON),
    )
    .await
    .map_err(|e| SbiError::RequestFailed(format!("SMF release failed: {e}")))?;

    if !response.is_success() {
        return Err(status_failure("SMF release", &response));
    }

    log::info!("SMF SM Context Released: ref={sm_context_ref}");
    Ok(())
}

/// Retrieve a session's **EPS PDN connection** from the SMF for an N26 context transfer
/// (#347, TS 29.502 §5.2.2.6, TS 23.502 §4.11.1.3.2 steps 5a/5c).
///
/// # This endpoint had no AMF caller
///
/// #78 built `POST /nsmf-pdusession/v1/sm-contexts/{ref}/retrieve` in smfd and #117 made
/// it name the assigned EBI, but `grep -rn "sm_context_retrieve\|SmContextRetrieve"` over
/// `bins/nextgcore-amfd/src` returned **nothing** at `0dc01e4`. The producer existed and
/// the consumer did not — the "correct but unreachable" shape seen from the other side: a
/// conformant response nobody ever asked for.
///
/// # Why the AMF must ask rather than answer from its own state
///
/// TS 23.502 §4.11.1.3.2 step 5c (`23502-k20.txt:22079-22091`) has the **SMF+PGW-C**
/// return the mapped EPS bearer contexts — *"PGW-C control plane tunnel information of the
/// PDN connection corresponding to the PDU session, EBI for each EPS bearer, PGW-U tunnel
/// information for each EPS bearer and EPS QoS parameters for each EPS bearer"*. The AMF
/// holds none of it: it knows a PDU session's id, DNN and S-NSSAI, and nothing about the
/// PGW-C's S5/S8 endpoint. TS 29.274 Table 7.3.6-3 NOTE 5 (`29274-j60.txt:20980-20983`)
/// closes the loop — the source AMF *"shall transparently transfer the MME/SGSN/AMF UE EPS
/// PDN Connections IE received from the SMF"*.
///
/// Returns the decoded `ueEpsPdnConnection` octets. `Ok(None)` means the SMF answered but
/// the member was absent or an empty string, which TS 29.502 §6.1.6.2.27
/// (`29502-k00.txt:20360-20366`) makes the legal answer for a request that asked for
/// something else — the caller treats it as "this session is not transferable" rather than
/// as a failure.
pub async fn call_smf_retrieve_sm_context(
    smf: &DialledSmf,
    sm_context_ref: &str,
) -> SbiResult<Option<Vec<u8>>> {
    use base64::Engine as _;

    log::info!("Calling SMF SM Context Retrieve for N26 transfer: ref={sm_context_ref}");

    // `smContextType: "EPS_PDN_CONNECTION"` asks for exactly the member this leg needs.
    // §6.1.6.2.27 makes `ueEpsPdnConnection` the answer when the type is absent OR names
    // the EPS PDN connection, so naming it is redundant against this tree's SMF but correct
    // against the spec and any other SMF — and it records at the call site which of the
    // three possible answers this caller expects.
    let body = serde_json::json!({ "smContextType": "EPS_PDN_CONNECTION" });

    let path = smf.path(sm_context_ref, "retrieve");
    let response = send_sm_context_request(
        smf,
        SbiRequest::post(&path).with_body(body.to_string(), content_type::APPLICATION_JSON),
    )
    .await
    .map_err(|e| SbiError::RequestFailed(format!("SMF retrieve failed: {e}")))?;

    if !response.is_success() {
        return Err(status_failure("SMF retrieve", &response));
    }

    let Some(content) = response.http.content.as_deref() else {
        return Err(SbiError::RequestFailed(
            "SMF retrieve answered success with an empty body; SmContextRetrievedData makes              ueEpsPdnConnection a REQUIRED member (TS 29.502 §6.1.6.2.27), so an empty body              is not a conformant answer"
                .to_string(),
        ));
    };
    let parsed: serde_json::Value = serde_json::from_str(content)
        .map_err(|e| SbiError::RequestFailed(format!("SMF retrieve body is not JSON: {e}")))?;

    let Some(encoded) = parsed
        .get("ueEpsPdnConnection")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty())
    else {
        log::info!(
            "SMF retrieve for ref={sm_context_ref} carries no ueEpsPdnConnection: this PDU \
             session has no EPS PDN connection to transfer, so it is excluded from the \
             Context Response (TS 23.502 §4.11.1.3.2 step 5a)"
        );
        return Ok(None);
    };

    // `EpsPdnCnxContainer` is an OpenAPI `byte`, i.e. base64 (`29502-k00.txt:24142`).
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .map_err(|e| {
            SbiError::RequestFailed(format!("ueEpsPdnConnection is not valid base64: {e}"))
        })?;

    log::info!(
        "SMF retrieve for ref={sm_context_ref} returned a {}-octet EPS PDN connection \
         container",
        decoded.len()
    );
    Ok(Some(decoded))
}

// ============================================================================
// AUSF SBI Client Functions
// ============================================================================

/// How the AUSF has the UE authenticated (`authType`, TS 29.509 §6.1.6.3.3).
pub enum AusfAuthentication {
    /// `5G_AKA`
    Aka(AusfAuthResponse),
    /// `EAP_AKA_PRIME`
    Eap(EapSession),
}

impl AusfAuthentication {
    /// The `authCtxId` of the authentication at the AUSF that answered.
    pub fn auth_ctx_id(&self) -> &str {
        match self {
            Self::Aka(vector) => &vector.auth_ctx_id,
            Self::Eap(session) => &session.auth_ctx_id,
        }
    }
}

/// An EAP session at the AUSF that authenticates a UE, and its first EAP-Request.
pub struct EapSession {
    /// The `authCtxId` of the session.
    pub auth_ctx_id: String,
    pub request: Vec<u8>,
}

/// What the AUSF answers to an EAP-Response (TS 29.509 §5.2.2.2.3).
pub enum EapSessionAnswer {
    /// Another EAP-Request for the UE, in this session or in the one it names.
    Request {
        request: Vec<u8>,
        auth_ctx_id: Option<String>,
    },
    /// AUTHENTICATION_SUCCESS or AUTHENTICATION_FAILURE, with its EAP packet.
    Result(AusfConfirmResponse),
}

/// Authentication vector of 5G-AKA
pub struct AusfAuthResponse {
    /// RAND (16 bytes)
    pub rand: [u8; 16],
    /// AUTN (16 bytes)
    pub autn: [u8; 16],
    /// HXRES* (16 bytes)
    pub hxres_star: [u8; 16],
    /// Auth context ID (for 5G-AKA confirmation)
    pub auth_ctx_id: String,
}

/// Call AUSF to authenticate UE with optional resynchronization info
/// (POST /nausf-auth/v1/ue-authentications with resynchronizationInfo,
/// TS 29.509 Section 5.2.2.2.2 / TS 24.501 Section 5.4.1.3.7 case e: SQN failure).
///
/// `resync` carries (RAND, AUTS) from the UE's Authentication Failure
/// (cause #21 "synch failure", Authentication failure parameter IE).
///
/// Also returns the AUSF that answered: only that one can go on with the authentication.
pub async fn call_ausf_authenticate_with_resync(
    ausf: &Producer,
    suci: &str,
    serving_network_name: &str,
    serving: &crate::context::PlmnId,
    resync: Option<([u8; 16], [u8; 14])>,
) -> SbiResult<(AusfAuthentication, (String, u16))> {
    log::info!(
        "Calling AUSF authenticate: {ausf:?}, SUCI={ue}, SNN={serving_network_name}, resync={}",
        resync.is_some(),
        ue = log_ue(&suci)
    );

    let ausf = &found_on_behalf_of(ausf, serving);
    let client = client_for(ausf, nextgcore_sbi::types::NfType::Ausf, suci);
    let client = on_behalf_of(client, serving);

    let mut body = serde_json::json!({
        "supiOrSuci": suci,
        "servingNetworkName": serving_network_name
    });
    if let Some((rand, auts)) = resync {
        body["resynchronizationInfo"] = serde_json::json!({
            "rand": hex::encode(rand),
            "auts": hex::encode(auts),
        });
    }

    let response = client
        .post_json("/nausf-auth/v1/ue-authentications", &body)
        .await
        .map_err(|e| SbiError::RequestFailed(format!("AUSF request failed: {e}")))?;

    if !response.is_success() {
        return Err(peer_status("AUSF", &response));
    }
    let ausf = answered_at(ausf, &response).ok_or_else(|| {
        SbiError::ResponseParseError("the SCP does not name the AUSF that answered".to_string())
    })?;

    let response_body: serde_json::Value = match &response.http.content {
        Some(content) => serde_json::from_str(content)
            .map_err(|e| SbiError::ResponseParseError(format!("Invalid JSON: {e}")))?,
        None => {
            return Err(SbiError::ResponseParseError(
                "Empty response body".to_string(),
            ))
        }
    };

    // Extract auth data
    let auth_data = &response_body["5gAuthData"];

    match response_body["authType"].as_str() {
        // Without one, only 5G-AKA data is what it can be.
        Some("5G_AKA") | None => {}
        Some("EAP_AKA_PRIME") => {
            let request = eap_packet_of(auth_data, EAP_REQUEST)?;
            let auth_ctx_id = match eap_session_link(&response_body)? {
                Some(id) => id,
                None => response
                    .http
                    .get_header("location")
                    .and_then(|location| auth_ctx_id_in(location))
                    .ok_or_else(|| no_eap_session("the AUSF names no EAP session"))?,
            };
            log::info!(
                "AUSF auth response: EAP-AKA', EAP-Request {} of {} octets",
                request[1],
                request.len()
            );
            let session = EapSession {
                auth_ctx_id,
                request,
            };
            return Ok((AusfAuthentication::Eap(session), ausf));
        }
        Some(other) => {
            return Err(SbiError::ResponseParseError(format!(
                "authType {other:?} is not supported"
            )))
        }
    }

    let rand = hex_to_16bytes(auth_data["rand"].as_str().unwrap_or(""))
        .map_err(|e| SbiError::ResponseParseError(format!("Invalid RAND: {e}")))?;
    let autn = hex_to_16bytes(auth_data["autn"].as_str().unwrap_or(""))
        .map_err(|e| SbiError::ResponseParseError(format!("Invalid AUTN: {e}")))?;
    let hxres_star = hex_to_16bytes(auth_data["hxresStar"].as_str().unwrap_or(""))
        .map_err(|e| SbiError::ResponseParseError(format!("Invalid HXRES*: {e}")))?;

    // Extract auth context ID from Location header
    let auth_ctx_id = response
        .http
        .headers
        .get("location")
        .and_then(|loc| loc.rsplit('/').next().map(|s| s.to_string()))
        .unwrap_or_else(|| "1".to_string());

    // Authentication vector material (RAND, AUTN) is never logged, not even a prefix.
    log::info!("AUSF auth response: ctx_id={auth_ctx_id}");

    let vector = AusfAuthResponse {
        rand,
        autn,
        hxres_star,
        auth_ctx_id,
    };
    Ok((AusfAuthentication::Aka(vector), ausf))
}

/// The EAP codes (RFC 3748 §4).
pub(crate) const EAP_REQUEST: u8 = 1;
pub(crate) const EAP_RESPONSE: u8 = 2;
const EAP_SUCCESS: u8 = 3;
const EAP_FAILURE: u8 = 4;
/// The longest EAP packet the EAP message IE takes (TS 24.501 §9.11.2.2).
const MAX_EAP_PACKET: usize = 1500;

/// The code and the identifier of `packet`, if it is an EAP packet that fits the EAP
/// message IE. What follows its length is padding (RFC 3748 §4.1).
pub(crate) fn eap_header(packet: &[u8]) -> Option<(u8, u8)> {
    let [code, identifier, high, low, ..] = *packet else {
        return None;
    };
    let length = usize::from(u16::from_be_bytes([high, low]));
    ((4..=packet.len()).contains(&length) && packet.len() <= MAX_EAP_PACKET)
        .then_some((code, identifier))
}

/// The errors about an EAP session say what is wrong and never quote the answer, which
/// can hold the KSEAF.
fn no_eap_session(what: &str) -> SbiError {
    SbiError::ResponseParseError(what.to_string())
}

/// The EAP packet in an `EapPayload` (base64), which is to have the code `code`.
fn eap_packet_of(payload: &serde_json::Value, code: u8) -> SbiResult<Vec<u8>> {
    payload
        .as_str()
        .and_then(|p| base64::engine::general_purpose::STANDARD.decode(p).ok())
        .filter(|p| eap_header(p).is_some_and(|(c, _)| c == code))
        .ok_or_else(|| no_eap_session("the EAP packet in the AUSF's answer is not the expected"))
}

/// The `authCtxId` in the URI of a UE authentication or of its `eap-session`. Only this is
/// taken from what the AUSF names: requests go to the AUSF that answered, whatever
/// authority the URI has.
fn auth_ctx_id_in(uri: &str) -> Option<String> {
    let id = uri
        .strip_suffix("/eap-session")
        .unwrap_or(uri)
        .rsplit_once("/ue-authentications/")?
        .1;
    let unreserved = |b: u8| b.is_ascii_alphanumeric() || b"-_.~".contains(&b);
    (!id.is_empty() && id != "." && id != ".." && id.bytes().all(unreserved))
        .then(|| id.to_string())
}

/// The `authCtxId` in the `eap-session` link of `body`; `None` if it has no such link.
fn eap_session_link(body: &serde_json::Value) -> SbiResult<Option<String>> {
    // A `LinksValueSchema` is one link or an array of them.
    let link = match &body["_links"]["eap-session"] {
        serde_json::Value::Null => return Ok(None),
        serde_json::Value::Array(links) => links.first().unwrap_or(&serde_json::Value::Null),
        link => link,
    };
    link["href"]
        .as_str()
        .filter(|href| href.ends_with("/eap-session"))
        .and_then(auth_ctx_id_in)
        .map(Some)
        .ok_or_else(|| no_eap_session("the AUSF's eap-session link is not one"))
}

/// Give the AUSF of an EAP session the UE's EAP-Response as it is, or `None` if the UE
/// answered without one
/// (POST /nausf-auth/v1/ue-authentications/{authCtxId}/eap-session).
pub async fn call_ausf_eap_session(
    (ausf_host, ausf_port): (&str, u16),
    serving: &crate::context::PlmnId,
    auth_ctx_id: &str,
    eap_response: Option<&[u8]>,
) -> SbiResult<EapSessionAnswer> {
    let client = peer_client(nextgcore_sbi::types::NfType::Ausf, ausf_host, ausf_port);
    let client = on_behalf_of(client, serving);
    let payload = eap_response.map(|p| base64::engine::general_purpose::STANDARD.encode(p));
    let path = format!("/nausf-auth/v1/ue-authentications/{auth_ctx_id}/eap-session");
    let response = client
        .post_json(&path, &serde_json::json!({ "eapPayload": payload }))
        .await
        .map_err(|e| SbiError::RequestFailed(format!("AUSF EAP session failed: {e}")))?;
    if !response.is_success() {
        return Err(peer_status("AUSF EAP session", &response));
    }
    let body: serde_json::Value = response
        .http
        .content
        .as_deref()
        .and_then(|content| serde_json::from_str(content).ok())
        .ok_or_else(|| no_eap_session("the AUSF's answer has no JSON body"))?;

    let success = match body["authResult"].as_str() {
        Some("AUTHENTICATION_SUCCESS") => true,
        Some("AUTHENTICATION_FAILURE") => false,
        Some("AUTHENTICATION_ONGOING") | None => {
            return Ok(EapSessionAnswer::Request {
                request: eap_packet_of(&body["eapPayload"], EAP_REQUEST)?,
                auth_ctx_id: eap_session_link(&body)?,
            })
        }
        Some(_) => return Err(no_eap_session("no valid authResult")),
    };
    let code = if success { EAP_SUCCESS } else { EAP_FAILURE };
    let eap_message = Some(eap_packet_of(&body["eapPayload"], code)?);
    let mut kseaf = [0u8; 32];
    if success {
        hex::decode_to_slice(body["kSeaf"].as_str().unwrap_or(""), &mut kseaf)
            .map_err(|_| no_eap_session("no valid KSEAF"))?;
    }
    log::info!("AUSF EAP session: success={success}");
    Ok(EapSessionAnswer::Result(AusfConfirmResponse {
        success,
        kseaf,
        supi: body["supi"].as_str().map(str::to_string),
        eap_message,
    }))
}

/// The result of an authentication: the AUSF's 5G-AKA confirmation response, or its final
/// answer in an EAP session
pub struct AusfConfirmResponse {
    /// AUTHENTICATION_SUCCESS; false is AUTHENTICATION_FAILURE.
    pub success: bool,
    /// KSEAF (32 bytes), of a success
    pub kseaf: [u8; 32],
    /// SUPI
    pub supi: Option<String>,
    /// The EAP-Success or EAP-Failure for the UE, of an EAP session
    pub eap_message: Option<Vec<u8>>,
}

/// Have the AUSF remove the result of an authentication, at the UDM too
/// (DELETE /nausf-auth/v1/ue-authentications/{authCtxId}/5g-aka-confirmation, or
/// `/eap-session`). Without a body (TS 29.509 §5.2.2.2.5, §5.2.2.2.6). 404: it is gone.
pub async fn call_ausf_remove_result(
    ausf_host: &str,
    ausf_port: u16,
    serving: &crate::context::PlmnId,
    auth_ctx_id: &str,
    eap: bool,
) -> SbiResult<()> {
    let client = peer_client(nextgcore_sbi::types::NfType::Ausf, ausf_host, ausf_port);
    let client = on_behalf_of(client, serving);
    let method = if eap {
        "eap-session"
    } else {
        "5g-aka-confirmation"
    };
    let response = client
        .delete(&format!(
            "/nausf-auth/v1/ue-authentications/{auth_ctx_id}/{method}"
        ))
        .await
        .map_err(|e| SbiError::RequestFailed(format!("AUSF result removal failed: {e}")))?;
    if !response.is_success() && response.status != 404 {
        return Err(peer_status("AUSF result removal", &response));
    }
    Ok(())
}

/// Call AUSF for 5G-AKA confirmation (PUT /nausf-auth/v1/ue-authentications/{id}/5g-aka-confirmation)
pub async fn call_ausf_5g_aka_confirm(
    ausf_host: &str,
    ausf_port: u16,
    serving: &crate::context::PlmnId,
    auth_ctx_id: &str,
    res_star: &[u8; 16],
) -> SbiResult<AusfConfirmResponse> {
    // RES* is authentication material: never logged, not even a prefix.
    log::info!("Calling AUSF 5G-AKA confirmation: ctx_id={auth_ctx_id}");

    let client = peer_client(nextgcore_sbi::types::NfType::Ausf, ausf_host, ausf_port);
    let client = on_behalf_of(client, serving);

    let body = serde_json::json!({
        "resStar": hex::encode(res_star)
    });

    let path = format!("/nausf-auth/v1/ue-authentications/{auth_ctx_id}/5g-aka-confirmation");
    let response = client
        .put_json(&path, &body)
        .await
        .map_err(|e| SbiError::RequestFailed(format!("AUSF confirmation failed: {e}")))?;

    if !response.is_success() {
        return Err(peer_status("AUSF confirmation", &response));
    }

    let response_body: serde_json::Value = match &response.http.content {
        Some(content) => serde_json::from_str(content)
            .map_err(|e| SbiError::ResponseParseError(format!("Invalid JSON: {e}")))?,
        None => {
            return Err(SbiError::ResponseParseError(
                "Empty response body".to_string(),
            ))
        }
    };

    // Only AUTHENTICATION_FAILURE says that the UE failed (TS 29.509 §6.1.6.3.4).
    let success = match response_body["authResult"].as_str() {
        Some("AUTHENTICATION_SUCCESS") => true,
        Some("AUTHENTICATION_FAILURE") => false,
        _ => {
            return Err(SbiError::ResponseParseError(
                "no valid authResult".to_string(),
            ))
        }
    };

    let mut kseaf = [0u8; 32];
    if success {
        // Without it there is nothing to derive the UE's keys from. Its value is not named.
        hex::decode_to_slice(response_body["kseaf"].as_str().unwrap_or(""), &mut kseaf)
            .map_err(|_| SbiError::ResponseParseError("no valid KSEAF".to_string()))?;
    }

    let supi = response_body["supi"].as_str().map(|s| s.to_string());

    log::info!("AUSF 5G-AKA confirmation: success={success}");

    Ok(AusfConfirmResponse {
        success,
        kseaf,
        supi,
        eap_message: None,
    })
}

// ============================================================================
// UDM / PCF SBI Client Functions (registration procedure, TS 23.502 4.2.2.2.2)
// ============================================================================

/// Async NF endpoint resolution: SbiContext discovery cache first, env fallback.
///
/// Unlike `resolve_nf_endpoint`, this is safe to call from async context
/// (no `Handle::block_on`).
pub async fn resolve_nf_endpoint_async(service_type: SbiServiceType) -> SbiResult<(String, u16)> {
    resolve_nf_endpoint_of(service_type, Subscriber::default()).await
}

/// Nothing answers there: a request to it fails at once.
const NOWHERE: (&str, u16) = ("127.0.0.1", 0);

/// [`resolve_nf_endpoint_async`], for an AUSF or a UDM that serves `subscriber` (#3511). When
/// the NRF knows only others it is [`NOWHERE`].
async fn resolve_nf_endpoint_of(
    service_type: SbiServiceType,
    subscriber: Subscriber<'_>,
) -> SbiResult<(String, u16)> {
    // #1974: the AUSF endpoint is process-global; see `test_support::AUSF_ENV_LOCK`.
    #[cfg(test)]
    if matches!(service_type, SbiServiceType::NausfAuth) {
        crate::test_support::assert_ausf_env_lock_held();
    }
    let (nextgcore_service_type, env_addr, env_port, default_port) = match service_type {
        SbiServiceType::NausfAuth => (
            nextgcore_sbi::types::SbiServiceType::NausfAuth,
            "AUSF_SBI_ADDR",
            "AUSF_SBI_PORT",
            7777u16,
        ),
        SbiServiceType::NudmUecm => (
            nextgcore_sbi::types::SbiServiceType::NudmUecm,
            "UDM_SBI_ADDR",
            "UDM_SBI_PORT",
            7777,
        ),
        SbiServiceType::NudmSdm => (
            nextgcore_sbi::types::SbiServiceType::NudmSdm,
            "UDM_SBI_ADDR",
            "UDM_SBI_PORT",
            7777,
        ),
        SbiServiceType::NsmfPdusession => (
            nextgcore_sbi::types::SbiServiceType::NsmfPdusession,
            "SMF_SBI_ADDR",
            "SMF_SBI_PORT",
            7777,
        ),
        SbiServiceType::NnssfNsselection => (
            nextgcore_sbi::types::SbiServiceType::NnssfNsselection,
            "NSSF_SBI_ADDR",
            "NSSF_SBI_PORT",
            7777,
        ),
        SbiServiceType::NnssfNssaiavailability => (
            nextgcore_sbi::types::SbiServiceType::NnssfNssaiavailability,
            "NSSF_SBI_ADDR",
            "NSSF_SBI_PORT",
            7777,
        ),
        SbiServiceType::NpcfAmPolicyControl => (
            nextgcore_sbi::types::SbiServiceType::NpcfAmPolicyControl,
            "PCF_SBI_ADDR",
            "PCF_SBI_PORT",
            7777,
        ),
        SbiServiceType::NnsacfNsac => (
            nextgcore_sbi::types::SbiServiceType::NnsacfNsac,
            "NSACF_SBI_ADDR",
            "NSACF_SBI_PORT",
            7777,
        ),
        _ => return Err(SbiError::ServiceNotFound(format!("{service_type:?}"))),
    };

    let sbi_ctx = global_context();
    // Held-down instances come last (#664), so `first()` is a peer that has not just
    // failed whenever one exists. #2919: every AMF takes the same NSACF, whose counts
    // are over all of them (TS 29.536); other producers share the load by capacity.
    let among = match service_type {
        SbiServiceType::NnsacfNsac => nextgcore_sbi::selection::Among::Fixed,
        _ => nextgcore_sbi::selection::Among::ByCapacity,
    };
    let endpoint_from_cache = |instances: &[NfInstance]| {
        let found = match service_type {
            SbiServiceType::NausfAuth => subscriber.ausf_of(instances),
            _ => instances.iter().find(|nf| subscriber.is_served_at(nf)),
        };
        found?.endpoint_for(nextgcore_service_type)
    };

    // Cache miss: perform on-demand NRF discovery (TS 29.510 §5.3.2) for this
    // exact service and re-check. Without this, an NF that registered with the
    // NRF after this AMF populated its cache (e.g. the NSACF) was never found
    // and the resolver silently fell back to env/localhost — which is how
    // slice admission control ended up permanently degrade-open in the E2E.
    let target_nf_type = match service_type {
        SbiServiceType::NausfAuth => "AUSF",
        SbiServiceType::NudmUecm | SbiServiceType::NudmSdm => "UDM",
        SbiServiceType::NsmfPdusession => "SMF",
        SbiServiceType::NnssfNsselection | SbiServiceType::NnssfNssaiavailability => "NSSF",
        SbiServiceType::NpcfAmPolicyControl => "PCF",
        SbiServiceType::NnsacfNsac => "NSACF",
        _ => "",
    };
    let any = subscriber.at_a_udm();
    let known = || sbi_ctx.find_nf_instances_by_service_among(nextgcore_service_type, among);
    let usable =
        |nf: &NfInstance| any.is_served_at(nf) && nf.endpoint_for(nextgcore_service_type).is_some();
    // The NRF leaves out of a profile the services that were not asked for, and its answer
    // replaces the known profiles: a search for one service of the NSSF would lose the other.
    let services = match target_nf_type {
        "NSSF" => "nnssf-nsselection,nnssf-nssaiavailability",
        _ => service_type.service_name(),
    };
    let search = || async {
        if let Err(e) = amf_nrf_discover(target_nf_type, services).await {
            log::debug!("{target_nf_type} discovery failed: {e}");
        }
    };
    // #3511: a SUCI comes from a UE that is not authenticated yet.
    static SEARCHES: [SearchAgain; 3] = [const { SearchAgain::new() }; 3];
    let searches = match target_nf_type {
        "AUSF" => &SEARCHES[0],
        "UDM" => &SEARCHES[1],
        _ => &SEARCHES[2],
    };
    let instances = searches.unless_served(known, usable, search).await;
    if let Some(ep) = endpoint_from_cache(&instances) {
        return Ok(ep);
    }
    if !instances.is_empty() && !instances.iter().any(|nf| any.is_served_at(nf)) {
        let known = instances.len();
        log::warn!("none of the {known} known {target_nf_type}s serves the subscriber");
        return Ok((NOWHERE.0.to_string(), NOWHERE.1));
    }

    configured_endpoint(env_addr, env_port, default_port).ok_or(SbiError::NfInstanceNotFound)
}

/// A producer of `service` when the SCP does the discovery (#2931) and `service` is one that
/// this AMF leaves to it; `None` when the AMF selects the producer itself.
pub(crate) fn found_by_the_scp(service: SbiServiceType) -> Option<Producer> {
    found_by_the_scp_for(service, Subscriber::default())
}

/// [`found_by_the_scp`], one that serves `subscriber`.
fn found_by_the_scp_for(service: SbiServiceType, subscriber: Subscriber<'_>) -> Option<Producer> {
    use nextgcore_sbi::types::{NfType, SbiServiceType as Service};
    let (nf, service) = match service {
        SbiServiceType::NausfAuth => (NfType::Ausf, Service::NausfAuth),
        SbiServiceType::NudmUecm => (NfType::Udm, Service::NudmUecm),
        SbiServiceType::NudmSdm => (NfType::Udm, Service::NudmSdm),
        SbiServiceType::NnssfNsselection => (NfType::Nssf, Service::NnssfNsselection),
        SbiServiceType::NnssfNssaiavailability => (NfType::Nssf, Service::NnssfNssaiavailability),
        SbiServiceType::NpcfAmPolicyControl => (NfType::Pcf, Service::NpcfAmPolicyControl),
        _ => return None,
    };
    let wanted = wanted_from_the_scp(nf, service)?;
    // Any AUSF of the network can serve the default Routing Indicator (TS 23.501 §6.3.4). The
    // NRF would leave out each that lists only others.
    Some(Producer::Delegated(subscriber.at_a_udm().add_to(wanted)))
}

/// What the SCP is asked for when it does the discovery (#2931); `None` when this AMF does.
pub(crate) fn wanted_from_the_scp(
    nf: nextgcore_sbi::types::NfType,
    service: nextgcore_sbi::types::SbiServiceType,
) -> Option<nextgcore_sbi::delegated::Wanted> {
    nextgcore_sbi::delegated::delegates().then(|| {
        // The SCP is told who asks, also when this AMF registers with no NRF.
        nextgcore_sbi::nf_instance_id::nf_instance_id(nextgcore_sbi::types::NfType::Amf);
        nextgcore_sbi::delegated::Wanted::new(nf, service)
    })
}

/// The PCF for the UE policy association of a UE (TS 29.525), whose AM policy association is
/// at `am_pcf`: the same one, unless this AMF finds its PCFs itself.
pub(crate) async fn ue_policy_pcf(am_pcf: Option<(String, u16)>) -> Producer {
    use nextgcore_sbi::types::{NfType, SbiServiceType as Service};
    match (
        wanted_from_the_scp(NfType::Pcf, Service::NpcfUePolicyControl),
        am_pcf,
    ) {
        (Some(_), Some((host, port))) => Producer::At(host, port),
        (Some(wanted), None) => Producer::Delegated(wanted),
        (None, _) => {
            // The same PCF that serves AM policy: TS 29.525 and TS 29.507 are two services of
            // one NF, and this build has no separate UE-policy PCF.
            let any = resolve_nf_endpoint_async(SbiServiceType::NpcfAmPolicyControl);
            let (host, port) = any
                .await
                .unwrap_or_else(|_| ("127.0.0.1".to_string(), 7777));
            Producer::At(host, port)
        }
    }
}

/// A producer of `service`: one that the SCP finds, or as [`resolve_nf_endpoint_async`].
pub(crate) async fn producer(service: SbiServiceType) -> SbiResult<Producer> {
    producer_for(service, "").await
}

/// [`producer`], an AUSF or a UDM that serves `ue_id`, a SUPI or a SUCI (#3511).
pub(crate) async fn producer_for(service: SbiServiceType, ue_id: &str) -> SbiResult<Producer> {
    let subscriber = Subscriber::named(ue_id);
    if let Some(found) = found_by_the_scp_for(service, subscriber) {
        return Ok(found);
    }
    let (host, port) = resolve_nf_endpoint_of(service, subscriber).await?;
    Ok(Producer::At(host, port))
}

/// Where the data of `supi` can be restored (#3567): each known UDM of its group that has
/// `service`, the one to take first at the front. The NRF is asked again as `searches` allows.
pub(crate) async fn udms_for(
    service: SbiServiceType,
    supi: &str,
    searches: &SearchAgain,
) -> Vec<Place> {
    let subscriber = Subscriber::named(supi);
    if found_by_the_scp_for(service, subscriber).is_some() {
        return vec![Place::Scp];
    }
    let of_sbi = match service {
        SbiServiceType::NudmSdm => nextgcore_sbi::types::SbiServiceType::NudmSdm,
        _ => nextgcore_sbi::types::SbiServiceType::NudmUecm,
    };
    let by_capacity = nextgcore_sbi::selection::Among::ByCapacity;
    let sbi = global_context();
    let known = || sbi.find_nf_instances_by_service_among(of_sbi, by_capacity);
    let any = subscriber.at_a_udm();
    let serves = |nf: &NfInstance| any.is_served_at(nf) && nf.endpoint_for(of_sbi).is_some();
    let search = || async {
        if let Err(e) = amf_nrf_discover("UDM", service.service_name()).await {
            log::debug!("UDM discovery failed: {e}");
        }
    };
    let known = searches.unless_served_lately(known, serves, search).await;
    if known.is_empty() && std::env::var_os("UDM_SBI_ADDR").is_some() {
        return vec![Place::Configured];
    }
    let serving = known.into_iter().filter(serves);
    serving.map(|nf| Place::Nf(nf.id)).collect()
}

/// Ask the NRF for the UDMs also when some are known.
pub(crate) async fn renew_udms() {
    let search = Box::pin(amf_nrf_discover("UDM", "nudm-uecm"));
    match tokio::time::timeout(std::time::Duration::from_secs(2), search).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => log::debug!("UDM discovery failed: {e}"),
        Err(_) => log::debug!("UDM discovery failed: no answer"),
    }
}

/// The producer of `service` at a place of [`udms_for`].
pub(crate) async fn udm_at(
    place: &Place,
    service: SbiServiceType,
    supi: &str,
) -> SbiResult<Producer> {
    let of_sbi = match service {
        SbiServiceType::NudmSdm => nextgcore_sbi::types::SbiServiceType::NudmSdm,
        _ => nextgcore_sbi::types::SbiServiceType::NudmUecm,
    };
    if let Place::Nf(id) = place {
        let udm = global_context().get_nf_instance(id).await;
        if let Some((host, port)) = udm.and_then(|udm| udm.endpoint_for(of_sbi)) {
            return Ok(Producer::At(host, port));
        }
    }
    // Another NF of the network can have this service.
    match producer_for(service, supi).await? {
        Producer::At(_, port) if port == NOWHERE.1 => Err(SbiError::NfInstanceNotFound),
        found => Ok(found),
    }
}

/// The UDM for requests of `service` about `supi` after others went to `udm`: the same one,
/// unless the SCP finds it.
pub(crate) fn same_udm(udm: &Producer, service: SbiServiceType, supi: &str) -> Producer {
    match (udm, found_by_the_scp_for(service, Subscriber::named(supi))) {
        (Producer::Delegated(_), Some(found)) => found,
        _ => udm.clone(),
    }
}

/// The PCF that holds a policy association: the one `recorded` with it, else one
/// selected now (#2919: a selection may give another PCF each time).
pub(crate) async fn policy_pcf(recorded: Option<(String, u16)>) -> SbiResult<(String, u16)> {
    match recorded {
        Some(pcf) => Ok(pcf),
        None => resolve_nf_endpoint_async(SbiServiceType::NpcfAmPolicyControl).await,
    }
}

/// Whether a discovered PCF is at `pcf` and has not just failed.
pub(crate) async fn pcf_is_usable(pcf: &(String, u16)) -> bool {
    let service = nextgcore_sbi::types::SbiServiceType::NpcfAmPolicyControl;
    let ctx = global_context();
    !ctx.endpoint_held_down(&pcf.0, pcf.1)
        && ctx
            .find_nf_instances_by_service(service)
            .await
            .iter()
            .any(|i| i.endpoint_for(service).as_ref() == Some(pcf))
}

// ============================================================================
// Inter-AMF Namf_Communication consumer (#352, TS 29.518 §5.2.2.2.1)
// ============================================================================

/// Locate the AMF that issued `guti`, by the GUAMI the GUTI contains (#352).
///
/// # Why this is not an arm of [`resolve_nf_endpoint_async`]
///
/// That resolver answers "where is *an* NF of this type", which is the right
/// question for the AUSF, UDM, SMF, PCF and NSACF — any instance that serves the
/// subscriber will do. It is the **wrong** question here. There is exactly one AMF that
/// holds this UE's context, and `find_nf_instances_by_service` returns
/// `instances.first()`, i.e. an arbitrary one. Fetching a UE context from the
/// wrong AMF would import another subscriber's MM context under this UE's
/// identity, which is strictly worse than not transferring at all.
///
/// That is the #92 defect from the other end: a consumer that could not identify
/// *which* AMF a GUAMI named fell back to whichever the NRF listed first.
///
/// # How the GUAMI is recovered
///
/// From the GUTI itself, with no round trip. TS 23.003 §2.10
/// (`23003-k00.txt:2479`) defines `<5G-GUTI> = <GUAMI><5G-TMSI>` where
/// `<GUAMI> = <MCC><MNC><AMF Identifier>` — so a 5G-GUTI *contains* the identity
/// of the AMF that allocated it. This is what TS 23.502 §4.2.2.2.2 step 4 means
/// by "The new AMF determines the old AMF using the UE's 5G-GUTI"
/// (`23502-k20.txt:3973`).
///
/// # Why the answer is verified rather than trusted
///
/// The query carries the conformant `guami` discovery parameter
/// (`TS29510_Nnrf_NFDiscovery.yaml:237`, "Guami used to search for an appropriate
/// AMF"), so against a conformant NRF the filtering is server-side. This tree's
/// own `nrfd` does **not** implement that filter — its `DiscoveryQuery` has no
/// `guami` field and `nf_info_for_type` inspects only `udmInfo`/`udrInfo`/
/// `ausfInfo` — so it answers with every registered AMF. The returned profiles are
/// therefore re-checked against `amfInfo.guamiList` here. Against a conformant NRF
/// the check is a no-op; against this one it is what makes the selection correct.
///
/// Fails closed: no GUAMI match means `None`, and the caller falls back to
/// identifying the UE by SUCI.
pub async fn discover_peer_amf_by_guami(guti: &crate::context::Guti5gs) -> Option<(String, u16)> {
    let wanted = guami_json(&crate::context::Guami {
        plmn_id: guti.plmn_id.clone(),
        amf_id: crate::context::AmfId {
            region: guti.amf_region_id,
            set: guti.amf_set_id,
            pointer: guti.amf_pointer,
        },
    });

    let sbi_ctx = global_context();
    // The AMF must not transfer a context from ITSELF. `served_guami` is checked
    // by the caller (`registration_request_from_old_amf`), so reaching here means
    // the GUAMI is foreign — but the NRF cache also holds this AMF's own profile,
    // so the instance-id comparison below is the second guard.
    let own_instance_id = sbi_ctx.get_self_instance().await.map(|inst| inst.id);

    if let Some(ep) = peer_amf_from_nrf(&wanted, own_instance_id.as_deref()).await {
        return Some(ep);
    }

    // No NRF, or an NRF that knows no matching AMF: the configured peer. This is
    // the addressless fallback a two-AMF bring-up without an NRF needs, and it is
    // consulted AFTER discovery and logged when used, so it cannot silently stand
    // in for discovery in a deployment that has one.
    let host = std::env::var("AMF_PEER_SBI_ADDR").ok()?;
    let port = std::env::var("AMF_PEER_SBI_PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(7777);
    log::info!(
        "Peer AMF for GUAMI {wanted} not discoverable via the NRF; using the configured \
         AMF_PEER_SBI_ADDR={host}:{port}"
    );
    Some((host, port))
}

/// The NRF half of [`discover_peer_amf_by_guami`]: query by `guami`, then select
/// the profile whose `amfInfo.guamiList` actually contains it.
async fn peer_amf_from_nrf(
    wanted_guami: &serde_json::Value,
    own_instance_id: Option<&str>,
) -> Option<(String, u16)> {
    let sbi_ctx = global_context();
    let nrf_uri = sbi_ctx.get_nrf_uri().await?;
    let client = capped_nrf_client(&nrf_uri, MAX_NRF_RESPONSE_BODY)?;

    // `guami` is a JSON-valued query parameter (`content: application/json` in
    // TS 29.510), so it is percent-encoded rather than interpolated raw — `{`, `"`
    // and `:` all make `Uri::parse` reject the assembled URI (#101). Through the
    // SHARED query encoder, not a local one: the `+`-for-space form encoding would
    // be wrong here, which is the distinction `uri_encode`'s module docs pin.
    let guami_param = nextgcore_sbi::uri_encode::encode_query_value(&wanted_guami.to_string());
    let path = format!(
        "/nnrf-disc/v1/nf-instances?target-nf-type=AMF&requester-nf-type=AMF\
         &service-names={}&guami={guami_param}",
        service_name::NAMF_COMM
    );

    let response = client.get(&path).await.ok()?;
    if response.status != 200 {
        log::warn!(
            "Peer-AMF discovery returned status {} for GUAMI {wanted_guami}",
            response.status
        );
        return None;
    }
    let json: serde_json::Value =
        serde_json::from_str(response.http.content.as_deref().unwrap_or("")).ok()?;
    let instances = json.get("nfInstances")?.as_array()?;

    for inst in instances {
        if let (Some(id), Some(own)) = (
            inst.get("nfInstanceId").and_then(|v| v.as_str()),
            own_instance_id,
        ) {
            if id == own {
                continue;
            }
        }
        let serves_it = inst
            .get("amfInfo")
            .and_then(|i| i.get("guamiList"))
            .and_then(|l| l.as_array())
            .is_some_and(|held| held.iter().any(|h| guami_json_eq(h, wanted_guami)));
        if !serves_it {
            continue;
        }
        if let Some(ep) = namf_comm_endpoint(inst) {
            log::info!(
                "Peer AMF for GUAMI {wanted_guami} discovered at {}:{} (instance {})",
                ep.0,
                ep.1,
                inst.get("nfInstanceId")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown")
            );
            return Some(ep);
        }
    }
    log::warn!(
        "No discovered AMF declares GUAMI {wanted_guami} in amfInfo.guamiList ({} candidate(s) \
         examined); refusing to guess which AMF holds the UE context",
        instances.len()
    );
    None
}

/// GUAMI equality over the TS 29.571 `Guami` JSON shape (plmnId + amfId).
///
/// `amfId` is hex, so it is compared case-insensitively — the OpenAPI permits
/// either case and a peer rendering `CAFE00` names the same AMF as one rendering
/// `cafe00`. Mirrors `nrfd`'s own `guami_eq` (`nrfd/src/sbi_path.rs:1081`); not
/// shared with it because the two daemons have no common crate for SBI JSON
/// predicates and inventing one for a 6-line comparison is the larger change.
fn guami_json_eq(a: &serde_json::Value, b: &serde_json::Value) -> bool {
    let amf_id = |v: &serde_json::Value| {
        v.get("amfId")
            .and_then(|x| x.as_str())
            .map(str::to_ascii_lowercase)
    };
    let plmn = |v: &serde_json::Value, k: &str| {
        v.get("plmnId")
            .and_then(|p| p.get(k))
            .and_then(|x| x.as_str())
            .map(str::to_string)
    };
    // A GUAMI missing its amfId identifies no AMF, so it must not match anything
    // — including another GUAMI that is also missing it.
    amf_id(a).is_some()
        && amf_id(a) == amf_id(b)
        && plmn(a, "mcc").is_some()
        && plmn(a, "mcc") == plmn(b, "mcc")
        && plmn(a, "mnc") == plmn(b, "mnc")
}

/// The `namf-comm` (host, port) of one discovered NF profile.
pub(crate) fn namf_comm_endpoint(inst: &serde_json::Value) -> Option<(String, u16)> {
    let services = inst.get("nfServices")?.as_array()?;
    let svc = services.iter().find(|s| {
        s.get("serviceName")
            .and_then(|v| v.as_str())
            .is_some_and(|n| n.eq_ignore_ascii_case(service_name::NAMF_COMM))
    })?;
    // #1324: the endpoint's IPv4 or IPv6 address, else the NF's (IPv4, IPv6, FQDN).
    let port = nextgcore_sbi::nf_addressing::service_port(Some(svc)).unwrap_or(7777);
    let host = nextgcore_sbi::nf_addressing::service_host(inst, Some(svc))?;
    Some((host, port))
}

/// What the old AMF returned for a `UEContextTransfer` (#352).
///
/// Only the members this AMF acts on are lifted out; `ue_context` keeps the whole
/// `UeContext` so nothing received is silently dropped. The PDU-session contexts
/// are carried but NOT re-established — see the ceiling in
/// `specs/fix-amfd-inter-amf-context-transfer-consumer.md`.
#[derive(Debug, Clone)]
pub struct UeContextTransferResponse {
    /// The UE's SUPI, which is the point of the whole exchange: the target AMF
    /// had only a 5G-GUTI (TS 23.502 §4.2.2.2.2 step 5).
    pub supi: Option<String>,
    /// PEI, when the source AMF held one.
    pub pei: Option<String>,
    /// PDU session IDs the source AMF reported as established.
    pub pdu_session_ids: Vec<u8>,
    /// The complete `UeContext` object, for logging and for the members this AMF
    /// does not yet act on.
    pub ue_context: serde_json::Value,
}

/// `Namf_Communication_UEContextTransfer` toward the OLD AMF
/// (TS 29.518 §5.2.2.2.1, TS 23.502 §4.2.2.2.2 step 4).
///
/// `POST {peer}/namf-comm/v1/ue-contexts/{5g-guti-…}/transfer`, where the path
/// component is the UE's 5G-GUTI: §5.2.2.2.1.1 (`29518-k00.txt:2321`) requires the
/// resource to be "identified by UE's 5G-GUTI", and the target AMF has no SUPI at
/// this point in the procedure — obtaining it is what the call is for.
///
/// `reason` is `INIT_REG` or `MOBI_REG` per §5.2.2.2.1.1: "the NF Service
/// Consumer … shall set the reason attribute to "INIT_REG" or "MOBI_REG" and
/// include the integrity protected registration request message which triggered
/// the UE context transfer in the content" (`:2334`).
///
/// The Registration Request travels as a `multipart/related` binary part whose
/// `contentId` the JSON root references, which is how TS 29.500 §6.1.2.3 carries
/// N1 material and what this tree's own producer requires
/// (`namf_server.rs` `handle_ue_context_transfer` rejects a `MOBI_REG` whose
/// `regRequest.n1MessageContent.contentId` names no part).
pub async fn call_amf_ue_context_transfer(
    peer_host: &str,
    peer_port: u16,
    guti: &crate::context::Guti5gs,
    reason: &str,
    access_type: &str,
    registration_request: Option<&[u8]>,
) -> SbiResult<UeContextTransferResponse> {
    let ue_context_id = guti.to_context_id();
    log::info!(
        "Calling UEContextTransfer on peer AMF {peer_host}:{peer_port} for {ue} \
         (reason={reason}, accessType={access_type})",
        ue = log_ue(&ue_context_id)
    );

    let client = peer_client(nextgcore_sbi::types::NfType::Amf, peer_host, peer_port);

    let mut body = serde_json::json!({
        "reason": reason,
        "accessType": access_type,
    });
    let mut request = SbiRequest::post(format!(
        "/namf-comm/v1/ue-contexts/{ue_context_id}/transfer"
    ));
    if let Some(nas) = registration_request {
        const REG_REQUEST_CONTENT_ID: &str = "regRequest";
        body["regRequest"] = serde_json::json!({
            "n1MessageClass": "5GMM",
            "n1MessageContent": { "contentId": REG_REQUEST_CONTENT_ID },
        });
        request = request.with_part(nextgcore_sbi::message::SbiPart::with_content(
            REG_REQUEST_CONTENT_ID,
            "application/vnd.3gpp.5gnas",
            bytes::Bytes::copy_from_slice(nas),
        ));
    }
    let request = request
        .with_json_body(&body)
        .map_err(|e| SbiError::RequestFailed(format!("UEContextTransfer body: {e}")))?;

    let response = client
        .send_request(request)
        .await
        .map_err(|e| SbiError::RequestFailed(format!("UEContextTransfer request failed: {e}")))?;

    if !response.is_success() {
        // 403 INTEGRITY_CHECK_FAIL is the old AMF's verdict on the Registration
        // Request MAC (§5.2.2.2.1.1 step 2a) and is NOT second-guessed here: only
        // the old AMF holds the security context the MAC was computed under.
        return Err(SbiError::RequestFailed(format!(
            "peer AMF returned status {} for UEContextTransfer",
            response.status
        )));
    }

    let body: serde_json::Value =
        serde_json::from_str(response.http.content.as_deref().unwrap_or("")).map_err(|e| {
            SbiError::ResponseParseError(format!("UEContextTransfer response is not JSON: {e}"))
        })?;
    let ue_context = body
        .get("ueContext")
        .cloned()
        // §5.2.2.2.1.1 case b) permits a response carrying ONLY `supi`, so an
        // absent `ueContext` is a protocol error rather than a thin-but-valid one.
        .ok_or_else(|| {
            SbiError::ResponseParseError(
                "UeContextTransferRspData carries no ueContext".to_string(),
            )
        })?;

    let pdu_session_ids = ue_context
        .get("sessionContextList")
        .and_then(|v| v.as_array())
        .map(|list| {
            list.iter()
                .filter_map(|s| s.get("pduSessionId").and_then(|v| v.as_u64()))
                .filter_map(|p| u8::try_from(p).ok())
                .collect()
        })
        .unwrap_or_default();

    Ok(UeContextTransferResponse {
        supi: ue_context
            .get("supi")
            .and_then(|v| v.as_str())
            .map(str::to_string),
        pei: ue_context
            .get("pei")
            .and_then(|v| v.as_str())
            .map(str::to_string),
        pdu_session_ids,
        ue_context,
    })
}

/// `Namf_Communication_RegistrationStatusUpdate` toward the OLD AMF
/// (TS 29.518 §5.2.2.2.2, TS 23.502 §4.2.2.2.2 step 10).
///
/// `POST {peer}/namf-comm/v1/ue-contexts/{5g-guti-…}/transfer-update`. This is the
/// half that makes the transfer a transaction rather than a read: TS 23.502 step 5
/// has the old AMF "start an implementation specific (guard) timer for the UE
/// context" (`23502-k20.txt:4039`), so without this call the old AMF holds the
/// context until that timer expires and never learns whether the UE actually
/// registered elsewhere.
///
/// `transferred` false sends `NOT_TRANSFERRED`, which tells the old AMF to KEEP
/// the context — the correct outcome when registration at this AMF failed after
/// the fetch, and the reason this takes a flag rather than always reporting
/// success. `to_release` is the PDU sessions that do not go on here.
pub async fn call_amf_registration_status_update(
    peer_host: &str,
    peer_port: u16,
    guti: &crate::context::Guti5gs,
    transferred: bool,
    to_release: &[u8],
) -> SbiResult<()> {
    let ue_context_id = guti.to_context_id();
    let status = if transferred {
        "TRANSFERRED"
    } else {
        "NOT_TRANSFERRED"
    };
    log::info!(
        "Calling RegistrationStatusUpdate on peer AMF {peer_host}:{peer_port} for \
         {ue} (transferStatus={status})",
        ue = log_ue(&ue_context_id)
    );

    let mut body = serde_json::json!({ "transferStatus": status });
    if transferred {
        // This AMF creates its own policy associations at every registration, so the old
        // ones are not used any more, whichever PCF holds them.
        body["pcfReselectedInd"] = serde_json::json!(true);
        if !to_release.is_empty() {
            body["toReleaseSessionList"] = serde_json::json!(to_release);
        }
    }

    // #1820: its own, short request timeout, so an update queued behind one to an
    // unreachable old AMF waits [`REGISTRATION_STATUS_UPDATE_TIMEOUT`], not the
    // 30 s client default.
    let client = crate::attach_oauth2(
        SbiClient::new(
            nextgcore_sbi::security::sbi_peer_client_config(peer_host, peer_port)
                .with_max_response_body(max_response_body_for(nextgcore_sbi::types::NfType::Amf))
                .with_connect_timeout(REGISTRATION_STATUS_UPDATE_TIMEOUT)
                .with_request_timeout(REGISTRATION_STATUS_UPDATE_TIMEOUT),
        ),
        nextgcore_sbi::types::NfType::Amf,
    );

    // #1820: a transport failure or timeout is `RequestFailed` (the old AMF may or
    // may not have the request), and an answer that is not a 2xx is `PeerStatus`
    // (it answered, so it did not apply it late), so the caller can tell them apart.
    let response = client
        .post_json(
            &format!("/namf-comm/v1/ue-contexts/{ue_context_id}/transfer-update"),
            &body,
        )
        .await
        .map_err(|e| {
            SbiError::RequestFailed(format!("RegistrationStatusUpdate request failed: {e}"))
        })?;

    if !response.is_success() {
        return Err(SbiError::PeerStatus {
            what: "RegistrationStatusUpdate".to_string(),
            status: response.status,
            cause: None,
            retry_after: None,
        });
    }
    Ok(())
}

/// #1820: the connect and request timeout of a RegistrationStatusUpdate.
#[cfg(not(test))]
pub(crate) const REGISTRATION_STATUS_UPDATE_TIMEOUT: std::time::Duration =
    std::time::Duration::from_secs(5);
#[cfg(test)]
pub(crate) const REGISTRATION_STATUS_UPDATE_TIMEOUT: std::time::Duration =
    std::time::Duration::from_millis(1000);

// ============================================================================
// Nlmf_Location consumer (#74, TS 29.518 §5.5.2.2 / TS 23.273 §6.1)
// ============================================================================

/// Whether `provide-pos-info` drives the LMF (default ON).
///
/// `AMF_NAMF_LOC_LMF=off` (also `0`/`false`, case-insensitive) restores the pre-#74
/// answer: the stored NGAP cell identity with no LMF round trip. A runtime env switch
/// rather than the cargo feature #74 suggests, because a feature-gated branch is
/// outside `cargo test --workspace` — the CI gate — so it would ship unexercised.
/// Mirrors [`ue_policy_assoc_enabled`] exactly, including the pure classifier.
pub fn namf_loc_lmf_enabled() -> bool {
    namf_loc_lmf_enabled_value(std::env::var("AMF_NAMF_LOC_LMF").ok().as_deref())
}

/// Pure classifier behind [`namf_loc_lmf_enabled`] (env-free for tests).
fn namf_loc_lmf_enabled_value(value: Option<&str>) -> bool {
    !matches!(
        value.map(str::trim).map(str::to_ascii_lowercase).as_deref(),
        Some("off") | Some("0") | Some("false")
    )
}

/// Resolve an LMF endpoint: NRF discovery first, then the configured fallback.
///
/// Not an arm of [`resolve_nf_endpoint_async`] only because that function's match
/// enumerates *this crate's* local `SbiServiceType`, which has no LMF variant; the
/// shape — cache, on-demand discovery, env fallback — is the same and deliberately
/// so.
///
/// `LMF_SBI_ADDR` is the addressless fallback a bring-up with no NRF needs. It is
/// consulted AFTER discovery and logged when used, so it cannot silently stand in for
/// discovery in a deployment that has an NRF.
///
/// `pub` so `tests/lmf_discovery.rs` can drive the real resolution against a
/// stand-in NRF (#938); nothing outside this crate calls it in production.
#[doc(hidden)]
pub async fn resolve_lmf_endpoint() -> Option<(String, u16)> {
    resolve_lmf_endpoint_for(None).await
}

/// What the AMF knows of the target UE that an LMF's served area is matched
/// against (TS 23.273 §5.1, #997): its TAI, its access type, and the LCS client type
/// of the request.
#[doc(hidden)]
#[derive(Debug, Clone)]
pub struct LmfSelectionInput {
    pub mcc: String,
    pub mnc: String,
    /// The TAC, 24 bits.
    pub tac: u32,
    /// `3GPP_ACCESS` or `NON_3GPP_ACCESS` (TS 29.571 `AccessType`).
    pub access_type: &'static str,
    /// The serving AN node type, `GNB` or `NG_ENB` (TS 29.510 `AnNodeType`).
    pub an_node_type: &'static str,
    /// The RAT type, `NR` or `EUTRA` (TS 29.571 `RatType`).
    pub rat_type: &'static str,
    /// The request's `ExternalClientType`, when it named one.
    pub client_type: Option<String>,
}

impl LmfSelectionInput {
    /// The UE's current TAI and access type, the RAT of the node serving it
    /// (`serving_rat`: an ng-eNB is E-UTRA, TS 38.300 §4.1), and `client_type` from
    /// the request.
    pub fn for_ue(
        ue: &AmfUe,
        serving_rat: crate::context::RatType,
        client_type: Option<String>,
    ) -> Self {
        let (an_node_type, rat_type) = match serving_rat {
            crate::context::RatType::Eutra => ("NG_ENB", "EUTRA"),
            _ => ("GNB", "NR"),
        };
        Self {
            an_node_type,
            rat_type,
            mcc: ue.nr_tai.plmn_id.mcc(),
            mnc: ue.nr_tai.plmn_id.mnc(),
            tac: ue.nr_tai.tac & 0x00FF_FFFF,
            // 0 is the unset default, which this AMF treats as 3GPP access throughout.
            access_type: if ue.access_type == 2 {
                "NON_3GPP_ACCESS"
            } else {
                "3GPP_ACCESS"
            },
            client_type,
        }
    }

    /// The `Tai` JSON (TS 29.571 §5.4.4.4): the `tai` discovery parameter.
    fn tai_json(&self) -> serde_json::Value {
        serde_json::json!({
            "plmnId": { "mcc": self.mcc, "mnc": self.mnc },
            "tac": crate::namf_server::tac_hex(self.tac),
        })
    }
}

/// The RAT of the NG-RAN node serving `ue`: the RAT its live record's association
/// set up with (NR when unknown, #997 review m2).
pub(crate) fn serving_rat_type(ue: &AmfUe) -> crate::context::RatType {
    crate::context::amf_self()
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .serving_rat_of_ue(ue.id)
}

/// Does `info` (an `LmfInfo`, `SmfInfo` or `NsagInfo`) serve the tracking area `tac` of the PLMN
/// `(mcc, mnc)`, by its `taiList` and `taiRangeList`? Without both it serves "any TAI in the
/// serving network" (TS 29.510 §6.1.6.2.12, §6.1.6.2.46). A `nid` (an SNPN, TS 29.571) is not
/// compared.
pub(crate) fn info_serves_tai(
    info: &serde_json::Value,
    (mcc, mnc): (&str, &str),
    tac: u32,
) -> bool {
    // An empty list is as an absent one: each has at least one entry (cardinality 1..N).
    let list = |name: &str| {
        let list = info.get(name).and_then(|v| v.as_array());
        list.filter(|l| !l.is_empty())
    };
    let of_plmn = |tai: &serde_json::Value| {
        let part = |name: &str| tai["plmnId"][name].as_str();
        part("mcc") == Some(mcc) && part("mnc") == Some(mnc)
    };
    let (tais, ranges) = (list("taiList"), list("taiRangeList"));
    if tais.is_none() && ranges.is_none() {
        return true;
    }
    let in_list = |t: &serde_json::Value| of_plmn(t) && parse_tac(t.get("tac")) == Some(tac);
    let in_range = |r: &serde_json::Value| {
        let tacs = r.get("tacRangeList").and_then(|v| v.as_array());
        of_plmn(r) && tacs.is_some_and(|l| l.iter().any(|x| tac_range_contains(x, tac)))
    };
    tais.is_some_and(|l| l.iter().any(in_list)) || ranges.is_some_and(|l| l.iter().any(in_range))
}

/// A 2- or 3-octet TAC string (TS 29.571 `Tac`) as a number.
pub(crate) fn parse_tac(tac: Option<&serde_json::Value>) -> Option<u32> {
    let t = tac?.as_str()?;
    if !(t.len() == 4 || t.len() == 6) {
        return None;
    }
    u32::from_str_radix(t, 16).ok()
}

/// Does a `TacRange` (TS 29.510 §6.1.6.2.28) contain `tac`? `start`/`end` compare as
/// numbers. A `pattern` (an ECMA-262 expression) is understood in the shape TS
/// 29.510's own example uses, `^<hex prefix>[0-9a-fA-F]{n}$`; any other pattern
/// matches nothing here, and the NRF, which evaluates it when asked with `tai`, still
/// lists the LMF.
fn tac_range_contains(range: &serde_json::Value, tac: u32) -> bool {
    if let (Some(start), Some(end)) = (parse_tac(range.get("start")), parse_tac(range.get("end"))) {
        return (start..=end).contains(&tac);
    }
    let Some(pattern) = range.get("pattern").and_then(|v| v.as_str()) else {
        return false;
    };
    let Some(body) = pattern.strip_prefix('^').and_then(|p| p.strip_suffix('$')) else {
        return false;
    };
    let split = body
        .find(|c: char| !c.is_ascii_hexdigit())
        .unwrap_or(body.len());
    let (prefix, rest) = body.split_at(split);
    let wild = if rest.is_empty() {
        0
    } else {
        match rest
            .strip_prefix("[0-9a-fA-F]")
            .or_else(|| rest.strip_prefix("[0-9A-Fa-f]"))
            .and_then(|r| r.strip_prefix('{'))
            .and_then(|r| r.strip_suffix('}'))
            .and_then(|n| n.parse::<usize>().ok())
        {
            Some(n) => n,
            None => return false,
        }
    };
    let digits = prefix.len() + wild;
    if digits != 4 && digits != 6 {
        return false;
    }
    let tac_str = format!("{tac:0digits$X}");
    tac_str.len() == digits && tac_str[..prefix.len()].eq_ignore_ascii_case(prefix)
}

/// Does this LMF profile serve the UE (TS 29.510 §6.1.6.2.46 `LmfInfo`)? An absent
/// `lmfInfo`, and each absent member of it, means "no restriction".
fn lmf_serves(instance: &NfInstance, sel: &LmfSelectionInput) -> bool {
    let Some(info) = instance.lmf_info.as_ref() else {
        return true;
    };
    let lists = |name: &str, want: &str| {
        info.get(name)
            .and_then(|v| v.as_array())
            .is_none_or(|a| a.iter().any(|v| v.as_str() == Some(want)))
    };
    if !lists("servingAccessTypes", sel.access_type)
        || !lists("servingAnNodeTypes", sel.an_node_type)
        || !lists("servingRatTypes", sel.rat_type)
    {
        return false;
    }
    // An LMF dedicated to some client types (e.g. emergency) serves only those.
    if let Some(types) = info.get("servingClientTypes").and_then(|v| v.as_array()) {
        let Some(want) = sel.client_type.as_deref() else {
            return false;
        };
        if !types.iter().any(|v| v.as_str() == Some(want)) {
            return false;
        }
    }
    info_serves_tai(info, (&sel.mcc, &sel.mnc), sel.tac)
}

/// The `nlmf-loc` endpoint of a cached LMF profile.
fn lmf_endpoint(inst: &NfInstance) -> Option<(String, u16)> {
    let svc = inst.find_service(nextgcore_sbi::types::SbiServiceType::NlmfLoc)?;
    let host = svc
        .ip_addresses
        .first()
        .or(inst.ipv4_addresses.first())
        .or(inst.ipv6_addresses.first())
        .or(svc.fqdn.as_ref())
        .or(inst.fqdn.as_ref())?;
    Some((host.clone(), svc.port))
}

/// Pick an LMF among `instances` (TS 23.273 §5.1, #997):
/// - with `sel`, only those whose `lmfInfo` serves the UE; when none does, `None`
///   unless `fallback`, which picks among all of them;
/// - a held-down endpoint (#664) only when nothing else is left;
/// - the lowest `priority` (TS 29.510 §6.1.6.2.2: "lower values indicate a higher
///   priority");
/// - among those, weighted by `capacity` ("weight relative to other NF instances of
///   the same type"), `draw` choosing the point. A zero total takes the first.
fn select_lmf(
    instances: &[NfInstance],
    sel: Option<&LmfSelectionInput>,
    fallback: bool,
    held_down: impl Fn(&str, u16) -> bool,
    draw: u64,
) -> Option<(String, u16)> {
    let usable: Vec<(&NfInstance, (String, u16))> = instances
        .iter()
        .filter_map(|i| lmf_endpoint(i).map(|ep| (i, ep)))
        .collect();
    let serving: Vec<_> = match sel {
        Some(sel) => usable
            .iter()
            .filter(|(i, _)| lmf_serves(i, sel))
            .cloned()
            .collect(),
        None => usable.clone(),
    };
    let pool = if !serving.is_empty() {
        serving
    } else if fallback && !usable.is_empty() {
        if let Some(sel) = sel {
            log::warn!(
                "No cached LMF serves TAI {}-{}/{:06X} ({}); selecting among all {}",
                sel.mcc,
                sel.mnc,
                sel.tac,
                sel.access_type,
                usable.len()
            );
        }
        usable
    } else {
        return None;
    };
    let (up, down): (Vec<_>, Vec<_>) = pool.into_iter().partition(|(_, (h, p))| !held_down(h, *p));
    let pool = if up.is_empty() { down } else { up };
    let best = pool.iter().map(|(i, _)| i.priority).min()?;
    let tied: Vec<_> = pool
        .into_iter()
        .filter(|(i, _)| i.priority == best)
        .collect();
    let total: u64 = tied.iter().map(|(i, _)| u64::from(i.capacity)).sum();
    if total == 0 {
        return tied.into_iter().next().map(|(_, ep)| ep);
    }
    let mut point = draw % total;
    for (i, ep) in &tied {
        let w = u64::from(i.capacity);
        if point < w {
            return Some(ep.clone());
        }
        point -= w;
    }
    None
}

/// Resolve an LMF for `sel` (TS 23.273 §5.1, #997): a cached LMF serving the UE's
/// TAI and access type; else NRF discovery qualified with the UE's `tai` (TS 29.510
/// §6.2.3.2.3.1), merged into the cache; else any cached LMF; else the configured
/// fallback. Without `sel` (no UE in hand, e.g. a cancellation), any cached LMF.
#[doc(hidden)]
pub async fn resolve_lmf_endpoint_for(sel: Option<&LmfSelectionInput>) -> Option<(String, u16)> {
    let sbi_ctx = global_context();
    let service = nextgcore_sbi::types::SbiServiceType::NlmfLoc;
    let draw = u64::from_le_bytes(
        uuid::Uuid::new_v4().as_bytes()[..8]
            .try_into()
            .expect("8 bytes"),
    );
    let held = |h: &str, p: u16| sbi_ctx.endpoint_held_down(h, p);

    let cached = sbi_ctx.find_nf_instances_by_service(service).await;
    if let Some(ep) = select_lmf(&cached, sel, sel.is_none(), held, draw) {
        return Some(ep);
    }
    let mut extra: Vec<(&str, String)> = Vec::new();
    if let Some(sel) = sel {
        extra.push((
            "tai",
            nextgcore_sbi::uri_encode::encode_query_value(&sel.tai_json().to_string()),
        ));
        if let Some(ct) = &sel.client_type {
            extra.push((
                "client-type",
                nextgcore_sbi::uri_encode::encode_query_value(ct),
            ));
        }
    }
    if amf_nrf_discover_qualified("LMF", "nlmf-loc", &extra)
        .await
        .is_ok()
    {
        let cached = sbi_ctx.find_nf_instances_by_service(service).await;
        if let Some(ep) = select_lmf(&cached, sel, true, held, draw) {
            return Some(ep);
        }
    }

    let host = std::env::var("LMF_SBI_ADDR").ok()?;
    let port = std::env::var("LMF_SBI_PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(7777);
    log::info!("No LMF discoverable via the NRF; using the configured LMF_SBI_ADDR={host}:{port}");
    Some((host, port))
}

/// The `InputData` body of the AMF's DetermineLocation for `ue` (whose SUPI is
/// `supi`) on the GMLC's `request_pos_info` ([`call_lmf_determine_location`]).
/// Its own function so the LMF's tests send exactly what the AMF sends (#2237).
pub fn determine_location_input(
    ue: &AmfUe,
    supi: &str,
    request_pos_info: &serde_json::Value,
) -> serde_json::Value {
    // #3104: the AMF that the LMF sends its messages through, by the identity that it has
    // in the NRF.
    let amf_id = nextgcore_sbi::nf_instance_id::nf_instance_id(nextgcore_sbi::types::NfType::Amf);
    let mut input = serde_json::json!({ "supi": supi, "amfId": amf_id });
    // The cell the AMF has the UE in: `InputData.ncgi` or `ecgi` (TS 29.572 §6.1.6.2.2). This is
    // the E-CID starting point for the LMF's solve, and the AMF is the only party
    // that has it.
    input[ue.nr_cgi.member()] = ue.nr_cgi.to_json();
    if let Some(gpsi) = ue.gpsi.as_deref() {
        input["gpsi"] = serde_json::json!(gpsi);
    }
    if let Some(pei) = ue.pei.as_deref() {
        input["pei"] = serde_json::json!(pei);
    }
    // Carried through from the GMLC's request: these are the members that change what
    // the LMF computes, and dropping them would answer a different question than the
    // one asked. They are read under their TS 29.518 `RequestPosInfo` names
    // (`TS29518_Namf_Location.yaml` l.254-357) and written under the TS 29.572
    // `InputData` ones (#2474). The values go through as they are: the LMF checks
    // them, as it does for every member it is sent.
    if let Some(qos) = request_pos_info.get("lcsQoS") {
        input["locationQoS"] = qos.clone();
    }
    if let Some(velocity) = request_pos_info.get("velocityRequested") {
        input["velocityRequested"] = velocity.clone();
    }
    if let Some(shapes) = supported_gad_shapes(request_pos_info) {
        input["supportedGADShapes"] = shapes;
    }
    if let Some(client_type) = request_pos_info.get("lcsClientType") {
        input["externalClientType"] = client_type.clone();
    }
    if let Some(priority) = request_pos_info.get("priority") {
        input["priority"] = priority.clone();
    }
    // #3090, TS 23.273 §6.1.1 step 7: the service operation includes the "UE unaware
    // indication".
    if let Some(unaware) = request_pos_info.get("ueUnawareInd") {
        input["ueUnawareInd"] = unaware.clone();
    }
    // #3089, the same step: "an indication if UE supports LPP". Not sent for a UE
    // whose 5GMM capability is not known.
    if let Some(lpp) = ue.gmm_capability.lpp {
        input["ueLcsCap"] = serde_json::json!({ "lppSupport": lpp });
    }
    // #3386: the deferred request, and what else has one name and type in both.
    for member in [
        "ldrType",
        "ldrReference",
        "hgmlcCallBackURI",
        "periodicEventInfo",
        "areaEventInfo",
        "motionEventInfo",
        "evtRptAllowedAreas",
        "reportingInd",
        "scheduledLocTime",
        "maxRespTime",
        "lcsServiceType",
    ] {
        if let Some(value) = request_pos_info.get(member) {
            input[member] = value.clone();
        }
    }
    // The Nlmf names are not read from a RequestPosInfo: no tagged release read them,
    // and TS 29.518 has its own members for what they mean. A GMLC that still sends
    // them gets a WARN here, once per request, so its QoS or shapes are not ignored
    // without a trace.
    let nlmf_named = non_request_pos_info_members(request_pos_info);
    if !nlmf_named.is_empty() {
        log::warn!(
            "ProvidePositioningInfo: RequestPosInfo carries {nlmf_named:?}, which TS 29.518 \
             does not define (lcsQoS, lcsSupportedGADShapes and additionalLcsSuppGADShapes are \
             its members); not forwarded to the LMF"
        );
    }
    input
}

/// The members of `request_pos_info` that amfd read before #2474 but that TS 29.518
/// `RequestPosInfo` does not define: the Nlmf `InputData` names `locationQoS` and
/// `supportedGADShapes`, and `lcsCorrelationId`. None of them is forwarded.
fn non_request_pos_info_members(request_pos_info: &serde_json::Value) -> Vec<&'static str> {
    ["locationQoS", "supportedGADShapes", "lcsCorrelationId"]
        .into_iter()
        .filter(|m| request_pos_info.get(*m).is_some())
        .collect()
}

/// `InputData.supportedGADShapes` (TS 29.572 §6.1.6.2.2, an array) from a
/// `RequestPosInfo` (TS 29.518 §6.4.6.2.2), which splits it in two:
/// `lcsSupportedGADShapes`, one shape, and `additionalLcsSuppGADShapes`, the
/// others when the client supports more than one (#2474).
///
/// The shapes keep their order, primary first, and a repeated one is sent once.
/// A value that is not of the spec's type goes into the array as it is, so the LMF
/// refuses it as it would any malformed member, instead of the AMF dropping it.
/// `None` when the request names no shape.
fn supported_gad_shapes(request_pos_info: &serde_json::Value) -> Option<serde_json::Value> {
    let mut shapes: Vec<serde_json::Value> = Vec::new();
    for member in ["lcsSupportedGADShapes", "additionalLcsSuppGADShapes"] {
        let values = match request_pos_info.get(member) {
            Some(serde_json::Value::Array(items)) => items.clone(),
            Some(value) => vec![value.clone()],
            None => continue,
        };
        for value in values {
            if !shapes.contains(&value) {
                shapes.push(value);
            }
        }
    }
    (!shapes.is_empty()).then_some(serde_json::Value::Array(shapes))
}

/// What an LMF answered to a DetermineLocation.
pub(crate) struct LmfAnswer {
    pub response: SbiResponse,
    /// Its NF instance ID, if that is known.
    pub lmf_id: Option<String>,
    pub endpoint: (String, u16),
}

/// Send the GMLC's request for `ue` to an LMF that serves it.
pub(crate) async fn ask_lmf(
    ue: &AmfUe,
    request_pos_info: &serde_json::Value,
) -> Result<LmfAnswer, String> {
    let Some(supi) = ue.supi.as_deref() else {
        // Without a SUPI the LMF cannot page or address the UE, and inventing one is
        // not an option. Reported as an error so the caller degrades to the NGAP
        // answer rather than sending a request that cannot be served.
        return Err("the UE context carries no SUPI to position".to_string());
    };
    // TS 23.273 §5.1 (#997): an LMF serving the UE's TAI and access type, for the
    // client type the GMLC named.
    let sel = LmfSelectionInput::for_ue(
        ue,
        serving_rat_type(ue),
        request_pos_info
            .get("lcsClientType")
            .and_then(|v| v.as_str())
            .map(str::to_string),
    );
    let (lmf_host, lmf_port) = resolve_lmf_endpoint_for(Some(&sel)).await.ok_or_else(|| {
        "no LMF endpoint (NRF discovery found none, LMF_SBI_ADDR unset)".to_string()
    })?;

    let input = determine_location_input(ue, supi, request_pos_info);

    let client = peer_client(nextgcore_sbi::types::NfType::Lmf, &lmf_host, lmf_port);
    let response = client
        .post_json("/nlmf-loc/v1/determine-location", &input)
        .await
        .map_err(|e| format!("DetermineLocation request to {lmf_host}:{lmf_port} failed: {e}"))?;
    let lmf_id = match response.http.producer_nf_instance_id() {
        Some(id) => Some(id),
        None => global_context()
            .find_nf_instances_by_service(nextgcore_sbi::types::SbiServiceType::NlmfLoc)
            .await
            .into_iter()
            .find(|lmf| {
                lmf.endpoint_for(nextgcore_sbi::types::SbiServiceType::NlmfLoc)
                    == Some((lmf_host.clone(), lmf_port))
            })
            .map(|lmf| lmf.id),
    };
    Ok(LmfAnswer {
        response,
        lmf_id,
        endpoint: (lmf_host, lmf_port),
    })
}

/// `Nlmf_Location_DetermineLocation`: POST /nlmf-loc/v1/determine-location
/// (TS 29.572 §6.1.4.2, driven by TS 29.518 §5.5.2.2.1 / TS 23.273 §6.1).
///
/// The AMF is the consumer here. §5.5.2.2.1 is explicit that
/// `ProvidePositioningInfo` *"triggers the AMF to invoke the service towards the LMF"*
/// (`29518-k00.txt:6505`), and `lmfd` has served this endpoint all along with no
/// consumer — `lmfd/src/main.rs:376-378`.
///
/// `request_pos_info` is the GMLC's `RequestPosInfo` body, whose relevant members are
/// carried through rather than reinterpreted: `locationQoS`, `supportedGADShapes` and
/// `lcsClientType` (as `externalClientType`) are what actually change the LMF's
/// answer. The SUPI and the serving NCGI come from the AMF's own state — they are what
/// the AMF knows and the LMF does not.
///
/// Returns the LMF's `LocationData` JSON verbatim, because `ProvidePosInfo`
/// (`TS29518_Namf_Location.yaml:369-429`) and TS 29.572's `LocationData` share
/// `locationEstimate`, `accuracyFulfilmentIndicator`, `ageOfLocationEstimate`,
/// `positioningDataList`, `velocityEstimate`, `civicAddress`, `altitude` and
/// `barometricPressure` by name. Re-encoding member by member would be an
/// opportunity to drop one.
pub async fn call_lmf_determine_location(
    ue: &AmfUe,
    request_pos_info: &serde_json::Value,
) -> Result<serde_json::Value, String> {
    // The deferred members are for a deferred request only (TS 29.518 Table 6.4.6.2.2-1),
    // which `deferred_location` handles.
    let mut request_pos_info = request_pos_info.clone();
    if let Some(members) = request_pos_info.as_object_mut() {
        members.remove("ldrType");
    }
    let LmfAnswer { response, .. } = ask_lmf(ue, &request_pos_info).await?;

    // 204 is an answer without a position, so it must not be reported as one.
    if response.status == 204 {
        return Err("the LMF answered 204, with no position".to_string());
    }
    if !response.is_success() {
        return Err(format!(
            "LMF returned status {} for DetermineLocation",
            response.status
        ));
    }
    let body = response
        .http
        .content
        .ok_or_else(|| "empty DetermineLocation response".to_string())?;
    let location: serde_json::Value = serde_json::from_str(&body)
        .map_err(|e| format!("malformed DetermineLocation response: {e}"))?;
    // A 200 with no `locationEstimate` is not a position. Reported as a failure so the
    // caller degrades rather than answering the GMLC with an empty success.
    if location.get("locationEstimate").is_none() {
        return Err("the LMF answered 200 with no locationEstimate".to_string());
    }
    Ok(location)
}

/// The Nlmf_Location endpoint of the LMF an **LMF identification** names (TS 23.273
/// §6.3.3 step 5, #1157). In this core an LMF identifies itself by its NF instance ID
/// (lmfd's `servingLMFIdentification`), so it is looked up in the discovery cache by
/// instance, then by an NRF discovery for that instance (`target-nf-instance-id`,
/// TS 29.510 §6.2.3.2.3.1). Never a fresh selection: any other LMF holds no state for
/// the request. `None` when no such LMF is known.
/// The NRF [`resolve_lmf_by_identification`] asks, when a test has redirected it.
/// Declared beside its one reader, as `PGW_DISCOVERY_NRF_OVERRIDE` is (#308): pointing
/// the global NRF URI at a stand-in would redirect every other test's discovery too.
/// Callers that set it hold [`nf_cache_test_lock`]. Production never sets it.
static LMF_INSTANCE_DISCOVERY_NRF_OVERRIDE: std::sync::Mutex<Option<String>> =
    std::sync::Mutex::new(None);

/// Test-only: point [`resolve_lmf_by_identification`]'s NRF discovery at `uri`.
#[doc(hidden)]
pub fn set_lmf_instance_discovery_nrf_for_test(uri: Option<String>) {
    *LMF_INSTANCE_DISCOVERY_NRF_OVERRIDE
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = uri;
}

pub async fn resolve_lmf_by_identification(lmf_identification: &str) -> Option<(String, u16)> {
    let service = nextgcore_sbi::types::SbiServiceType::NlmfLoc;
    let sbi_ctx = global_context();
    if let Some(ep) = sbi_ctx
        .get_nf_instance(lmf_identification)
        .await
        .and_then(|i| i.endpoint_for(service))
    {
        return Some(ep);
    }
    let extra = [(
        "target-nf-instance-id",
        nextgcore_sbi::uri_encode::encode_query_value(lmf_identification),
    )];
    let nrf_override = LMF_INSTANCE_DISCOVERY_NRF_OVERRIDE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    amf_nrf_discover_qualified_at(nrf_override, "LMF", "nlmf-loc", &extra)
        .await
        .ok()?;
    sbi_ctx
        .get_nf_instance(lmf_identification)
        .await
        .and_then(|i| i.endpoint_for(service))
}

/// What an uplink positioning message is, for the LMF default notification
/// subscription it may go to (TS 29.510 §6.1.6.2.4 `DefaultNotificationSubscription`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LmfDefaultNotification {
    /// `N1_MESSAGES`, `n1MessageClass` "LPP" (TS 29.518 §5.2.2.3.5.3 step 1).
    N1Lpp,
    /// `N1_MESSAGES`, `n1MessageClass` "LCS" (#3328).
    N1Lcs,
    /// `N2_INFORMATION`, `n2InformationClass` "NRPPa" (TS 29.518 §5.2.2.3.6.3
    /// step 1).
    N2Nrppa,
}

impl LmfDefaultNotification {
    /// Whether `subscription`, one entry of a profile's
    /// `defaultNotificationSubscriptions`, is for this kind of message.
    fn matches(self, subscription: &serde_json::Value) -> bool {
        let (kind, field, class) = match self {
            Self::N1Lpp => ("N1_MESSAGES", "n1MessageClass", "LPP"),
            Self::N1Lcs => ("N1_MESSAGES", "n1MessageClass", "LCS"),
            Self::N2Nrppa => ("N2_INFORMATION", "n2InformationClass", "NRPPa"),
        };
        subscription
            .get("notificationType")
            .and_then(|v| v.as_str())
            == Some(kind)
            && subscription.get(field).and_then(|v| v.as_str()) == Some(class)
    }
}

/// How long [`lmf_default_notification_uri`] remembers that the NRF knows no
/// such LMF (#2256, R47 on #2261), so that each uplink for it does not query
/// the NRF again.
pub const LMF_UNKNOWN_TO_NRF_TTL: std::time::Duration = std::time::Duration::from_secs(30);

/// The most LMF ids `LMF_UNKNOWN_TO_NRF` holds; past it, a new one is not
/// remembered (its lookups reach the NRF, as before), never evicting one.
pub const LMF_UNKNOWN_TO_NRF_MAX: usize = 1024;

/// LMF NF Instance ID -> when an NRF discovery for it last found nothing.
static LMF_UNKNOWN_TO_NRF: std::sync::Mutex<
    Option<std::collections::HashMap<String, std::time::Instant>>,
> = std::sync::Mutex::new(None);

/// Whether the NRF was found to know no LMF `lmf_id` within
/// [`LMF_UNKNOWN_TO_NRF_TTL`].
fn lmf_unknown_to_nrf(lmf_id: &str) -> bool {
    let mut guard = LMF_UNKNOWN_TO_NRF.lock().unwrap_or_else(|e| e.into_inner());
    let map = guard.get_or_insert_with(Default::default);
    match map.get(lmf_id) {
        Some(at) if at.elapsed() < LMF_UNKNOWN_TO_NRF_TTL => true,
        Some(_) => {
            map.remove(lmf_id);
            false
        }
        None => false,
    }
}

/// Remember that the NRF knows no LMF `lmf_id`.
fn remember_lmf_unknown_to_nrf(lmf_id: &str) {
    let mut guard = LMF_UNKNOWN_TO_NRF.lock().unwrap_or_else(|e| e.into_inner());
    let map = guard.get_or_insert_with(Default::default);
    if map.len() >= LMF_UNKNOWN_TO_NRF_MAX {
        map.retain(|_, at| at.elapsed() < LMF_UNKNOWN_TO_NRF_TTL);
    }
    if map.len() < LMF_UNKNOWN_TO_NRF_MAX {
        map.insert(lmf_id.to_string(), std::time::Instant::now());
    }
}

/// Test-only: forget every LMF remembered as unknown to the NRF.
#[doc(hidden)]
pub fn forget_lmfs_unknown_to_nrf_for_test() {
    *LMF_UNKNOWN_TO_NRF.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

/// #2256, TS 29.518 §5.2.2.3.5.3 / §5.2.2.3.6.3 step 1: "If the corresponding
/// N1 \[N2\] notification URI is not available, the AMF shall retrieve the NF
/// profile of the NF Service Consumer (e.g. the LMF) from the NRF using the NF
/// Instance Identifier received during corresponding N1N2MessageTransfer ...
/// and further identify the corresponding service instance if Service Instance
/// Identifier was also received, and fetch \[the\] Notification URI from the
/// default notification subscription" of that kind.
///
/// With `service_instance_id`, that NFService's default comes first, then the
/// NF profile's (which applies to all its services); without it, the NF
/// profile's. The profile is this AMF's cached one for `lmf_id`, else the one
/// an NRF discovery for that instance (`target-nf-instance-id`) returns, as
/// [`resolve_lmf_by_identification`] finds it. A cached profile with no such
/// default is the answer, and an LMF the NRF does not know is remembered for
/// [`LMF_UNKNOWN_TO_NRF_TTL`]: neither is asked of the NRF on every uplink.
/// `None` when the LMF is unknown or names no such default.
pub async fn lmf_default_notification_uri(
    lmf_id: &str,
    service_instance_id: Option<&str>,
    kind: LmfDefaultNotification,
) -> Option<String> {
    let sbi_ctx = global_context();
    let pick = |instance: NfInstance| {
        if instance.nf_type != nextgcore_sbi::types::NfType::Lmf {
            return None;
        }
        let uri_in = |defaults: &[serde_json::Value]| {
            defaults
                .iter()
                .filter(|d| kind.matches(d))
                .find_map(|d| d.get("callbackUri").and_then(|v| v.as_str()))
                .filter(|uri| !uri.trim().is_empty())
                .map(str::to_string)
        };
        service_instance_id
            .and_then(|sid| {
                instance
                    .services
                    .iter()
                    .find(|svc| svc.service_instance_id.as_deref() == Some(sid))
            })
            .and_then(|svc| uri_in(&svc.default_notification_subscriptions))
            .or_else(|| uri_in(&instance.default_notification_subscriptions))
    };
    if let Some(instance) = sbi_ctx.get_nf_instance(lmf_id).await {
        return pick(instance);
    }
    if lmf_unknown_to_nrf(lmf_id) {
        return None;
    }
    let extra = [(
        "target-nf-instance-id",
        nextgcore_sbi::uri_encode::encode_query_value(lmf_id),
    )];
    let nrf_override = LMF_INSTANCE_DISCOVERY_NRF_OVERRIDE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let _ = amf_nrf_discover_qualified_at(nrf_override, "LMF", "nlmf-loc", &extra).await;
    match sbi_ctx.get_nf_instance(lmf_id).await {
        Some(instance) => pick(instance),
        None => {
            remember_lmf_unknown_to_nrf(lmf_id);
            None
        }
    }
}

/// `Nlmf_Location_CancelLocation`: POST /nlmf-loc/v1/cancel-location
/// (TS 29.572 §6.1.4.3), driven by Namf_Location CancelLocation (TS 29.518
/// §5.5.2.5.1, TS 23.273 §6.3.3 step 5).
///
/// Sent to `lmf`, the LMF that holds the location request (#1157), never to a freshly
/// selected one. `CancelLocData` (TS29572_Nlmf_Location.yaml:1402-1416) requires
/// `hgmlcCallBackURI` and `ldrReference`; `lcsCorrelationID` (a TS 29.572
/// `CorrelationID`) is carried when the AMF holds one.
pub async fn call_lmf_cancel_location(
    lmf: (&str, u16),
    supi: &str,
    ldr_reference: &str,
    hgmlc_callback_uri: &str,
    lcs_correlation_id: Option<&str>,
) -> Result<(), String> {
    let (lmf_host, lmf_port) = lmf;

    let mut body = serde_json::json!({
        "hgmlcCallBackURI": hgmlc_callback_uri,
        "ldrReference": ldr_reference,
    });
    if let Some(corr) = lcs_correlation_id {
        body["lcsCorrelationID"] = serde_json::json!(corr);
    }
    log::debug!("Cancelling LDR [{ldr_reference}] for [{supi}] at LMF {lmf_host}:{lmf_port}");

    let client = peer_client(nextgcore_sbi::types::NfType::Lmf, lmf_host, lmf_port);
    let response = client
        .post_json("/nlmf-loc/v1/cancel-location", &body)
        .await
        .map_err(|e| format!("CancelLocation request to {lmf_host}:{lmf_port} failed: {e}"))?;

    // 403 LOCATION_SESSION_UNKNOWN is the LMF saying the LDR is already gone, which is
    // the outcome the consumer asked for. Treated as success so a duplicate
    // cancellation is not reported as a failure.
    // #1766: unless it is the LMF's OAuth2 gate refusing our token, which is not
    // the LDR being gone.
    if response.status == 403 && !response.is_bearer_refusal() {
        log::debug!(
            "LMF has no active LDR [{ldr_reference}]; the cancellation is already in effect"
        );
        return Ok(());
    }
    if !response.is_success() {
        return Err(format!(
            "LMF returned status {} for CancelLocation",
            response.status
        ));
    }
    Ok(())
}

// ============================================================================
// AMFStatusChangeNotify (#74, TS 29.518 §5.2.2.5.3)
// ============================================================================

/// POST an `AmfStatusChangeNotification` to every AMFStatusChange subscriber.
///
/// This is what makes `/namf-comm/v1/subscriptions` a registry something READS.
/// §5.2.2.5.1.1 names the AMF planned-removal procedure (TS 23.501 §5.21.2.2) as the
/// procedure this service exists for, so the notification is driven from
/// `AmfApp::shutdown_async` — and sent BEFORE `deregister_self()`, so subscribers hear
/// it while this AMF can still reach them.
///
/// Body: `AmfStatusChangeNotification` requires `amfStatusInfoList`
/// (`TS29518_Namf_Communication.yaml:2448-2449`), whose `AmfStatusInfo` requires
/// `guamiList` (`:2465-2466`). A subscriber that named a `guamiList` is told only about
/// the GUAMIs it asked about, intersected with what this AMF actually serves — sending
/// it a GUAMI it did not subscribe to would be a different subscription than the one it
/// created.
///
/// Bounded and best-effort: every POST is under a short timeout and a failure is logged,
/// because this runs on the shutdown path and a hung subscriber must not hold the
/// process open.
pub async fn notify_amf_status_change(status_change: &str) {
    let subscriptions = {
        let ctx = crate::context::amf_self();
        let Ok(guard) = ctx.read() else {
            return;
        };
        guard.amf_status_subscriptions_all()
    };
    if subscriptions.is_empty() {
        return;
    }
    let served = served_guami_list_json();
    if served.is_empty() {
        log::debug!("AMFStatusChangeNotify skipped: this AMF serves no GUAMI to report");
        return;
    }

    for sub in subscriptions {
        // Intersect the subscriber's interest with what this AMF serves. An empty
        // `guamiList` on the subscription means "all of them" (the member is optional),
        // which is the only reading that does not invent an interest.
        let guami_list: Vec<serde_json::Value> = if sub.guami_list.is_empty() {
            served.clone()
        } else {
            served
                .iter()
                .filter(|g| sub.guami_list.contains(g))
                .cloned()
                .collect()
        };
        if guami_list.is_empty() {
            log::debug!(
                "AMFStatusChangeNotify skipped for {}: none of its subscribed GUAMIs are served \
                 by this AMF",
                sub.subscription_id
            );
            continue;
        }
        let body = serde_json::json!({
            "amfStatusInfoList": [{
                "guamiList": guami_list,
                "statusChange": status_change,
            }]
        });
        let callback = match nextgcore_sbi::callback::CallbackUri::new(&sub.amf_status_uri) {
            Ok(callback) => callback,
            Err(why) => {
                log::warn!(
                    "AMFStatusChangeNotify: cannot address amfStatusUri {}: {why}",
                    nextgcore_sbi::log_redact::redact_last_segment(&sub.amf_status_uri)
                );
                continue;
            }
        };
        // No NRF issues an access token for a callback.
        let client = crate::namf_server::notify_client(&callback);
        match tokio::time::timeout(
            std::time::Duration::from_secs(2),
            client.notify_json(
                nextgcore_sbi::callback::Callback::NAMF_COMMUNICATION_AMF_STATUS_CHANGE,
                callback.path(),
                &body,
            ),
        )
        .await
        {
            Ok(Ok(resp)) if resp.is_success() => log::info!(
                "AMFStatusChangeNotify({status_change}) delivered to {}",
                nextgcore_sbi::log_redact::redact_last_segment(&sub.amf_status_uri)
            ),
            Ok(Ok(resp)) => log::warn!(
                "AMFStatusChangeNotify to {} returned {}",
                nextgcore_sbi::log_redact::redact_last_segment(&sub.amf_status_uri),
                resp.status
            ),
            Ok(Err(e)) => log::warn!(
                "AMFStatusChangeNotify to {} failed: {e}",
                nextgcore_sbi::log_redact::redact_last_segment(&sub.amf_status_uri)
            ),
            Err(_) => log::warn!(
                "AMFStatusChangeNotify to {} timed out; the shutdown path will not wait longer",
                nextgcore_sbi::log_redact::redact_last_segment(&sub.amf_status_uri)
            ),
        }
    }
}

/// Base URL (`http://{advertised_sbi_addr}:{port}`) the AMF advertises for its
/// own SBI server — the same address/port `run()` binds the Namf HTTP/2 server
/// to and the NRF NFProfile advertises (env `AMF_SBI_ADDR`/`AMF_SBI_PORT`,
/// defaults `127.0.0.1:7777`, matching [`amf_sbi_open`]).
///
/// WSB-4: callback URIs the AMF registers with peers (e.g. the Nudm_UECM
/// `deregCallbackUri`, TS 29.503 §5.3.2.2.2) MUST be absolute so the peer can
/// POST to them — a relative URI is rejected by udmd's `parse_callback_uri`,
/// which is exactly what broke the network-initiated deregistration round trip.
/// Shared helper for every amfd inbound SBI callback (dereg-notify, and the
/// still-unserved am-policy-notify / sdmsubscription-notify — WS-A reuses this).
pub fn advertised_sbi_base() -> String {
    let (addr, port) = advertised_sbi_host_port();
    format!(
        "{}://{}",
        advertised_sbi_scheme(),
        nextgcore_sbi::uri_encode::uri_authority(&addr, port)
    )
}

/// The advertised SBI host and port, set once by `AmfApp::init` (#1322), which
/// refuses to start rather than set a wildcard.
static ADVERTISED_SBI: std::sync::OnceLock<(String, u16)> = std::sync::OnceLock::new();

/// Record the advertised SBI host and port. A wildcard is refused (and the call
/// ignored): it is unreachable, and must never reach a URI (#1322).
pub fn set_advertised_sbi(host: String, port: u16) {
    if nextgcore_core::sockaddr::is_wildcard_host(&host) {
        log::error!("not advertising the wildcard SBI host {host} (#1322)");
        return;
    }
    let _ = ADVERTISED_SBI.set((host, port));
}

/// The SBI host and port every callback URI, the self instance and the NRF
/// NFProfile carry. Before `AmfApp::init` (unit tests), the environment's
/// `AMF_SBI_ADDR` / `AMF_SBI_PORT`, else `127.0.0.1:7777`.
pub fn advertised_sbi_host_port() -> (String, u16) {
    ADVERTISED_SBI.get().cloned().unwrap_or_else(|| {
        unset_advertised_sbi(
            std::env::var("AMF_SBI_ADDR").ok(),
            std::env::var("AMF_SBI_PORT").ok(),
        )
    })
}

/// [`advertised_sbi_host_port`] before `init` has set it: a wildcard (or empty)
/// `AMF_SBI_ADDR` is never used, loopback is (#1322).
fn unset_advertised_sbi(addr: Option<String>, port: Option<String>) -> (String, u16) {
    let addr = addr
        .filter(|a| !a.trim().is_empty() && !nextgcore_core::sockaddr::is_wildcard_host(a))
        .unwrap_or_else(|| nextgcore_core::sockaddr::DEFAULT_LISTEN_HOST.to_string());
    (addr, port.and_then(|p| p.parse().ok()).unwrap_or(7777))
}

/// Whether the SBI listener this AMF started is TLS-protected (issue #63).
///
/// Set once from the resolved [`nextgcore_sbi::security::SbiProfile`] before the
/// NF profile is built. It defaults to `false` so a unit test that never starts a
/// listener keeps describing a cleartext one.
static SBI_TLS_ACTIVE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Record whether the started SBI listener is TLS-protected. Called by `run()`
/// immediately after the security profile is applied.
pub fn set_sbi_tls_active(active: bool) {
    SBI_TLS_ACTIVE.store(active, std::sync::atomic::Ordering::Relaxed);
}

/// The URI scheme the AMF advertises for its own SBI endpoint.
///
/// Issue #63 criterion 2: this MUST follow the listener. The AMF used to hardcode
/// `http` in both its NFProfile service entry and its callback base URL, so under
/// TLS it would have published an `http://` URL for an `https` listener and every
/// peer that discovered it — or POSTed to a registered callback — would fail to
/// connect. That failure presents as a peer-side connection error with nothing
/// pointing back at the AMF's own registration.
pub fn advertised_sbi_scheme() -> &'static str {
    if SBI_TLS_ACTIVE.load(std::sync::atomic::Ordering::Relaxed) {
        "https"
    } else {
        "http"
    }
}

/// The PDU session ID 0, "no PDU session identity assigned" (TS 24.501 §9.4), in the status URI
/// of a session that comes from the EPS: the SMF answers the create with its ID.
pub const NO_PSI: u8 = 0;

/// The absolute `smContextStatusUri` the AMF gives the SMF for PDU session
/// `psi` of `supi`, or of the PEI of a UE without one (#540, #2730, TS 29.502
/// §5.2.2.2.1). Routed by `namf_server` at
/// `POST /namf-callback/v1/{supi}/{psi}/sm-context-status/{token}`, `token` being
/// [`sm_context_status_token`] of the session (#1518), and `psi` [`NO_PSI`] where the
/// AMF does not know it yet (#3747); without a token, the token-less
/// `POST /namf-callback/v1/{supi}/sm-context-status/{psi}` of before #1518.
pub fn sm_context_status_uri(supi: &str, psi: u8, token: Option<&str>) -> String {
    match token {
        Some(token) => format!(
            "{}/namf-callback/v1/{supi}/{psi}/sm-context-status/{token}",
            advertised_sbi_base()
        ),
        None => format!(
            "{}/namf-callback/v1/{supi}/sm-context-status/{psi}",
            advertised_sbi_base()
        ),
    }
}

/// The `smContextStatusUri` token of the PDU session `psi` whose
/// `sm_context_status_nonce` is `nonce`, for a UE whose `sm_context_status_key`
/// is `key` (#1518): the first 128 bits of HMAC-SHA-256(`key`,
/// "sm-context-status:" `psi` ":" `nonce`), as 32 hex digits.
///
/// One token per session: the SMF holding one session's URI cannot forge a
/// notification about another (#1625 review m1), and a re-created PSI gets a new
/// nonce, so the old session's token (an old SMF's, or a late retry) does not
/// name the new one (round 2). The key never leaves the AMF.
pub fn sm_context_status_token(key: &str, psi: u8, nonce: &str) -> String {
    use hmac::Mac;
    let mut mac = hmac::Hmac::<sha2::Sha256>::new_from_slice(key.as_bytes())
        .expect("HMAC takes a key of any length");
    mac.update(format!("sm-context-status:{psi}:{nonce}").as_bytes());
    mac.finalize().into_bytes()[..16]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// A fresh callback-URI token (#753, #1518): a v4 UUID in simple form, 122
/// random bits.
pub fn new_callback_token() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

/// The absolute Nudm_UECM `deregCallbackUri` the AMF registers for `supi`
/// (WSB-4, TS 29.503 §5.3.2.3.2), carrying the registration's `token` (#753).
/// Routed by `namf_server` at `POST /namf-callback/v1/{supi}/dereg-notify/{token}`.
/// The URI is opaque to the UDM, which POSTs to it verbatim.
pub fn dereg_callback_uri(supi: &str, token: &str) -> String {
    format!(
        "{}/namf-callback/v1/{supi}/dereg-notify/{token}",
        advertised_sbi_base()
    )
}

/// The absolute `n2NotifyUri` of a CreateUEContext for the UE with this AMF UE NGAP ID. It
/// names no subscriber: the other AMF logs it.
pub(crate) fn n2_notify_uri(amf_ue_ngap_id: u64, token: &str) -> String {
    let base = advertised_sbi_base();
    format!("{base}/namf-callback/v1/{amf_ue_ngap_id}/n2-info-notify/{token}")
}

/// A fresh `deregCallbackUri` token for one Nudm_UECM registration (#753).
pub fn new_dereg_callback_token() -> String {
    new_callback_token()
}

/// This AMF's configured GUAMIs as a TS 29.571 `Guami` JSON array, for the
/// `amfInfo.guamiList` of its NRF profile (#92, TS 29.510 §6.1.6.2.4).
///
/// Empty when no GUAMI is configured, which the caller treats as "omit `amfInfo`"
/// rather than "register an empty list" — see the call site.
///
/// `amfId` is the same 6-hex-digit Region/Set/Pointer packing the
/// `PolicyAssociationRequest` carries. It HAS to be: the PCF compares the GUAMI from
/// that request against the `guamiList` from this profile, so two different renderings
/// of one AMF ID would never match, GUAMI selection would silently fall back to the
/// first discovered AMF every time, and #92's defect would be restored with every test
/// still green. That is why both sides now go through [`guami_json`] instead of
/// formatting independently — a divergence is invisible to any test that does not
/// compare the two, which is how it stayed unnoticed.
/// #2035: this AMF's TS 29.510 `AmfInfo`: the AMF Region and Set of its first
/// served GUAMI, and the served GUAMIs of that region and set. `None` when no
/// GUAMI is configured.
pub(crate) fn amf_info_json() -> Option<serde_json::Value> {
    let ctx_arc = crate::context::amf_self();
    let ctx = ctx_arc.read().unwrap_or_else(|e| e.into_inner());
    let info = amf_info_of(&ctx.served_guami)?;
    Some(with_tai_list(info, &ctx.served_tai))
}

fn with_tai_list(
    mut info: serde_json::Value,
    served: &[crate::context::ServedTai],
) -> serde_json::Value {
    let areas = tai_list_of(served);
    if !areas.is_empty() {
        // Without it an NRF names this AMF for any tracking area (TS 29.510 Table 6.1.6.2.11-1).
        info["taiList"] = serde_json::Value::Array(areas);
    }
    info
}

/// The tracking areas that [`crate::context::AmfContext::find_served_tai`] finds, each once.
fn tai_list_of(served: &[crate::context::ServedTai]) -> Vec<serde_json::Value> {
    let mut list = Vec::new();
    for served in served {
        let of_plmn = served
            .list0
            .tac
            .iter()
            .map(|tac| (&served.list0.plmn_id, *tac));
        let others = served.list2.tai.iter().map(|tai| (&tai.plmn_id, tai.tac));
        for (plmn, tac) in of_plmn.chain(others) {
            let tai = serde_json::json!({
                "plmnId": { "mcc": plmn.mcc(), "mnc": plmn.mnc() },
                "tac": crate::namf_server::tac_hex(tac),
            });
            if !list.contains(&tai) {
                list.push(tai);
            }
        }
    }
    list
}

/// [`amf_info_json`] of `served`.
fn amf_info_of(served: &[crate::context::Guami]) -> Option<serde_json::Value> {
    let first = served.first()?;
    let (region, set) = (first.amf_id.region, first.amf_id.set);
    let mut guamis = Vec::new();
    for g in served {
        if (g.amf_id.region, g.amf_id.set) == (region, set) {
            guamis.push(guami_json(g));
        } else {
            log::warn!(
                "served GUAMI {} is of AMF Region {:02x} Set {:03x}, not this AMF's {region:02x} \
                 {set:03x}; it is not published in amfInfo (one AmfInfo is one AMF Set)",
                amf_id_hex(&g.amf_id),
                g.amf_id.region,
                g.amf_id.set
            );
        }
    }
    Some(serde_json::json!({
        "amfRegionId": format!("{region:02x}"),
        "amfSetId": format!("{set:03x}"),
        "guamiList": guamis,
    }))
}

pub(crate) fn served_guami_list_json() -> Vec<serde_json::Value> {
    let ctx_arc = crate::context::amf_self();
    // Read THROUGH the poison, the convention in this crate since the RwLock
    // migration (#363): this replaced a `tokio::sync::RwLock`, which cannot poison, so
    // bailing here would be a NEW failure mode rather than a preserved one.
    let ctx = ctx_arc.read().unwrap_or_else(|e| e.into_inner());
    ctx.served_guami.iter().map(guami_json).collect()
}

/// One TS 29.571 `Guami` as JSON — the single renderer for both sides of the GUAMI
/// comparison (#92): the `guamiList` this AMF publishes to the NRF, and the `guami` it
/// sends in the `PolicyAssociationRequest`.
pub(crate) fn guami_json(g: &crate::context::Guami) -> serde_json::Value {
    let p = &g.plmn_id;
    let mcc = format!("{}{}{}", p.mcc1, p.mcc2, p.mcc3);
    // mnc3 == 0xF is the 2-digit-MNC filler nibble (TS 24.501 §9.11.3.5), so it is
    // dropped rather than rendered — "01" and "01F" are not the same PLMN string, and
    // only the first is a TS 29.571 `Mnc`.
    let mnc = if p.mnc3 == 0xf {
        format!("{}{}", p.mnc1, p.mnc2)
    } else {
        format!("{}{}{}", p.mnc1, p.mnc2, p.mnc3)
    };
    serde_json::json!({
        "plmnId": { "mcc": mcc, "mnc": mnc },
        "amfId": amf_id_hex(&g.amf_id),
    })
}

/// The 6-hex-digit `AmfId` packing: Region 8 bits, Set 10 bits, Pointer 6 bits
/// (TS 23.003 §2.10.1), #92.
///
/// Extracted so the NRF profile and the `PolicyAssociationRequest` cannot pack it
/// differently — see [`guami_json`].
pub(crate) fn amf_id_hex(id: &crate::context::AmfId) -> String {
    format!(
        "{:06x}",
        ((id.region as u32) << 16) | ((id.set as u32) << 6) | (id.pointer as u32)
    )
}

/// The absolute `Npcf_UEPolicyControl` `notificationUri` this AMF registers for
/// `supi` (#92, TS 29.525 §4.2.2.2 / TS 29.500 §6.1). Routed by `namf_server` at
/// `POST /namf-callback/v1/{supi}/ue-policy-notify`.
///
/// Built from the SAME [`advertised_sbi_base`] as [`dereg_callback_uri`], so the two
/// cannot drift and the scheme follows the configured SBI transport security. Before
/// #92 this was the RELATIVE literal `"/namf-callback/v1/{supi}/ue-policy-notify"`: a
/// path with no scheme and no authority, which a PCF has no way to POST to — so the
/// §4.2.4 update/terminate notification leg could not have worked even once the PCF
/// started sending it. It also named a path `namf_server` did not route, so the
/// resource it advertised did not exist either.
///
/// #1518: with the association's `notify_token`, the URI ends in it
/// (`.../ue-policy-notify/{token}`), and the PCF's `/update` / `/terminate` follow it.
pub fn ue_policy_notification_uri(supi: &str, token: Option<&str>) -> String {
    let base = format!(
        "{}/namf-callback/v1/{supi}/ue-policy-notify",
        advertised_sbi_base()
    );
    match token {
        Some(token) => format!("{base}/{token}"),
        None => base,
    }
}

/// What a registration at the UDM says of the 3GPP access of a UE.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServedAccess {
    /// [`AmfUe::rat_type`].
    pub rat_type: &'static str,
    /// Whether it has voice over IMS in all tracking areas of this AMF (TS 23.501 §5.16.3.3);
    /// `None`: not said.
    pub ims_voice: Option<bool>,
}

impl ServedAccess {
    pub(crate) fn of(ue: &AmfUe) -> Self {
        Self {
            rat_type: ue.rat_type(),
            ims_voice: crate::gmm_build::ims_voice_over_ps(ue),
        }
    }
}

/// Nudm_UECM_Registration (amf3gpp-access):
/// PUT /nudm-uecm/v1/{supi}/registrations/amf-3gpp-access (TS 29.503 5.3.2.2.2)
///
/// `registration_type` is the 5GS registration type of the UE's registration, `None` when
/// the UE does not register. For an initial one the UDM tells the old AMF to release the
/// PDU sessions (TS 23.502 §4.2.2.2.2 step 14d, #2771). An emergency registration is an
/// initial one too (TS 24.501 §5.5.1.2.2).
///
/// `pei`: the device, when it is known. UE parameters that the UE acknowledged are sent again
/// to another one (#2790).
pub async fn call_udm_uecm_registration(
    udm: &Producer,
    supi: &str,
    amf_instance_id: &str,
    dereg_token: &str,
    guami_plmn_mcc: &str,
    guami_plmn_mnc: &str,
    amf_id_hex: &str,
    registration_type: Option<u8>,
    pei: Option<&str>,
    access: ServedAccess,
) -> SbiResult<()> {
    use crate::gmm_build::registration_type::{EMERGENCY, INITIAL};
    let guami = crate::context::UecmGuami {
        mcc: guami_plmn_mcc.to_string(),
        mnc: guami_plmn_mnc.to_string(),
        amf_id: amf_id_hex.to_string(),
    };
    let mut body = uecm_registration_body(supi, amf_instance_id, dereg_token, &guami, pei, access);
    if matches!(registration_type, Some(INITIAL | EMERGENCY)) {
        body["initialRegistrationInd"] = true.into();
    }
    if registration_type == Some(EMERGENCY) {
        body["emergencyRegistrationInd"] = true.into();
    }

    put_uecm_registration(udm, supi, &body).await?;
    let ue = log_ue(supi);
    log::info!("[{ue}] Nudm_UECM_Registration (amf-3gpp-access) OK");
    Ok(())
}

/// The registration that the UDM may have lost (TS 23.527 §6.7.2 step 6, #3567). `since`: when
/// the UDM got it last, in UNIX seconds; `None` for a UE that is active here.
pub(crate) async fn restore_udm_uecm_registration(
    udm: &Producer,
    supi: &str,
    amf_instance_id: &str,
    dereg_token: &str,
    guami: &crate::context::UecmGuami,
    pei: Option<&str>,
    access: ServedAccess,
    since: Option<i64>,
) -> SbiResult<()> {
    let mut body = uecm_registration_body(supi, amf_instance_id, dereg_token, guami, pei, access);
    nextgcore_sbi::data_loss::mark_as_restoration(&mut body, since);
    put_uecm_registration(udm, supi, &body).await
}

fn uecm_registration_body(
    supi: &str,
    amf_instance_id: &str,
    dereg_token: &str,
    guami: &crate::context::UecmGuami,
    pei: Option<&str>,
    access: ServedAccess,
) -> serde_json::Value {
    let mut body = serde_json::json!({
        "amfInstanceId": amf_instance_id,
        // WSB-4: absolute URI (was relative) so udmd can POST the
        // DeregistrationNotification back (TS 29.503 §5.3.2.3.2).
        "deregCallbackUri": dereg_callback_uri(supi, dereg_token),
        "guami": {
            "plmnId": { "mcc": guami.mcc, "mnc": guami.mnc },
            "amfId": guami.amf_id,
        },
        "ratType": access.rat_type,
    });
    if let Some(pei) = pei {
        body["pei"] = pei.into();
    }
    if let Some(voice) = access.ims_voice {
        body["imsVoPs"] = match voice {
            true => "HOMOGENEOUS_SUPPORT".into(),
            false => "HOMOGENEOUS_NON_SUPPORT".into(),
        };
    }
    body
}

/// Why there is no answer of a UDM: the SCP found none, or it did not answer.
fn udm_failure(what: &str, e: &nextgcore_sbi::SbiError) -> SbiError {
    match e {
        nextgcore_sbi::SbiError::NoProducer(_) => SbiError::NfInstanceNotFound,
        _ => SbiError::RequestFailed(format!("{what} failed: {e}")),
    }
}

async fn put_uecm_registration(
    udm: &Producer,
    supi: &str,
    body: &serde_json::Value,
) -> SbiResult<()> {
    let client = client_for(udm, nextgcore_sbi::types::NfType::Udm, supi);
    let path = format!("/nudm-uecm/v1/{supi}/registrations/amf-3gpp-access");
    let response = client
        .put_json(&path, body)
        .await
        .map_err(|e| udm_failure("UECM registration", &e))?;

    if !response.is_success() {
        return Err(peer_status("UECM registration", &response));
    }
    Ok(())
}

/// Subscribed AM data returned by Nudm_SDM_Get (am-data)
#[derive(Debug, Clone, Default)]
pub struct AmDataResponse {
    /// Subscribed UE-AMBR uplink (e.g. "1 Gbps") if present
    pub ue_ambr_uplink: Option<String>,
    /// Subscribed UE-AMBR downlink if present
    pub ue_ambr_downlink: Option<String>,
    /// The Subscribed S-NSSAIs, the default ones first (#2794)
    pub nssai: crate::slice_selection::Subscription,
    /// GPSI — first well-formed entry of the `gpsis` array
    /// (TS 29.503 §5.2.2.2.1), or `None` when the subscription carries none.
    pub gpsi: Option<String>,
    /// #1222: `mpsPriority` or `mcsPriority` is true (TS 29.503 §6.1.6.2.4): the
    /// subscriber has an MPS or MCX priority subscription.
    pub priority_subscription: bool,
    /// #1748: the whole am-data body as the UDM gave it ([`am_data_document`]),
    /// which a data change notification is applied to.
    pub document: serde_json::Value,
}

/// #1748: the `AccessAndMobilitySubscriptionData` members (TS 29.503 §6.1.6.2.4) this
/// AMF acts on when they change. A data change notification
/// (TS 29.503 §5.2.2.5.2) that changes any other member is refused as a whole, so
/// the UDM is never told a change was applied that the AMF ignored.
pub const AM_DATA_APPLIED_MEMBERS: [&str; 19] = [
    crate::extended_drx::SUBSCRIBED_CYCLES,
    crate::extended_drx::SUBSCRIBED_WINDOWS,
    crate::power_saving::MEMBER,
    crate::power_saving::SUBSCRIBED_T3512,
    crate::power_saving::SUBSCRIBED_ACTIVE_TIME,
    crate::event_targets::GROUPS,
    "subscribedUeAmbr",
    "gpsis",
    "mpsPriority",
    "mcsPriority",
    "nssai",
    crate::am_policy::SUBSCRIBED_RFSP,
    crate::operator_barring::MEMBER,
    crate::mobility_restrictions::MEMBERS[0],
    crate::mobility_restrictions::MEMBERS[1],
    crate::mobility_restrictions::MEMBERS[2],
    crate::mobility_restrictions::MEMBERS[3],
    crate::mobility_restrictions::MEMBERS[4],
    crate::mobility_restrictions::MEMBERS[5],
];

/// #1748: the whole am-data body, kept so a data change notification can tell a
/// change of a member this AMF does not act on from one that leaves it as it was
/// (an empty object for a body that is not one).
pub fn am_data_document(json: &serde_json::Value) -> serde_json::Value {
    if json.is_object() {
        json.clone()
    } else {
        serde_json::Value::Object(serde_json::Map::new())
    }
}

/// Accept a TS 29.571 `Gpsi` only in one of its two NAMED forms —
/// `msisdn-<5..15 digits>` or `extid-<local>@<domain>` — and reject everything
/// else.
///
/// TS 29.571's own `Gpsi` pattern is
/// `^(msisdn-[0-9]{5,15}|extid-[^@]+@[^@]+|.+)$`. That trailing `.+` alternative
/// makes the pattern match ANY non-empty string, so validating against it
/// literally would validate nothing: a UDR bug that put a bare SUPI or an empty
/// placeholder in `gpsis` would sail through and the AMF would convey it to the
/// SMF as an external identity. Since a GPSI's whole purpose is to be the
/// identifier a CHF or AF correlates on (TS 23.501 §5.9.8), a value of unknown
/// form is worth no more than no value at all — and `None` is the honest one,
/// because every consumer omits the member for it.
///
/// The deliberate cost: a subscription carrying a FUTURE GPSI type that 3GPP
/// adds under the `.+` escape is dropped rather than forwarded. That is logged
/// at `warn` by the caller so it is diagnosable instead of silent, and the fix
/// is to add the new form here.
fn validated_gpsi(raw: &str) -> Option<String> {
    if let Some(digits) = raw.strip_prefix("msisdn-") {
        let len = digits.len();
        if (5..=15).contains(&len) && digits.bytes().all(|b| b.is_ascii_digit()) {
            return Some(raw.to_string());
        }
        return None;
    }
    if let Some(ext_id) = raw.strip_prefix("extid-") {
        // `[^@]+@[^@]+`: exactly one `@`, non-empty on both sides.
        let mut parts = ext_id.split('@');
        let local = parts.next().unwrap_or_default();
        let domain = parts.next().unwrap_or_default();
        if parts.next().is_none() && !local.is_empty() && !domain.is_empty() {
            return Some(raw.to_string());
        }
        return None;
    }
    None
}

/// The Nudm_SDM features this AMF supports (TS 29.503 §6.1.8): 11, Nssrg. A UDM gives the
/// slice groups only to an AMF that names it.
const SDM_FEATURES: &str = "400";

/// Nudm_SDM_Get (am-data): GET /nudm-sdm/v2/{supi}/am-data (TS 29.503 5.2.2.2.1)
///
/// Nudm_SDM is at v2 per TS 29.503 6.1.1, unlike the other Nudm services which
/// are v1. This consumer emitted v1 against a UDM that advertised v1, so the
/// pair agreed with each other and disagreed with the spec.
pub async fn call_udm_sdm_get_am_data(udm: &Producer, supi: &str) -> SbiResult<AmDataResponse> {
    let client = client_for(udm, nextgcore_sbi::types::NfType::Udm, supi);
    let path = format!("/nudm-sdm/v2/{supi}/am-data?supported-features={SDM_FEATURES}");
    let response = client
        .get(&path)
        .await
        .map_err(|e| SbiError::RequestFailed(format!("SDM am-data failed: {e}")))?;

    if !response.is_success() {
        return Err(peer_status("SDM am-data", &response));
    }

    let out = response
        .http
        .content
        .as_deref()
        .and_then(|c| serde_json::from_str::<serde_json::Value>(c).ok())
        .map(|json| parse_am_data(&json, supi))
        .unwrap_or_default();

    log::info!(
        "[{ue}] Nudm_SDM_Get am-data OK ({} S-NSSAI, gpsi {})",
        out.nssai.slices.len(),
        if out.gpsi.is_some() {
            "present"
        } else {
            "absent"
        },
        ue = log_ue(&supi)
    );
    Ok(out)
}

/// Nudm_SDM_Get (smf-select-data): GET /nudm-sdm/v2/{supi}/smf-select-data (TS 29.503
/// §5.2.2.2.3).
pub async fn call_udm_sdm_get_smf_select_data(
    udm: &Producer,
    supi: &str,
) -> SbiResult<serde_json::Value> {
    let client = client_for(udm, nextgcore_sbi::types::NfType::Udm, supi);
    let path = format!("/nudm-sdm/v2/{supi}/smf-select-data");
    let failed = |e: String| SbiError::RequestFailed(format!("SDM smf-select-data failed: {e}"));
    let response = client.get(&path).await.map_err(|e| failed(e.to_string()))?;
    if !response.is_success() {
        return Err(peer_status("SDM smf-select-data", &response));
    }
    let body = response.http.content.as_deref().unwrap_or_default();
    serde_json::from_str(body)
        .ok()
        .filter(serde_json::Value::is_object)
        .ok_or_else(|| failed("the answer is no SmfSelectionSubscriptionData".to_string()))
}

/// Nudm_SDM_Get of the data set `name`, a JSON object (TS 29.503 §5.2.2.2).
pub(crate) async fn call_udm_sdm_get(
    udm: &Producer,
    supi: &str,
    name: &str,
) -> SbiResult<serde_json::Value> {
    let client = client_for(udm, nextgcore_sbi::types::NfType::Udm, supi);
    let what = format!("SDM {name}");
    let failed = |e: String| SbiError::RequestFailed(format!("{what} failed: {e}"));
    let path = format!("/nudm-sdm/v2/{supi}/{name}");
    let response = client.get(&path).await.map_err(|e| failed(e.to_string()))?;
    if !response.is_success() {
        return Err(peer_status(&what, &response));
    }
    let body = response.http.content.as_deref().unwrap_or_default();
    serde_json::from_str(body)
        .ok()
        .filter(serde_json::Value::is_object)
        .ok_or_else(|| failed("the answer is no JSON object".to_string()))
}

/// Nudm_SDM_Get (nssai): GET /nudm-sdm/v2/{supi}/nssai, the subscribed slices alone (TS 29.503
/// §5.2.2.2.2).
pub(crate) async fn call_udm_sdm_get_nssai(
    udm: &Producer,
    supi: &str,
) -> SbiResult<crate::slice_selection::Subscription> {
    let client = client_for(udm, nextgcore_sbi::types::NfType::Udm, supi);
    let failed = |e: String| SbiError::RequestFailed(format!("SDM nssai failed: {e}"));
    let path = format!("/nudm-sdm/v2/{supi}/nssai?supported-features={SDM_FEATURES}");
    let response = client.get(&path).await;
    let response = response.map_err(|e| failed(e.to_string()))?;
    if !response.is_success() {
        return Err(peer_status("SDM nssai", &response));
    }
    let body = response.http.content.as_deref().unwrap_or_default();
    let nssai = serde_json::from_str::<serde_json::Value>(body).ok();
    let nssai = nssai.filter(serde_json::Value::is_object);
    let nssai = nssai.ok_or_else(|| failed("the answer is no Nssai".to_string()))?;
    Ok(crate::slice_selection::Subscription::from_json(&nssai))
}

/// Decode an `AccessAndMobilitySubscriptionData` body into the subset of it the
/// AMF keeps (TS 29.503 §5.2.2.2.1).
///
/// Split out of `call_udm_sdm_get_am_data` so the decode is reachable from a test
/// without standing up a UDM: `gpsis` selection in particular has more than one
/// interesting input (several entries, a malformed entry, an empty array) and
/// none of them are expressible through the async caller.
pub(crate) fn parse_am_data(json: &serde_json::Value, supi: &str) -> AmDataResponse {
    let mut out = AmDataResponse {
        document: am_data_document(json),
        ..AmDataResponse::default()
    };
    out.ue_ambr_uplink = json["subscribedUeAmbr"]["uplink"]
        .as_str()
        .map(String::from);
    out.ue_ambr_downlink = json["subscribedUeAmbr"]["downlink"]
        .as_str()
        .map(String::from);
    out.nssai = crate::slice_selection::Subscription::from_json(&json["nssai"]);
    // `gpsis` is an ARRAY (TS 29.503 §5.2.2.2.1) and a subscriber may hold
    // several external identities; the N11 `gpsi` member is singular, so the
    // first well-formed entry is taken. Entries that are not one of the two
    // named `Gpsi` forms are skipped rather than stored -- see `validated_gpsi`.
    // #1222: TS 23.502 §4.3.2.2.1 step 3 has the AMF signal a UE with a "priority
    // subscription (e.g. MPS, MCX) in the UDM" to the SMF, as one with a priority
    // establishment cause.
    out.priority_subscription =
        json["mpsPriority"].as_bool() == Some(true) || json["mcsPriority"].as_bool() == Some(true);
    if let Some(list) = json["gpsis"].as_array() {
        out.gpsi = list
            .iter()
            .filter_map(|g| g.as_str())
            .find_map(validated_gpsi);
        if out.gpsi.is_none() && !list.is_empty() {
            log::warn!(
                "[{ue}] am-data carried {} gpsis entr{}, none in a recognised \
                 TS 29.571 Gpsi form (msisdn-/extid-); no GPSI stored",
                list.len(),
                if list.len() == 1 { "y" } else { "ies" },
                ue = log_ue(&supi)
            );
        }
    }
    out
}

/// Nudm_SDM_Subscribe: POST /nudm-sdm/v2/{supi}/sdm-subscriptions (TS 29.503 5.2.2.3.2)
///
/// Returns the subscription ID assigned by UDM. #1748: the `callbackReference` ends
/// in `notify_token`, which the caller keeps for the subscription only once this
/// returns `Ok` ([`sdm_callback_reference`]). The second value is the UDM that has the
/// subscription; `None` when the SCP found it and does not name it.
pub async fn call_udm_sdm_subscribe(
    udm: &Producer,
    supi: &str,
    amf_instance_id: &str,
    notify_token: &str,
) -> SbiResult<(String, Option<(String, u16)>)> {
    let body = sdm_subscription_body(supi, amf_instance_id, notify_token);
    let (sub_id, udm) = post_sdm_subscription(udm, supi, &body).await?;
    let ue = log_ue(supi);
    log::info!("[{ue}] Nudm_SDM_Subscribe OK (subscriptionId={sub_id})");
    Ok((sub_id, udm))
}

/// The subscription that the UDM may have lost, as [`restore_udm_uecm_registration`]. The UDM
/// replaces the one with the same `callbackReference`.
pub(crate) async fn restore_udm_sdm_subscription(
    udm: &Producer,
    supi: &str,
    amf_instance_id: &str,
    notify_token: &str,
    since: Option<i64>,
) -> SbiResult<(String, Option<(String, u16)>)> {
    let mut body = sdm_subscription_body(supi, amf_instance_id, notify_token);
    nextgcore_sbi::data_loss::mark_as_restoration(&mut body, since);
    post_sdm_subscription(udm, supi, &body).await
}

fn sdm_subscription_body(
    supi: &str,
    amf_instance_id: &str,
    notify_token: &str,
) -> serde_json::Value {
    serde_json::json!({
        "nfInstanceId": amf_instance_id,
        "callbackReference": sdm_callback_reference(supi, Some(notify_token)),
        "monitoredResourceUris": [
            format!("/nudm-sdm/v2/{supi}/am-data"),
            format!("/nudm-sdm/v2/{supi}/smf-select-data"),
            format!("/nudm-sdm/v2/{supi}/sms-data"),
        ],
        "implicitUnsubscribe": true,
        "supportedFeatures": SDM_FEATURES,
    })
}

async fn post_sdm_subscription(
    udm: &Producer,
    supi: &str,
    body: &serde_json::Value,
) -> SbiResult<(String, Option<(String, u16)>)> {
    let client = client_for(udm, nextgcore_sbi::types::NfType::Udm, supi);
    let path = format!("/nudm-sdm/v2/{supi}/sdm-subscriptions");
    let response = client
        .post_json(&path, body)
        .await
        .map_err(|e| udm_failure("SDM subscribe", &e))?;

    if !response.is_success() {
        return Err(peer_status("SDM subscribe", &response));
    }

    let sub_id = response
        .http
        .headers
        .get("location")
        .and_then(|loc| loc.rsplit('/').next().map(String::from))
        .or_else(|| {
            response.http.content.as_ref().and_then(|c| {
                serde_json::from_str::<serde_json::Value>(c)
                    .ok()
                    .and_then(|j| j["subscriptionId"].as_str().map(String::from))
            })
        })
        .unwrap_or_else(|| "1".to_string());

    Ok((sub_id, answered_at(udm, &response)))
}

/// The JSON body of `response`, null without a valid one.
fn json_of(response: &SbiResponse) -> serde_json::Value {
    let content = response.http.content.as_deref();
    content
        .and_then(|c| serde_json::from_str(c).ok())
        .unwrap_or_default()
}

/// Npcf_AMPolicyControl_Create: POST /npcf-am-policy-control/v1/policies
/// (TS 29.507 §4.2.2.1). Returns the policy association ID, the PCF's
/// `PolicyAssociation` and the PCF that has it.
pub async fn call_pcf_am_policy_create(
    pcf: &Producer,
    // The `PolicyAssociationRequest` ([`crate::am_policy::create_request`]).
    request: &serde_json::Value,
) -> SbiResult<(String, serde_json::Value, (String, u16))> {
    let client = producer_client(pcf, nextgcore_sbi::types::NfType::Pcf);

    let response = client
        .post_json("/npcf-am-policy-control/v1/policies", request)
        .await
        .map_err(|e| SbiError::RequestFailed(format!("AM policy create failed: {e}")))?;

    if !response.is_success() {
        return Err(peer_status("AM policy create", &response));
    }

    let assoc_id = response
        .http
        .headers
        .get("location")
        .and_then(|loc| loc.rsplit('/').next().map(String::from))
        .or_else(|| {
            response.http.content.as_ref().and_then(|c| {
                serde_json::from_str::<serde_json::Value>(c)
                    .ok()
                    .and_then(|j| j["polAssoId"].as_str().map(String::from))
            })
        })
        .unwrap_or_else(|| "1".to_string());
    let service = nextgcore_sbi::types::SbiServiceType::NpcfAmPolicyControl;
    let at = made_at(pcf, &response, nextgcore_sbi::types::NfType::Pcf, service).await?;

    log::info!("Npcf_AMPolicyControl_Create OK (polAssoId={assoc_id})");
    Ok((assoc_id, json_of(&response), at))
}

/// Wave-6 E7 kill-switch for the UE Policy Association at registration:
/// `AMF_UE_POLICY_ASSOC=off` (also `0`/`false`, case-insensitive) restores
/// the pre-E7 registration byte-flow (no Npcf_UEPolicyControl create/delete).
/// Default (unset or any other value) is enabled.
pub fn ue_policy_assoc_enabled() -> bool {
    ue_policy_assoc_enabled_value(std::env::var("AMF_UE_POLICY_ASSOC").ok().as_deref())
}

/// Pure classifier behind [`ue_policy_assoc_enabled`] (env-free for tests).
fn ue_policy_assoc_enabled_value(value: Option<&str>) -> bool {
    !matches!(
        value.map(str::trim).map(str::to_ascii_lowercase).as_deref(),
        Some("off") | Some("0") | Some("false")
    )
}

/// Npcf_UEPolicyControl_Create: POST /npcf-ue-policy-control/v1/policies
/// (TS 29.525 §4.2.2 — the AMF is the NF service consumer creating the UE
/// Policy Association at registration; Wave-6 E7). The body is a
/// PolicyAssociationRequest (TS29525_Npcf_UEPolicyControl.yaml:381-461):
/// `notificationUri`/`supi`/`suppFeat` (the members pcfd validates as
/// mandatory) plus the `servingPlmn` and `guami` optionals so the PCF can
/// address the serving AMF for the Namf N1N2 delivery leg (E4). Returns the
/// policy association ID parsed from the Location header (fallback:
/// `polAssoId` in the body), and the PCF that has it.
#[allow(clippy::too_many_arguments)]
pub async fn call_pcf_ue_policy_create(
    pcf: &Producer,
    supi: &str,
    serving_plmn_mcc: &str,
    serving_plmn_mnc: &str,
    guami_mcc: &str,
    guami_mnc: &str,
    guami_amf_id_hex: &str,
    // `ue_policy_container`: the UE policy container from the Registration Request's
    // Payload container (TS 24.501 §5.5.1.2.2), or `None` when the UE sent none (#91).
    ue_policy_container: Option<&[u8]>,
    // #1518: the token for the association's `notificationUri`.
    notify_token: &str,
) -> SbiResult<(String, (String, u16))> {
    let client = producer_client(pcf, nextgcore_sbi::types::NfType::Pcf);

    let mut body = serde_json::json!({
        // #92: ABSOLUTE and scheme-derived (was a relative path the PCF could not POST
        // to), from the same self-URI helper as `deregCallbackUri`.
        "notificationUri": ue_policy_notification_uri(supi, Some(notify_token)),
        "supi": supi,
        "suppFeat": "",
        "servingPlmn": { "mcc": serving_plmn_mcc, "mnc": serving_plmn_mnc },
        "guami": {
            "plmnId": { "mcc": guami_mcc, "mnc": guami_mnc },
            "amfId": guami_amf_id_hex,
        },
    });

    // #91: `uePolReq` is `UePolicyRequest`, which TS29525_Npcf_UEPolicyControl.yaml
    // resolves to TS 29.571 `Bytes` -- a base64-encoded octet string. So the UE's UPDP
    // message travels verbatim, base64'd, and the PCF is the node that decodes Annex D.
    // The member is OMITTED rather than sent empty when the UE sent no container: an
    // empty `uePolReq` would claim the UE reported an empty installed set, which is a
    // different statement from "the UE reported nothing".
    if let Some(container) = ue_policy_container {
        if let Some(obj) = body.as_object_mut() {
            obj.insert(
                "uePolReq".to_string(),
                serde_json::Value::String(
                    base64::engine::general_purpose::STANDARD.encode(container),
                ),
            );
        }
    }

    let response = client
        .post_json("/npcf-ue-policy-control/v1/policies", &body)
        .await
        .map_err(|e| SbiError::RequestFailed(format!("UE policy create failed: {e}")))?;

    if !response.is_success() {
        return Err(status_failure("UE policy create", &response));
    }

    let assoc_id = response
        .http
        .headers
        .get("location")
        .and_then(|loc| loc.rsplit('/').next().map(String::from))
        .or_else(|| {
            response.http.content.as_ref().and_then(|c| {
                serde_json::from_str::<serde_json::Value>(c)
                    .ok()
                    .and_then(|j| j["polAssoId"].as_str().map(String::from))
            })
        })
        .ok_or_else(|| {
            SbiError::RequestFailed(
                "UE policy create: no Location header and no polAssoId in body".to_string(),
            )
        })?;

    let service = nextgcore_sbi::types::SbiServiceType::NpcfUePolicyControl;
    let at = made_at(pcf, &response, nextgcore_sbi::types::NfType::Pcf, service).await?;

    log::info!(
        "[{ue}] Npcf_UEPolicyControl_Create OK (polAssoId={assoc_id})",
        ue = log_ue(&supi)
    );
    Ok((assoc_id, at))
}

/// Npcf_UEPolicyControl_Delete: DELETE
/// /npcf-ue-policy-control/v1/policies/{polAssoId} (TS 29.525 §4.2.4 —
/// Wave-6 E7, the deregistration leg of the UE Policy Association).
pub async fn call_pcf_ue_policy_delete(
    pcf_host: &str,
    pcf_port: u16,
    pol_asso_id: &str,
) -> SbiResult<()> {
    let client = peer_client(nextgcore_sbi::types::NfType::Pcf, pcf_host, pcf_port);

    let response = client
        .delete(&format!(
            "/npcf-ue-policy-control/v1/policies/{pol_asso_id}"
        ))
        .await
        .map_err(|e| SbiError::RequestFailed(format!("UE policy delete failed: {e}")))?;

    if !response.is_success() {
        return Err(peer_status("UE policy delete", &response));
    }

    log::info!("Npcf_UEPolicyControl_Delete OK (polAssoId={pol_asso_id})");
    Ok(())
}

/// The absolute `callbackReference` of this AMF's SDM subscription for `supi`
/// (TS 29.503 §6.1.6.2.3 `SdmSubscription`), built from [`advertised_sbi_base`] as
/// [`ue_policy_notification_uri`] is (#1210). It used to be a relative path, which a UDM
/// cannot POST to.
///
/// #1748: ending in the subscription's token (`AmfUe::sdm_notify_token`) when it has
/// one, as [`am_policy_notification_uri`]: `.../sdmsubscription-notify/{token}`. The
/// token-less form is the URI of a subscription made before #1748.
pub fn sdm_callback_reference(supi: &str, token: Option<&str>) -> String {
    let base = format!(
        "{}/namf-callback/v1/{supi}/sdmsubscription-notify",
        advertised_sbi_base()
    );
    match token {
        Some(token) => format!("{base}/{token}"),
        None => base,
    }
}

/// The absolute AM policy `notificationUri` for `supi` (TS 29.507 §5.6.2.3), as
/// [`sdm_callback_reference`] (#1210). #1518: ending in the association's
/// `notify_token` when it has one, as [`ue_policy_notification_uri`].
pub fn am_policy_notification_uri(supi: &str, token: Option<&str>) -> String {
    let base = format!(
        "{}/namf-callback/v1/{supi}/am-policy-notify",
        advertised_sbi_base()
    );
    match token {
        Some(token) => format!("{base}/{token}"),
        None => base,
    }
}

/// Npcf_AMPolicyControl_Update toward a new serving AMF (#1210): POST
/// `/npcf-am-policy-control/v1/policies/{polAssoId}/update` with the new
/// `notificationUri` and `guami` (TS 29.507 §4.2.3.1: an AMF that "knows by
/// implementation specific means that the UE context has been transferred to an AMF
/// with another GUAMI within the AMF set ... may also invoke this procedure to update
/// the Notification URI and the GUAMI"; items 1 and 13).
pub async fn call_pcf_am_policy_update_serving_amf(
    pcf_host: &str,
    pcf_port: u16,
    pol_asso_id: &str,
    notification_uri: &str,
    guami: &serde_json::Value,
) -> SbiResult<serde_json::Value> {
    let body = serde_json::json!({ "notificationUri": notification_uri, "guami": guami });
    call_pcf_am_policy_update(pcf_host, pcf_port, pol_asso_id, &body).await
}

/// Npcf_AMPolicyControl_Update (TS 29.507 §4.2.3) with the `PolicyAssociationUpdateRequest`
/// `changes`. The answer is the PCF's `PolicyUpdate`.
pub(crate) async fn call_pcf_am_policy_update(
    pcf_host: &str,
    pcf_port: u16,
    pol_asso_id: &str,
    changes: &serde_json::Value,
) -> SbiResult<serde_json::Value> {
    let client = peer_client(nextgcore_sbi::types::NfType::Pcf, pcf_host, pcf_port);
    let response = client
        .post_json(
            &format!("/npcf-am-policy-control/v1/policies/{pol_asso_id}/update"),
            changes,
        )
        .await
        .map_err(|e| SbiError::RequestFailed(format!("AM policy update failed: {e}")))?;
    if !response.is_success() {
        return Err(peer_status("AM policy update", &response));
    }
    log::info!("Npcf_AMPolicyControl_Update OK (polAssoId={pol_asso_id})");
    Ok(json_of(&response))
}

/// Npcf_UEPolicyControl_Update toward a new serving AMF (#1210): POST
/// `/npcf-ue-policy-control/v1/policies/{polAssoId}/update` with the new
/// `notificationUri`, and the `guami` and `servingNfId` that identify this AMF
/// (TS 29.525 §4.2.3.1: the AMF that knows the UE context moved within the AMF set
/// "may also invoke this procedure to update the Notification URI";
/// PolicyAssociationUpdateRequest, §5.6.2.4).
pub async fn call_pcf_ue_policy_update_serving_amf(
    pcf_host: &str,
    pcf_port: u16,
    pol_asso_id: &str,
    notification_uri: &str,
    guami: &serde_json::Value,
    serving_nf_id: &str,
) -> SbiResult<()> {
    let client = peer_client(nextgcore_sbi::types::NfType::Pcf, pcf_host, pcf_port);
    let body = serde_json::json!({
        "notificationUri": notification_uri,
        "guami": guami,
        "servingNfId": serving_nf_id,
    });
    let response = client
        .post_json(
            &format!("/npcf-ue-policy-control/v1/policies/{pol_asso_id}/update"),
            &body,
        )
        .await
        .map_err(|e| SbiError::RequestFailed(format!("UE policy update failed: {e}")))?;
    if !response.is_success() {
        return Err(peer_status("UE policy update", &response));
    }
    log::info!("Npcf_UEPolicyControl_Update OK (polAssoId={pol_asso_id}): new serving AMF");
    Ok(())
}

/// Nudm_SDM_Info: PUT `/nudm-sdm/v2/{supi}/am-data/{resource}`, `sor-ack`, `upu-ack` or
/// `subscribed-snssais-ack` (TS 29.503 §5.2.2.6), with the `AcknowledgeInfo` `info`.
pub(crate) async fn call_udm_sdm_ack(
    udm: &Producer,
    supi: &str,
    resource: &str,
    info: &serde_json::Value,
) -> SbiResult<()> {
    let client = client_for(udm, nextgcore_sbi::types::NfType::Udm, supi);
    let path = format!("/nudm-sdm/v2/{supi}/am-data/{resource}");
    let failed = |e| SbiError::RequestFailed(format!("SDM {resource} failed: {e}"));
    let response = client.put_json(&path, info).await.map_err(failed)?;
    match response.is_success() {
        true => Ok(()),
        false => Err(peer_status("SDM acknowledgement", &response)),
    }
}

/// Nudm_SDM_Unsubscribe: DELETE `/nudm-sdm/v2/{supi}/sdm-subscriptions/{subscriptionId}`
/// (TS 29.503 §5.2.2.4.2). A 404 counts as done: the UDM may already have removed the
/// subscription itself (`implicitUnsubscribe`, §6.1.6.2.3).
///
/// #2931: when the SCP does the discovery, it finds another UDM if nothing can have arrived
/// at `udm`. A UDM that got the request and gave no answer is not gone.
pub async fn call_udm_sdm_unsubscribe(
    udm: &Producer,
    supi: &str,
    subscription_id: &str,
) -> SbiResult<()> {
    let path = format!("/nudm-sdm/v2/{supi}/sdm-subscriptions/{subscription_id}");
    let client = client_for(udm, nextgcore_sbi::types::NfType::Udm, supi);
    let mut answer = client.delete(&path).await;
    if let (Producer::At(..), Err(e)) = (udm, &answer) {
        if let (true, Some(any)) = (
            e.may_go_elsewhere("DELETE"),
            found_by_the_scp_for(SbiServiceType::NudmSdm, Subscriber::named(supi)),
        ) {
            let client = producer_client(&any, nextgcore_sbi::types::NfType::Udm);
            answer = client.delete(&path).await;
        }
    }
    let response =
        answer.map_err(|e| SbiError::RequestFailed(format!("SDM unsubscribe failed: {e}")))?;
    if !response.is_success() && response.status != 404 {
        return Err(peer_status("SDM unsubscribe", &response));
    }
    log::info!(
        "[{ue}] Nudm_SDM_Unsubscribe OK (subscriptionId={subscription_id})",
        ue = log_ue(&supi)
    );
    Ok(())
}

/// Npcf_AMPolicyControl_Delete: DELETE
/// /npcf-am-policy-control/v1/policies/{polAssoId} (TS 29.507 §4.2.4, the
/// AMF-initiated AM Policy Association Termination of TS 23.502 §4.16.3.2).
pub async fn call_pcf_am_policy_delete(
    pcf_host: &str,
    pcf_port: u16,
    pol_asso_id: &str,
) -> SbiResult<()> {
    let client = peer_client(nextgcore_sbi::types::NfType::Pcf, pcf_host, pcf_port);

    let response = client
        .delete(&format!(
            "/npcf-am-policy-control/v1/policies/{pol_asso_id}"
        ))
        .await
        .map_err(|e| SbiError::RequestFailed(format!("AM policy delete failed: {e}")))?;

    if !response.is_success() {
        return Err(peer_status("AM policy delete", &response));
    }

    log::info!("Npcf_AMPolicyControl_Delete OK (polAssoId={pol_asso_id})");
    Ok(())
}

/// Result of an Nnsacf UE-admission query (TS 29.536).
#[derive(Debug, Clone, PartialEq)]
pub struct NsacfUeAdmissionResult {
    /// Whether the UE was admitted for the requested S-NSSAI, and for the one of the home PLMN
    /// when it has a maximum there.
    pub admitted: bool,
    /// #1876: whether the NSACF answered and counted the UE in (204, or a 200 that
    /// does not list it): an admission there is a count to undo. False for every
    /// degrade-open answer, which counted nothing.
    pub counted: bool,
    /// As `counted`, for the S-NSSAI of the home PLMN (#4020).
    pub home_counted: bool,
    /// #1876: no answer at all (a transport error): the NSACF may have applied the
    /// INCREASE, so a precautionary DECREASE reconciles it.
    pub unanswered: bool,
}

/// `UeACRequestData` for what `a` counts (TS 29.536 §6.1.6.2.2/.9/.5), with the NSAC service
/// area of this AMF. The mapped S-NSSAI of the home PLMN is a second operation, and then both
/// name their PLMN (Table 6.1.6.2.5-1).
fn ue_admission_body(
    a: &crate::nsac::Admission,
    update_flag: &str,
    was_elsewhere: bool,
) -> serde_json::Value {
    let snssai = |s: &crate::context::SNssai| match s.sd {
        Some(sd) => serde_json::json!({ "sst": s.sst, "sd": format!("{sd:06X}") }),
        None => serde_json::json!({ "sst": s.sst }),
    };
    let mut own = serde_json::json!({ "updateFlag": update_flag, "snssai": snssai(&a.snssai) });
    if was_elsewhere {
        own["ueRegInd"] = true.into();
    }
    let mut operations = Vec::new();
    if let Some(home) = &a.home {
        own["plmnId"] = plmn_json(&home.serving);
        own["nsacMode"] = "VPLMN_ADMISSION".into();
        let mut mapped = own.clone();
        mapped["snssai"] = snssai(&home.snssai);
        mapped["plmnId"] = plmn_json(&home.plmn);
        mapped["servingPlmnId"] = plmn_json(&home.serving);
        operations.push(mapped);
    }
    if !a.home_only {
        operations.insert(0, own);
    }
    let mut body = serde_json::json!({
        "nfId": a.nf_id,
        "ueACRequestInfo": [{
            "supi": a.supi,
            "anType": a.access_type,
            "acuOperationList": operations,
        }],
    });
    if let Some(area) = nsac_service_area() {
        body["nsacServiceArea"] = area.into();
    }
    body
}

/// What a 200 says of `a`, by its `acuFailureList`.
fn partly_admitted(
    a: &crate::nsac::Admission,
    failure_list: &serde_json::Value,
) -> NsacfUeAdmissionResult {
    let failures = &failure_list[&a.supi];
    let mut own_failed = a.home.is_none() && !failures.is_null();
    let mut home_failed = a.home.is_none();
    let mut is_limited_at_home = false;
    if let Some(home) = &a.home {
        use crate::slice_selection::{normal, snssai_from_json};
        for failed in failures.as_array().into_iter().flatten() {
            let s_nssai = snssai_from_json(&failed["snssai"]);
            let is = |s| s_nssai.as_ref().map(normal) == Some(normal(s));
            let is_at_home = match failed["plmnId"].is_null() {
                false => failed["plmnId"] == plmn_json(&home.plmn),
                // The two can have the same value. Then the first one is of this PLMN.
                true => is(&home.snssai) && (own_failed || !is(&a.snssai)),
            };
            if is_at_home {
                home_failed = true;
                // Without a maximum for it the home PLMN does not limit the UE.
                is_limited_at_home |= failed["reason"] != "SLICE_NOT_FOUND";
            } else {
                own_failed = true;
            }
        }
    }
    NsacfUeAdmissionResult {
        admitted: !own_failed && !is_limited_at_home,
        counted: !own_failed,
        home_counted: !home_failed,
        unanswered: false,
    }
}

/// The NSAC service area of this AMF, if it belongs to one (#3008).
pub(crate) fn nsac_service_area() -> Option<String> {
    let ctx = crate::context::amf_self();
    let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
    ctx.nsac_service_area.clone()
}

/// The NSACF for `slice` in the NSAC service area `area` of this AMF (#3008): from the NRF, or
/// the one of `NSACF_SBI_ADDR` when the NRF knows none for the area, or names none within `wait`.
pub(crate) async fn nsacf_of_area(
    area: &str,
    slice: &crate::context::SNssai,
    plmn: &crate::context::PlmnId,
    wait: std::time::Duration,
) -> Option<(String, u16)> {
    let slice = crate::slice_selection::normal(slice);
    let wanted = nextgcore_sbi::nsacf_selection::Wanted {
        sst: slice.sst,
        sd: slice.sd,
        plmn: Some((plmn.mcc(), plmn.mnc())),
        area: area.to_string(),
    };
    if let Some(uri) = global_context().get_nrf_uri().await {
        if let Some(nrf) = capped_nrf_client(&uri, MAX_NRF_RESPONSE_BODY) {
            let found = nextgcore_sbi::nsacf_selection::nsacf_for(&uri, &nrf, "AMF", &wanted, wait);
            if let Some(nsacf) = found.await {
                return Some((nsacf.host, nsacf.port));
            }
        }
    }
    configured_endpoint("NSACF_SBI_ADDR", "NSACF_SBI_PORT", 7777)
}

/// The endpoint in the environment variables `address` and `port`.
fn configured_endpoint(address: &str, port: &str, default_port: u16) -> Option<(String, u16)> {
    let host = std::env::var(address).ok()?;
    let port = std::env::var(port).ok().and_then(|p| p.parse().ok());
    Some((host, port.unwrap_or(default_port)))
}

/// Nnsacf_NSAC UE-admission query (TS 29.536 §6.1.3.2) for `a`.
///
/// POST {apiRoot}/nnsacf-nsac/v1/slices/ues with a nested `UeACRequestData`
/// (§6.1.6.2.2): `ueACRequestInfo[]` each with a mandatory `supi`, `anType` and
/// an `acuOperationList[]` of `{updateFlag, snssai}`. The admission RESULT is
/// the HTTP status (§6.1.3.2.3.1): **204** all requested S-NSSAIs admitted,
/// **200** `UeACResponseData.acuFailureList` (a map keyed by SUPI) for partial
/// failure, **403** ProblemDetails for total failure. With `was_elsewhere` the UE had the
/// slice at another AMF (`ueRegInd`, #3008).
///
/// Degrade-open: any transport error or unexpected status returns
/// `admitted=true`, so a missing/failing NSACF never blocks registration.
pub async fn call_nsacf_ue_admission(
    a: &crate::nsac::Admission,
    was_elsewhere: bool,
) -> SbiResult<NsacfUeAdmissionResult> {
    let (nsacf_host, nsacf_port) = (a.nsacf_host.as_str(), a.nsacf_port);
    let client = peer_client(nextgcore_sbi::types::NfType::Nsacf, nsacf_host, nsacf_port);
    let body = ue_admission_body(a, "INCREASE", was_elsewhere);
    let uncounted = |admitted, unanswered| NsacfUeAdmissionResult {
        admitted,
        counted: false,
        home_counted: false,
        unanswered,
    };

    let response = match client.post_json("/nnsacf-nsac/v1/slices/ues", &body).await {
        Ok(r) => r,
        Err(e) => {
            // Degrade-open: NSACF unreachable -> admit.
            log::warn!("NSACF UE admission unreachable, admitting (degrade-open): {e}");
            nextgcore_sbi::nsacf_selection::failed(nsacf_host, nsacf_port, &e);
            return Ok(uncounted(true, true));
        }
    };

    let answer = match response.status {
        // All requested S-NSSAIs admitted.
        204 => partly_admitted(a, &serde_json::Value::Null),
        // Partial failure: UeACResponseData.acuFailureList keyed by SUPI.
        200 => {
            let body = response.http.content.as_deref();
            let body = body.and_then(|c| serde_json::from_str::<serde_json::Value>(c).ok());
            partly_admitted(a, &body.unwrap_or_default()["acuFailureList"])
        }
        // #1766: the NSACF's OAuth2 gate refusing our token is not an admission
        // decision; it degrades open like any other unexpected answer.
        401 | 403 if response.is_bearer_refusal() => {
            log::warn!(
                "NSACF refused the AMF's access token ({}), admitting (degrade-open)",
                response.status
            );
            uncounted(true, false)
        }
        // Total failure (ProblemDetails) -> not admitted.
        403 => uncounted(false, false),
        // Unexpected status: degrade-open rather than block registration.
        other => {
            log::warn!("NSACF UE admission returned status {other}, admitting (degrade-open)");
            uncounted(true, false)
        }
    };

    log::info!(
        "Nnsacf UE admission ({}, supi={ue}): admitted={}",
        a.shown(),
        answer.admitted,
        ue = log_ue(&a.supi)
    );
    Ok(answer)
}

/// #1876: Nnsacf_NSAC_NumOfUEsUpdate DECREASE for what `a` counts (TS 29.536 §5.2.2.2,
/// TS 23.502 §4.2.11.2): count the UE out. Same request as
/// [`call_nsacf_ue_admission`] with `updateFlag` DECREASE, but its answer is read
/// for delivery, not admission: 2xx (or 404, the NSACF does not hold the UE) is
/// [`crate::nsac::Outcome::Accepted`]; another 4xx is `Refused`; no answer, a 5xx or
/// a refused token is `Failed`, which the caller parks for the reconciler.
pub async fn call_nsacf_ue_decrease(a: &crate::nsac::Admission) -> crate::nsac::Outcome {
    // #1945: bounded by the NSAC module's own timeouts, which an INCREASE's wait
    // for this DECREASE covers, not by the SBI client's 30 s default.
    let client = crate::attach_oauth2(
        SbiClient::new(
            nextgcore_sbi::security::sbi_peer_client_config(&a.nsacf_host, a.nsacf_port)
                .with_max_response_body(max_response_body_for(nextgcore_sbi::types::NfType::Nsacf))
                .with_connect_timeout(crate::nsac::DECREASE_CONNECT_TIMEOUT)
                .with_request_timeout(crate::nsac::DECREASE_REQUEST_TIMEOUT),
        ),
        nextgcore_sbi::types::NfType::Nsacf,
    );
    nsacf_ue_decrease_bounded(&client, a).await
}

/// #2005 (R32 on #2002): one DECREASE on `client`, its OAuth2 token fetch
/// included, within [`crate::nsac::DECREASE_BOUND`]. The client's connect and
/// request timeouts bound only the NSACF exchange; a slow NRF answering the
/// token request could push the DECREASE past an INCREASE's 10 s wait for it,
/// so the whole call is bounded, and running out is `Failed` (parked).
pub(crate) async fn nsacf_ue_decrease_bounded(
    client: &SbiClient,
    a: &crate::nsac::Admission,
) -> crate::nsac::Outcome {
    let bound = crate::nsac::DECREASE_BOUND;
    match tokio::time::timeout(bound, nsacf_ue_decrease_on(client, a)).await {
        Ok(outcome) => outcome,
        Err(_) => {
            log::warn!(
                "[{ue}] NSACF DECREASE for {} not done within {bound:?} (token fetch included)",
                a.shown(),
                ue = log_ue(&a.supi)
            );
            crate::nsac::Outcome::Failed
        }
    }
}

async fn nsacf_ue_decrease_on(
    client: &SbiClient,
    a: &crate::nsac::Admission,
) -> crate::nsac::Outcome {
    use crate::nsac::Outcome;
    let body = ue_admission_body(a, "DECREASE", false);
    let (ue, slices) = (log_ue(&a.supi), a.shown());
    match client.post_json("/nnsacf-nsac/v1/slices/ues", &body).await {
        Ok(r) if r.is_success() || r.status == 404 => Outcome::Accepted,
        Ok(r) if (r.status == 401 || r.status == 403) && r.is_bearer_refusal() => {
            log::warn!(
                "[{ue}] NSACF refused the AMF's token for a DECREASE ({})",
                r.status
            );
            Outcome::Failed
        }
        Ok(r) if (400..500).contains(&r.status) => {
            log::warn!("[{ue}] NSACF refused a DECREASE for {slices}: {}", r.status);
            Outcome::Refused
        }
        Ok(r) => {
            log::warn!("[{ue}] NSACF DECREASE for {slices} answered {}", r.status);
            Outcome::Failed
        }
        Err(e) => {
            log::warn!("[{ue}] NSACF DECREASE for {slices} failed: {e}");
            Outcome::Failed
        }
    }
}

/// Nudm_UECM_Deregistration: PATCH purge when the UE deregisters (TS 29.503 §5.3.2.4),
/// with `guami`, the one this AMF registered with. When another AMF has registered for the
/// subscriber since, the UDM answers INVALID_GUAMI: there is nothing of this AMF to end.
pub async fn call_udm_uecm_deregistration(
    udm: &Producer,
    supi: &str,
    guami: &crate::context::UecmGuami,
) -> SbiResult<()> {
    let client = client_for(udm, nextgcore_sbi::types::NfType::Udm, supi);

    let body = serde_json::json!({
        "guami": {
            "plmnId": { "mcc": guami.mcc, "mnc": guami.mnc },
            "amfId": guami.amf_id,
        },
        "purgeFlag": true,
    });
    let path = format!("/nudm-uecm/v1/{supi}/registrations/amf-3gpp-access");
    let response = client
        .patch_json(&path, &body)
        .await
        .map_err(|e| SbiError::RequestFailed(format!("UECM deregistration failed: {e}")))?;

    if response.status == 403
        && problem_cause(response.http.content.as_deref()).as_deref() == Some("INVALID_GUAMI")
    {
        log::info!(
            "[{ue}] Nudm_UECM amf-3gpp-access: another AMF is registered, none purged",
            ue = log_ue(&supi)
        );
        return Ok(());
    }
    if !response.is_success() {
        return Err(peer_status("UECM deregistration", &response));
    }
    log::info!(
        "[{ue}] Nudm_UECM amf-3gpp-access purge OK",
        ue = log_ue(&supi)
    );
    Ok(())
}

/// Helper: convert hex string to [u8; 16]
fn hex_to_16bytes(hex_str: &str) -> Result<[u8; 16], String> {
    let bytes = hex::decode(hex_str).map_err(|e| format!("hex decode: {e}"))?;
    if bytes.len() != 16 {
        return Err(format!("expected 16 bytes, got {}", bytes.len()));
    }
    let mut arr = [0u8; 16];
    arr.copy_from_slice(&bytes);
    Ok(arr)
}

// ============================================================================
// EPS→5GS handover over N26: the initial AMF's SMF leg (#418, TS 23.502 §4.11.1.2.2.2)
// ============================================================================

/// The NRF this module's PGW-keyed SMF discovery asks, when a test has redirected it.
///
/// Declared beside the function that reads it, not in a `mod tests` (#308): the global SBI
/// context's NRF URI is shared by every discovery in the process, so pointing IT at a test
/// stub would redirect every other test's NRF lookups too. This override is read by
/// [`discover_smf_by_pgw`] alone. Callers that set it hold
/// [`crate::test_support::CONTEXT_GUARD`].
static PGW_DISCOVERY_NRF_OVERRIDE: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

/// Test-only: point [`discover_smf_by_pgw`] at `uri` (`None` restores the global NRF).
///
/// Not `#[cfg(test)]`: smfd's strict-peer EPS→5GS test drives this AMF as a dev-dependency
/// (#475), and `cfg(test)` items are invisible across crates. Production never calls it, so
/// the override stays `None` and the global NRF is used.
pub fn set_pgw_discovery_nrf_for_test(uri: Option<String>) {
    *PGW_DISCOVERY_NRF_OVERRIDE
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = uri;
}

/// Test-only: the override [`set_pgw_discovery_nrf_for_test`] set, for smfd's
/// `context::AmbientRestore` test (#2270). Not `#[cfg(test)]`, for the same reason.
pub fn pgw_discovery_nrf_for_test() -> Option<String> {
    PGW_DISCOVERY_NRF_OVERRIDE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

/// Normalise an FQDN for comparison: case-insensitive (RFC 4343) and without a trailing
/// root dot, so `PGW.Example.` and `pgw.example` name the same node.
fn normalise_fqdn(fqdn: &str) -> String {
    fqdn.trim_end_matches('.').to_ascii_lowercase()
}

/// Does this SMF profile declare the PGW-C the PDN connection names?
///
/// `smfInfo.pgwFqdn`, `smfInfo.pgwFqdnList` and `smfInfo.pgwIpAddrList`
/// (`TS29510_Nnrf_NFManagement.yaml:2822-2845`), in `smfInfo` and in every `smfInfoList`
/// entry. Checked here as well as asked of the NRF, for the reason `peer_amf_from_nrf`
/// re-checks the GUAMI: this tree's own nrfd does not filter on the `pgw` parameter, so it
/// answers with every SMF, and TS 23.502 step 3 is explicit that a PDN connection whose SMF
/// cannot be identified is **not moved** — picking an arbitrary SMF would move it onto one
/// that holds no context for it.
pub fn smf_profile_serves_pgw(
    profile: &serde_json::Value,
    pgw_fqdn: Option<&str>,
    pgw_ipv4: Option<[u8; 4]>,
) -> bool {
    let wanted_fqdn = pgw_fqdn.map(normalise_fqdn);
    let wanted_ip = pgw_ipv4.map(|o| std::net::Ipv4Addr::from(o).to_string());
    let mut infos: Vec<&serde_json::Value> = Vec::new();
    if let Some(info) = profile.get("smfInfo") {
        infos.push(info);
    }
    if let Some(map) = profile.get("smfInfoList").and_then(|v| v.as_object()) {
        infos.extend(map.values());
    }
    infos.iter().any(|info| {
        let fqdn_match = wanted_fqdn.as_ref().is_some_and(|want| {
            info.get("pgwFqdn")
                .and_then(|v| v.as_str())
                .is_some_and(|f| normalise_fqdn(f) == *want)
                || info
                    .get("pgwFqdnList")
                    .and_then(|v| v.as_array())
                    .is_some_and(|l| {
                        l.iter()
                            .filter_map(|v| v.as_str())
                            .any(|f| normalise_fqdn(f) == *want)
                    })
        });
        let ip_match = wanted_ip.as_ref().is_some_and(|want| {
            info.get("pgwIpAddrList")
                .and_then(|v| v.as_array())
                .is_some_and(|l| {
                    l.iter()
                        .any(|a| a.get("ipv4Addr").and_then(|v| v.as_str()) == Some(want.as_str()))
                })
        });
        fqdn_match || ip_match
    })
}

/// The `nsmf-pdusession` endpoint of one discovered SMF profile.
fn nsmf_pdusession_endpoint(inst: &serde_json::Value) -> Option<(String, u16)> {
    let svc = inst
        .get("nfServices")
        .and_then(|v| v.as_array())
        .and_then(|services| {
            services.iter().find(|s| {
                s.get("serviceName")
                    .and_then(|v| v.as_str())
                    .is_some_and(|n| n.eq_ignore_ascii_case(service_name::NSMF_PDUSESSION))
            })
        });
    // #1324: the endpoint's IPv4 or IPv6 address, else the NF's (IPv4, IPv6, FQDN).
    let port = nextgcore_sbi::nf_addressing::service_port(svc).unwrap_or(7777);
    let host = nextgcore_sbi::nf_addressing::service_host(inst, svc)?;
    Some((host, port))
}

/// Resolve the SMF+PGW-C of one PDN connection through the NRF (TS 23.502 §4.11.1.2.2.2
/// step 3, `23502-k20.txt:21389-21393`).
///
/// *"The initial AMF queries the (PLMN level) NRF in serving PLMN by issuing the
/// Nnrf_NFDiscovery_Request including the FQDN for the S5/S8 interface of the SMF+PGW-C and
/// the NRF provides the IP address or FQDN of the N11/N16 interface of the SMF+PGW-C."*
///
/// The query carries `pgw` (the FQDN) when the MME sent a PGW node name, and `pgw-ip` (the
/// S5/S8 control-plane address) otherwise — both are TS 29.510 discovery parameters for
/// exactly this (`TS29510_Nnrf_NFDiscovery.yaml:274-284`). The FQDN is the clause's choice
/// and is preferred; the address keeps a request from an MME that omitted the conditional
/// PGW node name resolvable rather than refused for want of an optional IE.
///
/// **Fails closed.** No NRF, no answer, or no profile that declares this PGW-C means `Err`,
/// and the caller does not move the PDN connection — step 3's own rule (*"If the initial AMF
/// cannot retrieve the address of the corresponding SMF for a PDN connection, it will not
/// move the PDN connection to 5GS"*). There is deliberately no `SMF_SBI_ADDR` fallback: the
/// SMF must be the one that holds this PDN connection, and "an SMF" is not that.
pub async fn discover_smf_by_pgw(
    pgw_fqdn: Option<&str>,
    pgw_ipv4: Option<[u8; 4]>,
) -> Result<DiscoveredSmf, String> {
    let override_uri = PGW_DISCOVERY_NRF_OVERRIDE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let nrf_uri = match override_uri {
        Some(uri) => uri,
        None => global_context()
            .get_nrf_uri()
            .await
            .ok_or_else(|| "no NRF is configured, so no SMF+PGW-C can be resolved".to_string())?,
    };
    // #1617: the NRF client TLS (https + this NF's certificate) for an https
    // NRF URI or the production profile.
    let client = capped_nrf_client(&nrf_uri, MAX_NRF_RESPONSE_BODY)
        .ok_or_else(|| format!("NRF URI {nrf_uri:?} is unusable"))?;

    let query = match (pgw_fqdn, pgw_ipv4) {
        (Some(fqdn), _) => format!(
            "pgw={}",
            nextgcore_sbi::uri_encode::encode_query_value(fqdn)
        ),
        (None, Some(ip)) => format!(
            "pgw-ip={}",
            nextgcore_sbi::uri_encode::encode_query_value(
                &serde_json::json!({ "ipv4Addr": std::net::Ipv4Addr::from(ip).to_string() })
                    .to_string()
            )
        ),
        (None, None) => {
            return Err(
                "the PDN connection names neither a PGW node name nor a PGW-C S5/S8 address, \
                 so there is nothing to give the NRF"
                    .to_string(),
            )
        }
    };
    let path = format!(
        "/nnrf-disc/v1/nf-instances?target-nf-type=SMF&requester-nf-type=AMF\
         &service-names={}&{query}",
        service_name::NSMF_PDUSESSION
    );
    let response = client
        .get(&path)
        .await
        .map_err(|e| format!("NRF discovery failed: {e}"))?;
    if response.status != 200 {
        return Err(format!("NRF discovery answered {}", response.status));
    }
    let json: serde_json::Value =
        serde_json::from_str(response.http.content.as_deref().unwrap_or(""))
            .map_err(|e| format!("NRF discovery answer is not JSON: {e}"))?;
    let instances = json
        .get("nfInstances")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    for inst in &instances {
        if !smf_profile_serves_pgw(inst, pgw_fqdn, pgw_ipv4) {
            continue;
        }
        if let Some(endpoint) = nsmf_pdusession_endpoint(inst) {
            return Ok(DiscoveredSmf {
                endpoint,
                instance: inst
                    .get("nfInstanceId")
                    .and_then(|v| v.as_str())
                    .filter(|id| !id.is_empty())
                    .map(str::to_string),
            });
        }
    }
    Err(format!(
        "no discovered SMF declares PGW-C {} in smfInfo ({} candidate(s) examined)",
        pgw_fqdn
            .map(str::to_string)
            .or_else(|| pgw_ipv4.map(|o| std::net::Ipv4Addr::from(o).to_string()))
            .unwrap_or_default(),
        instances.len()
    ))
}

/// The SMF+PGW-C [`discover_smf_by_pgw`] found for a PDN connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredSmf {
    /// Its `nsmf-pdusession` endpoint.
    pub endpoint: (String, u16),
    /// #2403: its NF profile's `nfInstanceId`, when the profile has one.
    pub instance: Option<String>,
}

/// #2403 item 2: the SMF instance of an EPS→5GS session whose 201 named no producer
/// and whose endpoint the discovery cache does not hold: the one the NRF named for its
/// PGW-C ([`DiscoveredSmf::instance`]), when that SMF is the one that answered (no
/// failover to another endpoint) and its endpoint is not shared. Before, only the
/// address of the discovery was kept, so such a session recorded no SMF instance and
/// the #2330 instance rule had nothing to fall back on: the AMF could not tell that
/// SMF's later answers from another's. An instance the 201 or the cache gave is kept.
pub(crate) fn adopt_discovered_instance(
    created: &mut EpsHandoverCreated,
    discovered: &DiscoveredSmf,
) {
    if created.smf_instance_id.is_some() || created.smf_shared {
        return;
    }
    let answered = created.smf_authority.as_deref().and_then(split_authority);
    if answered.as_ref() == Some(&discovered.endpoint) {
        created.smf_instance_id = discovered.instance.clone();
    }
}

/// What an EPS→5GS `Nsmf_PDUSession_CreateSMContext` sends (TS 23.502 step 4).
#[derive(Debug, Clone, Default)]
pub struct EpsHandoverCreate {
    /// `supi`.
    pub supi: String,
    /// `pei`, when the MM Context carried a MEI.
    pub pei: Option<String>,
    /// `servingNfId` — the initial AMF ID (step 4: *"initial AMF ID"*).
    pub serving_nf_id: Option<String>,
    /// `guami`.
    pub guami: Option<serde_json::Value>,
    /// `servingNetwork` as (mcc, mnc).
    pub serving_plmn: Option<(String, String)>,
    /// `ueEpsPdnConnection` — the MME's PDN Connection IE, with its header.
    pub ue_eps_pdn_connection: Vec<u8>,
    /// `targetId` — TS 29.571 `NgRanTargetId` (step 4: *"Target ID corresponds to Target ID
    /// provided by the MME"*).
    pub target_id: serde_json::Value,
    /// `directForwardingFlag`.
    pub direct_forwarding: bool,
    /// `indirectForwardingFlag`.
    pub indirect_forwarding: bool,
}

/// Build the `SmContextCreateData` for an EPS→5GS handover preparation.
///
/// Members TS 29.502 Table 6.1.6.2.2-1 conditions on the procedure, and why each is or is not
/// here:
///
/// - **`pduSessionId`, `dnn`, `sNssai` absent**: each row reads *"This IE shall be present,
///   except during an EPS to 5GS Idle mode mobility or handover using the N26 interface"* —
///   the AMF does not know them; the SMF finds the PDU session *"based on EPS Bearer
///   Context(s)"* (step 4).
/// - **`ratType`** is NR: the target of the MME's request is a gNB (`TargetGnb`).
/// - **`smContextStatusUri`**: `status_uri`, mandatory in every create (#3747).
/// - **No `n1SmMsg`**: there is no UE-originated PDU Session Establishment Request in a
///   handover.
/// - **`ueEpsPdnConnection`, `hoState: PREPARING`, `targetId`, forwarding flags**: step 4's
///   parameter list, with `PREPARING` as the *"HO Preparation Indication (to avoid switching
///   the UP path)"*.
pub fn build_eps_handover_create_request(
    create: &EpsHandoverCreate,
    status_uri: &str,
) -> SbiRequest {
    let mut body = serde_json::json!({
        "smContextStatusUri": status_uri,
        "anType": "3GPP_ACCESS",
        "ratType": "NR",
        "supi": create.supi,
        "hoState": "PREPARING",
        "ueEpsPdnConnection":
            base64::engine::general_purpose::STANDARD.encode(&create.ue_eps_pdn_connection),
        "targetId": create.target_id,
        "directForwardingFlag": create.direct_forwarding,
        "indirectForwardingFlag": create.indirect_forwarding,
        "supportedFeatures": PDU_SESSION_FEATURES,
    });
    let obj = body.as_object_mut().expect("json! built an object");
    if let Some(pei) = &create.pei {
        obj.insert("pei".to_string(), serde_json::json!(pei));
    }
    if let Some(nf) = &create.serving_nf_id {
        obj.insert("servingNfId".to_string(), serde_json::json!(nf));
    }
    if let Some(guami) = &create.guami {
        obj.insert("guami".to_string(), guami.clone());
    }
    if let Some((mcc, mnc)) = &create.serving_plmn {
        obj.insert(
            "servingNetwork".to_string(),
            serde_json::json!({ "mcc": mcc, "mnc": mnc }),
        );
    }
    SbiRequest::post("/nsmf-pdusession/v1/sm-contexts")
        .with_body(body.to_string(), content_type::APPLICATION_JSON)
}

/// What the SMF+PGW-C answers at step 7 (TS 23.502 `23502-k20.txt:21430-21436`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EpsHandoverCreated {
    /// The SMF-chosen SM context reference.
    pub sm_context_ref: String,
    /// `pduSessionId` — the PDU session the SMF matched the PDN connection to.
    pub pdu_session_id: u8,
    /// `sNssai` as (sst, sd).
    pub s_nssai: Option<(u8, Option<u32>)>,
    /// The N2 SM Information (`PDUSessionResourceSetupRequestTransfer`), which the target
    /// gNB receives in the HandoverRequest.
    pub n2_sm_info: Vec<u8>,
    /// `allocatedEbiList` EBIs, falling back to this tree's SMF's `ebiQfiMapping` when the
    /// conformant member is absent.
    pub allocated_ebis: Vec<u8>,
    /// `allocatedEbiList` as (EBI, ARP) pairs — the ARP is `required` in `EbiArpMapping`, so
    /// a conformant SMF always states it. Empty when only the `ebiQfiMapping` fallback was
    /// present, which carries no ARP.
    pub allocated_ebi_arps: Vec<(u8, crate::context::EbiArp)>,
    /// The EBI↔QFI mapping, when the SMF returned one.
    pub ebi_qfi: Vec<(u8, u8)>,
    /// #2375: the SMF that answered, as `host:port`: the one dialled, or the one the
    /// client resent to (#669). The session's later exchanges go there, as for a
    /// Create's [`SmContextCreateResponse::smf_authority`]. Set by
    /// [`call_smf_create_sm_context_eps_handover`], not by the parser.
    pub smf_authority: Option<String>,
    /// #2375: the SMF ID step 7 has the AMF store with the PDU session (TS 23.502
    /// §4.11.1.2.2.2): the instance the 201's `3gpp-Sbi-Producer-Id` names, else the
    /// one the discovery cache has at `smf_authority` (`sm_context_creator`, #2330).
    pub smf_instance_id: Option<String>,
    /// #2375: the 201 named no producer, and several cached SMFs are at
    /// `smf_authority` ([`SmContextCreateResponse::smf_shared`]).
    pub smf_shared: bool,
    /// #2385: the apiRoot of the 201's Location ([`SmContextCreateResponse::api_root`]).
    pub api_root: Option<SmContextApiRoot>,
    /// #2385: the 201's `3gpp-Sbi-Binding` ([`SmContextCreateResponse::binding`]).
    pub binding: Option<String>,
    /// #3628: the SMF has the AMF-RESYNCHED feature.
    pub amf_resynched: bool,
}

/// Parse an `SmContextCreatedData` answering an EPS→5GS create.
pub fn parse_eps_handover_created(response: &SbiResponse) -> Result<EpsHandoverCreated, String> {
    let root: serde_json::Value = serde_json::from_str(
        response
            .http
            .content
            .as_deref()
            .ok_or("SMF answered with no body")?,
    )
    .map_err(|e| format!("SmContextCreatedData is not JSON: {e}"))?;
    let sm_context_ref = response
        .http
        .headers
        .get("location")
        .and_then(|loc| loc.rsplit('/').next().map(str::to_string))
        .or_else(|| root["smContextRef"].as_str().map(str::to_string))
        .ok_or("SmContextCreatedData carries neither a Location nor an smContextRef")?;
    // TS 29.502: `pduSessionId` "shall be present ... during an EPS to 5GS handover", and
    // without it the AMF cannot name the session in the HandoverRequest.
    let pdu_session_id = root["pduSessionId"]
        .as_u64()
        .and_then(|v| u8::try_from(v).ok())
        .filter(|v| (1..=15).contains(v))
        .ok_or("SmContextCreatedData has no pduSessionId (1..15)")?;
    let n2_sm_info = extract_binary_ref(response, &root, "n2SmInfo")
        .filter(|b| !b.is_empty())
        .ok_or("SmContextCreatedData has no n2SmInfo for the target gNB")?;
    let s_nssai = root["sNssai"]["sst"].as_u64().map(|sst| {
        (
            sst as u8,
            root["sNssai"]["sd"]
                .as_str()
                .and_then(|sd| u32::from_str_radix(sd, 16).ok()),
        )
    });
    let allocated_ebi_arps: Vec<(u8, crate::context::EbiArp)> = root["allocatedEbiList"]
        .as_array()
        .map(|l| {
            l.iter()
                .filter_map(|m| {
                    let ebi = u8::try_from(m["epsBearerId"].as_u64()?).ok()?;
                    let arp = &m["arp"];
                    Some((
                        ebi,
                        crate::context::EbiArp {
                            priority_level: u8::try_from(arp["priorityLevel"].as_u64()?).ok()?,
                            preempt_cap: arp["preemptCap"].as_str()?.to_string(),
                            preempt_vuln: arp["preemptVuln"].as_str()?.to_string(),
                        },
                    ))
                })
                .collect()
        })
        .unwrap_or_default();
    let mut allocated_ebis: Vec<u8> = allocated_ebi_arps.iter().map(|(ebi, _)| *ebi).collect();
    let ebi_qfi: Vec<(u8, u8)> = root["ebiQfiMapping"]
        .as_array()
        .map(|l| {
            l.iter()
                .filter_map(|m| {
                    Some((
                        u8::try_from(m["ebi"].as_u64()?).ok()?,
                        u8::try_from(m["qfi"].as_u64()?).ok()?,
                    ))
                })
                .collect()
        })
        .unwrap_or_default();
    if allocated_ebis.is_empty() {
        allocated_ebis = ebi_qfi.iter().map(|(ebi, _)| *ebi).collect();
    }
    Ok(EpsHandoverCreated {
        sm_context_ref,
        pdu_session_id,
        s_nssai,
        n2_sm_info,
        allocated_ebis,
        allocated_ebi_arps,
        ebi_qfi,
        amf_resynched: takes_amf_resynched(&root),
        ..Default::default()
    })
}

/// `Nsmf_PDUSession_CreateSMContext` for an EPS→5GS handover preparation (step 4).
pub async fn call_smf_create_sm_context_eps_handover(
    smf_host: &str,
    smf_port: u16,
    create: &EpsHandoverCreate,
    status_uri: &str,
) -> Result<EpsHandoverCreated, String> {
    let client = smf_client(smf_host, smf_port);
    let response = client
        .send_request(build_eps_handover_create_request(create, status_uri))
        .await
        .map_err(|e| format!("CreateSMContext to {smf_host}:{smf_port} failed: {e}"))?;
    if !response.is_success() {
        return Err(format!(
            "CreateSMContext to {smf_host}:{smf_port} answered {}",
            response.status
        ));
    }
    let mut created = parse_eps_handover_created(&response)?;
    // #2375: and which SMF holds the context, as `call_smf_create_sm_context` finds it
    // for a Create (#669, #2309, #2330).
    let authority = response
        .header
        .authority
        .clone()
        .unwrap_or_else(|| format!("{smf_host}:{smf_port}"));
    let (instance, shared) =
        sm_context_creator(response.http.producer_nf_instance_id(), Some(&authority)).await;
    (created.api_root, created.binding) =
        created_location(&response, &created.sm_context_ref, Some(&authority));
    created.smf_authority = Some(authority);
    created.smf_instance_id = instance;
    created.smf_shared = shared;
    Ok(created)
}

/// `Nsmf_PDUSession_UpdateSMContext` driving the handover state machine of an EPS→5GS
/// session (TS 29.502 §5.2.2.3.4): step 11's `PREPARED` with the target's
/// `HandoverRequestAcknowledgeTransfer`, the execution phase's `COMPLETED`, or `CANCELLED`
/// when the target refused.
///
/// Returns the response's `epsBearerSetup` elements (step 13: *"The data forwarding
/// information is included in the EPS Bearer Setup List"*), which step 14 carries to the MME.
pub async fn call_smf_update_sm_context_ho_state(
    smf: &DialledSmf,
    sm_context_ref: &str,
    ho_state: &str,
    n2: Option<(&str, &[u8])>,
) -> Result<Vec<Vec<u8>>, String> {
    let cause = (ho_state == "CANCELLED").then_some("HO_FAILURE");
    update_sm_context_ho_state(smf, sm_context_ref, ho_state, cause, n2).await
}

/// Tell the SMF an EPS→5GS handover the source cancelled is CANCELLED (#592, TS 23.502
/// §4.11.1.2.3 step 4b; TS 29.502 §5.2.2.3.8.4 applies §5.2.2.3.4.4): `hoState` CANCELLED
/// with cause `HO_CANCEL` (a cancel, where `HO_FAILURE` is §5.2.2.3.8.5's target refusal).
pub async fn call_smf_cancel_sm_context_handover(
    smf: &DialledSmf,
    sm_context_ref: &str,
) -> Result<Vec<Vec<u8>>, String> {
    update_sm_context_ho_state(smf, sm_context_ref, "CANCELLED", Some("HO_CANCEL"), None).await
}

/// One step of an intra-5GS N2 handover at the SMF (TS 29.502 §5.2.2.3.4,
/// TS 23.502 §4.9.1.3), answered with the SMF's N2 SM information when it has any
/// (#964):
/// - `PREPARING` with the source's Handover Required Transfer (`HANDOVER_REQUIRED`) and
///   in `target` the `targetId`, and with a change of the AMF `targetServingNfId`: answered with `PDU_RES_SETUP_REQ`, the target's Handover
///   Request Transfer (§5.2.2.3.4.2);
/// - `PREPARED` with the target's Handover Request Acknowledge Transfer
///   (`HANDOVER_REQ_ACK`): answered with `HANDOVER_CMD`, the source's Handover Command
///   Transfer;
/// - `PREPARED` with a Handover Resource Allocation Unsuccessful Transfer
///   (`HANDOVER_RES_ALLOC_FAIL`) for a session the target refused;
/// - `COMPLETED` (§5.2.2.3.4.3), in `target` with the `ueLocation`, and `CANCELLED` with a cause
///   (§5.2.2.3.4.4).
///
/// `Ok(None)` is a success with no N2 SM information in the answer.
pub async fn call_smf_n2_handover(
    smf: &DialledSmf,
    sm_context_ref: &str,
    ho_state: &str,
    n2: Option<(&str, &[u8])>,
    target: Option<&serde_json::Value>,
    cause: Option<&str>,
) -> Result<Option<(String, Vec<u8>)>, String> {
    call_smf_n2_handover_step(smf, sm_context_ref, ho_state, n2, target, cause)
        .await
        .map_err(|refusal| refusal.reason)
}

/// An N2 handover step the SMF did not carry out (#1171): why, and the N2 SM
/// information its SmContextUpdateError carried, if any.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct N2HandoverRefusal {
    pub reason: String,
    /// `(n2SmInfoType, n2SmInfo)` of the error body: for a refused PREPARING or
    /// PREPARED, `HANDOVER_PREP_FAIL` with the Handover Preparation Unsuccessful
    /// Transfer (TS 29.502 §5.2.2.3.4.2 steps 2b and 4b, TS 38.413 §9.3.4.18).
    pub n2: Option<(String, Vec<u8>)>,
}

impl N2HandoverRefusal {
    /// The Handover Preparation Unsuccessful Transfer the SMF answered with, if any.
    pub fn preparation_unsuccessful_transfer(&self) -> Option<&[u8]> {
        match &self.n2 {
            Some((t, b)) if t == "HANDOVER_PREP_FAIL" => Some(b),
            _ => None,
        }
    }
}

/// What tells the SMF at `PREPARING` where the UE goes (TS 29.502 §5.2.2.3.4.2): the `targetId`, and
/// "for a N2 handover with AMF change" this AMF.
pub fn handover_target(
    target_id: Option<serde_json::Value>,
    target_amf: Option<&str>,
) -> serde_json::Value {
    let mut target = serde_json::json!({});
    if let Some(target_id) = target_id {
        target["targetId"] = target_id;
    }
    if let Some(target_amf) = target_amf {
        target["targetServingNfId"] = target_amf.into();
    }
    target
}

/// [`call_smf_n2_handover`], keeping the N2 SM information of an error answer.
pub async fn call_smf_n2_handover_step(
    smf: &DialledSmf,
    sm_context_ref: &str,
    ho_state: &str,
    n2: Option<(&str, &[u8])>,
    target: Option<&serde_json::Value>,
    cause: Option<&str>,
) -> Result<Option<(String, Vec<u8>)>, N2HandoverRefusal> {
    let mut body = target.cloned().unwrap_or_else(|| serde_json::json!({}));
    body["hoState"] = ho_state.into();
    if let Some(cause) = cause {
        body["cause"] = serde_json::json!(cause);
    }
    let path = smf.path(sm_context_ref, "modify");
    let mut request = SbiRequest::post(&path);
    if let Some((info_type, transfer)) = n2 {
        body["n2SmInfo"] = serde_json::json!({ "contentId": "n2SmInfo" });
        body["n2SmInfoType"] = serde_json::json!(info_type);
        request = request
            .with_body(body.to_string(), content_type::APPLICATION_JSON)
            .with_part(SbiPart::with_content(
                "n2SmInfo",
                content_type::APPLICATION_NGAP,
                bytes::Bytes::copy_from_slice(transfer),
            ));
    } else {
        request = request.with_body(body.to_string(), content_type::APPLICATION_JSON);
    }
    let response = send_sm_context_request(smf, request)
        .await
        .map_err(|e| N2HandoverRefusal {
            reason: format!("UpdateSMContext ({ho_state}) failed: {e}"),
            n2: None,
        })?;
    n2_handover_answer(ho_state, &response)
}

/// The SMF's answer to an N2 handover step (TS 29.502 §5.2.2.3.4): on 200, the
/// SmContextUpdatedData's N2 SM information; otherwise a refusal with the
/// SmContextUpdateError's (§6.1.6.2.4: `n2SmInfo`, a RefToBinaryData to the
/// multipart part, and `n2SmInfoType`), which steps 2b and 4b of §5.2.2.3.4.2
/// make a Handover Preparation Unsuccessful Transfer (#1171).
pub fn n2_handover_answer(
    ho_state: &str,
    response: &SbiResponse,
) -> Result<Option<(String, Vec<u8>)>, N2HandoverRefusal> {
    let root: serde_json::Value = response
        .http
        .content
        .as_deref()
        .and_then(|c| serde_json::from_str(c).ok())
        .unwrap_or(serde_json::Value::Null);
    let n2_type = root["n2SmInfoType"].as_str().map(str::to_owned);
    let n2 = extract_binary_ref(response, &root, "n2SmInfo").filter(|b| !b.is_empty());
    let n2 = match (n2_type, n2) {
        (Some(t), Some(b)) => Some((t, b)),
        _ => None,
    };
    if !response.is_success() {
        let cause = root["error"]["cause"].as_str().unwrap_or("no cause");
        return Err(N2HandoverRefusal {
            reason: format!(
                "UpdateSMContext ({ho_state}) answered {} ({cause})",
                response.status
            ),
            n2,
        });
    }
    Ok(n2)
}

async fn update_sm_context_ho_state(
    smf: &DialledSmf,
    sm_context_ref: &str,
    ho_state: &str,
    cause: Option<&str>,
    n2: Option<(&str, &[u8])>,
) -> Result<Vec<Vec<u8>>, String> {
    let mut body = serde_json::json!({ "hoState": ho_state });
    if let Some(cause) = cause {
        body["cause"] = serde_json::json!(cause);
    }
    let path = smf.path(sm_context_ref, "modify");
    let mut request = SbiRequest::post(&path);
    if let Some((info_type, transfer)) = n2 {
        body["n2SmInfo"] = serde_json::json!({ "contentId": "n2SmInfo" });
        body["n2SmInfoType"] = serde_json::json!(info_type);
        request = request
            .with_body(body.to_string(), content_type::APPLICATION_JSON)
            .with_part(SbiPart::with_content(
                "n2SmInfo",
                content_type::APPLICATION_NGAP,
                bytes::Bytes::copy_from_slice(transfer),
            ));
    } else {
        request = request.with_body(body.to_string(), content_type::APPLICATION_JSON);
    }
    let response = send_sm_context_request(smf, request)
        .await
        .map_err(|e| format!("UpdateSMContext ({ho_state}) failed: {e}"))?;
    if !response.is_success() {
        return Err(format!(
            "UpdateSMContext ({ho_state}) answered {}",
            response.status
        ));
    }
    let root: serde_json::Value = response
        .http
        .content
        .as_deref()
        .and_then(|c| serde_json::from_str(c).ok())
        .unwrap_or(serde_json::Value::Null);
    Ok(root["epsBearerSetup"]
        .as_array()
        .map(|l| {
            l.iter()
                .filter_map(|v| v.as_str())
                .filter_map(|b| base64::engine::general_purpose::STANDARD.decode(b).ok())
                .collect()
        })
        .unwrap_or_default())
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    /// The SCP that finds no UDM for a UE is told apart from one that does not answer.
    #[test]
    fn an_scp_that_finds_no_udm_is_told_apart_3567() {
        use nextgcore_sbi::SbiError as Sbi;
        let none = udm_failure("a request", &Sbi::NoProducer(String::new()));
        assert!(matches!(none, SbiError::NfInstanceNotFound));
        let failed = udm_failure("a request", &Sbi::ServiceUnavailable(String::new()));
        assert!(matches!(failed, SbiError::RequestFailed(_)));
    }

    fn at(port: u16) -> Producer {
        Producer::At("127.0.0.1".to_string(), port)
    }

    /// #2385 (review m2 on #2330): the move log treats two spellings of one SMF
    /// instance ID as one instance (TS 29.571 Table 5.3.2-1: the receiver handles the
    /// hex letters case-insensitively). A session recorded under the 201's lowered
    /// producer and one recorded under the NRF cache's upper-case ID find the same
    /// move; it is noted once. A move to another endpoint, or of another instance,
    /// is still noted.
    #[test]
    fn a_move_found_under_two_spellings_is_noted_once_2385() {
        let mut moves = SmfMoves {
            next: 1,
            log: std::collections::VecDeque::new(),
        };
        let at = |port| ("10.0.0.9".to_string(), port);
        let found = |id: &str, endpoint| SmfMove {
            instance: id.to_string(),
            endpoint,
            unreachable_location: None,
        };
        let upper = "6F4C1C2E-1A2B-4C3D-9E8F-0A1B2C3D4E5F";
        let lower = upper.to_ascii_lowercase();
        moves.note(found(upper, at(7777)));
        moves.note(found(&lower, at(7777)));
        assert_eq!(
            moves.log.len(),
            1,
            "one instance, one move: {:?}",
            moves.log
        );
        moves.note(found(&lower, at(7778)));
        moves.note(found("7f4c1c2e-1a2b-4c3d-9e8f-0a1b2c3d4e5f", at(7778)));
        assert_eq!(
            moves.log.iter().map(|(seq, ..)| *seq).collect::<Vec<_>>(),
            [1, 2, 3]
        );
    }

    /// #2005 (R32 on #2002): a DECREASE whose OAuth2 token request the NRF
    /// never answers is given up within `DECREASE_BOUND` (connect + request,
    /// 7 s), inside an INCREASE's 10 s wait for it, and parked (`Failed`). The
    /// client's own connect/request timeouts bound only the NSACF exchange; the
    /// token fetch has its own 5 s + 10 s.
    /// REVERT-VERIFIED: without the bound around the whole call, the token fetch
    /// runs its 10 s and the DECREASE overruns the INCREASE's wait.
    #[tokio::test]
    async fn a_decrease_waiting_on_its_token_is_bounded_2005() {
        // An NRF (and an NSACF) that accept the connection and never answer.
        let nrf = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let nsacf = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let client = SbiClient::new(
            nextgcore_sbi::client::SbiClientConfig::new(
                "127.0.0.1",
                nsacf.local_addr().unwrap().port(),
            )
            .with_connect_timeout(crate::nsac::DECREASE_CONNECT_TIMEOUT)
            .with_request_timeout(crate::nsac::DECREASE_REQUEST_TIMEOUT),
        )
        .with_oauth2(
            nextgcore_sbi::test_support::oauth2::oauth2_client_for(
                nrf.local_addr().unwrap().port(),
                nextgcore_sbi::types::NfType::Amf,
            ),
            nextgcore_sbi::types::NfType::Nsacf,
        );
        let started = std::time::Instant::now();
        let outcome = nsacf_ue_decrease_bounded(
            &client,
            &crate::nsac::tests::admission("imsi-001010000002005", 1, 1),
        )
        .await;
        let took = started.elapsed();
        assert_eq!(outcome, crate::nsac::Outcome::Failed);
        assert!(
            took < crate::nsac::DECREASE_BOUND + std::time::Duration::from_millis(1500),
            "the DECREASE took {took:?}, past its {:?} bound",
            crate::nsac::DECREASE_BOUND
        );
        drop((nrf, nsacf));
    }

    /// #1329 follow-up, review MINOR 1: which failed peer updates are tried again, and
    /// after how long. A definitive 4xx is not; a 5xx, a 429, a 503 and a transport
    /// failure are, after the backoff; a 429 / 503 `Retry-After` is honoured, capped.
    #[test]
    fn a_peer_update_is_retried_on_5xx_429_503_and_transport_errors_only() {
        let status = |status: u16, after: Option<u64>| SbiError::PeerStatus {
            what: "SMF serving-AMF update".to_string(),
            status,
            cause: None,
            retry_after: after.map(std::time::Duration::from_secs),
        };
        let first = PEER_UPDATE_FIRST_BACKOFF;
        for definitive in [400u16, 403, 404, 409, 410] {
            assert_eq!(peer_update_retry_wait(1, &status(definitive, None)), None);
        }
        assert_eq!(
            peer_update_retry_wait(1, &SbiError::ResponseParseError("x".into())),
            None
        );
        assert_eq!(peer_update_retry_wait(1, &status(500, None)), Some(first));
        assert_eq!(
            peer_update_retry_wait(3, &status(502, None)),
            Some(first * 4)
        );
        assert_eq!(
            peer_update_retry_wait(2, &status(429, None)),
            Some(first * 2)
        );
        assert_eq!(
            peer_update_retry_wait(1, &SbiError::RequestFailed("connect refused".into())),
            Some(first)
        );
        assert_eq!(peer_update_retry_wait(1, &SbiError::Timeout), Some(first));
        // Retry-After on a 429 / 503: honoured, at most the cap; on a 500 not.
        assert_eq!(
            peer_update_retry_wait(1, &status(503, Some(0))),
            Some(std::time::Duration::ZERO)
        );
        assert_eq!(
            peer_update_retry_wait(1, &status(429, Some(3600))),
            Some(PEER_UPDATE_RETRY_AFTER_CAP)
        );
        assert_eq!(
            peer_update_retry_wait(1, &status(500, Some(0))),
            Some(first)
        );
        // The last attempt is the last.
        assert_eq!(
            peer_update_retry_wait(PEER_UPDATE_ATTEMPTS, &status(503, None)),
            None
        );
        // Displayed as the `RequestFailed` text it replaced.
        assert_eq!(
            status(404, None).to_string(),
            "Request failed: SMF serving-AMF update returned status 404"
        );
    }

    /// #1329 follow-up: `retry_peer_update` stops at a definitive 4xx at once.
    ///
    /// REVERT-VERIFIED: with every error retryable it makes 5 attempts.
    #[tokio::test]
    async fn retry_peer_update_stops_at_a_definitive_refusal() {
        let mut tries = 0;
        let result: SbiResult<()> = retry_peer_update("UECM registration", || {
            tries += 1;
            let n = tries;
            async move {
                Err(SbiError::PeerStatus {
                    what: "UECM registration".to_string(),
                    status: if n == 1 { 503 } else { 404 },
                    cause: None,
                    retry_after: None,
                })
            }
        })
        .await;
        assert!(matches!(
            result,
            Err(SbiError::PeerStatus { status: 404, .. })
        ));
        assert_eq!(tries, 2, "the 503 is retried, the 404 is not");
    }

    #[test]
    fn test_sbi_service_type_names() {
        assert_eq!(SbiServiceType::NausfAuth.service_name(), "nausf-auth");
        assert_eq!(SbiServiceType::NudmUecm.service_name(), "nudm-uecm");
        assert_eq!(
            SbiServiceType::NsmfPdusession.service_name(),
            "nsmf-pdusession"
        );
    }

    #[test]
    fn test_nsacf_service_name() {
        assert_eq!(SbiServiceType::NnsacfNsac.service_name(), "nnsacf-nsac");
    }

    /// The service names present in an NFProfile's `nfServices`, in order.
    fn advertised_service_names(profile: &serde_json::Value) -> Vec<String> {
        profile["nfServices"]
            .as_array()
            .expect("nfServices is an array")
            .iter()
            .map(|s| s["serviceName"].as_str().expect("serviceName").to_string())
            .collect()
    }

    /// #392: the registered NFProfile advertises EVERY Namf service
    /// `namf_server::namf_request_handler` routes — not just `namf-comm`.
    ///
    /// Positive assertions on each name, because the NRF filters discovery
    /// strictly on `nfServices[].serviceName` (`nrfd`'s `nnrf_handler`: a profile
    /// offering none of the requested services is dropped from the
    /// `SearchResult`). A service that is routed and working but absent from the
    /// profile is undiscoverable, and the sharpest case was a live cross-NF
    /// break: `mbsmfd` discovers the AMF with `service-names=namf-mbs-bc`, so
    /// MBS broadcast bring-up over discovery could not work at all.
    ///
    /// Asserting "more than one service" or "no duplicate id" would pass on an
    /// AMF advertising the wrong two, so each name is named.
    #[test]
    fn the_amf_profile_advertises_every_routed_namf_service() {
        let profile = amf_nf_profile_json("amf-test-instance", "10.45.0.5", 7777);
        let names = advertised_service_names(&profile);

        for expected in [
            service_name::NAMF_COMM,
            service_name::NAMF_EVTS,
            service_name::NAMF_MT,
            service_name::NAMF_LOC,
            service_name::NAMF_MBS_COMM,
            service_name::NAMF_MBS_BC,
        ] {
            assert!(
                names.iter().any(|n| n == expected),
                "the AMF routes {expected} but does not advertise it; the NRF filters \
                 discovery on serviceName, so no consumer can find it. Advertised: {names:?}"
            );
        }

        // Each service must carry an endpoint of its own: a consumer that
        // discovers the service otherwise has no port to dial.
        for svc in profile["nfServices"].as_array().expect("nfServices") {
            let name = svc["serviceName"].as_str().unwrap_or_default();
            let eps = svc["ipEndPoints"]
                .as_array()
                .unwrap_or_else(|| panic!("{name} carries no ipEndPoints"));
            assert_eq!(
                eps[0]["port"].as_u64(),
                Some(7777),
                "{name} must advertise the listener's port"
            );
            assert_eq!(eps[0]["ipv4Address"].as_str(), Some("10.45.0.5"));
            assert!(
                svc["allowedNfTypes"]
                    .as_array()
                    .is_some_and(|a| !a.is_empty()),
                "{name} must state which NF types may consume it (TS 29.510 §6.1.6.2.3)"
            );
        }

        // `mbsmfd` filters on this exact name; pin it as the wire literal.
        assert!(
            names.iter().any(|n| n == "namf-mbs-bc"),
            "mbsmfd discovers the AMF by the literal `namf-mbs-bc`"
        );

        // The UDM asks the NRF for the AMF without naming a service, and uses this one.
        let events = profile["nfServices"].as_array().expect("nfServices");
        let events = events.iter().find(|s| s["serviceName"] == "namf-evts");
        let consumers = events.and_then(|s| s["allowedNfTypes"].as_array());
        assert!(consumers.is_some_and(|c| c.iter().any(|t| t == "UDM")));

        // The NF-level allowedNfTypes is the union: a type barred here can never
        // reach any service, so it must include every per-service consumer.
        let nf_level: Vec<&str> = profile["allowedNfTypes"]
            .as_array()
            .expect("NF-level allowedNfTypes")
            .iter()
            .map(|v| v.as_str().unwrap_or_default())
            .collect();
        assert!(
            nf_level.contains(&"MB_SMF"),
            "MB_SMF consumes namf-mbs-bc, so it cannot be barred at NF level: {nf_level:?}"
        );
        assert!(nf_level.contains(&"LMF"), "LMF consumes namf-loc");
    }

    /// #392: the typed self instance and the registered profile advertise the
    /// SAME surface, because both are rendered from `AMF_SERVICES`.
    ///
    /// The self instance used to be built with `namf-comm` + `namf-evts` under a
    /// comment claiming four services, while the profile carried `namf-comm`
    /// alone — three different answers to "what does this AMF serve".
    #[test]
    fn the_amf_self_instance_matches_the_registered_profile() {
        let instance = build_amf_nf_instance("amf-test-instance", "10.45.0.5", 7777);
        let profile = amf_nf_profile_json("amf-test-instance", "10.45.0.5", 7777);

        let mut from_instance: Vec<String> =
            instance.services.iter().map(|s| s.name.clone()).collect();
        let mut from_profile = advertised_service_names(&profile);
        from_instance.sort();
        from_profile.sort();

        assert_eq!(
            from_instance, from_profile,
            "the self instance and the NRF profile must advertise one surface; they are \
             two renderings of AMF_SERVICES"
        );
        assert_eq!(
            from_instance.len(),
            AMF_SERVICES.len(),
            "every table entry must reach the self instance"
        );
    }

    /// #92: the `amfInfo.guamiList` this AMF publishes to the NRF and the `guami` it
    /// sends in the `PolicyAssociationRequest` are the SAME rendering of the same GUAMI.
    ///
    /// This is the assertion that makes GUAMI-based AMF targeting real rather than
    /// notional. The PCF selects the serving AMF by comparing the association's stored
    /// `guami` (from the create request) against each discovered instance's
    /// `amfInfo.guamiList` (from the NRF profile). If those two renderings disagreed —
    /// a different `amfId` packing, or `"01F"` where the other says `"01"` — no candidate
    /// would ever match, every delivery would fall back to the first discovered AMF, and
    /// **#92's defect would be restored with every other test in this change still
    /// green.** Neither side is byte-compared against the other anywhere else: the
    /// serving-AMF tests supply `amfInfo` as their own stub-NRF fixture, so they assert
    /// the PCF's matching logic against hand-written data and cannot see a producer/
    /// consumer divergence.
    ///
    /// Guarded structurally as well as by assertion: both sides now call `guami_json`,
    /// so the renderings cannot drift. The test pins the rendering itself, which is what
    /// a peer NRF and a peer PCF both depend on.
    #[test]
    fn the_registered_guami_list_and_the_policy_request_guami_render_identically() {
        use crate::context::{AmfId, Guami, PlmnId};

        // MCC 001 / MNC 01 (2-digit, so mnc3 is the 0xF filler nibble), Region 0x02,
        // Set 1, Pointer 0 — the matched-sim identity.
        let guami = Guami {
            plmn_id: PlmnId {
                mcc1: 0,
                mcc2: 0,
                mcc3: 1,
                mnc1: 0,
                mnc2: 1,
                mnc3: 0xf,
            },
            amf_id: AmfId {
                region: 0x02,
                set: 1,
                pointer: 0,
            },
        };

        let rendered = guami_json(&guami);
        // The exact wire shape a peer NRF stores and a peer PCF reads. Pinned rather
        // than compared to itself: `{:06x}` of (region<<16 | set<<6 | pointer) is the
        // TS 23.003 §2.10.1 packing, and the filler nibble must NOT appear in the MNC.
        assert_eq!(rendered["plmnId"]["mcc"], "001");
        assert_eq!(
            rendered["plmnId"]["mnc"], "01",
            "the 2-digit-MNC filler nibble must be dropped: \"01F\" is not a TS 29.571 Mnc"
        );
        assert_eq!(
            rendered["amfId"], "020040",
            "AmfId packs as Region<<16 | Set<<6 | Pointer (TS 23.003 §2.10.1)"
        );

        // The `PolicyAssociationRequest` side, built the way `ngap_path` builds it: the
        // same packer, so the two cannot disagree.
        assert_eq!(
            amf_id_hex(&guami.amf_id),
            rendered["amfId"].as_str().expect("amfId is a string"),
            "the PolicyAssociationRequest's amfId and the NRF profile's amfId must be \
             the SAME string, or the PCF matches neither and every delivery silently \
             falls back to the first discovered AMF"
        );

        // A 3-digit MNC renders all three digits, so the filler-nibble rule above is a
        // rule about the filler and not about truncation.
        let three_digit = Guami {
            plmn_id: PlmnId {
                mnc3: 2,
                ..guami.plmn_id.clone()
            },
            amf_id: guami.amf_id.clone(),
        };
        assert_eq!(guami_json(&three_digit)["plmnId"]["mnc"], "012");
    }

    // ------------------------------------------------------------------
    // #352: selecting the PEER AMF that issued a 5G-GUTI
    // ------------------------------------------------------------------

    /// The GUAMI check that makes peer-AMF selection safe.
    ///
    /// This tree's `nrfd` does not implement the TS 29.510 `guami` discovery
    /// filter — its `DiscoveryQuery` has no such field and `nf_info_for_type`
    /// inspects only `udmInfo`/`udrInfo`/`ausfInfo` — so a `guami`-parameterised
    /// query is answered with EVERY registered AMF. `peer_amf_from_nrf` therefore
    /// re-checks each candidate's `amfInfo.guamiList` with this predicate.
    ///
    /// Why that matters more than an ordinary filter: fetching a UE context from
    /// the WRONG AMF imports another subscriber's MM context under this UE's
    /// identity. Not transferring at all is strictly safer, so the selection must
    /// fail closed, which is what the "no match" cases below pin.
    #[test]
    fn peer_amf_selection_matches_only_the_guami_that_issued_the_guti() {
        use crate::context::{AmfId, Guami, PlmnId};

        let wanted = guami_json(&Guami {
            plmn_id: PlmnId::new("001", "01"),
            amf_id: AmfId {
                region: 0x02,
                set: 1,
                pointer: 0,
            },
        });

        assert!(
            guami_json_eq(&wanted, &wanted),
            "a GUAMI must match itself, through the rendering a peer actually registers"
        );
        // `amfId` is hex and the OpenAPI permits either case, so a peer rendering
        // `020040` and one rendering `020040`.to_uppercase() name the SAME AMF.
        assert!(
            guami_json_eq(
                &serde_json::json!({"plmnId": {"mcc": "001", "mnc": "01"}, "amfId": "020040"}),
                &serde_json::json!({"plmnId": {"mcc": "001", "mnc": "01"}, "amfId": "020040"})
            ),
            "and case must not decide identity"
        );
        assert!(guami_json_eq(
            &serde_json::json!({"plmnId": {"mcc": "001", "mnc": "01"}, "amfId": "CAFE00"}),
            &serde_json::json!({"plmnId": {"mcc": "001", "mnc": "01"}, "amfId": "cafe00"})
        ));

        // Each field on its own must be able to disqualify a candidate: a single
        // differing AMF Pointer is a DIFFERENT AMF, and packing it into the low 6
        // bits of `amfId` is what makes that visible here.
        for (label, other) in [
            (
                "a different AMF Pointer",
                guami_json(&Guami {
                    plmn_id: PlmnId::new("001", "01"),
                    amf_id: AmfId {
                        region: 0x02,
                        set: 1,
                        pointer: 1,
                    },
                }),
            ),
            (
                "a different AMF Set",
                guami_json(&Guami {
                    plmn_id: PlmnId::new("001", "01"),
                    amf_id: AmfId {
                        region: 0x02,
                        set: 2,
                        pointer: 0,
                    },
                }),
            ),
            (
                "a different AMF Region",
                guami_json(&Guami {
                    plmn_id: PlmnId::new("001", "01"),
                    amf_id: AmfId {
                        region: 0x03,
                        set: 1,
                        pointer: 0,
                    },
                }),
            ),
            (
                "a different PLMN",
                guami_json(&Guami {
                    plmn_id: PlmnId::new("310", "260"),
                    amf_id: AmfId {
                        region: 0x02,
                        set: 1,
                        pointer: 0,
                    },
                }),
            ),
        ] {
            assert!(
                !guami_json_eq(&wanted, &other),
                "{label} is a DIFFERENT AMF and must not be selected: transferring a UE \
                 context from the wrong AMF imports another subscriber's MM context"
            );
        }

        // A candidate declaring no `amfId` identifies no AMF, so it must match
        // nothing -- including another candidate that also omits it. Without this,
        // two profiles with no amfInfo would compare equal and the first registered
        // AMF would answer for every GUAMI, which is the #92 defect exactly.
        let nameless = serde_json::json!({ "plmnId": { "mcc": "001", "mnc": "01" } });
        assert!(!guami_json_eq(&nameless, &wanted));
        assert!(!guami_json_eq(&wanted, &nameless));
        assert!(
            !guami_json_eq(&nameless, &nameless),
            "two GUAMIs that both identify nothing must not be treated as the same AMF"
        );
    }

    /// The `namf-comm` endpoint is read out of a discovered profile the way the NRF
    /// writes it, and a profile that serves no `namf-comm` yields nothing.
    ///
    /// The fallback order is asserted because it decides reachability in a real
    /// deployment: a service-level `ipEndPoints` address is more specific than the
    /// instance-level `ipv4Addresses`, which is more specific than the FQDN.
    #[test]
    fn a_discovered_amf_profile_yields_its_namf_comm_endpoint() {
        // Of the `dev` profile: with TLS the FQDN goes first.
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let full = serde_json::json!({
            "nfInstanceId": "peer-amf",
            "ipv4Addresses": ["10.0.0.9"],
            "fqdn": "amf2.example.net",
            "nfServices": [{
                "serviceName": "namf-comm",
                "ipEndPoints": [{ "ipv4Address": "10.0.0.8", "port": 8888 }],
            }],
        });
        assert_eq!(
            namf_comm_endpoint(&full),
            Some(("10.0.0.8".to_string(), 8888)),
            "the service's own endpoint outranks the instance address"
        );

        // No ipEndPoints: fall back to the instance address, and to the SBI default
        // port rather than inventing one.
        let instance_only = serde_json::json!({
            "ipv4Addresses": ["10.0.0.9"],
            "nfServices": [{ "serviceName": "namf-comm" }],
        });
        assert_eq!(
            namf_comm_endpoint(&instance_only),
            Some(("10.0.0.9".to_string(), 7777))
        );

        // FQDN-only deployments are legal (TS 29.510 NFProfile).
        let fqdn_only = serde_json::json!({
            "fqdn": "amf2.example.net",
            "nfServices": [{ "serviceName": "namf-comm" }],
        });
        assert_eq!(
            namf_comm_endpoint(&fqdn_only),
            Some(("amf2.example.net".to_string(), 7777))
        );

        // An AMF that does not serve namf-comm cannot answer a UEContextTransfer, so
        // it must not be selected as if it could.
        let wrong_service = serde_json::json!({
            "ipv4Addresses": ["10.0.0.9"],
            "nfServices": [{ "serviceName": "namf-evts" }],
        });
        assert!(namf_comm_endpoint(&wrong_service).is_none());
        // Nor may an addressless profile be selected: there would be nowhere to send.
        let addressless = serde_json::json!({
            "nfServices": [{ "serviceName": "namf-comm" }],
        });
        assert!(namf_comm_endpoint(&addressless).is_none());
    }

    /// The consumer's `SbiServiceType::NamfComm` resolves to the `namf-comm`
    /// service name, which is what the NRF discovery query and the peer's own
    /// registered profile agree on.
    ///
    /// Trivial-looking, and it is the whole reason the variant exists: a consumer
    /// that asked for any other service name would be answered with an empty
    /// SearchResult and fall silently back to the configured peer.
    #[test]
    fn the_peer_amf_service_type_names_namf_comm() {
        assert_eq!(
            SbiServiceType::NamfComm.service_name(),
            "namf-comm",
            "the service the AMF both serves and consumes (TS 29.518 §6.1)"
        );
    }

    // ------------------------------------------------------------------
    // #753: the Nudm_UECM registration names this AMF by its pinnable
    // nfInstanceId, and its deregCallbackUri carries the registration's token.
    // ------------------------------------------------------------------

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_uecm_registration_carries_the_nf_instance_id_and_the_dereg_token() {
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let seen: std::sync::Arc<std::sync::Mutex<Vec<(String, serde_json::Value)>>> =
            Default::default();
        let sink = std::sync::Arc::clone(&seen);
        let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let server = nextgcore_sbi::server::SbiServer::on_listener(
            nextgcore_sbi::server::SbiServerConfig::new(addr),
            listener,
        );
        server
            .start(move |req: nextgcore_sbi::message::SbiRequest| {
                let sink = std::sync::Arc::clone(&sink);
                async move {
                    let body = req
                        .http
                        .content
                        .as_deref()
                        .and_then(|c| serde_json::from_str(c).ok())
                        .unwrap_or_default();
                    sink.lock()
                        .expect("sink")
                        .push((req.header.uri.clone(), body));
                    nextgcore_sbi::message::SbiResponse::with_status(201)
                }
            })
            .await
            .expect("stand-in UDM starts");
        for _ in 0..200 {
            if tokio::net::TcpStream::connect(addr).await.is_ok() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }

        let token = new_dereg_callback_token();
        assert_ne!(
            token,
            new_dereg_callback_token(),
            "one token per registration"
        );
        let nf_id =
            nextgcore_sbi::nf_instance_id::nf_instance_id(nextgcore_sbi::types::NfType::Amf);
        call_udm_uecm_registration(
            &crate::test_support::loopback(addr.port()),
            "imsi-001010000075302",
            &crate::ngap_path::amf_instance_id_for_tests(),
            &token,
            "001",
            "01",
            "020040",
            None,
            Some("imeisv-1234567890123456"),
            ServedAccess {
                rat_type: "EUTRA",
                ims_voice: None,
            },
        )
        .await
        .expect("registered");
        let seen = seen.lock().expect("seen").clone();
        assert_eq!(seen.len(), 1);
        assert!(seen[0]
            .0
            .ends_with("/nudm-uecm/v1/imsi-001010000075302/registrations/amf-3gpp-access"));
        assert_eq!(
            seen[0].1["amfInstanceId"], nf_id,
            "the pinnable nfInstanceId, the one the NRF knows"
        );
        assert_eq!(seen[0].1["pei"], "imeisv-1234567890123456");
        assert_eq!(seen[0].1["ratType"], "EUTRA");
        let cb = seen[0].1["deregCallbackUri"]
            .as_str()
            .expect("deregCallbackUri");
        assert!(
            cb.ends_with(&format!(
                "/namf-callback/v1/imsi-001010000075302/dereg-notify/{token}"
            )),
            "{cb}"
        );
        server.stop().await.expect("stop");
    }

    /// #3866, TS 29.503 §6.2.6.2.2: `imsVoPs` is there only when it is known.
    #[test]
    fn a_uecm_registration_says_whether_there_is_ims_voice_3866() {
        let guami = crate::context::UecmGuami {
            mcc: "001".to_string(),
            mnc: "01".to_string(),
            amf_id: "020040".to_string(),
        };
        let supi = "imsi-001010000386601";
        let body = |ims_voice| {
            let access = ServedAccess {
                rat_type: "NR",
                ims_voice,
            };
            uecm_registration_body(supi, "amf-3866", "token", &guami, None, access)
        };
        let mut told = serde_json::json!({
            "amfInstanceId": "amf-3866",
            "deregCallbackUri": dereg_callback_uri(supi, "token"),
            "guami": { "plmnId": { "mcc": "001", "mnc": "01" }, "amfId": "020040" },
            "ratType": "NR",
        });
        assert_eq!(body(None), told);
        told["imsVoPs"] = "HOMOGENEOUS_SUPPORT".into();
        assert_eq!(body(Some(true)), told);
        told["imsVoPs"] = "HOMOGENEOUS_NON_SUPPORT".into();
        assert_eq!(body(Some(false)), told);
    }

    /// #1748: the Nudm_SDM subscription's `callbackReference` is absolute and ends
    /// in the subscription's token, which the route and the exemption check.
    ///
    /// REVERT-VERIFIED: with `sdm_callback_reference(supi, None)` in the body, the
    /// token assertion fails.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_sdm_subscription_s_callback_reference_carries_its_token_1748() {
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let seen: std::sync::Arc<std::sync::Mutex<Vec<serde_json::Value>>> = Default::default();
        let sink = std::sync::Arc::clone(&seen);
        let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let server = nextgcore_sbi::server::SbiServer::on_listener(
            nextgcore_sbi::server::SbiServerConfig::new(addr),
            listener,
        );
        server
            .start(move |req: nextgcore_sbi::message::SbiRequest| {
                let sink = std::sync::Arc::clone(&sink);
                async move {
                    let body = req
                        .http
                        .content
                        .as_deref()
                        .and_then(|c| serde_json::from_str(c).ok())
                        .unwrap_or_default();
                    sink.lock().expect("sink").push(body);
                    nextgcore_sbi::message::SbiResponse::with_status(201)
                        .with_header("Location", "/nudm-sdm/v2/x/sdm-subscriptions/s-1748")
                }
            })
            .await
            .expect("stand-in UDM starts");
        for _ in 0..200 {
            if tokio::net::TcpStream::connect(addr).await.is_ok() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let supi = "imsi-001010000017491";
        let token = new_callback_token();
        let id = call_udm_sdm_subscribe(
            &crate::test_support::loopback(addr.port()),
            supi,
            "amf",
            &token,
        )
        .await
        .expect("subscribed");
        server.stop().await.expect("stop");
        assert_eq!(
            id,
            (
                "s-1748".to_string(),
                Some(("127.0.0.1".to_string(), addr.port()))
            )
        );
        let seen = seen.lock().expect("seen").clone();
        let cb = seen[0]["callbackReference"]
            .as_str()
            .expect("callbackReference");
        assert!(cb.starts_with("http"), "absolute: {cb}");
        assert!(
            cb.ends_with(&format!(
                "/namf-callback/v1/{supi}/sdmsubscription-notify/{token}"
            )),
            "{cb}"
        );
        assert_eq!(
            nextgcore_sbi::log_redact::redact_callback_tokens(cb),
            sdm_callback_reference(
                nextgcore_sbi::log_redact::REDACTED,
                Some(nextgcore_sbi::log_redact::REDACTED)
            ),
            "the SUPI and the token are redacted in a log line"
        );
    }

    // ------------------------------------------------------------------
    // nsacf-01/02 pairing: call_nsacf_ue_admission sends a nested
    // UeACRequestData and maps 204 / 200-acuFailureList / 403, degrade-open.
    // ------------------------------------------------------------------

    /// Reserve a loopback port by KEEPING IT BOUND, for a stub server this
    /// process is about to serve (#313).
    fn nsacf_reserved_port() -> nextgcore_sbi::test_support::BoundListener {
        nextgcore_sbi::test_support::bound_listener()
    }

    /// Stub NSACF: validates the nested UeACRequestData shape (TS 29.536), then
    /// answers by SUPI — "imsi-reject" -> 403 (total failure), "imsi-partial" ->
    /// 200 with an acuFailureList naming that SUPI, otherwise 204 (admitted).
    async fn stub_nsacf_ue(
        req: nextgcore_sbi::message::SbiRequest,
    ) -> nextgcore_sbi::message::SbiResponse {
        let path = req.header.uri.split('?').next().unwrap_or("").to_string();
        if !path.ends_with("/nnsacf-nsac/v1/slices/ues") {
            return nextgcore_sbi::message::SbiResponse::with_status(404);
        }
        let body: serde_json::Value = req
            .http
            .content
            .as_deref()
            .and_then(|c| serde_json::from_str(c).ok())
            .unwrap_or(serde_json::Value::Null);
        // Conformant nested shape (no flat data.snssai/updateFlag/supi).
        assert!(body["nfId"].is_string(), "request must carry nfId");
        let info = &body["ueACRequestInfo"][0];
        assert!(info["anType"].is_string(), "anType present");
        let supi = info["supi"].as_str().unwrap_or("").to_string();
        let op = &info["acuOperationList"][0];
        assert!(
            op["updateFlag"] == "INCREASE" || op["updateFlag"] == "DECREASE",
            "updateFlag INCREASE/DECREASE"
        );
        assert!(op["snssai"]["sst"].is_u64(), "op carries snssai");

        match supi.as_str() {
            // #1766: what the NSACF's OAuth2 gate answers for a token whose scope
            // lacks nnsacf-nsac.
            "imsi-scope" => nextgcore_sbi::message::SbiResponse::with_status(403)
                .with_body(r#"{"status":403}"#, "application/problem+json")
                .with_header(
                    "WWW-Authenticate",
                    r#"Bearer realm="5gc-sbi", error="insufficient_scope", scope="nnsacf-nsac""#,
                ),
            "imsi-reject" => nextgcore_sbi::message::SbiResponse::with_status(403).with_body(
                serde_json::json!({"status": 403, "cause": "ALL_SLICE_FAILED"}).to_string(),
                "application/problem+json",
            ),
            "imsi-partial" => {
                let resp = serde_json::json!({
                    "acuFailureList": {
                        supi: [{ "snssai": op["snssai"].clone(), "reason": "EXCEED_MAX_UE_NUM" }]
                    }
                });
                nextgcore_sbi::message::SbiResponse::with_status(200)
                    .with_json_body(&resp)
                    .unwrap_or_else(|_| nextgcore_sbi::message::SbiResponse::with_status(200))
            }
            _ => nextgcore_sbi::message::SbiResponse::with_status(204),
        }
    }

    #[tokio::test]
    async fn nsacf_ue_admission_204_403_200_failure_list() {
        // This test drives production code against a loopback PLAINTEXT peer, i.e.
        // it describes a dev-profile deployment (issue #63). Declared explicitly
        // rather than inherited from the environment.
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let reservation = nsacf_reserved_port();
        let port = reservation.port();
        let (listener, addr) = reservation.into_parts();
        let server = nextgcore_sbi::server::SbiServer::on_listener(
            nextgcore_sbi::server::SbiServerConfig::new(addr),
            listener,
        );
        server.start(stub_nsacf_ue).await.expect("start stub NSACF");

        let run = async {
            // 204 No Content -> admitted (registration proceeds).
            let r = call_nsacf_ue_admission(
                &crate::nsac::tests::admission("imsi-admit", 1, port),
                false,
            )
            .await
            .expect("ok");
            assert!(r.admitted, "204 -> admitted");

            // 403 ProblemDetails (total failure) -> not admitted.
            let r = call_nsacf_ue_admission(
                &crate::nsac::tests::admission("imsi-reject", 1, port),
                false,
            )
            .await
            .expect("ok");
            assert!(!r.admitted, "403 -> not admitted");

            // #1766: a 403 from the NSACF's OAuth2 gate is not an admission
            // decision, so it degrades open like any other unexpected answer.
            let r = call_nsacf_ue_admission(
                &crate::nsac::tests::admission("imsi-scope", 1, port),
                false,
            )
            .await
            .expect("ok");
            assert!(
                r.admitted,
                "403 insufficient_scope -> degrade-open, admitted"
            );

            // 200 acuFailureList naming our SUPI -> not admitted.
            let r = call_nsacf_ue_admission(
                &crate::nsac::tests::admission("imsi-partial", 1, port),
                false,
            )
            .await
            .expect("ok");
            assert!(!r.admitted, "200 acuFailureList[supi] -> not admitted");
        };
        tokio::time::timeout(std::time::Duration::from_secs(10), run)
            .await
            .expect("round trip timed out");
        server.stop().await.ok();
    }

    /// #1766: CancelLocation treats the LMF's 403 LOCATION_SESSION_UNKNOWN as the
    /// cancellation already being in effect, and must not read the LMF's OAuth2
    /// gate refusing our token (also a 403, since #1766) the same way.
    #[tokio::test]
    async fn lmf_cancel_location_403_bearer_refusal_is_not_already_gone_1766() {
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let server = nextgcore_sbi::server::SbiServer::on_listener(
            nextgcore_sbi::server::SbiServerConfig::new(addr),
            listener,
        );
        server
            .start(|req: nextgcore_sbi::message::SbiRequest| async move {
                let body: serde_json::Value = req
                    .http
                    .content
                    .as_deref()
                    .and_then(|c| serde_json::from_str(c).ok())
                    .unwrap_or_default();
                let problem = nextgcore_sbi::message::SbiResponse::with_status(403);
                match body["ldrReference"].as_str() {
                    Some("ldr-gone") => problem.with_body(
                        r#"{"status":403,"cause":"LOCATION_SESSION_UNKNOWN"}"#,
                        "application/problem+json",
                    ),
                    Some("ldr-scope") => problem
                        .with_body(r#"{"status":403}"#, "application/problem+json")
                        .with_header(
                            "WWW-Authenticate",
                            r#"Bearer realm="5gc-sbi", error="insufficient_scope", scope="nlmf-loc""#,
                        ),
                    _ => nextgcore_sbi::message::SbiResponse::with_status(204),
                }
            })
            .await
            .expect("start stub LMF");
        let lmf = ("127.0.0.1", addr.port());
        let cancel = |ldr: &'static str| {
            call_lmf_cancel_location(lmf, "imsi-1", ldr, "http://gmlc/cb", None)
        };
        let run = async {
            assert_eq!(cancel("ldr-gone").await, Ok(()), "LOCATION_SESSION_UNKNOWN");
            let err = cancel("ldr-scope")
                .await
                .expect_err("a refused token is a failure");
            assert!(err.contains("status 403"), "{err}");
        };
        tokio::time::timeout(std::time::Duration::from_secs(10), run)
            .await
            .expect("round trip timed out");
        server.stop().await.ok();
    }

    #[tokio::test]
    async fn nsacf_ue_admission_degrade_open_on_transport_error() {
        // Nothing listening -> degrade-open: admitted=true so registration is
        // never blocked by a missing/unreachable NSACF. A port that REFUSES (#1315):
        // a `free_port` is free, so a sibling test's `bind(:0)` can be handed it, and
        // this request then landed on that test's server (amfd's event sink, which
        // counted it as a notification).
        let port = nextgcore_sbi::test_support::refused_port();
        let r = tokio::time::timeout(
            std::time::Duration::from_secs(8),
            call_nsacf_ue_admission(&crate::nsac::tests::admission("imsi-x", 1, port), false),
        )
        .await
        .expect("bounded")
        .expect("degrade-open returns Ok");
        assert!(r.admitted, "transport error must degrade-open to admitted");
    }

    #[test]
    fn test_sbi_discovery_option() {
        let mut opt = SbiDiscoveryOption::new();
        opt.add_target_plmn("310260");
        opt.add_snssai(1, Some(0x010203));
        opt.set_dnn("internet");
        opt.set_tai("310260", 0x1234);

        assert_eq!(opt.target_plmn_list.len(), 1);
        assert_eq!(opt.snssai_list.len(), 1);
        assert_eq!(opt.dnn, Some("internet".to_string()));
        assert!(opt.tai.is_some());
    }

    #[test]
    fn test_sbi_xact_creation() {
        let xact = SbiXact::new(1, SbiServiceType::NausfAuth, 100);
        assert_eq!(xact.id, 1);
        assert_eq!(xact.service_type, SbiServiceType::NausfAuth);
        assert_eq!(xact.sbi_object_id, 100);
        assert_eq!(xact.state, 0);
    }

    #[test]
    fn test_sm_context_state() {
        let state = SmContextState::default();
        assert_eq!(state, SmContextState::NoState);
    }

    #[test]
    fn test_smf_selection_state() {
        let state = SmfSelectionState::default();
        assert_eq!(state, SmfSelectionState::NoState);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_amf_sbi_open_close() {
        // #673: the teardown is awaited, so it is over when the test is. The
        // fire-and-forget `amf_sbi_close` cleared the process-wide discovery cache
        // and client pool from a spawned task, after any lock this test held was
        // released.
        let _cache = nf_cache_test_lock().lock().await;
        assert!(amf_sbi_open().await.is_ok());
        amf_sbi_close_async().await;
        assert!(global_context()
            .find_nf_instances_by_service(nextgcore_sbi::types::SbiServiceType::NsmfPdusession)
            .await
            .is_empty());
    }

    /// #1479: the self instance is in place the moment `amf_sbi_open` returns.
    /// On the current-thread runtime nothing else runs until this task yields,
    /// so a spawned publication has deterministically not happened yet at the
    /// read. The sentinel keeps the real `nfInstanceId` (so a concurrent test
    /// filtering "this AMF" out of NRF results is not disturbed) but carries no
    /// services, which the instance `amf_sbi_open` builds always does.
    #[tokio::test(flavor = "current_thread")]
    async fn the_self_instance_is_published_before_amf_sbi_open_returns() {
        let _cache = nf_cache_test_lock().lock().await;
        let id = nextgcore_sbi::nf_instance_id::nf_instance_id(nextgcore_sbi::types::NfType::Amf)
            .to_string();
        let ctx = global_context();
        ctx.set_self_instance(NfInstance::new(&id, nextgcore_sbi::types::NfType::Amf))
            .await;

        amf_sbi_open().await.expect("amf_sbi_open");
        // No yield between the open and this read.
        let published = ctx.get_self_instance().await.expect("self instance");

        assert_eq!(published.id, id);
        assert!(
            !published.services.is_empty(),
            "the instance read straight after amf_sbi_open must be the one it built \
             (with the AMF_SERVICES table), not whatever was there before"
        );
    }

    // ------------------------------------------------------------------
    // smfd-01 / smfd-02 pairing: multipart/related N1/N2 carriage on the
    // amfd↔smfd Nsmf_PDUSession path (TS 29.502 §6.1.2.2.2 / §6.1.2.4)
    // ------------------------------------------------------------------

    /// A UE PDU Session Establishment Request N1 container (PSI=5, PTI=2).
    const UE_N1_REQUEST: [u8; 14] = [
        0x2E, 0x05, 0x02, 0xC1, 0xFF, 0xFF, 0x93, 0xA2, 0x28, 0x01, 0x00, 0x55, 0x00, 0x10,
    ];

    /// A populated identity, as the AMF now builds it from the UE context.
    /// #980 review: the CreateSMContext carries the identity's origination
    /// timestamp verbatim, and no header without one.
    #[test]
    fn the_create_sm_context_request_carries_the_origination_timestamp() {
        let with =
            build_create_sm_context_request(5, 1, None, None, &[0x2E], false, &test_identity());
        assert_eq!(
            with.http
                .get_header(ORIGINATION_TIMESTAMP_HEADER)
                .map(String::as_str),
            Some("Fri, 23 Oct 2026 10:00:00.980 GMT")
        );
        let without = build_create_sm_context_request(
            5,
            1,
            None,
            None,
            &[0x2E],
            false,
            &SmContextIdentity {
                origination_timestamp: None,
                ..test_identity()
            },
        );
        assert!(without
            .http
            .get_header(ORIGINATION_TIMESTAMP_HEADER)
            .is_none());
    }

    /// #1222: TS 24.501 §9.11.3.47 onto TS 29.502 §6.1.6.3.5. Unused and reserved
    /// values read as "initial request"; modification and MA PDU requests carry none.
    #[test]
    fn the_nas_request_type_maps_onto_the_smf_request_type() {
        let expected = [
            (0, Some("INITIAL_REQUEST")),
            (1, Some("INITIAL_REQUEST")),
            (2, Some("EXISTING_PDU_SESSION")),
            (3, Some("INITIAL_EMERGENCY_REQUEST")),
            (4, Some("EXISTING_EMERGENCY_PDU_SESSION")),
            (5, None),
            (6, None),
            (7, Some("INITIAL_REQUEST")),
        ];
        for (nas, smf) in expected {
            assert_eq!(request_type_for_smf(nas), smf, "Request type {nas}");
        }
    }

    /// #1222: `requestType` and `3gpp-Sbi-Message-Priority` go out when set and are
    /// absent otherwise.
    #[test]
    fn the_create_carries_the_request_type_and_the_message_priority_when_set() {
        let header = nextgcore_sbi::constants::custom_header::MESSAGE_PRIORITY;
        let with = build_create_sm_context_request(
            5,
            1,
            None,
            None,
            &[0x2E],
            false,
            &SmContextIdentity {
                request_type: Some("INITIAL_EMERGENCY_REQUEST"),
                message_priority: Some(8),
                ..test_identity()
            },
        );
        let body: serde_json::Value =
            serde_json::from_str(with.http.content.as_deref().expect("body")).expect("json");
        assert_eq!(body["requestType"], "INITIAL_EMERGENCY_REQUEST");
        assert_eq!(with.http.get_header(header).map(String::as_str), Some("8"));
        assert_eq!(with.http.message_priority(), Some(8));

        let without =
            build_create_sm_context_request(5, 1, None, None, &[0x2E], false, &test_identity());
        let body: serde_json::Value =
            serde_json::from_str(without.http.content.as_deref().expect("body")).expect("json");
        assert!(body.get("requestType").is_none(), "{body}");
        assert!(without.http.get_header(header).is_none());
    }

    /// #1222: an MPS or MCX priority subscription in the AM data (TS 29.503
    /// §6.1.6.2.4) is kept; `false` or absent is not one.
    #[test]
    fn an_mps_or_mcx_subscription_is_read_from_the_am_data() {
        for (body, expected) in [
            (serde_json::json!({ "mpsPriority": true }), true),
            (serde_json::json!({ "mcsPriority": true }), true),
            (
                serde_json::json!({ "mpsPriority": false, "mcsPriority": false }),
                false,
            ),
            (serde_json::json!({}), false),
        ] {
            assert_eq!(
                parse_am_data(&body, "imsi-001010000122201").priority_subscription,
                expected,
                "{body}"
            );
        }
    }

    /// #1210: an SDM subscription the UDM already removed (404, e.g. through
    /// `implicitUnsubscribe`) is unsubscribed; any other refusal is an error.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_sdm_unsubscribe_takes_a_404_as_done() {
        use nextgcore_sbi::message::{SbiRequest as SReq, SbiResponse as SResp};
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let udm = nextgcore_sbi::server::SbiServer::on_listener(
            nextgcore_sbi::server::SbiServerConfig::new(addr),
            listener,
        );
        udm.start(|req: SReq| async move {
            match req.header.uri.rsplit('/').next() {
                Some("gone") => SResp::with_status(404),
                Some("kept") => SResp::no_content(),
                _ => SResp::with_status(500),
            }
        })
        .await
        .expect("stand-in UDM starts");
        let supi = "imsi-001010001210902";
        for (id, ok) in [("gone", true), ("kept", true), ("broken", false)] {
            assert_eq!(
                call_udm_sdm_unsubscribe(&crate::test_support::loopback(addr.port()), supi, id)
                    .await
                    .is_ok(),
                ok,
                "{id}"
            );
        }
    }

    /// #1222 review, #3281: `AMF_PRIORITY_MESSAGE_PRIORITY` and
    /// `AMF_EMERGENCY_MESSAGE_PRIORITY` take 0-31 (TS 29.500 §6.8.4); anything else is the
    /// default.
    #[test]
    fn the_configured_message_priority_is_0_to_31_or_the_default() {
        let d = DEFAULT_PRIORITY_MESSAGE_PRIORITY;
        for (value, expected) in [
            (None, d),
            (Some("0"), 0),
            (Some(" 31 "), 31),
            (Some("32"), d),
            (Some("-1"), d),
            (Some("high"), d),
        ] {
            assert_eq!(message_priority_from("X", value, d), expected, "{value:?}");
        }
        assert_eq!(higher_priority(Some(8), Some(16)), Some(8));
        assert_eq!(higher_priority(None, Some(16)), Some(16));
        assert_eq!(higher_priority(None, None), None);
    }

    /// #1222: a UE with a priority subscription but an ordinary connection still gets
    /// the Message Priority (TS 23.502 §4.3.2.2.1 step 3: "or when the AMF determines
    /// the UE has priority subscription (e.g. MPS, MCX) in the UDM").
    #[test]
    fn a_priority_subscription_alone_sets_the_message_priority() {
        let mut ue = crate::context::AmfUe::new(1, 1);
        assert_eq!(priority_message_priority(&ue), None);
        ue.priority_subscription = true;
        assert_eq!(
            priority_message_priority(&ue),
            Some(DEFAULT_PRIORITY_MESSAGE_PRIORITY)
        );
    }

    fn test_identity() -> SmContextIdentity {
        SmContextIdentity {
            sm_context_status_key: None,
            sm_context_status_nonce: None,
            supi: Some("imsi-262011234567890".to_string()),
            pei: Some("imeisv-1234567890123456".to_string()),
            guami: Some(serde_json::json!({
                "plmnId": { "mcc": "262", "mnc": "01" },
                "amfId": "01000a",
            })),
            serving_plmn: Some(("262".to_string(), "01".to_string())),
            serving_nf_id: Some("amf-instance-1".to_string()),
            ue_location: Some(serde_json::json!({
                "nrLocation": {
                    "tai": { "plmnId": { "mcc": "262", "mnc": "01" }, "tac": "000001" }
                }
            })),
            rat_type: Some("NR"),
            gpsi: Some("msisdn-491234567890".to_string()),
            origination_timestamp: Some("Fri, 23 Oct 2026 10:00:00.980 GMT".to_string()),
            request_type: None,
            message_priority: None,
            home_s_nssai: None,
        }
    }

    fn n11_body(identity: &SmContextIdentity) -> serde_json::Value {
        let request = build_create_sm_context_request(
            5,
            1,
            None,
            Some("internet"),
            &UE_N1_REQUEST,
            false,
            identity,
        );
        serde_json::from_str(request.http.content.as_deref().unwrap()).unwrap()
    }

    /// **Issue #73, criterion 1.** The N11 body carries the real subscriber
    /// identity.
    ///
    /// None of these members were emitted before, so `smfd` fabricated
    /// `imsi-unknown` and every subscriber in the network collapsed onto one
    /// phantom identity for policy, charging and NSAC.
    #[test]
    fn n11_create_carries_the_real_subscriber_identity() {
        let body = n11_body(&test_identity());

        assert_eq!(body["supi"].as_str(), Some("imsi-262011234567890"));
        // TS 29.571 `Supi` pattern: a real identifier, not a placeholder.
        let supi = body["supi"].as_str().unwrap();
        assert!(
            supi.starts_with("imsi-") && supi["imsi-".len()..].chars().all(|c| c.is_ascii_digit()),
            "supi must match the TS 29.571 Supi pattern, got {supi}"
        );
        assert_ne!(supi, "imsi-unknown", "the phantom identity must be gone");

        assert_eq!(body["pei"].as_str(), Some("imeisv-1234567890123456"));
        assert_eq!(body["servingNfId"].as_str(), Some("amf-instance-1"));
        // #3628: AMF-RESYNCHED, feature 39.
        assert_eq!(body["supportedFeatures"], "4000000000");
        assert_eq!(body["guami"]["plmnId"]["mcc"].as_str(), Some("262"));
        assert_eq!(
            body["ueLocation"]["nrLocation"]["tai"]["tac"].as_str(),
            Some("000001")
        );
    }

    /// **Issue #204.** `dnn` is emitted only when the UE actually supplied a DNN
    /// IE, and is OMITTED — not defaulted to `"internet"` — when it did not.
    ///
    /// The literal was silent and wrong: any deployment whose subscribers do not
    /// all default to a DNN named `internet` attached DNN-less sessions to the
    /// wrong data network, with the wrong UPF, policy, charging and slice, while
    /// the session established successfully. With the member absent, the SMF
    /// selects the subscribed default from SM subscription data (TS 23.501
    /// §5.6.1), which is the NF that owns that decision.
    #[test]
    fn n11_omits_dnn_when_the_ue_did_not_supply_one() {
        let with_dnn = build_create_sm_context_request(
            5,
            1,
            None,
            Some("xr"),
            &UE_N1_REQUEST,
            false,
            &SmContextIdentity::default(),
        );
        let body: serde_json::Value =
            serde_json::from_str(with_dnn.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(body["dnn"].as_str(), Some("xr"), "the UE's DNN is conveyed");

        let without_dnn = build_create_sm_context_request(
            5,
            1,
            None,
            None,
            &UE_N1_REQUEST,
            false,
            &SmContextIdentity::default(),
        );
        let body: serde_json::Value =
            serde_json::from_str(without_dnn.http.content.as_deref().unwrap()).unwrap();
        assert!(
            body.get("dnn").is_none(),
            "dnn must be ABSENT, not null and not a literal, got {body}"
        );
        // Specifically not the old literal, and specifically not `null` — a `null`
        // member is a value the SMF would have to reject rather than an omission
        // it can resolve.
        assert_ne!(body["dnn"].as_str(), Some("internet"));
        assert!(!body["dnn"].is_null() || body.get("dnn").is_none());
        // The members that are unconditional are still there, so this is an
        // omission rather than a broken body.
        assert_eq!(body["pduSessionId"].as_u64(), Some(5));
        assert_eq!(body["sNssai"]["sst"].as_u64(), Some(1));
        assert_eq!(body["n1SmMsg"]["contentId"].as_str(), Some("n1SmMsg"));
    }

    /// **Issue #205.** The N11 body carries the `gpsi` — the UE's EXTERNAL
    /// identity — when the `am-data` subscription supplied one.
    ///
    /// Before this the member was unconditionally absent (the AMF had no GPSI
    /// field at all), so the SMF, and through it the CHF, had nothing but the
    /// SUPI to key on and no CDR could be joined to an operator's subscriber
    /// records by MSISDN.
    #[test]
    fn n11_create_carries_the_gpsi_when_the_subscription_supplies_one() {
        let body = n11_body(&test_identity());

        assert_eq!(body["gpsi"].as_str(), Some("msisdn-491234567890"));
        // The emitted value must be a TS 29.571 `Gpsi`, not an arbitrary string
        // that happened to be in the subscription.
        assert_eq!(
            validated_gpsi(body["gpsi"].as_str().unwrap()).as_deref(),
            body["gpsi"].as_str(),
            "the emitted gpsi must itself pass Gpsi validation"
        );
        // The SUPI is the INTERNAL identity and must not be reused as the GPSI:
        // deriving one from the other is the fabrication issue #205 forbids.
        assert_ne!(body["gpsi"].as_str(), body["supi"].as_str());
    }

    /// The GPSI the AMF conveys comes from `am-data`'s `gpsis` array, and only a
    /// well-formed entry is taken.
    ///
    /// Each case here is a real decode input the async caller cannot express:
    /// several entries (take the first usable), a leading malformed entry (skip
    /// to the usable one), and an all-malformed array (store nothing at all
    /// rather than the least-bad candidate).
    #[test]
    fn am_data_takes_the_first_well_formed_gpsi() {
        let supi = "imsi-262011234567890";

        let one = parse_am_data(
            &serde_json::json!({ "gpsis": ["msisdn-491234567890"] }),
            supi,
        );
        assert_eq!(one.gpsi.as_deref(), Some("msisdn-491234567890"));

        // Several: the N11 member is singular, so the FIRST is conveyed.
        let many = parse_am_data(
            &serde_json::json!({ "gpsis": ["msisdn-491111111111", "extid-alice@example.com"] }),
            supi,
        );
        assert_eq!(many.gpsi.as_deref(), Some("msisdn-491111111111"));

        // A malformed leading entry is SKIPPED, not conveyed and not fatal.
        let skip = parse_am_data(
            &serde_json::json!({ "gpsis": ["msisdn-abc", "extid-bob@example.com"] }),
            supi,
        );
        assert_eq!(skip.gpsi.as_deref(), Some("extid-bob@example.com"));

        // Nothing usable => nothing stored. Not a blank, not the SUPI.
        for hopeless in [
            serde_json::json!({ "gpsis": [] }),
            serde_json::json!({ "gpsis": [""] }),
            serde_json::json!({ "gpsis": ["imsi-262011234567890"] }),
            serde_json::json!({ "gpsis": [42] }),
            serde_json::json!({}),
        ] {
            assert_eq!(
                parse_am_data(&hopeless, supi).gpsi,
                None,
                "no GPSI may be stored for {hopeless}"
            );
        }

        // The rest of the decode is unaffected by the gpsis handling.
        let full = parse_am_data(
            &serde_json::json!({
                "gpsis": ["msisdn-491234567890"],
                "subscribedUeAmbr": { "uplink": "1 Gbps", "downlink": "2 Gbps" },
                "nssai": { "defaultSingleNssais": [{ "sst": 1, "sd": "000001" }] },
            }),
            supi,
        );
        assert_eq!(full.ue_ambr_uplink.as_deref(), Some("1 Gbps"));
        assert_eq!(
            full.nssai.slices,
            vec![crate::slice_selection::Subscribed {
                s_nssai: crate::context::SNssai {
                    sst: 1,
                    sd: Some(1)
                },
                default: true,
                groups: Vec::new(),
            }]
        );
    }

    /// `Gpsi` is accepted only in one of its two NAMED TS 29.571 forms.
    ///
    /// TS 29.571's published pattern ends in a `.+` alternative that matches any
    /// non-empty string, so this is deliberately stricter than the letter of the
    /// pattern — see `validated_gpsi` for why, and for what it costs.
    #[test]
    fn validated_gpsi_accepts_only_the_named_forms() {
        for ok in [
            "msisdn-12345",            // 5 digits: the low bound
            "msisdn-491234567890",     // a realistic MSISDN
            "msisdn-123456789012345",  // 15 digits: the high bound
            "extid-alice@example.com", // an external identifier
            "extid-a@b",               // minimal both sides
        ] {
            assert_eq!(
                validated_gpsi(ok).as_deref(),
                Some(ok),
                "{ok} is a valid Gpsi"
            );
        }
        for bad in [
            "",                        // empty
            "msisdn-",                 // no digits
            "msisdn-1234",             // 4 digits: below the bound
            "msisdn-1234567890123456", // 16 digits: above the bound
            "msisdn-49123456789a",     // not all digits
            "msisdn-+491234567890",    // leading + is not a digit
            "extid-",                  // no local part, no domain
            "extid-alice",             // no @
            "extid-@example.com",      // empty local part
            "extid-alice@",            // empty domain
            "extid-a@b@c",             // two @
            "imsi-262011234567890",    // a SUPI is NOT a GPSI
            "491234567890",            // bare digits, no scheme prefix
        ] {
            assert_eq!(validated_gpsi(bad), None, "{bad} must be rejected");
        }
    }

    /// **Criterion 2.** `servingNetwork` reflects the real serving PLMN, not the
    /// hardcoded `001/01` every SM context used to claim.
    #[test]
    fn n11_serving_network_is_the_real_plmn() {
        let body = n11_body(&test_identity());
        assert_eq!(body["servingNetwork"]["mcc"].as_str(), Some("262"));
        assert_eq!(body["servingNetwork"]["mnc"].as_str(), Some("01"));
        assert_ne!(
            body["servingNetwork"]["mcc"].as_str(),
            Some("001"),
            "the hardcoded test PLMN must not be reported for a real network"
        );
    }

    /// An identity the AMF does not hold is OMITTED, never placeheld.
    ///
    /// This matters more than it looks: a `servingNetwork` of `001/01` is
    /// indistinguishable from a real 001/01 test network, so a placeholder would
    /// have the SMF confidently route on a PLMN the AMF never knew. Absent is
    /// checkable; wrong is not.
    #[test]
    fn n11_omits_identity_the_amf_does_not_have() {
        let body = n11_body(&SmContextIdentity::default());
        for absent in [
            "supi",
            "pei",
            "guami",
            "servingNfId",
            "ueLocation",
            "servingNetwork",
            "ratType",
            "gpsi",
        ] {
            assert!(
                body.get(absent).is_none(),
                "{absent} must be omitted when unknown, got {body}"
            );
        }
        // The unconditional members are still there.
        assert_eq!(body["pduSessionId"].as_u64(), Some(5));
        assert_eq!(body["anType"], "3GPP_ACCESS");
        assert_eq!(body["dnn"].as_str(), Some("internet"));
    }

    /// amfd's CreateSmContext request is multipart/related: the JSON root holds
    /// the SmContextCreateData with the N1 as a RefToBinaryData pointer, and the
    /// UE's N1 travels in a 5gnas binary part with the exact UE bytes.
    #[test]
    fn amfd_create_request_is_multipart_with_n1_part() {
        let request = build_create_sm_context_request(
            5,
            1,
            None,
            Some("internet"),
            &UE_N1_REQUEST,
            false,
            &SmContextIdentity::default(),
        );

        // Serialize the request's parts exactly as the SBI client would, then
        // decode it back to prove the wire shape the SMF receives.
        let boundary = nextgcore_sbi::multipart::generate_boundary();
        let body = nextgcore_sbi::multipart::encode(
            request.http.content.as_deref(),
            &request.http.parts,
            &boundary,
        );
        let ct = nextgcore_sbi::multipart::content_type_with_boundary(&boundary);
        let decoded = nextgcore_sbi::multipart::decode(&ct, &body).expect("decode multipart");

        let root: serde_json::Value =
            serde_json::from_str(decoded.json.as_deref().unwrap()).unwrap();
        assert_eq!(root["n1SmMsg"]["contentId"].as_str(), Some("n1SmMsg"));
        assert_eq!(root["pduSessionId"].as_u64(), Some(5));
        assert_eq!(root["dnn"].as_str(), Some("internet"));

        let n1_part = decoded
            .parts
            .iter()
            .find(|p| p.content_id.as_deref() == Some("n1SmMsg"))
            .expect("n1 part");
        assert_eq!(n1_part.data.as_ref(), UE_N1_REQUEST.as_slice());
        assert_eq!(
            n1_part.content_type.as_deref(),
            Some(content_type::APPLICATION_5GNAS)
        );
    }

    /// Cross-decode: bytes shaped exactly as smfd emits a multipart
    /// SmContextCreatedData response (JSON root with N1/N2 RefToBinaryData +
    /// 5gnas/ngap parts) are parsed by amfd's `extract_binary_ref` to the exact
    /// N1/N2 containers.
    #[test]
    fn amfd_parses_smfd_multipart_response() {
        let n1 = vec![0x2E, 0x05, 0x02, 0xC2, 0x00, 0x09]; // accept-ish N1
        let n2 = vec![0x00, 0x00, 0x03, 0x00, 0x8b, 0x00]; // ngap transfer-ish

        // Reproduce smfd's response wire emission via the shared encoder.
        let root = serde_json::json!({
            "smContextRef": "7",
            "pduSessionId": 5,
            "upCnxState": "ACTIVATING",
            "n1SmMsg": { "contentId": "n1SmMsg" },
            "n2SmInfo": { "contentId": "n2SmInfo" },
            "n2SmInfoType": "PDU_RES_SETUP_REQ"
        });
        let parts = vec![
            SbiPart::with_content(
                "n1SmMsg",
                content_type::APPLICATION_5GNAS,
                bytes::Bytes::copy_from_slice(&n1),
            ),
            SbiPart::with_content(
                "n2SmInfo",
                content_type::APPLICATION_NGAP,
                bytes::Bytes::copy_from_slice(&n2),
            ),
        ];
        let boundary = nextgcore_sbi::multipart::generate_boundary();
        let body = nextgcore_sbi::multipart::encode(Some(&root.to_string()), &parts, &boundary);
        let ct = nextgcore_sbi::multipart::content_type_with_boundary(&boundary);

        // Client-side: decode into the response amfd's caller would see.
        let decoded = nextgcore_sbi::multipart::decode(&ct, &body).unwrap();
        let mut response = SbiResponse::with_status(201);
        response.http.content = decoded.json.clone();
        response.http.parts = decoded.parts;
        let response_body: serde_json::Value =
            serde_json::from_str(decoded.json.as_deref().unwrap()).unwrap();

        assert_eq!(
            extract_binary_ref(&response, &response_body, "n1SmMsg").unwrap(),
            n1
        );
        assert_eq!(
            extract_binary_ref(&response, &response_body, "n2SmInfo").unwrap(),
            n2
        );
    }

    /// Backward compatibility: amfd still extracts N1/N2 from a legacy
    /// base64-in-JSON SMF response (no multipart parts).
    #[test]
    fn amfd_parses_legacy_base64_response() {
        let n1 = vec![0x2E, 0x05, 0x02, 0xC2];
        let n2 = vec![0x00, 0x00, 0x03];
        let response_body = serde_json::json!({
            "n1SmMsg": base64::engine::general_purpose::STANDARD.encode(&n1),
            "n2SmInfo": base64::engine::general_purpose::STANDARD.encode(&n2),
        });
        // No parts on the response → falls back to the base64 strings.
        let response = SbiResponse::with_status(201);
        assert_eq!(
            extract_binary_ref(&response, &response_body, "n1SmMsg").unwrap(),
            n1
        );
        assert_eq!(
            extract_binary_ref(&response, &response_body, "n2SmInfo").unwrap(),
            n2
        );
    }

    // ------------------------------------------------------------------
    // Wave-6 E7 — Npcf_UEPolicyControl consumer (TS 29.525 §4.2.2/§4.2.4)
    // ------------------------------------------------------------------

    /// Kill-switch classifier: AMF_UE_POLICY_ASSOC=off/0/false disables the
    /// UE Policy Association leg; unset or anything else keeps it enabled
    /// (env-free pure-function test to avoid process-global env races).
    #[test]
    fn ue_policy_assoc_kill_switch_classifier() {
        assert!(ue_policy_assoc_enabled_value(None), "default (unset) = on");
        assert!(!ue_policy_assoc_enabled_value(Some("off")));
        assert!(!ue_policy_assoc_enabled_value(Some("OFF")));
        assert!(!ue_policy_assoc_enabled_value(Some(" off ")));
        assert!(!ue_policy_assoc_enabled_value(Some("0")));
        assert!(!ue_policy_assoc_enabled_value(Some("false")));
        assert!(ue_policy_assoc_enabled_value(Some("on")));
        assert!(ue_policy_assoc_enabled_value(Some("1")));
        assert!(ue_policy_assoc_enabled_value(Some("")));
    }

    /// Paired-emit stub of pcfd's REAL `handle_ue_policy_create`
    /// (bins/nextgcore-pcfd/src/main.rs:677-713). It re-asserts, with line
    /// citations, exactly what the real handler validates and answers:
    ///
    /// * mandatory PolicyAssociationRequest members `notificationUri`,
    ///   `supi`, `suppFeat` → 400 MANDATORY_IE_MISSING when absent
    ///   (main.rs:686-695, TS 29.525);
    /// * 201 + `Location: /npcf-ue-policy-control/v1/policies/{polAssoId}`
    ///   (main.rs:706-710) with the PolicyAssociation body shape
    ///   (main.rs:701-705).
    ///
    /// NOTE: this is a cross-check of the emitted request against the peer's
    /// contract, not the in-process strict-peer test — pcfd's handler lives
    /// only in its binary target (not its lib), so it cannot be mounted here.
    async fn stub_pcf_ue_policy(
        req: nextgcore_sbi::message::SbiRequest,
    ) -> nextgcore_sbi::message::SbiResponse {
        let path = req.header.uri.split('?').next().unwrap_or("").to_string();

        // DELETE /npcf-ue-policy-control/v1/policies/{id} → 204 (pcfd
        // main.rs:731-740 via ue_policy_remove).
        if req.header.method == "DELETE" {
            return if path.ends_with("/npcf-ue-policy-control/v1/policies/pol-ue-42") {
                nextgcore_sbi::message::SbiResponse::with_status(204)
            } else {
                nextgcore_sbi::message::SbiResponse::with_status(404)
            };
        }

        if !path.ends_with("/npcf-ue-policy-control/v1/policies") {
            return nextgcore_sbi::message::SbiResponse::with_status(404);
        }
        let body: serde_json::Value = req
            .http
            .content
            .as_deref()
            .and_then(|c| serde_json::from_str(c).ok())
            .unwrap_or(serde_json::Value::Null);

        // The three members pcfd's real handler requires (main.rs:686-695).
        for mandatory in ["notificationUri", "supi", "suppFeat"] {
            if !body[mandatory].is_string() {
                return nextgcore_sbi::message::SbiResponse::with_status(400).with_body(
                    serde_json::json!({
                        "status": 400,
                        "cause": "MANDATORY_IE_MISSING",
                        "detail": format!("{mandatory} is required"),
                    })
                    .to_string(),
                    "application/problem+json",
                );
            }
        }
        // SUPI-keyed behavior so the error path is drivable per test case.
        if body["supi"].as_str() == Some("imsi-pcf-unavailable") {
            return nextgcore_sbi::message::SbiResponse::with_status(503);
        }

        // #91: this SUPI is only used by the test that passes a UE policy container, so
        // the stub can insist on `uePolReq` being present, base64, and byte-exact. The
        // assertion lives here rather than in the test because it is the SERIALISED
        // BODY the criterion is about, and the stub is the only place that sees it.
        if body["supi"].as_str() == Some("imsi-with-ue-policy-container") {
            use base64::Engine as _;
            let expected = base64::engine::general_purpose::STANDARD.encode([0x01u8, 0x04, 0xAB]);
            if body["uePolReq"].as_str() != Some(expected.as_str()) {
                return nextgcore_sbi::message::SbiResponse::with_status(400).with_body(
                    serde_json::json!({
                        "status": 400,
                        "cause": "MISSING_OR_WRONG_UE_POL_REQ",
                        "detail": format!("got {:?}, want {expected}", body["uePolReq"]),
                    })
                    .to_string(),
                    "application/problem+json",
                );
            }
        }

        // And when no container was passed, `uePolReq` must be ABSENT rather than an
        // empty string: an empty one claims the UE reported an empty installed set,
        // which is a different statement from "the UE reported nothing".
        if body["supi"].as_str() == Some("imsi-without-ue-policy-container")
            && !body["uePolReq"].is_null()
        {
            return nextgcore_sbi::message::SbiResponse::with_status(400).with_body(
                serde_json::json!({
                    "status": 400,
                    "cause": "UNEXPECTED_UE_POL_REQ",
                })
                .to_string(),
                "application/problem+json",
            );
        }

        // amfd's notification URI convention (mirrors the AM-policy one):
        // /namf-callback/v1/{supi}/ue-policy-notify.
        //
        // #92: compared against the ABSOLUTE URI now, produced by the same
        // `ue_policy_notification_uri` helper production uses. Asserting the helper's
        // output rather than re-spelling the literal is deliberate: the criterion is
        // that the URI is absolute and scheme-correct, and re-spelling it here would
        // let a future change to the helper's scheme pass a stub that still demanded
        // `http`. The absolute-ness is then asserted separately below, because
        // comparing a value to itself proves nothing about its shape.
        let supi = body["supi"].as_str().unwrap_or_default();
        let notification_uri = body["notificationUri"].as_str().unwrap_or_default();
        // #1518: followed by the association's token (32 hex digits).
        let tokened = notification_uri
            .strip_prefix(&format!("{}/", ue_policy_notification_uri(supi, None)))
            .is_some_and(|t| t.len() == 32 && t.bytes().all(|b| b.is_ascii_hexdigit()));
        if !tokened
            || !(notification_uri.starts_with("http://")
                || notification_uri.starts_with("https://"))
        {
            return nextgcore_sbi::message::SbiResponse::with_status(400).with_body(
                serde_json::json!({
                    "status": 400,
                    "cause": "INVALID_NOTIFICATION_URI",
                    "detail": format!(
                        "expected the absolute {}/{{token}}, got {notification_uri:?}",
                        ue_policy_notification_uri(supi, None)
                    ),
                })
                .to_string(),
                "application/problem+json",
            );
        }

        // The optionals amfd promises so the PCF can address the serving AMF
        // for the E4 Namf delivery leg: servingPlmn (PlmnIdNid) and guami
        // (Guami — TS29525 yaml:427-428/452-453). Reject drift so the test
        // fails if amfd stops sending them well-formed.
        if !(body["servingPlmn"]["mcc"].is_string() && body["servingPlmn"]["mnc"].is_string()) {
            return nextgcore_sbi::message::SbiResponse::with_status(400).with_body(
                serde_json::json!({
                    "status": 400,
                    "cause": "INVALID_SERVING_PLMN",
                })
                .to_string(),
                "application/problem+json",
            );
        }
        if !(body["guami"]["plmnId"]["mcc"].is_string()
            && body["guami"]["plmnId"]["mnc"].is_string()
            && body["guami"]["amfId"].is_string())
        {
            return nextgcore_sbi::message::SbiResponse::with_status(400).with_body(
                serde_json::json!({
                    "status": 400,
                    "cause": "INVALID_GUAMI",
                })
                .to_string(),
                "application/problem+json",
            );
        }

        // pcfd's real 201 (main.rs:701-712): PolicyAssociation body + Location.
        let resp = serde_json::json!({
            "suppFeat": "0",
            "triggers": ["UE_POLICY"],
            "request": {
                "notificationUri": body["notificationUri"],
                "supi": body["supi"],
                "suppFeat": body["suppFeat"],
            },
        });
        nextgcore_sbi::message::SbiResponse::with_status(201)
            .with_header(
                "Location",
                "/npcf-ue-policy-control/v1/policies/pol-ue-42".to_string(),
            )
            .with_json_body(&resp)
            .unwrap_or_else(|_| nextgcore_sbi::message::SbiResponse::with_status(201))
    }

    async fn start_pcf_ue_policy_stub() -> (nextgcore_sbi::server::SbiServer, u16) {
        let reservation = nsacf_reserved_port();
        let port = reservation.port();
        let (listener, addr) = reservation.into_parts();
        let server = nextgcore_sbi::server::SbiServer::on_listener(
            nextgcore_sbi::server::SbiServerConfig::new(addr),
            listener,
        );
        server
            .start(stub_pcf_ue_policy)
            .await
            .expect("start stub PCF");
        (server, port)
    }

    /// #582: the SMF's answer to a PDU_RES_NTY_REL carries the PDU Session Release Command
    /// as its `n1SmMsg` part, and `call_smf_update_sm_context_n2` must return it (it always
    /// returned an empty N1); the UE's Release Complete is relayed with ONLY an N1
    /// container, so the SMF dispatches it on the 5GSM type.
    #[tokio::test]
    async fn an_smf_answers_n1_is_returned_and_a_release_complete_goes_n1_only() {
        use nextgcore_sbi::message::{SbiPart, SbiRequest, SbiResponse};
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        const RELEASE_COMMAND: [u8; 5] = [0x2E, 1, 0, 0xD3, 36];
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::<serde_json::Value>::new()));
        let sink = seen.clone();
        let reservation = nsacf_reserved_port();
        let port = reservation.port();
        let (listener, addr) = reservation.into_parts();
        let server = nextgcore_sbi::server::SbiServer::on_listener(
            nextgcore_sbi::server::SbiServerConfig::new(addr),
            listener,
        );
        server
            .start(move |req: SbiRequest| {
                let sink = sink.clone();
                async move {
                    let body: serde_json::Value = req
                        .http
                        .content
                        .as_deref()
                        .and_then(|c| serde_json::from_str(c).ok())
                        .unwrap_or_default();
                    let ty = body["n2SmInfoType"]
                        .as_str()
                        .unwrap_or_default()
                        .to_string();
                    sink.lock().unwrap().push(body);
                    if ty == "PDU_RES_NTY_REL" {
                        SbiResponse::with_status(200)
                            .with_body(
                                serde_json::json!({ "n1SmMsg": { "contentId": "n1SmMsg" } })
                                    .to_string(),
                                content_type::APPLICATION_JSON,
                            )
                            .with_part(SbiPart::with_content(
                                "n1SmMsg",
                                content_type::APPLICATION_5GNAS,
                                bytes::Bytes::from_static(&RELEASE_COMMAND),
                            ))
                    } else {
                        SbiResponse::with_status(204)
                    }
                }
            })
            .await
            .expect("fake SMF");

        let resp = call_smf_update_sm_context_n2(
            &DialledSmf::at(("127.0.0.1".to_string(), port)),
            "7",
            "PDU_RES_NTY_REL",
            &[0x00],
            None,
        )
        .await
        .expect("update");
        assert_eq!(
            resp.n1_sm_msg, RELEASE_COMMAND,
            "the Release Command reaches the AMF"
        );
        call_smf_update_sm_context_n1_only(
            &DialledSmf::at(("127.0.0.1".to_string(), port)),
            "7",
            &[0x2E, 1, 0, 0xD4],
        )
        .await
        .expect("release complete");
        let bodies = seen.lock().unwrap().clone();
        assert_eq!(bodies.len(), 2);
        assert_eq!(bodies[1]["n1SmMsg"]["contentId"], "n1SmMsg");
        assert!(
            bodies[1].get("n2SmInfoType").is_none(),
            "no n2SmInfoType, so the SMF takes the N1 path: {}",
            bodies[1]
        );
        server.stop().await.expect("server stop");
    }

    /// call_pcf_ue_policy_create sends a schema-exact PolicyAssociationRequest
    /// (TS29525_Npcf_UEPolicyControl.yaml:381-461) — the pcfd-mandatory
    /// members plus servingPlmn (PlmnIdNid) and guami (Guami) — and parses
    /// the polAssoId out of the Location header.
    #[tokio::test]
    async fn ue_policy_create_posts_spec_body_and_parses_location() {
        // This test drives production code against a loopback PLAINTEXT peer, i.e.
        // it describes a dev-profile deployment (issue #63). Declared explicitly
        // rather than inherited from the environment.
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let (server, port) = start_pcf_ue_policy_stub().await;

        let assoc = call_pcf_ue_policy_create(
            &at(port),
            "imsi-001010000060040",
            "001",
            "01",
            "001",
            "01",
            "020040",
            None,
            "0123456789abcdef0123456789abcdef",
        )
        .await
        .expect("UE policy create against paired stub");
        assert_eq!(assoc.0, "pol-ue-42", "polAssoId parsed from Location");
        assert_eq!(assoc.1, ("127.0.0.1".to_string(), port));

        server.stop().await.expect("server stop");
    }

    /// #91 criterion 2: `call_pcf_ue_policy_create` emits `uePolReq` in the
    /// `Npcf_UEPolicyControl_Create` body, base64 per TS 29.571 `Bytes`, and omits it
    /// entirely when the UE sent no container.
    ///
    /// The stub does the checking, and answers 400 when the member is missing, wrong or
    /// unexpectedly present -- so a `.expect()` here fails on exactly that. Asserting
    /// through the stub rather than on a locally-built body is what makes this a claim
    /// about the SERIALISED request.
    #[tokio::test]
    async fn ue_policy_create_carries_the_ue_policy_container_as_ue_pol_req() {
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let (server, port) = start_pcf_ue_policy_stub().await;

        // PTI 0x01, message type 0x04 (UE STATE INDICATION), one payload octet.
        let container = [0x01u8, 0x04, 0xAB];
        let assoc = call_pcf_ue_policy_create(
            &at(port),
            "imsi-with-ue-policy-container",
            "001",
            "01",
            "001",
            "01",
            "020040",
            Some(&container),
            "0123456789abcdef0123456789abcdef",
        )
        .await
        .expect("the stub 400s unless uePolReq is present and byte-exact");
        assert_eq!(assoc.0, "pol-ue-42");

        let assoc = call_pcf_ue_policy_create(
            &at(port),
            "imsi-without-ue-policy-container",
            "001",
            "01",
            "001",
            "01",
            "020040",
            None,
            "0123456789abcdef0123456789abcdef",
        )
        .await
        .expect("the stub 400s if uePolReq appears when no container was passed");
        assert_eq!(assoc.0, "pol-ue-42");

        server.stop().await.expect("server stop");
    }

    /// A PCF 5xx yields Err — the registration call site logs a WARN and
    /// continues, so registration outcome is unchanged by construction
    /// (fire-and-forget, ngap_path.rs complete_registration step 3b).
    #[tokio::test]
    async fn ue_policy_create_5xx_is_err_not_panic() {
        let (server, port) = start_pcf_ue_policy_stub().await;

        let result = call_pcf_ue_policy_create(
            &at(port),
            "imsi-pcf-unavailable",
            "001",
            "01",
            "001",
            "01",
            "020040",
            None,
            "0123456789abcdef0123456789abcdef",
        )
        .await;
        assert!(result.is_err(), "5xx from PCF must surface as Err");

        server.stop().await.expect("server stop");
    }

    /// An unreachable PCF (connection refused) also yields Err, not a panic.
    #[tokio::test]
    async fn ue_policy_create_unreachable_is_err() {
        // A port that CANNOT be handed to a sibling test's `bind(:0)`. This used to be
        // `free_port()`, which is free rather than unbindable, and that made this
        // test fail about 1 workspace run in 7 -- see `refused_port`.
        let port = nextgcore_sbi::test_support::refused_port();
        let result = call_pcf_ue_policy_create(
            &at(port),
            "imsi-001010000060041",
            "001",
            "01",
            "001",
            "01",
            "020040",
            None,
            "0123456789abcdef0123456789abcdef",
        )
        .await;
        assert!(result.is_err(), "unreachable PCF must surface as Err");
    }

    /// The deregistration leg DELETEs the association resource (TS 29.525
    /// §4.2.4) and maps 204 → Ok, 404 → Err.
    #[tokio::test]
    async fn ue_policy_delete_deletes_resource() {
        // This test drives production code against a loopback PLAINTEXT peer, i.e.
        // it describes a dev-profile deployment (issue #63). Declared explicitly
        // rather than inherited from the environment.
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let (server, port) = start_pcf_ue_policy_stub().await;

        call_pcf_ue_policy_delete("127.0.0.1", port, "pol-ue-42")
            .await
            .expect("delete existing association");
        assert!(
            call_pcf_ue_policy_delete("127.0.0.1", port, "pol-ue-does-not-exist")
                .await
                .is_err(),
            "404 must surface as Err"
        );

        server.stop().await.expect("server stop");
    }
}

#[cfg(test)]
mod eps_handover_sbi_tests {
    use super::*;

    /// Step 3's SMF selection is by the PGW-C the PDN connection names, verified against the
    /// profile rather than trusted to the NRF's filtering.
    #[test]
    fn an_smf_profile_serves_a_pgw_only_when_it_declares_it() {
        let profile = serde_json::json!({
            "nfType": "SMF",
            "smfInfo": { "pgwFqdn": "PGW1.EPC.Example." },
            "smfInfoList": { "a": { "pgwFqdnList": ["pgw2.epc.example"],
                                    "pgwIpAddrList": [{ "ipv4Addr": "10.9.9.9" }] } },
        });
        assert!(
            smf_profile_serves_pgw(&profile, Some("pgw1.epc.example"), None),
            "FQDNs compare case-insensitively and without the root dot"
        );
        assert!(
            smf_profile_serves_pgw(&profile, Some("pgw2.epc.example."), None),
            "pgwFqdnList in an smfInfoList entry counts"
        );
        assert!(smf_profile_serves_pgw(&profile, None, Some([10, 9, 9, 9])));
        assert!(
            !smf_profile_serves_pgw(&profile, Some("pgw3.epc.example"), None),
            "an SMF that declares other PGW-Cs must not be chosen (step 3: not moved)"
        );
        assert!(
            !smf_profile_serves_pgw(
                &serde_json::json!({ "nfType": "SMF" }),
                Some("pgw1.epc.example"),
                Some([10, 9, 9, 9])
            ),
            "an SMF that declares no PGW-C serves none"
        );
    }

    /// The EPS→5GS create carries step 4's members and omits the ones TS 29.502 conditions
    /// away for a handover over N26.
    #[test]
    fn the_eps_to_5gs_create_request_follows_ts29502_table_6_1_6_2_2_1() {
        let create = EpsHandoverCreate {
            supi: "imsi-001010000004180".to_string(),
            serving_nf_id: Some("amf-418".to_string()),
            ue_eps_pdn_connection: vec![0x47, 0x00, 0x09, 0x00],
            target_id: serde_json::json!({ "tai": { "tac": "000001" } }),
            ..Default::default()
        };
        let request = build_eps_handover_create_request(&create, "http://amf.example/status");
        let body: serde_json::Value =
            serde_json::from_str(request.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(
            body["hoState"], "PREPARING",
            "step 4's HO Preparation Indication"
        );
        assert_eq!(
            base64::engine::general_purpose::STANDARD
                .decode(body["ueEpsPdnConnection"].as_str().unwrap())
                .unwrap(),
            vec![0x47, 0x00, 0x09, 0x00],
            "the MME's PDN Connection contents, forwarded byte for byte"
        );
        assert_eq!(body["smContextStatusUri"], "http://amf.example/status");
        assert_eq!(body["targetId"]["tai"]["tac"], "000001");
        // #3628: AMF-RESYNCHED, feature 39.
        assert_eq!(body["supportedFeatures"], "4000000000");
        assert_eq!(body["supi"], "imsi-001010000004180");
        assert_eq!(body["servingNfId"], "amf-418", "step 4's 'initial AMF ID'");
        assert_eq!(body["directForwardingFlag"], false);
        assert_eq!(body["indirectForwardingFlag"], false);
        for absent in ["pduSessionId", "dnn", "sNssai", "n1SmMsg"] {
            assert!(
                body.get(absent).is_none(),
                "{absent}: 'shall be present, except during an EPS to 5GS Idle mode mobility \
                 or handover using the N26 interface' -- so it must be absent here"
            );
        }
        assert!(
            request.http.parts.is_empty(),
            "no N1 container in a handover"
        );
    }

    /// Step 7's answer: the conformant `allocatedEbiList` with its ARP, and this tree's
    /// SMF's `ebiQfiMapping` fallback.
    #[test]
    fn the_step_7_answer_yields_the_session_its_n2_info_and_its_ebis() {
        let conformant = SbiResponse::with_status(201)
            .with_header("location", "http://smf/nsmf-pdusession/v1/sm-contexts/77")
            .with_body(
                serde_json::json!({
                    "pduSessionId": 5,
                    "sNssai": { "sst": 1, "sd": "000001" },
                    "n2SmInfo": { "contentId": "n2SmInfo" },
                    "allocatedEbiList": [{ "epsBearerId": 6,
                        "arp": { "priorityLevel": 9, "preemptCap": "MAY_PREEMPT",
                                 "preemptVuln": "PREEMPTABLE" } }],
                })
                .to_string(),
                content_type::APPLICATION_JSON,
            )
            .with_part(SbiPart::with_content(
                "n2SmInfo",
                content_type::APPLICATION_NGAP,
                bytes::Bytes::from_static(&[0xAA, 0xBB]),
            ));
        let created = parse_eps_handover_created(&conformant).unwrap();
        assert_eq!(created.sm_context_ref, "77");
        assert_eq!(created.pdu_session_id, 5);
        assert_eq!(created.s_nssai, Some((1, Some(1))));
        assert_eq!(created.n2_sm_info, vec![0xAA, 0xBB]);
        assert_eq!(created.allocated_ebis, vec![6]);
        assert_eq!(created.allocated_ebi_arps[0].1.priority_level, 9);

        let this_tree = SbiResponse::with_status(201)
            .with_body(
                serde_json::json!({
                    "smContextRef": "3", "pduSessionId": 1,
                    "n2SmInfo": { "contentId": "n2SmInfo" },
                    "ebiQfiMapping": [{ "ebi": 5, "qfi": 1 }],
                })
                .to_string(),
                content_type::APPLICATION_JSON,
            )
            .with_part(SbiPart::with_content(
                "n2SmInfo",
                content_type::APPLICATION_NGAP,
                bytes::Bytes::from_static(&[0x01]),
            ));
        let created = parse_eps_handover_created(&this_tree).unwrap();
        assert_eq!(created.allocated_ebis, vec![5]);
        assert_eq!(created.ebi_qfi, vec![(5, 1)]);
        assert!(created.allocated_ebi_arps.is_empty());

        // No pduSessionId: the AMF cannot name the session to the gNB.
        let no_psi = SbiResponse::with_status(201).with_body(
            r#"{"smContextRef":"1"}"#.to_string(),
            content_type::APPLICATION_JSON,
        );
        assert!(parse_eps_handover_created(&no_psi).is_err());
    }
}

/// #997: LMF selection by served area, priority and capacity (TS 23.273 §5.1,
/// TS 29.510 §6.1.6.2.2 / §6.1.6.2.46). Pure: no cache, no NRF.
#[cfg(test)]
mod lmf_selection_tests {
    use super::*;
    use serde_json::json;

    fn lmf(
        id: &str,
        port: u16,
        priority: u16,
        capacity: u16,
        info: Option<serde_json::Value>,
    ) -> NfInstance {
        let mut i = NfInstance::new(id, nextgcore_sbi::types::NfType::Lmf);
        let mut svc = NfService::new("nlmf-loc", nextgcore_sbi::types::SbiServiceType::NlmfLoc);
        svc.ip_addresses = vec!["127.0.0.1".into()];
        svc.port = port;
        i.add_service(svc);
        i.priority = priority;
        i.capacity = capacity;
        i.lmf_info = info;
        i
    }

    fn serving_tac(tac: &str) -> Option<serde_json::Value> {
        Some(json!({ "taiList": [{ "plmnId": { "mcc": "001", "mnc": "01" }, "tac": tac }] }))
    }

    fn ue_at(tac: u32) -> LmfSelectionInput {
        LmfSelectionInput {
            mcc: "001".into(),
            mnc: "01".into(),
            tac,
            access_type: "3GPP_ACCESS",
            an_node_type: "GNB",
            rat_type: "NR",
            client_type: None,
        }
    }

    fn pick(instances: &[NfInstance], sel: &LmfSelectionInput, draw: u64) -> Option<u16> {
        select_lmf(instances, Some(sel), false, |_, _| false, draw).map(|(_, p)| p)
    }

    /// Two LMFs serving different TAIs: the UE's TAI decides, in either cache order.
    #[test]
    fn the_lmf_serving_the_ues_tai_is_selected() {
        let a = lmf("a", 1, 0, 100, serving_tac("000001"));
        let b = lmf("b", 2, 0, 100, serving_tac("000002"));
        for order in [vec![a.clone(), b.clone()], vec![b, a]] {
            for draw in 0..4 {
                assert_eq!(pick(&order, &ue_at(2), draw), Some(2));
                assert_eq!(pick(&order, &ue_at(1), draw), Some(1));
            }
            assert_eq!(pick(&order, &ue_at(3), 0), None, "none serves TAC 3");
            assert!(
                select_lmf(&order, Some(&ue_at(3)), true, |_, _| false, 0).is_some(),
                "the fallback takes any LMF"
            );
        }
    }

    /// The lowest priority value wins; capacity weights the draw among equals.
    #[test]
    fn priority_then_capacity_orders_the_serving_lmfs() {
        let low = lmf("low", 1, 5, 1000, None);
        let high = lmf("high", 2, 1, 100, None);
        let high2 = lmf("high2", 3, 1, 300, None);
        let all = [low, high, high2];
        let mut hits = [0usize; 4];
        for draw in 0..400 {
            hits[pick(&all, &ue_at(1), draw).unwrap() as usize] += 1;
        }
        assert_eq!(hits[1], 0, "priority 5 loses to priority 1");
        assert_eq!((hits[2], hits[3]), (100, 300), "weighted 100:300");
    }

    /// A held-down endpoint (#664) is taken only when nothing else serves.
    #[test]
    fn a_held_down_lmf_is_the_last_resort() {
        let all = [lmf("a", 1, 0, 100, None), lmf("b", 2, 9, 100, None)];
        let down1 = |_: &str, p: u16| p == 1;
        assert_eq!(
            select_lmf(&all, Some(&ue_at(1)), false, down1, 0).map(|e| e.1),
            Some(2)
        );
        let all_down = |_: &str, _: u16| true;
        assert_eq!(
            select_lmf(&all, Some(&ue_at(1)), false, all_down, 0).map(|e| e.1),
            Some(1)
        );
    }

    /// `LmfInfo` members: access type, AN node / RAT type, client types, TAI ranges
    /// (start/end and the TS 29.510 example pattern), PLMN.
    /// #997 review m2: the RAT comes from the association the UE's live record is
    /// bound to, as that association's NG Setup recorded it; NR once it is gone.
    #[tokio::test]
    async fn a_ue_on_an_eutra_association_is_served_by_e_utra() {
        let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
        crate::test_support::init_context();
        let (ue_id, assoc) = (9_970_101u64, 9_970_102u64);
        let ctx = crate::context::amf_self();
        let store = ctx.read().unwrap().ue_store();
        store.insert(
            ue_id,
            crate::ngap_path::UeNasContext::new(ue_id, 1, assoc, false),
        );
        let ue = AmfUe::new(ue_id, 1);
        assert_eq!(
            serving_rat_type(&ue),
            crate::context::RatType::Nr,
            "unknown: NR"
        );
        ctx.read()
            .unwrap()
            .association_rat_set(assoc, crate::context::RatType::Eutra);
        assert_eq!(serving_rat_type(&ue), crate::context::RatType::Eutra);
        let sel = LmfSelectionInput::for_ue(&ue, serving_rat_type(&ue), None);
        assert_eq!((sel.an_node_type, sel.rat_type), ("NG_ENB", "EUTRA"));
        ctx.read().unwrap().association_rat_remove(assoc);
        assert_eq!(serving_rat_type(&ue), crate::context::RatType::Nr);
        store.remove(ue_id);
    }

    /// `for_ue` takes the AN node and RAT types from the serving node's RAT.
    #[test]
    fn the_serving_node_decides_an_node_and_rat_type() {
        let ue = AmfUe::new(1, 1);
        let nr = LmfSelectionInput::for_ue(&ue, crate::context::RatType::Nr, None);
        assert_eq!((nr.an_node_type, nr.rat_type), ("GNB", "NR"));
        let lte = LmfSelectionInput::for_ue(&ue, crate::context::RatType::Eutra, None);
        assert_eq!((lte.an_node_type, lte.rat_type), ("NG_ENB", "EUTRA"));
    }

    #[test]
    fn lmf_info_restrictions_are_honoured() {
        let i = |info| lmf("x", 1, 0, 100, Some(info));
        let ue = ue_at(0x54E123);
        assert!(lmf_serves(&i(json!({})), &ue), "no restriction");
        assert!(!lmf_serves(
            &i(json!({ "servingAccessTypes": ["NON_3GPP_ACCESS"] })),
            &ue
        ));
        assert!(!lmf_serves(
            &i(json!({ "servingAnNodeTypes": ["NG_ENB"] })),
            &ue
        ));
        assert!(!lmf_serves(
            &i(json!({ "servingRatTypes": ["EUTRA"] })),
            &ue
        ));
        // A UE on an ng-eNB: NG_ENB / EUTRA, from the node serving it.
        let mut on_ng_enb = ue.clone();
        on_ng_enb.an_node_type = "NG_ENB";
        on_ng_enb.rat_type = "EUTRA";
        let ng_enb_only = json!({ "servingAnNodeTypes": ["NG_ENB"], "servingRatTypes": ["EUTRA"] });
        assert!(lmf_serves(&i(ng_enb_only), &on_ng_enb));
        assert!(!lmf_serves(
            &i(json!({ "servingAnNodeTypes": ["GNB"] })),
            &on_ng_enb
        ));
        assert!(!lmf_serves(
            &i(json!({ "servingRatTypes": ["NR"] })),
            &on_ng_enb
        ));
        let emergency = json!({ "servingClientTypes": ["EMERGENCY_SERVICES"] });
        assert!(!lmf_serves(&i(emergency.clone()), &ue));
        let mut em_ue = ue.clone();
        em_ue.client_type = Some("EMERGENCY_SERVICES".into());
        assert!(lmf_serves(&i(emergency), &em_ue));
        let range = |r: serde_json::Value, mnc: &str| {
            i(json!({ "taiRangeList": [{
                "plmnId": { "mcc": "001", "mnc": mnc }, "tacRangeList": [r]
            }]}))
        };
        assert!(lmf_serves(
            &range(json!({ "start": "54E000", "end": "54EFFF" }), "01"),
            &ue
        ));
        assert!(!lmf_serves(
            &range(json!({ "start": "543000", "end": "5433E7" }), "01"),
            &ue
        ));
        assert!(!lmf_serves(
            &range(json!({ "start": "54E000", "end": "54EFFF" }), "02"),
            &ue
        ));
        assert!(lmf_serves(
            &range(json!({ "pattern": "^54E[0-9a-fA-F]{3}$" }), "01"),
            &ue
        ));
        assert!(!lmf_serves(
            &range(json!({ "pattern": "^54F[0-9a-fA-F]{3}$" }), "01"),
            &ue
        ));
        assert!(
            !lmf_serves(&range(json!({ "pattern": "^(54E|54F).*$" }), "01"), &ue),
            "unparsed: no match"
        );
    }
}

/// #1322: no wildcard ever reaches an outgoing URI or the self instance.
#[cfg(test)]
mod tests_no_wildcard_uri_1322 {
    use super::*;

    #[test]
    fn a_wildcard_amf_sbi_addr_is_never_advertised() {
        for wildcard in ["0.0.0.0", "::", "[::]", " "] {
            assert_eq!(
                unset_advertised_sbi(Some(wildcard.into()), Some("7790".into())),
                ("127.0.0.1".to_string(), 7790),
                "{wildcard:?}"
            );
        }
        assert_eq!(
            unset_advertised_sbi(Some("10.0.0.5".into()), None),
            ("10.0.0.5".to_string(), 7777)
        );
    }

    #[test]
    fn every_callback_uri_and_the_self_instance_carry_the_advertised_host() {
        let (host, port) = advertised_sbi_host_port();
        assert!(!nextgcore_core::sockaddr::is_wildcard_host(&host), "{host}");
        let authority = nextgcore_sbi::uri_encode::uri_authority(&host, port);
        let uris = [
            advertised_sbi_base(),
            sm_context_status_uri("imsi-001010000000001", 5, Some("t")),
            sm_context_status_uri("imsi-001010000000001", 5, None),
            dereg_callback_uri("imsi-001010000000001", "t"),
            ue_policy_notification_uri("imsi-001010000000001", Some("t")),
            sdm_callback_reference("imsi-001010000000001", Some("t")),
            sdm_callback_reference("imsi-001010000000001", None),
            am_policy_notification_uri("imsi-001010000000001", Some("t")),
            crate::racs::notification_uri(),
            crate::nrf_subscription::notification_uri(),
        ];
        for uri in &uris {
            assert!(uri.contains(&authority), "{uri}");
            assert!(!uri.contains("0.0.0.0") && !uri.contains("[::]"), "{uri}");
        }
        let instance = build_amf_nf_instance("id", &host, port);
        assert!(instance
            .ipv4_addresses
            .iter()
            .all(|a| !nextgcore_core::sockaddr::is_wildcard_host(a)));
    }

    #[test]
    fn set_advertised_sbi_refuses_a_wildcard() {
        // A wildcard is ignored, so whatever was (or was not) set stays.
        let before = advertised_sbi_host_port();
        set_advertised_sbi("0.0.0.0".into(), 7777);
        assert_eq!(advertised_sbi_host_port(), before);
    }
}

/// #2035: the published `AmfInfo` names the AMF Region and Set its GUAMIs'
/// AMF IDs encode (TS 23.003 §2.10.1), which an NRF now checks, and leaves out
/// a served GUAMI of another set.
///
/// REVERT-VERIFIED: with `amfSetId` rendered from the region instead of the
/// set, the set assertion fails.
#[cfg(test)]
mod tests_amf_info_2035 {
    use super::*;

    #[test]
    fn amf_info_names_the_region_and_set_its_guamis_encode_2035() {
        let guami = |set: u16, pointer: u8| crate::context::Guami {
            amf_id: crate::context::AmfId {
                region: 0x20,
                set,
                pointer,
            },
            ..Default::default()
        };
        assert!(amf_info_of(&[]).is_none());
        let info = amf_info_of(&[guami(1, 1), guami(1, 2), guami(2, 1)]).unwrap();
        assert_eq!(info["amfRegionId"], "20");
        assert_eq!(info["amfSetId"], "001");
        let ids: Vec<&str> = info["guamiList"]
            .as_array()
            .unwrap()
            .iter()
            .map(|g| g["amfId"].as_str().unwrap())
            .collect();
        assert_eq!(ids, vec!["200041", "200042"], "set 002's GUAMI is left out");
    }

    /// Another AMF finds this one by the tracking area of a target cell.
    #[test]
    fn the_tracking_areas_are_those_that_are_served_2839() {
        use crate::context::{PlmnId, ServedTai, Tai0List, Tai2List, Tai5gs};
        let served = |mnc: &str, tac: Vec<u32>, others: &[(&str, u32)]| ServedTai {
            list0: Tai0List {
                plmn_id: PlmnId::new("001", mnc),
                tac,
            },
            list2: Tai2List {
                tai: others
                    .iter()
                    .map(|(mnc, tac)| Tai5gs {
                        plmn_id: PlmnId::new("001", mnc),
                        tac: *tac,
                    })
                    .collect(),
            },
            ..Default::default()
        };
        let areas = [
            served("01", vec![1, 0xABCDEF], &[]),
            served("01", vec![1], &[("001", 7)]),
        ];
        let info = with_tai_list(serde_json::json!({ "amfSetId": "001" }), &areas);
        assert_eq!(info["amfSetId"], "001");
        let list = info["taiList"].as_array().expect("a list").clone();
        let tai = |mnc: &str, tac: &str| serde_json::json!({ "plmnId": { "mcc": "001", "mnc": mnc }, "tac": tac });
        let wanted = [
            tai("01", "000001"),
            tai("01", "ABCDEF"),
            tai("001", "000007"),
        ];
        assert_eq!(list, wanted, "each once");
        let none = with_tai_list(serde_json::json!({}), &[]);
        assert_eq!(none, serde_json::json!({}), "an empty list is not allowed");
    }
}

/// #1324: the NFProfile carries its host where its type belongs (TS 29.510
/// §6.1.6.2.2): IPv4 in ipv4Addresses, IPv6 in ipv6Addresses, an FQDN as fqdn, and
/// the service ipEndPoints likewise.
#[cfg(test)]
mod tests_nf_profile_host_kind_1324 {
    use super::*;

    #[test]
    fn the_nf_profile_carries_its_host_by_type() {
        for host in nextgcore_sbi::nf_addressing::SAMPLE_HOSTS {
            let profile = amf_nf_profile_json("id", host, 7777);
            let problems =
                nextgcore_sbi::nf_addressing::profile_addressing_problems(&profile, host);
            assert!(problems.is_empty(), "{host}: {problems:?}\n{profile}");
        }
    }
}

/// #1324 review: producer to consumer. A peer profile built with an IPv4, IPv6 or
/// FQDN host (as this codebase's producers build them) resolves to that host.
#[cfg(test)]
mod tests_peer_host_kind_1324 {
    use super::*;
    use nextgcore_sbi::nf_addressing::{dialled_host, sample_search_result, SAMPLE_HOSTS};

    #[test]
    fn a_peer_at_any_host_type_is_resolved() {
        for host in SAMPLE_HOSTS {
            let r = sample_search_result("AMF", "namf-comm", host, 7791);
            assert_eq!(
                namf_comm_endpoint(&r["nfInstances"][0]),
                Some((dialled_host(host), 7791))
            );
            let r = sample_search_result("SMF", "nsmf-pdusession", host, 7792);
            assert_eq!(
                nsmf_pdusession_endpoint(&r["nfInstances"][0]),
                Some((dialled_host(host), 7792))
            );
        }
    }
}

/// #1674: every peer client caps its answer bodies at the size its largest
/// legitimate answer needs.
#[cfg(test)]
mod body_cap_tests {
    use super::*;
    use nextgcore_sbi::types::NfType;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    fn at(port: u16) -> Producer {
        Producer::At("127.0.0.1".to_string(), port)
    }

    /// A JSON object `base` padded with a `pad` member to exactly `len` octets.
    fn padded(base: &serde_json::Value, len: usize) -> String {
        let mut s = base.to_string();
        assert_eq!(s.pop(), Some('}'), "an object");
        let sep = if s.len() > 1 { "," } else { "" };
        let frame = s.len() + sep.len() + "\"pad\":\"\"}".len();
        assert!(len >= frame, "{len} leaves room for the frame");
        format!("{s}{sep}\"pad\":\"{}\"}}", "x".repeat(len - frame))
    }

    /// A stand-in peer answering every request with `status` and `base` padded to
    /// the length last stored in `len`.
    async fn padded_peer(
        status: u16,
        base: serde_json::Value,
    ) -> (nextgcore_sbi::server::SbiServer, u16, Arc<AtomicUsize>) {
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let len = Arc::new(AtomicUsize::new(0));
        let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let server = nextgcore_sbi::server::SbiServer::on_listener(
            nextgcore_sbi::server::SbiServerConfig::new(addr),
            listener,
        );
        let (l, b) = (len.clone(), base);
        server
            .start(move |_req: SbiRequest| {
                let body = padded(&b, l.load(Ordering::SeqCst));
                async move { SbiResponse::with_status(status).with_body(body, "application/json") }
            })
            .await
            .expect("stand-in peer starts");
        (server, addr.port(), len)
    }

    fn over_the_cap<T>(r: &Result<T, String>) -> bool {
        r.as_ref().err().is_some_and(|e| e.contains("byte limit"))
    }

    /// Runs `call` with an answer of exactly `cap` octets, which must not be refused
    /// for its size, then with `cap + 1`, which must be.
    async fn assert_capped_at<T, F, Fut>(what: &str, len: &AtomicUsize, cap: usize, call: F)
    where
        F: Fn() -> Fut,
        Fut: std::future::Future<Output = Result<T, String>>,
    {
        len.store(cap, Ordering::SeqCst);
        let at = call().await;
        assert!(!over_the_cap(&at), "{what}: a {cap}-octet answer is read");
        len.store(cap + 1, Ordering::SeqCst);
        let over = call().await;
        assert!(
            over_the_cap(&over),
            "{what}: a {}-octet answer is refused",
            cap + 1
        );
    }

    fn s<T>(r: SbiResult<T>) -> Result<T, String> {
        r.map_err(|e| e.to_string())
    }

    #[test]
    fn each_peer_type_has_the_cap_its_largest_answer_needs() {
        assert_eq!(max_response_body_for(NfType::Smf), 256 * 1024);
        assert_eq!(max_response_body_for(NfType::Amf), 1024 * 1024);
        assert_eq!(max_response_body_for(NfType::Udm), 256 * 1024);
        assert_eq!(max_response_body_for(NfType::Pcf), 1024 * 1024);
        assert_eq!(max_response_body_for(NfType::Nrf), 4 * 1024 * 1024);
        assert_eq!(max_response_body_for(NfType::Ucmf), 1024 * 1024);
        assert_eq!(max_response_body_for(NfType::Nwdaf), 1024 * 1024);
        for small in [NfType::Ausf, NfType::Lmf, NfType::Nsacf, NfType::Nssf] {
            assert_eq!(max_response_body_for(small), 64 * 1024, "{small:?}");
        }
        // The SMF's cap still admits the largest N1 a payload container carries.
        const { assert!(MAX_SMF_RESPONSE_BODY > crate::gmm_build::MAX_PAYLOAD_CONTAINER_LEN * 2) };
    }

    /// No client in the crate is built uncapped: every one comes from `peer_client` or
    /// `capped_client`, or from `notify_client_of`, which caps itself. Tests may still
    /// dial their loopback stand-ins with `with_host_port("127.0.0.1", ..)`.
    #[test]
    fn no_peer_client_is_built_without_a_body_cap() {
        fn sources(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            for entry in std::fs::read_dir(dir).expect("src readable").flatten() {
                let path = entry.path();
                if path.is_dir() {
                    sources(&path, out);
                } else if path.extension().is_some_and(|e| e == "rs") {
                    out.push(path);
                }
            }
        }
        let mut files = Vec::new();
        sources(
            &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
            &mut files,
        );
        assert!(files.len() > 30, "the crate's sources were found");
        // Spelled in pieces so this test does not find itself.
        let uncapped = [
            concat!("SbiClient::", "for_peer("),
            concat!(".get_", "client("),
        ];
        let unpinned = concat!("with_host_", "port(");
        for file in &files {
            let src = std::fs::read_to_string(file).expect("readable");
            for (n, line) in src.lines().enumerate() {
                for banned in uncapped {
                    assert!(
                        !line.contains(banned),
                        "{}:{}: `{banned}` builds a client with no response-body cap",
                        file.display(),
                        n + 1
                    );
                }
                if let Some(at) = line.find(unpinned) {
                    assert!(
                        line[at + unpinned.len()..].starts_with("\"127.0.0.1\""),
                        "{}:{}: an uncapped client to a non-loopback peer",
                        file.display(),
                        n + 1
                    );
                }
            }
        }
        let src = include_str!("namf_server.rs");
        let body_of = |name: &str| {
            let from = &src[src.find(&format!("fn {name}(")).expect(name)..];
            &from[..from.find("\n}\n").expect("its end")]
        };
        for name in ["notify_client", "direct_notify_client"] {
            assert!(body_of(name).contains("notify_client_of("), "{name}");
        }
        assert!(
            body_of("notify_client_of")
                .contains("with_max_response_body(crate::sbi_path::MAX_SMALL_RESPONSE_BODY)"),
            "the clients for notifications cap their answers"
        );
    }

    #[tokio::test]
    async fn peer_client_refuses_a_body_over_its_peer_types_cap() {
        let (server, port, len) = padded_peer(200, serde_json::json!({})).await;
        for nf in [NfType::Ausf, NfType::Udm, NfType::Amf, NfType::Nrf] {
            let cap = max_response_body_for(nf);
            assert_capped_at(&format!("{nf:?}"), &len, cap, || async {
                peer_client(nf, "127.0.0.1", port)
                    .get("/x")
                    .await
                    .map_err(|e| e.to_string())
            })
            .await;
        }
        server.stop().await.expect("stop");
    }

    #[tokio::test]
    async fn the_ausf_answers_are_capped() {
        let (server, port, len) = padded_peer(
            201,
            serde_json::json!({ "5gAuthData": {
                "rand": "00".repeat(16), "autn": "00".repeat(16), "hxresStar": "00".repeat(16)
            }, "authResult": "AUTHENTICATION_SUCCESS", "kseaf": "00".repeat(32) }),
        )
        .await;
        assert_capped_at("authenticate", &len, MAX_SMALL_RESPONSE_BODY, || async {
            s(call_ausf_authenticate_with_resync(
                &crate::test_support::loopback(port),
                "suci-0-001-01-0-0-0-1",
                "5G:mnc001.mcc001.3gppnetwork.org",
                &crate::context::PlmnId::new("001", "01"),
                None,
            )
            .await)
        })
        .await;
        assert_capped_at(
            "5G AKA confirmation",
            &len,
            MAX_SMALL_RESPONSE_BODY,
            || async {
                s(call_ausf_5g_aka_confirm(
                    "127.0.0.1",
                    port,
                    &crate::context::PlmnId::new("001", "01"),
                    "ctx-1674",
                    &[0; 16],
                )
                .await)
            },
        )
        .await;
        server.stop().await.expect("stop");
    }

    #[tokio::test]
    async fn the_peer_amf_answers_are_capped() {
        let (server, port, len) = padded_peer(200, serde_json::json!({ "ueContext": {} })).await;
        let guti = crate::context::Guti5gs::default();
        assert_capped_at("UEContextTransfer", &len, MAX_AMF_RESPONSE_BODY, || async {
            s(call_amf_ue_context_transfer(
                "127.0.0.1",
                port,
                &guti,
                "INIT_REG",
                "3GPP_ACCESS",
                None,
            )
            .await)
        })
        .await;
        assert_capped_at(
            "RegistrationStatusUpdate",
            &len,
            MAX_AMF_RESPONSE_BODY,
            || async {
                s(call_amf_registration_status_update("127.0.0.1", port, &guti, true, &[]).await)
            },
        )
        .await;
        server.stop().await.expect("stop");
    }

    #[tokio::test]
    async fn the_udm_answers_are_capped() {
        let (server, port, len) =
            padded_peer(201, serde_json::json!({ "subscriptionId": "s" })).await;
        let cap = MAX_UDM_RESPONSE_BODY;
        assert_capped_at("UECM registration", &len, cap, || async {
            s(call_udm_uecm_registration(
                &crate::test_support::loopback(port),
                "imsi-1674",
                "amf",
                "t",
                "001",
                "01",
                "020040",
                None,
                None,
                ServedAccess {
                    rat_type: "NR",
                    ims_voice: None,
                },
            )
            .await)
        })
        .await;
        assert_capped_at("SDM am-data", &len, cap, || async {
            s(
                call_udm_sdm_get_am_data(&crate::test_support::loopback(port), "imsi-1674")
                    .await
                    .map(|_| ()),
            )
        })
        .await;
        assert_capped_at("SDM subscribe", &len, cap, || async {
            s(call_udm_sdm_subscribe(
                &crate::test_support::loopback(port),
                "imsi-1674",
                "amf",
                "t",
            )
            .await)
        })
        .await;
        assert_capped_at("SDM unsubscribe", &len, cap, || async {
            s(
                call_udm_sdm_unsubscribe(&crate::test_support::loopback(port), "imsi-1674", "s")
                    .await,
            )
        })
        .await;
        assert_capped_at("UECM deregistration", &len, cap, || async {
            let guami = crate::context::UecmGuami {
                mcc: "001".to_string(),
                mnc: "01".to_string(),
                amf_id: "020040".to_string(),
            };
            s(call_udm_uecm_deregistration(
                &crate::test_support::loopback(port),
                "imsi-1674",
                &guami,
            )
            .await)
        })
        .await;
        server.stop().await.expect("stop");
    }

    #[tokio::test]
    async fn the_pcf_answers_are_capped() {
        let (server, port, len) = padded_peer(201, serde_json::json!({})).await;
        let cap = MAX_PCF_RESPONSE_BODY;
        let guami = serde_json::json!({});
        assert_capped_at("AM policy create", &len, cap, || async {
            s(call_pcf_am_policy_create(&at(port), &serde_json::json!({})).await)
        })
        .await;
        assert_capped_at("UE policy create", &len, cap, || async {
            s(call_pcf_ue_policy_create(
                &at(port),
                "imsi-1674",
                "001",
                "01",
                "001",
                "01",
                "020040",
                None,
                "t",
            )
            .await)
        })
        .await;
        assert_capped_at("UE policy delete", &len, cap, || async {
            s(call_pcf_ue_policy_delete("127.0.0.1", port, "p").await)
        })
        .await;
        assert_capped_at("AM policy update", &len, cap, || async {
            s(
                call_pcf_am_policy_update_serving_amf("127.0.0.1", port, "p", "http://a/n", &guami)
                    .await,
            )
        })
        .await;
        assert_capped_at("UE policy update", &len, cap, || async {
            s(call_pcf_ue_policy_update_serving_amf(
                "127.0.0.1",
                port,
                "p",
                "http://a/n",
                &guami,
                "amf",
            )
            .await)
        })
        .await;
        assert_capped_at("AM policy delete", &len, cap, || async {
            s(call_pcf_am_policy_delete("127.0.0.1", port, "p").await)
        })
        .await;
        server.stop().await.expect("stop");
    }

    /// Which of the two S-NSSAIs an `acuFailureList` names, also when they have the same value
    /// and one item or both lack the `plmnId`.
    #[test]
    fn a_failure_item_is_of_one_of_the_two_plmns_4020() {
        use crate::context::PlmnId;
        use serde_json::json;
        let s_nssai = |sst| crate::context::SNssai { sst, sd: None };
        let home = json!({ "mcc": "262", "mnc": "01" });
        let item = |sst: u8, plmn: Option<&serde_json::Value>| {
            let mut item = json!({ "snssai": { "sst": sst }, "reason": "EXCEED_MAX_UE_NUM" });
            if let Some(plmn) = plmn {
                item["plmnId"] = plmn.clone();
            }
            item
        };
        let serving = json!({ "mcc": "001", "mnc": "01" });
        for (n, own, items, counted) in [
            (0, 5, vec![item(1, None)], [true, false]),
            (1, 5, vec![item(5, None)], [false, true]),
            (2, 1, vec![item(1, None)], [false, true]),
            (3, 1, vec![item(1, Some(&serving))], [false, true]),
            (4, 1, vec![item(1, Some(&home))], [true, false]),
            (5, 1, vec![item(1, None), item(1, None)], [false; 2]),
            (6, 1, vec![item(1, Some(&home)), item(1, None)], [false; 2]),
            (7, 5, vec![], [true; 2]),
        ] {
            let asked = crate::nsac::Admission {
                home: Some(crate::nsac::HomeSlice {
                    snssai: s_nssai(1),
                    plmn: PlmnId::new("262", "01"),
                    serving: PlmnId::new("001", "01"),
                    is_counted: false,
                }),
                ..crate::nsac::tests::admission("imsi-4020", own, 1)
            };
            let res = partly_admitted(&asked, &json!({ "imsi-4020": items }));
            assert_eq!([res.counted, res.home_counted], counted, "case {n}");
            assert_eq!(res.admitted, counted == [true; 2], "case {n}");
        }
    }

    /// The NSACF degrades open on a failed exchange, so a refused body admits where
    /// the padded partial-failure answer, read whole, would not.
    #[tokio::test]
    async fn the_nsacf_answer_is_capped() {
        let (server, port, len) = padded_peer(
            200,
            serde_json::json!({ "acuFailureList": { "imsi-1674": [{ "reason": "EXCEED_MAX_UE_NUM" }] } }),
        )
        .await;
        let admit = || async {
            call_nsacf_ue_admission(&crate::nsac::tests::admission("imsi-1674", 1, port), false)
                .await
                .expect("an answer")
                .admitted
        };
        len.store(MAX_SMALL_RESPONSE_BODY, Ordering::SeqCst);
        assert!(!admit().await, "read whole: the failure list refuses");
        len.store(MAX_SMALL_RESPONSE_BODY + 1, Ordering::SeqCst);
        assert!(admit().await, "refused for its size: degrade-open admits");
        server.stop().await.expect("stop");
    }

    /// **#2403 item 2.** The PGW-C discovery keeps the selected profile's
    /// `nfInstanceId` with its endpoint, and a profile without one gives none.
    #[tokio::test]
    async fn the_smf_found_by_its_pgw_comes_with_its_instance_2403() {
        let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
        let id = "c2403000-0000-4000-8000-000000002403";
        let answer = |id: Option<&str>| {
            let mut p = serde_json::json!({
                "nfType": "SMF",
                "nfStatus": "REGISTERED",
                "ipv4Addresses": ["10.24.3.1"],
                "smfInfo": { "pgwFqdn": "pgw.2403.example" },
                "nfServices": [{
                    "serviceInstanceId": "nsmf-1",
                    "serviceName": "nsmf-pdusession",
                    "ipEndPoints": [{ "ipv4Address": "10.24.3.1", "port": 7703 }],
                }],
            });
            if let Some(id) = id {
                p["nfInstanceId"] = serde_json::json!(id);
            }
            serde_json::json!({ "nfInstances": [p] })
        };
        for (expected, body) in [(None, answer(None)), (Some(id), answer(Some(id)))] {
            let (server, port, len) = padded_peer(200, body).await;
            len.store(4096, Ordering::SeqCst);
            set_pgw_discovery_nrf_for_test(Some(format!("http://127.0.0.1:{port}")));
            let found = discover_smf_by_pgw(Some("pgw.2403.example"), None).await;
            set_pgw_discovery_nrf_for_test(None);
            server.stop().await.expect("stop");
            assert_eq!(
                found,
                Ok(DiscoveredSmf {
                    endpoint: ("10.24.3.1".to_string(), 7703),
                    instance: expected.map(str::to_string),
                })
            );
        }
    }

    /// **#2403 item 2.** An EPS→5GS session whose 201 named no producer, at an endpoint
    /// the cache does not hold, records the instance the NRF named for its PGW-C, when
    /// that SMF answered. Not when another SMF answered (a failover), when the endpoint is
    /// shared, or when the 201 or the cache already gave one.
    #[test]
    fn an_eps_session_records_the_instance_discovered_for_its_pgw_2403() {
        let discovered = DiscoveredSmf {
            endpoint: ("10.24.3.1".to_string(), 7703),
            instance: Some("c2403000-0000-4000-8000-000000002403".to_string()),
        };
        let created = |authority: &str, instance: Option<&str>, shared: bool| {
            let mut c = EpsHandoverCreated {
                smf_authority: Some(authority.to_string()),
                smf_instance_id: instance.map(str::to_string),
                smf_shared: shared,
                ..Default::default()
            };
            adopt_discovered_instance(&mut c, &discovered);
            c.smf_instance_id
        };
        assert_eq!(created("10.24.3.1:7703", None, false), discovered.instance);
        assert_eq!(created("10.24.3.2:7703", None, false), None, "another SMF");
        assert_eq!(created("10.24.3.1:7703", None, true), None, "shared");
        assert_eq!(
            created("10.24.3.1:7703", Some("from-the-201"), false).as_deref(),
            Some("from-the-201")
        );
    }

    /// The NRF discovery by PGW-C, at a stand-in NRF through the module's own
    /// override (CONTEXT_GUARD held, as its setters must).
    #[tokio::test]
    async fn the_nrf_discovery_answer_is_capped() {
        let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
        let (server, port, len) = padded_peer(200, serde_json::json!({ "nfInstances": [] })).await;
        set_pgw_discovery_nrf_for_test(Some(format!("http://127.0.0.1:{port}")));
        assert_capped_at("SMF discovery", &len, MAX_NRF_RESPONSE_BODY, || async {
            discover_smf_by_pgw(Some("pgw.1674.example"), None).await
        })
        .await;
        set_pgw_discovery_nrf_for_test(None);
        server.stop().await.expect("stop");
    }
}

/// #2309: a session's SMF is followed by its NF instance ID, and an SMF that holds
/// no such SM context is told apart from one that failed.
#[cfg(test)]
mod tests_session_smf_2309 {
    use super::*;
    use nextgcore_sbi::types::{NfType, SbiServiceType as S};

    /// The SMF instances a test cached, removed again on drop, even when the test
    /// panics: a leftover SMF profile would be selected by other tests.
    struct Cached(&'static [&'static str]);

    impl Drop for Cached {
        fn drop(&mut self) {
            let ids = self.0;
            std::thread::scope(|s| {
                s.spawn(|| {
                    let rt = tokio::runtime::Builder::new_current_thread()
                        .build()
                        .expect("cleanup runtime");
                    rt.block_on(async {
                        for id in ids {
                            global_context().remove_nf_instance(id).await;
                        }
                    });
                });
            });
        }
    }

    async fn cache_smf(id: &str, host: &str, port: u16) {
        let mut smf = NfInstance::new(id, NfType::Smf);
        smf.ipv4_addresses = vec![host.to_string()];
        let mut svc = NfService::new(service_name::NSMF_PDUSESSION, S::NsmfPdusession);
        svc.port = port;
        smf.add_service(svc);
        global_context().add_nf_instance(smf).await;
    }

    fn session_smf(instance: Option<&str>) -> SessionSmf {
        SessionSmf {
            endpoint: ("10.244.0.30".to_string(), 7777),
            instance: instance.map(str::to_string),
            shared: false,
            ..Default::default()
        }
    }

    /// The session was created at 10.244.0.30, and its SMF instance is now cached at
    /// 127.0.0.9: the exchange goes there. Without an instance ID, or with one
    /// neither cached nor known to an NRF, it goes where the session was created.
    ///
    /// REVERT-VERIFIED: dialling the recorded endpoint fails at "the instance's
    /// current endpoint".
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_exchange_dials_the_smf_instance_where_it_is_now() {
        let _cache = nf_cache_test_lock().lock().await;
        let _cached = Cached(&["smf-2309-dial"]);
        cache_smf("smf-2309-dial", "127.0.0.9", 17_777).await;

        assert_eq!(
            session_smf(Some("smf-2309-dial")).dial().await.endpoint(),
            ("127.0.0.9".to_string(), 17_777),
            "the instance's current endpoint"
        );
        assert_eq!(
            session_smf(None).dial().await.endpoint(),
            ("10.244.0.30".to_string(), 7777),
            "no instance ID: where the session was created"
        );
        assert_eq!(
            session_smf(Some("smf-2309-unknown"))
                .dial()
                .await
                .endpoint(),
            ("10.244.0.30".to_string(), 7777),
            "an instance nobody knows: where the session was created"
        );
    }

    /// Only the session's own SMF instance is followed. Another SMF instance in the
    /// cache, live and serving Nsmf_PDUSession, is never dialled instead: it holds
    /// no context of this session.
    ///
    /// REVERT-VERIFIED: resolving through any cached SMF (the first one serving
    /// the service) fails at "not another SMF instance".
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_exchange_never_dials_another_smf_instance() {
        let _cache = nf_cache_test_lock().lock().await;
        let _cached = Cached(&["smf-2309-third"]);
        cache_smf("smf-2309-third", "127.0.0.16", 17_784).await;

        assert_eq!(
            session_smf(Some("smf-2309-mine")).dial().await.endpoint(),
            ("10.244.0.30".to_string(), 7777),
            "not another SMF instance"
        );
    }

    /// A stand-in NRF that counts its discovery requests and lists no instance.
    async fn counting_nrf() -> (
        nextgcore_sbi::server::SbiServer,
        u16,
        std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) {
        use nextgcore_sbi::message::{SbiRequest as SReq, SbiResponse as SResp};
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = std::sync::Arc::clone(&hits);
        let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let server = nextgcore_sbi::server::SbiServer::on_listener(
            nextgcore_sbi::server::SbiServerConfig::new(addr),
            listener,
        );
        server
            .start(move |req: SReq| {
                let counter = std::sync::Arc::clone(&counter);
                async move {
                    if req.header.uri.contains("/nnrf-disc/") {
                        counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    }
                    SResp::with_status(200)
                        .with_body(r#"{"nfInstances":[]}"#.to_string(), "application/json")
                }
            })
            .await
            .expect("stand-in NRF starts");
        for _ in 0..200 {
            if tokio::net::TcpStream::connect(addr).await.is_ok() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        (server, addr.port(), hits)
    }

    /// Following the instance costs nothing when it has not moved: an instance
    /// cached at the recorded endpoint, and a session with no instance ID, are
    /// dialled with no NRF lookup. Only an instance missing from the cache is
    /// looked up, once per exchange.
    ///
    /// REVERT-VERIFIED: with the NRF asked before the cache, this fails at "no
    /// lookup for a cached instance".
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_unmoved_instance_is_dialled_with_no_nrf_lookup() {
        let _cache = nf_cache_test_lock().lock().await;
        let _cached = Cached(&["smf-2309-same"]);
        let (nrf, nrf_port, hits) = counting_nrf().await;
        let _back = crate::test_support::NrfUriBack(global_context().get_nrf_uri().await);
        global_context()
            .set_nrf_uri(format!("http://127.0.0.1:{nrf_port}"))
            .await;
        cache_smf("smf-2309-same", "10.244.0.30", 7777).await;
        let lookups = || hits.load(std::sync::atomic::Ordering::SeqCst);

        for _ in 0..3 {
            assert_eq!(
                session_smf(Some("smf-2309-same")).dial().await.endpoint(),
                ("10.244.0.30".to_string(), 7777)
            );
            assert_eq!(session_smf(None).dial().await.port, 7777);
        }
        assert_eq!(lookups(), 0, "no lookup for a cached instance");

        assert_eq!(
            session_smf(Some("smf-2309-uncached"))
                .dial()
                .await
                .endpoint(),
            ("10.244.0.30".to_string(), 7777)
        );
        assert_eq!(lookups(), 1, "one lookup for an instance the cache lacks");
        nrf.stop().await.expect("stop");
    }

    /// The instance ID recorded at Create is the one cached SMF at the answering
    /// endpoint. None is recorded when no cached SMF is there, or when two are: a
    /// shared address does not say which instance answered, and is told apart
    /// (R1 M1 on #2311), so no 404 from it is trusted.
    ///
    /// REVERT-VERIFIED: without the uniqueness check, this fails at "two SMFs at one
    /// endpoint".
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_recorded_instance_is_the_one_smf_at_the_answering_endpoint() {
        let _cache = nf_cache_test_lock().lock().await;
        let _cached = Cached(&["smf-2309-one", "smf-2309-shared-a", "smf-2309-shared-b"]);
        cache_smf("smf-2309-one", "127.0.0.10", 17_778).await;
        cache_smf("smf-2309-shared-a", "127.0.0.11", 17_779).await;
        cache_smf("smf-2309-shared-b", "127.0.0.11", 17_779).await;

        assert_eq!(
            smfs_at("127.0.0.10", 17_778).await,
            SmfsAt::One("smf-2309-one".to_string())
        );
        assert_eq!(
            smfs_at("127.0.0.11", 17_779).await,
            SmfsAt::Several,
            "two SMFs at one endpoint"
        );
        assert_eq!(smfs_at("127.0.0.12", 17_780).await, SmfsAt::None);
    }

    /// A stand-in SMF answering every SM context update by its ref: `gone` 404
    /// CONTEXT_NOT_FOUND (smfd's SmContextUpdateError), `bare` 404 with no body,
    /// anything else 500.
    async fn refusing_smf() -> (nextgcore_sbi::server::SbiServer, u16) {
        refusing_smf_as(None).await
    }

    /// Clears `SMF_SBI_ADDR` and `SMF_SBI_PORT` again, even when the test panics.
    struct SmfTargetBack;

    impl Drop for SmfTargetBack {
        fn drop(&mut self) {
            std::env::remove_var("SMF_SBI_ADDR");
            std::env::remove_var("SMF_SBI_PORT");
        }
    }

    /// #2312: an instance-less session's endpoint is verified only when it is the
    /// configured `SMF_SBI_ADDR` target (the host in any case, an IPv6 one with or
    /// without brackets), not marked shared, and not where the discovery cache has
    /// several SMFs now. A pod IP elsewhere, as a session restored from a record
    /// written before #2309 has, is not, even on the target's port: the shipped k8s
    /// shape, `SMF_SBI_ADDR` the SMF Service's name and the pod IP both on 7777.
    ///
    /// REVERT-VERIFIED: without the target check, this fails at "another port";
    /// comparing the endpoint verbatim, at "the target"; comparing the port alone,
    /// at "an old pod IP on the target's port"; keeping IPv6 brackets, at "an IPv6
    /// target configured in brackets"; without the dial-time cache check, at
    /// "several SMFs at the target now".
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_instance_less_session_is_verified_only_at_the_configured_smf_2312() {
        let _cache = nf_cache_test_lock().lock().await;
        let _env = crate::test_support::SMF_ENV_LOCK.lock().await;
        let _back = SmfTargetBack;
        let _cached = Cached(&["smf-2312-twin-a", "smf-2312-twin-b"]);
        let verified = |host: &str, port: u16, shared: bool| {
            let smf = SessionSmf {
                endpoint: (host.to_string(), port),
                instance: None,
                shared,
                ..Default::default()
            };
            async move { smf.dial_checked().await.verified }
        };

        std::env::set_var("SMF_SBI_ADDR", "SMF.Example.Svc");
        std::env::set_var("SMF_SBI_PORT", "17790");
        assert!(
            verified("smf.example.svc", 17_790, false).await,
            "the target"
        );
        assert!(!verified("smf.example.svc", 17_790, true).await, "shared");
        assert!(
            !verified("smf.example.svc", 17_791, false).await,
            "another port"
        );
        assert!(
            !verified("10.244.0.30", 17_790, false).await,
            "an old pod IP on the target's port"
        );

        // R1's m1: the shipped k8s shape (amf.yaml, smf.yaml).
        std::env::set_var("SMF_SBI_ADDR", "smf.nextg-system.svc.cluster.local");
        std::env::set_var("SMF_SBI_PORT", "7777");
        assert!(
            verified("smf.nextg-system.svc.cluster.local", 7777, false).await,
            "the Service"
        );
        assert!(
            !verified("10.244.0.30", 7777, false).await,
            "an old pod IP on the Service's port"
        );
        std::env::set_var("SMF_SBI_PORT", "17790");

        std::env::set_var("SMF_SBI_ADDR", "[FD00::23:12]");
        assert!(
            verified("fd00::23:12", 17_790, false).await,
            "an IPv6 target configured in brackets"
        );

        std::env::set_var("SMF_SBI_ADDR", "127.0.0.23");
        cache_smf("smf-2312-twin-a", "127.0.0.23", 17_790).await;
        assert!(verified("127.0.0.23", 17_790, false).await, "one SMF there");
        cache_smf("smf-2312-twin-b", "127.0.0.23", 17_790).await;
        assert!(
            !verified("127.0.0.23", 17_790, false).await,
            "several SMFs at the target now"
        );
    }

    /// #2312: a 404 CONTEXT_NOT_FOUND is the session's lost context only from its own
    /// SMF: for a session with an instance, an answer whose `3gpp-Sbi-Producer-Id`
    /// names that instance (in any case), wherever it was dialled; for one without, a
    /// verified endpoint. The producer an answer names crosses the wire.
    ///
    /// REVERT-VERIFIED: deciding a session with an instance by the endpoint fails at
    /// "the session's instance, at an unverified endpoint".
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn only_the_sessions_own_smf_loses_its_context_2312() {
        let at = |instance: Option<&str>, verified| DialledSmf {
            host: "127.0.0.1".to_string(),
            port: 7777,
            instance: instance.map(str::to_string),
            verified,
            ..Default::default()
        };
        let (named, port) = refusing_smf_as(Some("54804518-4191-46B3-955C-AC631F953ED8")).await;
        let e = call_smf_deactivate_up_connection(
            &DialledSmf::at(("127.0.0.1".to_string(), port)),
            "gone",
        )
        .await
        .expect_err("404");
        assert!(sm_context_not_found(&e), "{e}");
        assert!(
            sm_context_lost_at(&e, &at(Some("54804518-4191-46b3-955c-ac631f953ed8"), false)),
            "the session's instance, at an unverified endpoint"
        );
        assert!(
            !sm_context_lost_at(&e, &at(Some("another-smf"), true)),
            "another"
        );
        assert!(
            sm_context_lost_at(&e, &at(None, true)),
            "verified, no instance"
        );
        assert!(
            !sm_context_lost_at(&e, &at(None, false)),
            "unverified, no instance"
        );
        let bare = call_smf_deactivate_up_connection(
            &DialledSmf::at(("127.0.0.1".to_string(), port)),
            "bare",
        )
        .await
        .expect_err("404");
        assert!(
            !sm_context_lost_at(&bare, &at(None, true)),
            "no CONTEXT_NOT_FOUND"
        );
        named.stop().await.expect("stop");

        let (quiet, port) = refusing_smf_as(None).await;
        let e = call_smf_deactivate_up_connection(
            &DialledSmf::at(("127.0.0.1".to_string(), port)),
            "gone",
        )
        .await
        .expect_err("404");
        assert!(
            !sm_context_lost_at(&e, &at(Some("54804518-4191-46b3-955c-ac631f953ed8"), true)),
            "no producer, at a verified endpoint"
        );
        assert!(
            sm_context_lost_at(&e, &at(None, true)),
            "verified, no instance"
        );
        quiet.stop().await.expect("stop");
    }

    /// [`refusing_smf`], every answer of which names `producer` in a
    /// `3gpp-Sbi-Producer-Id` (#2312); `None` names none.
    async fn refusing_smf_as(
        producer: Option<&'static str>,
    ) -> (nextgcore_sbi::server::SbiServer, u16) {
        use nextgcore_sbi::message::{SbiRequest as SReq, SbiResponse as SResp};
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let server = nextgcore_sbi::server::SbiServer::on_listener(
            nextgcore_sbi::server::SbiServerConfig::new(addr),
            listener,
        );
        server
            .start(move |req: SReq| async move {
                let mut response = if req.header.uri.contains("/sm-contexts/gone/") {
                    let error = serde_json::json!({
                        "error": { "status": 404, "cause": "CONTEXT_NOT_FOUND" },
                    });
                    SResp::with_status(404).with_body(error.to_string(), "application/json")
                } else if req.header.uri.contains("/sm-contexts/bare/") {
                    SResp::with_status(404)
                } else {
                    SResp::with_status(500)
                };
                if let Some(id) = producer {
                    response.http.set_producer_nf_instance_id(id);
                }
                response
            })
            .await
            .expect("stand-in SMF starts");
        for _ in 0..200 {
            if tokio::net::TcpStream::connect(addr).await.is_ok() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        (server, addr.port())
    }

    /// TS 29.502 §6.1.3.3.4.2.2, §6.1.7.3: a 404 CONTEXT_NOT_FOUND to an ACTIVATING
    /// or a DEACTIVATED means the SMF holds no such context. A 404 without that
    /// cause, and a 500, are failures, not a lost context.
    ///
    /// REVERT-VERIFIED: with every refusal mapped by `status_failure`, this fails at
    /// "ACTIVATING, CONTEXT_NOT_FOUND".
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_404_context_not_found_is_told_apart_from_a_failure() {
        let (server, port) = refusing_smf().await;
        let lost = |r: SbiResult<()>| r.err().is_some_and(|e| sm_context_not_found(&e));

        let activated = call_smf_activate_up_connection(
            &DialledSmf::at(("127.0.0.1".to_string(), port)),
            "gone",
        )
        .await;
        assert!(lost(activated.map(drop)), "ACTIVATING, CONTEXT_NOT_FOUND");
        assert!(
            lost(
                call_smf_deactivate_up_connection(
                    &DialledSmf::at(("127.0.0.1".to_string(), port)),
                    "gone"
                )
                .await
            ),
            "DEACTIVATED, CONTEXT_NOT_FOUND"
        );
        for sm_ref in ["bare", "boom"] {
            let activated = call_smf_activate_up_connection(
                &DialledSmf::at(("127.0.0.1".to_string(), port)),
                sm_ref,
            )
            .await;
            assert!(!lost(activated.map(drop)), "ACTIVATING, {sm_ref}");
            assert!(
                !lost(
                    call_smf_deactivate_up_connection(
                        &DialledSmf::at(("127.0.0.1".to_string(), port)),
                        sm_ref
                    )
                    .await
                ),
                "DEACTIVATED, {sm_ref}"
            );
        }
        server.stop().await.expect("stop");
    }

    /// #2330: the session's SMF instance at Create. The 201's producer is recorded
    /// whatever the discovery cache has at the address it came from, spelled as the
    /// cache spells it when the cache lists it anywhere. A 201 without one leaves it
    /// to the cache at that address, as before: one SMF, none, or several (shared).
    ///
    /// REVERT-VERIFIED: taking the cache's SMF over the producer fails at "another
    /// instance than the cache has there"; recording the producer lowercased, as the
    /// parser gives it, fails at "an instance the cache lists elsewhere"; keeping
    /// `shared` for a named producer fails at "an address several SMFs serve";
    /// ignoring the cache without a producer fails at "no producer, one SMF there".
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_sessions_smf_is_the_201s_producer_else_the_cached_one_2330() {
        let _cache = nf_cache_test_lock().lock().await;
        let _cached = Cached(&[
            "smf-2330-cached",
            "SMF-2330-Listed",
            "smf-2330-twin-a",
            "smf-2330-twin-b",
        ]);
        cache_smf("smf-2330-cached", "127.0.0.30", 23_300).await;
        cache_smf("SMF-2330-Listed", "127.0.0.31", 23_301).await;
        cache_smf("smf-2330-twin-a", "127.0.0.32", 23_302).await;
        cache_smf("smf-2330-twin-b", "127.0.0.32", 23_302).await;
        let creator = |producer: Option<&str>, authority: &'static str| {
            let producer = producer.map(str::to_string);
            async move { sm_context_creator(producer, Some(authority)).await }
        };
        let named = |id: &str| (Some(id.to_string()), false);

        assert_eq!(
            creator(Some("smf-2330-other"), "127.0.0.30:23300").await,
            named("smf-2330-other"),
            "another instance than the cache has there"
        );
        assert_eq!(
            creator(Some("smf-2330-cached"), "127.0.0.30:23300").await,
            named("smf-2330-cached"),
            "the instance the cache has there"
        );
        assert_eq!(
            creator(Some("smf-2330-listed"), "127.0.0.30:23300").await,
            named("SMF-2330-Listed"),
            "an instance the cache lists elsewhere, as the cache spells it"
        );
        assert_eq!(
            creator(Some("smf-2330-other"), "127.0.0.32:23302").await,
            named("smf-2330-other"),
            "an address several SMFs serve"
        );
        assert_eq!(
            creator(Some("smf-2330-other"), "127.0.0.33:23303").await,
            named("smf-2330-other"),
            "an address no profile names"
        );
        assert_eq!(
            creator(None, "127.0.0.30:23300").await,
            named("smf-2330-cached"),
            "no producer, one SMF there"
        );
        assert_eq!(
            creator(None, "127.0.0.32:23302").await,
            (None, true),
            "no producer, several SMFs there"
        );
        assert_eq!(
            creator(None, "127.0.0.33:23303").await,
            (None, false),
            "no producer, no SMF there"
        );
    }

    /// #2330: a session recorded under its 201's producer has the instance ID in
    /// lower case (`producer_nf_instance_id`), and the NRF may list it in upper case.
    /// The session's exchanges still follow the instance to its cached endpoint.
    ///
    /// REVERT-VERIFIED: with the exact lookup alone, this fails at "an ID the NRF
    /// lists in upper case" (the recorded endpoint, unverified).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_smf_instance_is_followed_whatever_the_case_of_its_id_2330() {
        let _cache = nf_cache_test_lock().lock().await;
        let _cached = Cached(&["SMF-2330-UPPER"]);
        cache_smf("SMF-2330-UPPER", "127.0.0.34", 23_304).await;
        let at = session_smf(Some("smf-2330-upper")).dial_checked().await;
        assert_eq!(
            (at.host.as_str(), at.port, at.verified),
            ("127.0.0.34", 23_304, true),
            "an ID the NRF lists in upper case"
        );
    }

    /// #2385, TS 29.502 Table 6.1.3.2.3.1-4: a 201's Location is
    /// `{apiRoot}/nsmf-pdusession/<apiVersion>/sm-contexts/{smContextRef}`, and its apiRoot
    /// (TS 29.501 §4.4.1: scheme, authority, optional prefix) is where the context's
    /// later requests go. A Location of another structure, or naming another context,
    /// gives none; so does a relative one without a prefix, which is where the context
    /// was created anyway.
    #[test]
    fn a_location_gives_the_contexts_api_root_2385() {
        let of = SmContextApiRoot::of_location;
        let root = of(
            "https://smf.example:8443/pfx/a/nsmf-pdusession/v1/sm-contexts/r1",
            "r1",
            None,
        )
        .expect("an absolute Location with a prefix");
        assert_eq!(
            root,
            SmContextApiRoot {
                scheme: "https".to_string(),
                host: "smf.example".to_string(),
                port: 8443,
                prefix: "/pfx/a".to_string(),
            }
        );
        assert_eq!(
            root.resource_uri("r1"),
            "https://smf.example:8443/pfx/a/nsmf-pdusession/v1/sm-contexts/r1"
        );
        let port_and_prefix = |l: &str, answered| of(l, "r1", answered).map(|r| (r.port, r.prefix));
        assert_eq!(
            port_and_prefix("http://smf/nsmf-pdusession/v1/sm-contexts/r1", None),
            Some((80, String::new())),
            "no port: http's"
        );
        assert_eq!(
            port_and_prefix("HTTPS://smf/nsmf-pdusession/v1/sm-contexts/r1", None),
            Some((443, String::new())),
            "no port: https's"
        );
        let v6 = of(
            "http://[fd00::5]:7777/nsmf-pdusession/v1/sm-contexts/r1",
            "r1",
            None,
        )
        .expect("IPv6");
        assert_eq!((v6.host.as_str(), v6.port), ("fd00::5", 7777));
        assert_eq!(
            v6.resource_uri("r1"),
            "http://[fd00::5]:7777/nsmf-pdusession/v1/sm-contexts/r1"
        );
        let relative = of(
            "/pfx/nsmf-pdusession/v1/sm-contexts/r1",
            "r1",
            Some("10.0.0.5:7777"),
        )
        .expect("a relative Location with a prefix, at the authority that answered");
        assert_eq!(
            (
                relative.host.as_str(),
                relative.port,
                relative.prefix.as_str()
            ),
            ("10.0.0.5", 7777, "/pfx")
        );
        assert_eq!(
            port_and_prefix("http://smf/nsmf-pdusession/v1/sm-contexts/r1?x=1", None),
            Some((80, String::new())),
            "a query is not part of the reference"
        );
        for (location, answered, why) in [
            (
                "/nsmf-pdusession/v1/sm-contexts/r1",
                Some("10.0.0.5:7777"),
                "relative, no prefix",
            ),
            (
                "/pfx/nsmf-pdusession/v1/sm-contexts/r1",
                None,
                "relative, nothing answered",
            ),
            (
                "http://smf/nsmf-pdusession/v1/pdu-sessions/r1",
                None,
                "another resource",
            ),
            (
                "http://smf/nsmf-pdusession/v1/sm-contexts/r2",
                None,
                "another context",
            ),
            (
                "http://smf/nsmf-pdusession/v1/sm-contexts/r1/modify",
                None,
                "not the context",
            ),
            (
                "ftp://smf/nsmf-pdusession/v1/sm-contexts/r1",
                None,
                "another scheme",
            ),
            (
                "http://smf:x/nsmf-pdusession/v1/sm-contexts/r1",
                None,
                "no port number",
            ),
            ("http:///nsmf-pdusession/v1/sm-contexts/r1", None, "no host"),
            ("sm-contexts/r1", None, "not a URI"),
        ] {
            assert_eq!(of(location, "r1", answered), None, "{why}");
        }
    }

    /// #2385: a 201's Location and `3gpp-Sbi-Binding` are what the session records
    /// of where its requests go (TS 29.500 §6.12), for a Create and an EPS→5GS create
    /// alike ([`created_location`]).
    #[test]
    fn a_201_gives_the_contexts_location_and_binding_2385() {
        let created = SbiResponse::with_status(201)
            .with_header(
                "location",
                "http://10.0.0.7:7777/pfx/nsmf-pdusession/v1/sm-contexts/c1",
            )
            .with_body("{}".to_string(), "application/json");
        let mut created = created;
        created.http.set_binding("bl=nf-instance; nfinst=smf-a");
        let (root, binding) = created_location(&created, "c1", Some("10.0.0.9:7777"));
        assert_eq!(
            root.map(|r| (r.host, r.prefix)),
            Some(("10.0.0.7".to_string(), "/pfx".to_string()))
        );
        assert_eq!(binding.as_deref(), Some("bl=nf-instance; nfinst=smf-a"));
        let bare = SbiResponse::with_status(201);
        assert_eq!(
            created_location(&bare, "c1", Some("10.0.0.9:7777")),
            (None, None)
        );
    }

    /// #2385, TS 29.500 §6.12.1: with no move, the exchange goes to the context's
    /// Location, its authority and prefix, with the SMF's endpoint as the fallback
    /// and the context's Routing Binding. A move the cache shows is a producer change
    /// (§6.5.3.3 bullet 3): the new endpoint replaces the apiRoot (bullet 5), with no
    /// prefix and no fallback. An instance-less session goes to the Location too, and
    /// is trusted there only as the configured SMF_SBI_ADDR target (#2312).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_exchange_goes_to_the_contexts_location_first_2385() {
        let _cache = nf_cache_test_lock().lock().await;
        let _cached = Cached(&["smf-2385-loc"]);
        cache_smf("smf-2385-loc", "10.244.0.30", 7777).await;
        let root = SmContextApiRoot {
            scheme: "http".to_string(),
            host: "127.0.0.40".to_string(),
            port: 23_850,
            prefix: "/pfx".to_string(),
        };
        let located = SessionSmf {
            api_root: Some(root.clone()),
            binding: Some(
                "bl=nf-instance; nfinst=smf-2385-loc, bl=nf-set; nfset=s1; scope=callback"
                    .to_string(),
            ),
            ..session_smf(Some("smf-2385-loc"))
        };
        let at = located.dial_checked().await;
        assert_eq!(
            at,
            DialledSmf {
                host: "127.0.0.40".to_string(),
                port: 23_850,
                instance: Some("smf-2385-loc".to_string()),
                verified: true,
                prefix: "/pfx".to_string(),
                routing_binding: Some("bl=nf-instance; nfinst=smf-2385-loc".to_string()),
                fallback: Some(("10.244.0.30".to_string(), 7777)),
            },
            "the Location first, the instance's endpoint as the fallback"
        );
        assert_eq!(
            at.path("ctx-1", "modify"),
            "/pfx/nsmf-pdusession/v1/sm-contexts/ctx-1/modify"
        );

        cache_smf("smf-2385-loc", "127.0.0.41", 23_851).await;
        let moved = located.dial_checked().await;
        assert_eq!(
            (
                moved.endpoint(),
                moved.prefix.as_str(),
                moved.fallback.clone()
            ),
            (("127.0.0.41".to_string(), 23_851), "", None),
            "moved: the new endpoint replaces the apiRoot"
        );
        assert_eq!(
            moved.routing_binding.as_deref(),
            Some("bl=nf-instance; nfinst=smf-2385-loc"),
            "the binding still routes"
        );

        let bare = SessionSmf {
            api_root: Some(root),
            ..session_smf(None)
        };
        let at = bare.dial_checked().await;
        assert_eq!(
            (
                at.endpoint(),
                at.prefix.as_str(),
                at.fallback.clone(),
                at.verified
            ),
            (
                ("127.0.0.40".to_string(), 23_850),
                "/pfx",
                Some(("10.244.0.30".to_string(), 7777)),
                false
            ),
            "instance-less: the Location, not the SMF_SBI_ADDR target"
        );
    }

    /// A stand-in SMF that records every request's `(uri, 3gpp-Sbi-Routing-Binding)`
    /// and answers 204 with `binding` as its `3gpp-Sbi-Binding`, if any.
    async fn binding_smf(
        binding: Option<&'static str>,
    ) -> (
        nextgcore_sbi::server::SbiServer,
        u16,
        std::sync::Arc<std::sync::Mutex<Vec<(String, Option<String>)>>>,
    ) {
        use nextgcore_sbi::message::{SbiRequest as SReq, SbiResponse as SResp};
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink = std::sync::Arc::clone(&seen);
        let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let server = nextgcore_sbi::server::SbiServer::on_listener(
            nextgcore_sbi::server::SbiServerConfig::new(addr),
            listener,
        );
        server
            .start(move |req: SReq| {
                let sink = std::sync::Arc::clone(&sink);
                async move {
                    sink.lock()
                        .unwrap()
                        .push((req.header.uri.clone(), req.http.routing_binding().cloned()));
                    let mut response = SResp::no_content();
                    if let Some(binding) = binding {
                        response.http.set_binding(binding);
                    }
                    response
                }
            })
            .await
            .expect("stand-in SMF starts");
        for _ in 0..200 {
            if tokio::net::TcpStream::connect(addr).await.is_ok() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        (server, addr.port(), seen)
    }

    /// #2385: a request for an SM context goes to its resource URI, the Location's
    /// prefix included, with the context's Routing Binding (TS 29.500 §6.12.2). A
    /// Binding Indication on the answer is noted for the session (§6.12.1), and one
    /// equal to what the request carried is not.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_request_goes_to_the_location_with_the_routing_binding_2385() {
        let (server, port, seen) = binding_smf(Some("bl=nf-set; nfset=set-2385")).await;
        let smf = DialledSmf {
            routing_binding: Some("bl=nf-instance; nfinst=smf-2385-req".to_string()),
            prefix: "/pfx".to_string(),
            instance: Some("smf-2385-req".to_string()),
            ..DialledSmf::at(("127.0.0.1".to_string(), port))
        };
        let since = sm_context_bindings_since(u64::MAX).0;
        call_smf_deactivate_up_connection(&smf, "ctx-2385-req")
            .await
            .expect("deactivated");
        assert_eq!(
            seen.lock().unwrap().clone(),
            [(
                "/pfx/nsmf-pdusession/v1/sm-contexts/ctx-2385-req/modify".to_string(),
                Some("bl=nf-instance; nfinst=smf-2385-req".to_string())
            )]
        );
        let noted: Vec<_> = sm_context_bindings_since(since)
            .1
            .into_iter()
            .filter(
                |b| matches!(&b.of, BindingOf::Context { sm_ref, .. } if sm_ref == "ctx-2385-req"),
            )
            .collect();
        assert_eq!(
            noted,
            [SmContextBinding {
                of: BindingOf::Context {
                    sm_ref: "ctx-2385-req".to_string(),
                    smf: "smf-2385-req".to_string(),
                },
                binding: "bl=nf-set; nfset=set-2385".to_string(),
            }],
            "the new binding is noted for the context"
        );

        let same = DialledSmf {
            routing_binding: Some("bl=nf-set; nfset=set-2385".to_string()),
            ..smf
        };
        let since = sm_context_bindings_since(u64::MAX).0;
        call_smf_deactivate_up_connection(&same, "ctx-2385-req")
            .await
            .expect("deactivated");
        assert!(
            !sm_context_bindings_since(since).1.iter().any(
                |b| matches!(&b.of, BindingOf::Context { sm_ref, .. } if sm_ref == "ctx-2385-req")
            ),
            "an unchanged binding is not noted"
        );
        server.stop().await.expect("stop");
    }

    /// #2385, TS 29.500 §6.12.1: when the context's Location is not reachable, the
    /// request is resent once to the binding entity, the session's SMF, at the
    /// standard resource path (the new producer's apiRoot, §6.5.3.3 bullet 5). The
    /// instance answering there is noted as found away from that Location, so the
    /// NGAP task drops it. Without a fallback the failure stands.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_unreachable_location_falls_back_to_the_smf_2385() {
        let (server, port, seen) = binding_smf(None).await;
        let down = nextgcore_sbi::test_support::down_port();
        let dead = down.port();
        let smf = DialledSmf {
            routing_binding: Some("bl=nf-instance; nfinst=smf-2385-fallback".to_string()),
            prefix: "/pfx".to_string(),
            instance: Some("smf-2385-fallback".to_string()),
            fallback: Some(("127.0.0.1".to_string(), port)),
            ..DialledSmf::at(("127.0.0.1".to_string(), dead))
        };
        let since = smf_moves_since(u64::MAX).0;
        call_smf_deactivate_up_connection(&smf, "ctx-2385-fb")
            .await
            .expect("delivered to the fallback");
        assert_eq!(
            seen.lock().unwrap().clone(),
            [(
                "/nsmf-pdusession/v1/sm-contexts/ctx-2385-fb/modify".to_string(),
                Some("bl=nf-instance; nfinst=smf-2385-fallback".to_string())
            )],
            "resent once, at the standard path"
        );
        let found: Vec<_> = smf_moves_since(since)
            .1
            .into_iter()
            .filter(|m| m.instance == "smf-2385-fallback")
            .collect();
        assert_eq!(
            found,
            [SmfMove {
                instance: "smf-2385-fallback".to_string(),
                endpoint: ("127.0.0.1".to_string(), port),
                unreachable_location: Some(("127.0.0.1".to_string(), dead)),
            }]
        );

        let unaided = DialledSmf {
            fallback: None,
            ..smf
        };
        assert!(
            call_smf_deactivate_up_connection(&unaided, "ctx-2385-fb")
                .await
                .is_err(),
            "no fallback: the failure stands"
        );
        assert_eq!(
            seen.lock().unwrap().len(),
            1,
            "nothing more reached the SMF"
        );
        server.stop().await.expect("stop");
    }

    /// #2385 F1: a Location that received the request and then reset it is not
    /// resent to the SMF: the request may have been processed (TS 29.500 §5.2.8).
    /// Only an unreachable Location falls back (the test above).
    #[tokio::test]
    async fn a_failure_after_send_is_not_resent_to_the_smf_2385() {
        let (server, port, seen) = binding_smf(None).await;
        let (location, received) = nextgcore_sbi::test_support::reset_after_receipt().await;
        let smf = DialledSmf {
            routing_binding: Some("bl=nf-instance; nfinst=smf-2385-sent".to_string()),
            prefix: "/pfx".to_string(),
            instance: Some("smf-2385-sent".to_string()),
            fallback: Some(("127.0.0.1".to_string(), port)),
            ..DialledSmf::at(("127.0.0.1".to_string(), location.port()))
        };
        let since = smf_moves_since(u64::MAX).0;
        let err = call_smf_deactivate_up_connection(&smf, "ctx-2385-sent")
            .await
            .expect_err("the Location reset the request");
        assert!(matches!(err, SbiError::RequestFailed(_)), "{err:?}");
        assert_eq!(
            received.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "the Location received it once"
        );
        assert!(seen.lock().unwrap().is_empty(), "not resent to the SMF");
        assert!(
            smf_moves_since(since)
                .1
                .iter()
                .all(|m| m.instance != "smf-2385-sent"),
            "no move noted"
        );
        server.stop().await.expect("stop");
    }
}

#[cfg(test)]
mod determine_location_input_tests {
    use super::*;
    use serde_json::json;

    fn ue() -> AmfUe {
        let mut ue = AmfUe::new(2474, 2474);
        ue.nr_cgi.plmn_id = crate::context::PlmnId::new("001", "01");
        ue.nr_cgi.cell_id = 0x0_0247_4001;
        ue
    }

    /// #2474: the RequestPosInfo members (TS 29.518 §6.4.6.2.2) go to the LMF under
    /// their InputData names (TS 29.572 §6.1.6.2.2), velocityRequested included.
    #[test]
    fn request_pos_info_members_go_under_their_input_data_names_2474() {
        let input = determine_location_input(
            &ue(),
            "imsi-001010000024740",
            &json!({
                "lcsClientType": "EMERGENCY_SERVICES",
                "lcsLocation": "CURRENT_LOCATION",
                "lcsQoS": { "hAccuracy": 20.0, "lcsQosClass": "ASSURED" },
                "velocityRequested": "VELOCITY_IS_REQUESTED",
                "lcsSupportedGADShapes": "POINT",
                "additionalLcsSuppGADShapes": ["POINT_UNCERTAINTY_CIRCLE", "POLYGON"],
                "priority": "HIGHEST_PRIORITY",
            }),
        );
        assert_eq!(
            input["locationQoS"],
            json!({ "hAccuracy": 20.0, "lcsQosClass": "ASSURED" })
        );
        assert_eq!(input["velocityRequested"], "VELOCITY_IS_REQUESTED");
        assert_eq!(
            input["supportedGADShapes"],
            json!(["POINT", "POINT_UNCERTAINTY_CIRCLE", "POLYGON"])
        );
        assert_eq!(input["externalClientType"], "EMERGENCY_SERVICES");
        assert_eq!(input["priority"], "HIGHEST_PRIORITY");
        for not_input_data in [
            "lcsQoS",
            "lcsSupportedGADShapes",
            "additionalLcsSuppGADShapes",
            "lcsClientType",
            "lcsLocation",
        ] {
            assert!(
                input.get(not_input_data).is_none(),
                "{not_input_data}: {input}"
            );
        }

        // Each value goes through as it is: VELOCITY_IS_NOT_REQUESTED, or a value
        // the AMF does not know (the LMF decides what it means).
        for value in ["VELOCITY_IS_NOT_REQUESTED", "SOME_LATER_VALUE"] {
            let input = determine_location_input(
                &ue(),
                "imsi-001010000024740",
                &json!({ "velocityRequested": value }),
            );
            assert_eq!(input["velocityRequested"], value);
        }

        // Nothing asked, nothing sent.
        let input = determine_location_input(&ue(), "imsi-001010000024740", &json!({}));
        for member in [
            "locationQoS",
            "velocityRequested",
            "supportedGADShapes",
            "externalClientType",
            "priority",
            "correlationID",
        ] {
            assert!(input.get(member).is_none(), "{member}: {input}");
        }
    }

    /// #3089, #3090: the LMF is told whether the UE supports LPP, when that is
    /// known, and that the UE must not notice.
    #[test]
    fn the_lpp_capability_and_the_ue_unaware_indication_go_to_the_lmf() {
        let mut ue = ue();
        let input = determine_location_input(&ue, "imsi-001010000030890", &json!({}));
        assert!(input.get("ueLcsCap").is_none(), "not known: {input}");
        assert!(input.get("ueUnawareInd").is_none(), "{input}");
        for lpp in [true, false] {
            ue.gmm_capability.lpp = Some(lpp);
            let input = determine_location_input(
                &ue,
                "imsi-001010000030890",
                &json!({ "ueUnawareInd": true }),
            );
            assert_eq!(input["ueLcsCap"], json!({ "lppSupport": lpp }));
            assert_eq!(input["ueUnawareInd"], true);
        }
    }

    /// #2474: the Nlmf names that amfd used to read from a RequestPosInfo are not
    /// read, and not forwarded, even alongside the TS 29.518 ones. Each is named for
    /// the WARN.
    #[test]
    fn the_nlmf_names_are_not_read_from_a_request_pos_info_2474() {
        let request_pos_info = json!({
            "locationQoS": { "hAccuracy": 1.0 },
            "supportedGADShapes": ["POLYGON"],
            "lcsCorrelationId": "corr-2474",
        });
        let input = determine_location_input(&ue(), "imsi-001010000024740", &request_pos_info);
        for member in ["locationQoS", "supportedGADShapes", "correlationID"] {
            assert!(input.get(member).is_none(), "{member}: {input}");
        }
        assert_eq!(
            non_request_pos_info_members(&request_pos_info),
            ["locationQoS", "supportedGADShapes", "lcsCorrelationId"]
        );

        // With both, the TS 29.518 member is the one sent.
        let input = determine_location_input(
            &ue(),
            "imsi-001010000024740",
            &json!({
                "lcsQoS": { "hAccuracy": 20.0 },
                "locationQoS": { "hAccuracy": 1.0 },
                "lcsSupportedGADShapes": "POINT",
                "supportedGADShapes": ["POLYGON"],
            }),
        );
        assert_eq!(input["locationQoS"], json!({ "hAccuracy": 20.0 }));
        assert_eq!(input["supportedGADShapes"], json!(["POINT"]));

        assert!(non_request_pos_info_members(&json!({
            "lcsQoS": {}, "lcsSupportedGADShapes": "POINT", "velocityRequested": "VELOCITY_IS_REQUESTED"
        }))
        .is_empty());
    }

    /// #2474: `lcsSupportedGADShapes` (one shape) and `additionalLcsSuppGADShapes`
    /// (the others) become the one `supportedGADShapes` array, primary first.
    #[test]
    fn supported_gad_shapes_are_joined_primary_first_2474() {
        let shapes = |v: serde_json::Value| supported_gad_shapes(&v);
        assert_eq!(
            shapes(json!({ "lcsSupportedGADShapes": "POINT" })),
            Some(json!(["POINT"]))
        );
        assert_eq!(
            shapes(json!({
                "lcsSupportedGADShapes": "POLYGON",
                "additionalLcsSuppGADShapes": ["POINT", "ELLIPSOID_ARC"],
            })),
            Some(json!(["POLYGON", "POINT", "ELLIPSOID_ARC"])),
            "the primary first, then the others in order"
        );
        assert_eq!(
            shapes(json!({
                "lcsSupportedGADShapes": "POINT",
                "additionalLcsSuppGADShapes": ["POINT", "POLYGON", "POLYGON"],
            })),
            Some(json!(["POINT", "POLYGON"])),
            "a repeated shape is sent once"
        );
        // Additional without the primary breaks TS 29.518's "shall be absent", but
        // the shapes are still the client's, so they go.
        assert_eq!(
            shapes(json!({ "additionalLcsSuppGADShapes": ["POLYGON"] })),
            Some(json!(["POLYGON"]))
        );
        assert_eq!(shapes(json!({})), None);
        // Not of the spec's type: forwarded as it is, for the LMF to refuse.
        assert_eq!(
            shapes(json!({ "lcsSupportedGADShapes": 7 })),
            Some(json!([7]))
        );
        assert_eq!(
            shapes(json!({ "lcsSupportedGADShapes": ["POINT", "POLYGON"] })),
            Some(json!(["POINT", "POLYGON"]))
        );
    }
}
