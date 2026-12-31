//! UDM Context Management
//!
//! Port of src/udm/context.c - UDM context with UE list, session list, and hash tables

use crate::sdm_udr::information::UeParameters;
use nextgcore_sbi::moved_consumer::Consumer;
use nextgcore_sbi::types::NfType;
use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use uuid::Uuid;

/// Authentication type (from OpenAPI)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AuthType {
    /// 5G AKA authentication
    #[default]
    FiveGAka,
    /// EAP-AKA' authentication
    EapAkaPrime,
    /// EAP-TLS authentication
    EapTls,
}

/// RAT type (from OpenAPI)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RatType {
    /// NR (New Radio)
    #[default]
    Nr,
    /// EUTRA (LTE)
    Eutra,
    /// WLAN
    Wlan,
    /// Virtual
    Virtual,
}

/// GUAMI (Globally Unique AMF Identifier)
#[derive(Debug, Clone, Default)]
pub struct Guami {
    /// PLMN ID
    pub plmn_id: PlmnId,
    /// AMF ID
    pub amf_id: AmfId,
}

/// PLMN ID
#[derive(Debug, Clone, Default)]
pub struct PlmnId {
    /// Mobile Country Code
    pub mcc: String,
    /// Mobile Network Code
    pub mnc: String,
}

/// AMF ID
#[derive(Debug, Clone, Default)]
pub struct AmfId {
    /// AMF Region ID
    pub region: u8,
    /// AMF Set ID
    pub set: u16,
    /// AMF Pointer
    pub pointer: u8,
}

/// Authentication event data
#[derive(Debug, Clone, Default)]
pub struct AuthEvent {
    /// NF instance ID
    pub nf_instance_id: Option<String>,
    /// Success indicator
    pub success: bool,
    /// Time stamp
    pub time_stamp: Option<String>,
    /// Authentication type
    pub auth_type: Option<AuthType>,
    /// Serving network name
    pub serving_network_name: Option<String>,
}

/// AMF 3GPP Access Registration
#[derive(Debug, Clone, Default)]
pub struct Amf3GppAccessRegistration {
    /// AMF instance ID
    pub amf_instance_id: Option<String>,
    /// Dereg callback URI
    pub dereg_callback_uri: Option<String>,
    /// GUAMI
    pub guami: Option<Guami>,
    /// RAT type
    pub rat_type: Option<RatType>,
}

/// SMF Registration
#[derive(Debug, Clone, Default)]
pub struct SmfRegistration {
    /// SMF instance ID
    pub smf_instance_id: Option<String>,
    /// PDU session ID
    pub pdu_session_id: u8,
    /// Single NSSAI
    pub single_nssai: Option<String>,
    /// DNN
    pub dnn: Option<String>,
    /// PLMN ID
    pub plmn_id: Option<PlmnId>,
}

/// Key length constant
pub const NEXTGCORE_KEY_LEN: usize = 16;
/// AMF length constant
pub const NEXTGCORE_AMF_LEN: usize = 2;
/// RAND length constant
pub const NEXTGCORE_RAND_LEN: usize = 16;
/// SQN length constant
pub const NEXTGCORE_SQN_LEN: usize = 6;

/// UDM UE context
#[derive(Clone)]
pub struct UdmUe {
    /// Unique pool ID
    pub id: u64,
    /// Context ID (string representation of pool index)
    pub ctx_id: String,
    /// SUCI (Subscription Concealed Identifier)
    pub suci: String,
    /// SUPI (Subscription Permanent Identifier)
    pub supi: Option<String>,
    /// Serving network name
    pub serving_network_name: Option<String>,
    /// AUSF instance ID
    pub ausf_instance_id: Option<String>,
    /// AMF instance ID serving the UE over **3GPP** access
    pub amf_instance_id: Option<String>,
    /// Deregistration callback URI of the **3GPP**-access serving AMF
    pub dereg_callback_uri: Option<String>,
    /// AMF instance ID serving the UE over **non-3GPP** access (#84).
    ///
    /// Separate from [`Self::amf_instance_id`] because `amf-3gpp-access` and
    /// `amf-non-3gpp-access` are distinct UECM resources (TS 29.503 §6.2.3): a
    /// UE may be registered over both at once, and a non-3GPP registration must
    /// not evict the 3GPP one from this cache.
    pub non_3gpp_amf_instance_id: Option<String>,
    /// Deregistration callback URI of the **non-3GPP**-access serving AMF (#84).
    pub non_3gpp_dereg_callback_uri: Option<String>,
    /// When the AMF registered over 3GPP access, and over non-3GPP access: `registrationTime`
    /// as it is at the UDR (#3567).
    pub amf_registered: Option<String>,
    pub non_3gpp_amf_registered: Option<String>,
    /// K key (16 bytes)
    pub k: [u8; NEXTGCORE_KEY_LEN],
    /// OPc key (16 bytes)
    pub opc: [u8; NEXTGCORE_KEY_LEN],
    /// TUAK TOPc (TS 35.231 §6.1), 256-bit, when the subscriber is TUAK-provisioned
    /// (#115). `None` for a MILENAGE subscriber, which is every subscriber that carries
    /// no `encTopcKey`.
    pub topc: Option<[u8; 32]>,
    /// TS 29.505 `algorithmId`: which f1-f5* parameter set generates this subscriber's
    /// vectors (#115). Opaque and HPLMN-operator specific; interpreted by
    /// [`crate::av_algorithm::AvAlgorithm::from_algorithm_id`].
    pub algorithm_id: Option<String>,
    /// AMF value (2 bytes)
    pub amf: [u8; NEXTGCORE_AMF_LEN],
    /// RAND value (16 bytes)
    pub rand: [u8; NEXTGCORE_RAND_LEN],
    /// SQN value (6 bytes)
    pub sqn: [u8; NEXTGCORE_SQN_LEN],
    /// GUAMI
    pub guami: Guami,
    /// Authentication type
    pub auth_type: AuthType,
    /// RAT type
    pub rat_type: RatType,
    /// Authentication event
    pub auth_event: Option<AuthEvent>,
    /// AMF 3GPP access registration
    pub amf_3gpp_access_registration: Option<Amf3GppAccessRegistration>,
    /// Associated stream ID
    pub stream_id: Option<u64>,
    /// Wave-6 F-04: temporarily-stored expected SoR-XMAC-I_UE (TS 33.501
    /// §6.14.2.1 step 10). Populated when the UDM injects a SoR container with
    /// `ackInd == true`; consumed by the SoR ack verify (F-06) then cleared
    /// (single-use). 16 bytes = the 128 LSBs of the Annex A.18 HMAC.
    pub expected_sor_xmac_iue: Option<[u8; 16]>,
    /// Wave-6 F-04: the Counter_SoR value used to protect the outstanding SoR
    /// container, pinned alongside `expected_sor_xmac_iue` for replay defence.
    pub last_sor_counter: Option<u16>,
    /// Wave-6 F-05: temporarily-stored expected UPU-XMAC-I_UE (TS 33.501
    /// §6.15.2.1 step 6). Populated when the UDM injects a UPU payload with
    /// `upuAckInd == true`; consumed by the UPU ack verify (F-06) then cleared
    /// (single-use). 16 bytes = the 128 LSBs of the Annex A.20 HMAC.
    pub expected_upu_xmac_iue: Option<[u8; 16]>,
    /// Wave-6 F-05: the Counter_UPU value used to protect the outstanding UPU
    /// payload, pinned alongside `expected_upu_xmac_iue` for replay defence.
    pub last_upu_counter: Option<u16>,
    /// #2790: what the outstanding acknowledgement is of, when the device is known.
    pub(crate) upu_sent: Option<UeParameters>,
    /// Wave-6 F-06: recorded SoR acknowledgement state (TS 33.501 §6.14.2.1
    /// steps 13-15). Set once the UE's SoR-MAC-I_UE verifies against
    /// `expected_sor_xmac_iue` (or on `ueNotReachable`); the expected XMAC is
    /// cleared at the same time (single-use).
    pub sor_ack: Option<SorUpuAckState>,
    /// Wave-6 F-06: recorded UPU acknowledgement state (TS 33.501 §6.15.2.1
    /// step 9) — the UPU mirror of `sor_ack`.
    pub upu_ack: Option<SorUpuAckState>,
    /// #2769: when the outstanding SoR or UPU container was sent; for
    /// [`ACK_WAIT`] from then on this context is the last to make room.
    ack_awaited_since: Option<Instant>,
    /// #2769: when the context was last looked up, in µs of [`uptime_micros`].
    /// Shared by the clones, so a lookup needs no write lock.
    last_used: Arc<AtomicU64>,
}

/// #2769: the UE contexts held at once when neither `--max-ue` nor
/// `global.max.ue` says otherwise.
pub const DEFAULT_MAX_UE: usize = 1024;

/// #2769: how long a context without an AMF registration is kept after its last
/// use. A UE registers within seconds of its authentication.
pub const UNREGISTERED_IDLE: Duration = Duration::from_secs(600);

/// #2769: how long the acknowledgement of a SoR or UPU container protects its
/// context. The UE sends it in its Registration Complete.
const ACK_WAIT: Duration = Duration::from_secs(300);

/// µs since the first call: the clock of [`UdmUe::last_used`].
fn uptime_micros() -> u64 {
    static START: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_micros() as u64
}

/// #2769: what only this UDM knows of a UE, kept when its context goes. The
/// rest of a context is in the UDR (the serving AMF, the keys, the SQN).
#[derive(Clone, Default)]
struct UeRemainder {
    ausf_instance_id: Option<String>,
    expected_sor_xmac_iue: Option<[u8; 16]>,
    last_sor_counter: Option<u16>,
    expected_upu_xmac_iue: Option<[u8; 16]>,
    last_upu_counter: Option<u16>,
    upu_sent: Option<UeParameters>,
    sor_ack: Option<SorUpuAckState>,
    upu_ack: Option<SorUpuAckState>,
    ack_awaited_since: Option<Instant>,
}

impl UeRemainder {
    /// The remainder of `ue`, `None` when it holds nothing to keep.
    fn of(ue: &UdmUe) -> Option<Self> {
        let worth_keeping = ue.ausf_instance_id.is_some()
            || ue.expected_sor_xmac_iue.is_some()
            || ue.expected_upu_xmac_iue.is_some()
            || ue.sor_ack.is_some()
            || ue.upu_ack.is_some();
        worth_keeping.then(|| Self {
            ausf_instance_id: ue.ausf_instance_id.clone(),
            expected_sor_xmac_iue: ue.expected_sor_xmac_iue,
            last_sor_counter: ue.last_sor_counter,
            expected_upu_xmac_iue: ue.expected_upu_xmac_iue,
            last_upu_counter: ue.last_upu_counter,
            upu_sent: ue.upu_sent.clone(),
            sor_ack: ue.sor_ack.clone(),
            upu_ack: ue.upu_ack.clone(),
            ack_awaited_since: ue.ack_awaited_since,
        })
    }

    fn restore(self, ue: &mut UdmUe) {
        ue.ausf_instance_id = self.ausf_instance_id;
        ue.expected_sor_xmac_iue = self.expected_sor_xmac_iue;
        ue.last_sor_counter = self.last_sor_counter;
        ue.expected_upu_xmac_iue = self.expected_upu_xmac_iue;
        ue.last_upu_counter = self.last_upu_counter;
        ue.upu_sent = self.upu_sent;
        ue.sor_ack = self.sor_ack;
        ue.upu_ack = self.upu_ack;
        ue.ack_awaited_since = self.ack_awaited_since;
    }
}

/// #2769: the [`UeRemainder`]s by SUPI, the oldest first in `order`.
#[derive(Default)]
struct UeRemainders {
    by_supi: HashMap<String, (u64, UeRemainder)>,
    order: BTreeMap<u64, String>,
    next: u64,
}

impl UeRemainders {
    /// Keep `ue`'s remainder. Over `limit` the oldest one goes.
    fn keep(&mut self, ue: &UdmUe, limit: usize) {
        let (Some(supi), Some(remainder)) = (ue.supi.as_ref(), UeRemainder::of(ue)) else {
            return;
        };
        self.take(supi);
        let n = self.next;
        self.next += 1;
        self.order.insert(n, supi.clone());
        self.by_supi.insert(supi.clone(), (n, remainder));
        while self.by_supi.len() > limit {
            let Some((_, oldest)) = self.order.pop_first() else {
                return;
            };
            self.by_supi.remove(&oldest);
        }
    }

    fn take(&mut self, supi: &str) -> Option<UeRemainder> {
        let (n, remainder) = self.by_supi.remove(supi)?;
        self.order.remove(&n);
        Some(remainder)
    }

    fn clear(&mut self) {
        self.by_supi.clear();
        self.order.clear();
    }
}

/// Manual `Debug` (no-auth-material-in-logs): the authentication material in
/// this type (k, opc, topc, rand, sqn) prints as `<redacted>`, so a future
/// `{:?}` in a log line cannot leak it.
impl std::fmt::Debug for UdmUe {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut d = f.debug_struct("UdmUe");
        d.field("id", &self.id);
        d.field("ctx_id", &self.ctx_id);
        d.field("suci", &self.suci);
        d.field("supi", &self.supi);
        d.field("serving_network_name", &self.serving_network_name);
        d.field("ausf_instance_id", &self.ausf_instance_id);
        d.field("amf_instance_id", &self.amf_instance_id);
        // The AMF's dereg-notify URIs carry its bearer token (#789).
        d.field("dereg_callback_uri", &"<redacted>");
        d.field("non_3gpp_amf_instance_id", &self.non_3gpp_amf_instance_id);
        d.field("non_3gpp_dereg_callback_uri", &"<redacted>");
        d.field("k", &"<redacted>");
        d.field("opc", &"<redacted>");
        d.field("topc", &"<redacted>");
        d.field("algorithm_id", &self.algorithm_id);
        d.field("amf", &self.amf);
        d.field("rand", &"<redacted>");
        d.field("sqn", &"<redacted>");
        d.field("guami", &self.guami);
        d.field("auth_type", &self.auth_type);
        d.field("rat_type", &self.rat_type);
        d.field("auth_event", &self.auth_event);
        d.field(
            "amf_3gpp_access_registration",
            &self.amf_3gpp_access_registration,
        );
        d.field("stream_id", &self.stream_id);
        d.field("expected_sor_xmac_iue", &self.expected_sor_xmac_iue);
        d.field("last_sor_counter", &self.last_sor_counter);
        d.field("expected_upu_xmac_iue", &self.expected_upu_xmac_iue);
        d.field("last_upu_counter", &self.last_upu_counter);
        d.field("sor_ack", &self.sor_ack);
        d.field("upu_ack", &self.upu_ack);
        d.finish()
    }
}

impl UdmUe {
    /// Create a new UDM UE
    pub fn new(id: u64, suci: &str) -> Self {
        // Extract SUPI from SUCI if possible
        let supi = supi_from_suci(suci);

        Self {
            id,
            ctx_id: id.to_string(),
            suci: suci.to_string(),
            supi,
            serving_network_name: None,
            ausf_instance_id: None,
            amf_instance_id: None,
            dereg_callback_uri: None,
            non_3gpp_amf_instance_id: None,
            non_3gpp_dereg_callback_uri: None,
            amf_registered: None,
            non_3gpp_amf_registered: None,
            k: [0u8; NEXTGCORE_KEY_LEN],
            opc: [0u8; NEXTGCORE_KEY_LEN],
            topc: None,
            algorithm_id: None,
            amf: [0u8; NEXTGCORE_AMF_LEN],
            rand: [0u8; NEXTGCORE_RAND_LEN],
            sqn: [0u8; NEXTGCORE_SQN_LEN],
            guami: Guami::default(),
            auth_type: AuthType::default(),
            rat_type: RatType::default(),
            auth_event: None,
            amf_3gpp_access_registration: None,
            stream_id: None,
            expected_sor_xmac_iue: None,
            last_sor_counter: None,
            expected_upu_xmac_iue: None,
            last_upu_counter: None,
            upu_sent: None,
            sor_ack: None,
            upu_ack: None,
            ack_awaited_since: None,
            last_used: Arc::new(AtomicU64::new(uptime_micros())),
        }
    }

    /// #2769: whether an AMF is registered for the UE, over either access.
    pub fn is_amf_registered(&self) -> bool {
        self.amf_instance_id.is_some() || self.non_3gpp_amf_instance_id.is_some()
    }

    /// #2769: whether the UE's acknowledgement of a SoR or UPU container is
    /// still to be expected.
    fn awaits_ack(&self) -> bool {
        (self.expected_sor_xmac_iue.is_some() || self.expected_upu_xmac_iue.is_some())
            && self
                .ack_awaited_since
                .is_some_and(|since| since.elapsed() < ACK_WAIT)
    }

    fn touch(&self) {
        self.last_used.store(uptime_micros(), Ordering::Relaxed);
    }

    /// Set authentication event
    pub fn set_auth_event(&mut self, auth_event: AuthEvent) {
        self.auth_event = Some(auth_event);
    }

    /// Clear authentication event
    pub fn clear_auth_event(&mut self) {
        self.auth_event = None;
    }

    /// Set AMF 3GPP access registration
    pub fn set_amf_3gpp_access_registration(&mut self, registration: Amf3GppAccessRegistration) {
        self.amf_3gpp_access_registration = Some(registration);
    }

    /// Clear AMF 3GPP access registration
    pub fn clear_amf_3gpp_access_registration(&mut self) {
        self.amf_3gpp_access_registration = None;
    }
}

/// UDM Session context
#[derive(Debug, Clone)]
pub struct UdmSess {
    /// Unique pool ID
    pub id: u64,
    /// PDU Session Identity
    pub psi: u8,
    /// SMF registration
    pub smf_registration: Option<SmfRegistration>,
    /// SMF instance ID
    pub smf_instance_id: Option<String>,
    /// Parent UDM UE ID
    pub udm_ue_id: u64,
    /// Associated stream ID
    pub stream_id: Option<u64>,
}

impl UdmSess {
    /// Create a new UDM session
    pub fn new(id: u64, udm_ue_id: u64, psi: u8) -> Self {
        Self {
            id,
            psi,
            smf_registration: None,
            smf_instance_id: None,
            udm_ue_id,
            stream_id: None,
        }
    }

    /// Set SMF registration
    pub fn set_smf_registration(&mut self, registration: SmfRegistration) {
        self.smf_registration = Some(registration);
    }

    /// Clear SMF registration
    pub fn clear_smf_registration(&mut self) {
        self.smf_registration = None;
    }
}

/// UDM SDM Subscription
#[derive(Debug, Clone)]
pub struct UdmSdmSubscription {
    /// Unique subscription ID (UUID)
    pub id: String,
    /// Data change callback URI
    pub data_change_callback_uri: Option<String>,
    /// Parent UDM UE ID
    pub udm_ue_id: u64,
    // udmd-07: additional fields for correct persistence and unsubscribe
    /// SUPI this subscription is for
    pub supi: String,
    /// NF instance ID of the subscriber
    pub nf_instance_id: Option<String>,
    /// Callback reference URI for ModificationNotification
    pub callback_reference: Option<String>,
    /// Monitored resource URIs
    pub monitored_resource_uris: Vec<String>,
    /// What of the sm-data it is for
    pub filter: crate::sm_data::SdmFilter,
    /// #3913: it knows the slice groups (feature Nssrg in its `supportedFeatures`).
    pub(crate) slice_groups: bool,
    /// #1865: the verified NF Instance ID of the consumer that created this
    /// subscription (`nextgcore_sbi::owner_binding`), the only one that may
    /// modify or remove it. Never the self-declared `nfInstanceId`. `None` when
    /// created with no verified identity (`dev`) or internally.
    pub owner: Option<String>,
    /// #2770: it ends when the NF of `nf_instance_id` is not registered for the
    /// SUPI any more (TS 29.503 Table 6.1.6.2.3-1, `implicitUnsubscribe`).
    pub implicit: bool,
    /// #2770: the granted `expires`, in UNIX seconds; `None` never lapses.
    pub expiry: Option<u64>,
    /// #2770: when it ends because that registration was not found (UNIX seconds).
    /// The UDR may have lost it (#2965), so the subscription does not end at once.
    pub unregistered_expiry: Option<u64>,
    /// #2770: this process knows whether that registration is there. The sweep
    /// looks for the ones where it does not.
    pub(crate) looked_up: bool,
    /// The order of creation in this process, set by the store.
    pub(crate) order: u64,
}

/// #2770: the longest SDM subscription lifetime this UDM grants
/// (`NEXTGCORE_UDM_SDM_MAX_LIFETIME_SECS`, default one day, at least one minute).
/// A later proposed `expires` is granted this far ahead (TS 29.503 §5.2.2.3).
pub fn sdm_max_lifetime_secs() -> u64 {
    std::env::var("NEXTGCORE_UDM_SDM_MAX_LIFETIME_SECS")
        .ok()
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(86_400)
        .max(60)
}

/// #2770: the expiry granted at `now` for the proposed `expires`, which has to be a
/// DateTime ahead of it; without one, the longest lifetime.
pub fn sdm_grant_expiry(proposed: Option<&serde_json::Value>, now: u64) -> Result<u64, String> {
    let longest = now.saturating_add(sdm_max_lifetime_secs());
    let Some(proposed) = proposed else {
        return Ok(longest);
    };
    let at = proposed
        .as_str()
        .and_then(nextgcore_sbi::datetime::rfc3339_to_epoch)
        .ok_or("expires is not an RFC 3339 DateTime")?;
    if at <= now {
        return Err("expires has already passed".to_string());
    }
    Ok(at.min(longest))
}

impl UdmSdmSubscription {
    /// #2770: whether its expiry has passed at `now`.
    pub fn is_expired(&self, now: u64) -> bool {
        self.ends_at().is_some_and(|at| at <= now)
    }

    /// #2770: when it ends, unless something ends it before; `None`: not known.
    pub fn ends_at(&self) -> Option<u64> {
        let both = self.expiry.into_iter().chain(self.unregistered_expiry);
        both.min()
    }

    /// Create a new SDM subscription
    pub fn new(udm_ue_id: u64) -> Self {
        Self {
            id: Uuid::new_v4().to_string(),
            data_change_callback_uri: None,
            udm_ue_id,
            supi: String::new(),
            nf_instance_id: None,
            callback_reference: None,
            monitored_resource_uris: Vec::new(),
            filter: Default::default(),
            slice_groups: false,
            owner: None,
            implicit: false,
            expiry: None,
            unregistered_expiry: None,
            looked_up: false,
            order: 0,
        }
    }

    /// Create a subscription for a known SUPI (udmd-07).
    pub fn for_supi(
        supi: impl Into<String>,
        nf_instance_id: Option<String>,
        callback_reference: Option<String>,
        monitored_resource_uris: Vec<String>,
    ) -> Self {
        Self {
            id: Uuid::new_v4().to_string(),
            data_change_callback_uri: callback_reference.clone(),
            udm_ue_id: 0,
            supi: supi.into(),
            nf_instance_id,
            callback_reference,
            monitored_resource_uris,
            filter: Default::default(),
            slice_groups: false,
            owner: None,
            implicit: false,
            expiry: None,
            unregistered_expiry: None,
            looked_up: false,
            order: 0,
        }
    }

    /// The NF whose callback it has (#4016): the one that proved its identity, else the one
    /// that `nfInstanceId` names.
    pub(crate) fn consumer(&self) -> Option<Consumer> {
        const SUBSCRIBERS: &[NfType] = &[NfType::Amf, NfType::Smf, NfType::Smsf];
        Consumer::verified(self.owner.as_deref())
            .or_else(|| Consumer::stated(self.nf_instance_id.as_deref(), SUBSCRIBERS))
    }
}

/// One entry of an `EeSubscription.monitoringConfigurations` map (TS 29.503
/// §6.4.6.2.3): the map key, which a MonitoringReport echoes as its
/// `referenceId` (§6.4.6.2.4), and the mandatory `eventType`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EeMonitoringConfiguration {
    pub reference_id: String,
    pub event_type: String,
}

/// The monitoring configurations of an `EeSubscription` body, in key order (#1438).
///
/// `Err` when `monitoringConfigurations` is absent, not an object or empty (it is
/// M, cardinality 1..N, TS 29.503 §6.4.6.2.2), or names the first entry that is
/// not an object with a non-empty string `eventType` (M, §6.4.6.2.3). Either way
/// the subscription would monitor nothing, so `Ok` is never empty. Create and
/// PATCH both validate through here, so they agree on what a valid body is.
pub fn ee_monitoring_configurations(
    ee_subscription: &serde_json::Value,
) -> Result<Vec<EeMonitoringConfiguration>, String> {
    let Some(map) = ee_subscription
        .get("monitoringConfigurations")
        .and_then(|v| v.as_object())
        .filter(|m| !m.is_empty())
    else {
        return Err(
            "monitoringConfigurations is mandatory and must be a non-empty map".to_string(),
        );
    };
    let mut out = Vec::with_capacity(map.len());
    for (reference_id, config) in map {
        match config.get("eventType").and_then(|v| v.as_str()) {
            Some(event_type) if !event_type.is_empty() => out.push(EeMonitoringConfiguration {
                reference_id: reference_id.clone(),
                event_type: event_type.to_string(),
            }),
            _ => {
                return Err(format!(
                    "monitoringConfigurations[{reference_id}].eventType is mandatory"
                ))
            }
        }
        // C, present for this event (§6.4.6.2.3), and its M member (§6.4.6.2.10).
        let location = &config["locationReportingConfiguration"];
        if config["eventType"] == "LOCATION_REPORTING" && !location["currentLocation"].is_boolean()
        {
            return Err(format!(
                "monitoringConfigurations[{reference_id}].locationReportingConfiguration with \
                 currentLocation is mandatory for LOCATION_REPORTING"
            ));
        }
    }
    Ok(out)
}

/// udmd#0: A stored Nudm_EE (Event Exposure) subscription (TS 29.503 6.4).
#[derive(Debug, Clone)]
pub struct UdmEeSubscription {
    /// Unique subscription ID.
    pub id: String,
    /// The `ueIdentity` of the resource: a SUPI, a GPSI or `anyUE`.
    pub ue_identity: String,
    /// #2789: the UE it is about: `ue_identity`, or what that GPSI stands for.
    /// `None` for `anyUE`.
    pub supi: Option<String>,
    /// Event-occurrence callback URI.
    pub callback_reference: String,
    /// Raw EeSubscription JSON as received.
    pub raw: String,
    /// What the subscription monitors, parsed from `raw` (#1438). Only events of
    /// these types are reported to it. Kept in step with `raw`: re-derive it with
    /// [`UdmEeSubscription::set_raw`] whenever the body changes.
    pub monitoring_configurations: Vec<EeMonitoringConfiguration>,
    /// The Namf_EventExposure subscription this UDM holds at the serving AMF for
    /// the AMF-detected events of this subscription (TS 23.502 §4.15.3.2.3 step
    /// 3a, #1440). `None` while none is held; see [`crate::ee_amf`].
    pub amf_leg: Option<AmfEeLeg>,
    /// #1865: the verified NF Instance ID of the consumer that created this
    /// subscription (`nextgcore_sbi::owner_binding`), the only one that may
    /// modify or remove it. Never the self-declared `nfInstanceId`. `None` when
    /// created with no verified identity (`dev`) or internally.
    pub owner: Option<String>,
    /// #2125: UNIX seconds this subscription lapses at: the granted
    /// `reportingOptions.expiry` of `raw` (TS 29.503 §6.4.6.2.2 ReportingOptions),
    /// derived with [`UdmEeSubscription::set_raw`]. `None`: none was asked for, and
    /// the subscription lasts until it is deleted.
    pub expiry: Option<u64>,
    /// #3628: the consumer gave it again after a data loss, and it has no `amf_leg` since. The
    /// AMF may know it.
    pub restored: bool,
}

fn take_expired(list: &mut HashMap<String, UdmEeSubscription>, now: u64) -> Vec<UdmEeSubscription> {
    let expired = list.values().filter(|s| s.is_expired(now));
    let ids: Vec<String> = expired.map(|s| s.id.clone()).collect();
    ids.iter().filter_map(|id| list.remove(id)).collect()
}

/// #2125: the longest EE subscription lifetime this UDM grants
/// (`NEXTGCORE_UDM_EE_MAX_LIFETIME_SECS`, default one day, at least one
/// minute). A consumer asking for a later `reportingOptions.expiry` is granted
/// this far ahead instead (TS 29.503 §5.5.2.2.2: the UDM may shorten it).
pub fn ee_max_lifetime_secs() -> u64 {
    std::env::var("NEXTGCORE_UDM_EE_MAX_LIFETIME_SECS")
        .ok()
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(86_400)
        .max(60)
}

/// UNIX seconds now; 0 for a clock before the epoch.
pub fn now_unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// The `reportingOptions.expiry` of an EeSubscription body, in UNIX seconds:
/// `Ok(None)` when absent, `Err` when it is not an RFC 3339 DateTime.
pub fn ee_requested_expiry(body: &serde_json::Value) -> Result<Option<u64>, String> {
    match body.pointer("/reportingOptions/expiry") {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(v) => v
            .as_str()
            .and_then(nextgcore_sbi::datetime::rfc3339_to_epoch)
            .map(Some)
            .ok_or_else(|| "reportingOptions.expiry is not a DateTime".to_string()),
    }
}

/// #2125: grant the expiry `body` asks for, as of `now`, writing the granted one
/// back into `body`: at most [`ee_max_lifetime_secs`] ahead. `Ok(None)` when
/// none is asked for. `Err` for an expiry that is not a DateTime or has already
/// passed: such a subscription would never report.
pub fn ee_grant_expiry(body: &mut serde_json::Value, now: u64) -> Result<Option<u64>, String> {
    let Some(asked) = ee_requested_expiry(body)? else {
        return Ok(None);
    };
    if asked <= now {
        return Err("reportingOptions.expiry has already passed".to_string());
    }
    let granted = asked.min(now.saturating_add(ee_max_lifetime_secs()));
    if granted != asked {
        body["reportingOptions"]["expiry"] =
            serde_json::json!(nextgcore_sbi::datetime::epoch_to_rfc3339(granted));
    }
    Ok(Some(granted))
}

/// The UDM's subscription at an AMF on behalf of one Nudm_EE subscription
/// (#1440): where it lives, so it can be deleted; what it was made for, so a
/// change of serving AMF, callback or events is noticed; and the capability token
/// in the UDM's own subscription-change callback, so a forged change is refused.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AmfEeLeg {
    /// Absolute URI of the AMF's subscription resource (TS 29.518 §6.2.3.3.2).
    pub subscription_uri: String,
    /// The token in this leg's `subsChangeNotifyUri`.
    pub change_token: String,
    /// The serving AMF the leg is confirmed at. `None` after an AMF reported a
    /// take-over the UDM has not yet matched to a serving AMF.
    pub amf_instance_id: Option<String>,
    /// The `eventNotifyUri` the AMF was given: the consumer's callback then.
    pub notify_uri: String,
    /// The `AmfEvent`s subscribed (TS 29.518 §6.2.6.2.3).
    pub events: Vec<serde_json::Value>,
    /// #2149: the `options.expiry` (UNIX seconds) the AMF was asked for: the
    /// Nudm_EE subscription's granted expiry (TS 29.518 §6.2.6.2.4
    /// AmfEventMode). `None` for a subscription with no expiry.
    pub expiry: Option<u64>,
    /// #2156 (R42 on #2155): the expiry the AMF granted (TS 29.518 lets it
    /// answer a shorter `options.expiry`), else the one asked for: when the AMF
    /// stops reporting on this leg unless it is renewed.
    pub amf_expiry: Option<u64>,
}

impl UdmEeSubscription {
    /// A subscription for `ue_identity` whose monitored events come from `raw`.
    /// An unparseable `raw`, or one with an invalid configuration, monitors
    /// nothing; the handlers validate the body before calling this.
    pub fn for_ue(
        ue_identity: impl Into<String>,
        callback_reference: impl Into<String>,
        raw: impl Into<String>,
    ) -> Self {
        let ue_identity = ue_identity.into();
        let mut sub = Self {
            id: Uuid::new_v4().to_string(),
            supi: (ue_identity != "anyUE").then(|| ue_identity.clone()),
            ue_identity,
            callback_reference: callback_reference.into(),
            raw: String::new(),
            monitoring_configurations: Vec::new(),
            amf_leg: None,
            owner: None,
            expiry: None,
            restored: false,
        };
        sub.set_raw(raw);
        sub
    }

    /// Replace the stored body and re-derive the monitored configurations.
    pub fn set_raw(&mut self, raw: impl Into<String>) {
        self.raw = raw.into();
        let body: Option<serde_json::Value> = serde_json::from_str(&self.raw).ok();
        self.monitoring_configurations = body
            .as_ref()
            .and_then(|v| ee_monitoring_configurations(v).ok())
            .unwrap_or_default();
        // #2125: the granted expiry (an unparsable one was refused before store).
        self.expiry = body
            .as_ref()
            .and_then(|v| ee_requested_expiry(v).ok())
            .flatten();
    }

    /// #2125: whether this subscription has lapsed at `now` (UNIX seconds).
    pub fn is_expired(&self, now: u64) -> bool {
        self.expiry.is_some_and(|e| e <= now)
    }

    /// #2788: whom it counts for: its verified creator, else the host it notifies.
    fn consumer(&self) -> &str {
        let host = || self.callback_reference.split('/').nth(2);
        self.owner.as_deref().or_else(host).unwrap_or_default()
    }

    /// The configurations of this subscription that monitor `event_type`.
    pub fn configurations_for(&self, event_type: &str) -> Vec<&EeMonitoringConfiguration> {
        self.monitoring_configurations
            .iter()
            .filter(|c| c.event_type == event_type)
            .collect()
    }
}

/// Wave-6 F-04: operator-provisioned Steering-of-Roaming source (TS 33.501
/// §6.14.2.1). When present the UDM invokes Nausf_SoRProtection on an am-data
/// GET and injects the protected `sorInfo`; absence keeps the byte-identical
/// UDR passthrough (the default-safety mechanism — matched-sim configs carry
/// no `sor` section, so nothing changes).
#[derive(Debug, Clone)]
pub struct SorSteeringConfig {
    /// TS 29.509 `SteeringContainer` — a `SteeringInfo[]` array
    /// (`{plmnId, accessTechList}` entries) forwarded verbatim to the AUSF,
    /// which performs the TS 24.501 §9.11.3.51 wire encoding and validation.
    pub steering_container: serde_json::Value,
    /// Whether to request the UE acknowledgement (`SorInfo.ackInd`).
    pub ack_ind: bool,
}

/// Wave-6 F-05: operator-provisioned UE-Parameters-Update source (TS 33.501
/// §6.15.2.1). When present the UDM invokes Nausf_UPUProtection on an am-data
/// GET and injects the protected `upuInfo`; absence keeps the byte-identical
/// UDR passthrough (the default-safety mechanism — matched-sim configs carry
/// no `upu` section, so nothing changes).
///
/// It is the default for the subscribers whose data in the UDR has no `upuInfo`. A change of
/// that data goes to a registered UE at once (#2790, `sdm_udr::information`).
#[derive(Debug, Clone)]
pub struct UpuConfig {
    /// TS 29.509 `UpuData[]` — an array of `UpuData` objects
    /// (`{routingId, defaultConfNssai, secPacket, ...}` entries) forwarded
    /// verbatim to the AUSF, which performs the TS 24.501 §9.11.3.53A wire
    /// encoding, validation and MAC.
    pub upu_data_list: serde_json::Value,
    /// Whether to request the UE acknowledgement (`UpuInfo.upuAckInd`).
    pub ack_ind: bool,
}

/// Wave-6 F-06: recorded SoR/UPU acknowledgement state on a `UdmUe`.
///
/// Set after a successful SoR-MAC-I_UE / UPU-MAC-I_UE verification (TS 33.501
/// §6.14.2.1 steps 13-15 / §6.15.2.1 step 9) — or after an AMF-reported
/// `ueNotReachable` — at which point the matching expected-XMAC is cleared
/// (single-use, replay defence). Persistence is in-memory this wave; a UDR
/// PATCH of ack state is deferred (P2), noted rather than faked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SorUpuAckState {
    /// `AcknowledgeInfo.provisioningTime` echoed by the UE (TS 29.503 §5.2.2.6).
    pub provisioning_time: String,
    /// The Counter_SoR / Counter_UPU that was verified (pinned at injection
    /// time); `None` for an ack recorded via `ueNotReachable` with no pin.
    pub counter: Option<u16>,
    /// `true` when the ack was recorded on an AMF-reported `ueNotReachable`
    /// (TS 29.503 AcknowledgeInfo.ueNotReachable) rather than a verified MAC.
    pub ue_not_reachable: bool,
}

/// SUCI protection scheme identifiers (TS 23.003 Annex C / TS 33.501 Annex C)
pub const PROTECTION_SCHEME_NULL: u8 = 0;
/// ECIES Profile A (Curve25519)
pub const PROTECTION_SCHEME_PROFILE_A: u8 = 1;
/// ECIES Profile B (secp256r1)
pub const PROTECTION_SCHEME_PROFILE_B: u8 = 2;

/// Home network private key provisioned for SUCI deconcealment (TS 33.501 §6.12)
#[derive(Debug, Clone)]
pub struct HnetKey {
    /// Protection scheme this key serves (1 = Profile A, 2 = Profile B)
    pub scheme: u8,
    /// Raw private key bytes (32 bytes for both X25519 and P-256)
    pub key: Vec<u8>,
}

/// Parsed SUCI components (TS 23.003 §28.7.3):
/// `suci-<supiType>-<mcc>-<mnc>-<routingIndicator>-<protectionScheme>-<keyId>-<schemeOutput>`
#[derive(Debug, Clone)]
pub struct ParsedSuci {
    /// SUPI type (0 = IMSI)
    pub supi_type: u8,
    /// Mobile country code
    pub mcc: String,
    /// Mobile network code
    pub mnc: String,
    /// Protection scheme identifier
    pub protection_scheme: u8,
    /// Home network public key identifier
    pub key_id: u8,
    /// Scheme output (MSIN digits for null scheme, hex blob for profiles A/B)
    pub scheme_output: String,
}

/// Parse a SUCI string into its components.
pub fn parse_suci(suci: &str) -> Option<ParsedSuci> {
    let parts: Vec<&str> = suci.split('-').collect();
    if parts.len() != 8 || parts[0] != "suci" {
        return None;
    }
    Some(ParsedSuci {
        supi_type: parts[1].parse().ok()?,
        mcc: parts[2].to_string(),
        mnc: parts[3].to_string(),
        protection_scheme: parts[5].parse().ok()?,
        key_id: parts[6].parse().ok()?,
        scheme_output: parts[7].to_string(),
    })
}

/// Why a SUCI gives no SUPI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SuciError {
    /// Not a SUCI, or of a SUPI type this UDM does not serve.
    Malformed,
    /// Its protection scheme is not supported, or not allowed here.
    Scheme,
    /// This UDM has no key of its identifier for its protection scheme.
    KeyIdentifier,
    /// Its scheme output cannot be decrypted with the key.
    SchemeOutput,
}

impl SuciError {
    /// #3201: the status and the cause for it (TS 29.503 Table 6.3.7.3-1).
    pub fn problem(self) -> (u16, &'static str) {
        match self {
            Self::Malformed => (403, "AUTHENTICATION_REJECTED"),
            Self::Scheme => (501, "UNSUPPORTED_PROTECTION_SCHEME"),
            Self::KeyIdentifier => (403, "INVALID_HN_PUBLIC_KEY_IDENTIFIER"),
            Self::SchemeOutput => (403, "INVALID_SCHEME_OUTPUT"),
        }
    }
}

/// Strict hex decode: rejects odd length and non-hex characters.
fn hex_str_to_bytes(hex: &str) -> Option<Vec<u8>> {
    nextgcore_core::conv::hex_decode(hex)
}

/// Decode an MSIN plaintext block (TBCD, swapped nibbles, 0xF filler) into digits.
fn msin_bcd_to_digits(bcd: &[u8]) -> String {
    let mut digits = String::with_capacity(bcd.len() * 2);
    for &byte in bcd {
        let low = byte & 0x0F;
        let high = (byte >> 4) & 0x0F;
        if low <= 9 {
            digits.push(char::from(b'0' + low));
        }
        if high <= 9 {
            digits.push(char::from(b'0' + high));
        }
    }
    digits
}

/// Extract SUPI from a SUCI or SUPI string without key material.
///
/// Handles the null protection scheme (the scheme output IS the MSIN) and the
/// `imsi-` passthrough. Returns None for ECIES-protected SUCIs — those require
/// the home network private key (see [`UdmContext::deconceal_suci`]).
fn supi_from_suci(suci_or_supi: &str) -> Option<String> {
    if suci_or_supi.starts_with("suci-") {
        let parsed = parse_suci(suci_or_supi)?;
        if parsed.supi_type != 0 {
            return None;
        }
        if parsed.protection_scheme == PROTECTION_SCHEME_NULL {
            // Null scheme: scheme output is the MSIN in cleartext digits
            if !parsed.scheme_output.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            return Some(format!(
                "imsi-{}{}{}",
                parsed.mcc, parsed.mnc, parsed.scheme_output
            ));
        }
        None
    } else if suci_or_supi.starts_with("imsi-") {
        Some(suci_or_supi.to_string())
    } else {
        None
    }
}

/// How many entries go from a store of `len` for a new one, at most `limit` in it
/// (#2769, #2770). Finding them looks at every entry, so a large store makes room
/// for some more at once.
fn room_to_make(len: usize, limit: usize) -> usize {
    (len + 1).saturating_sub(limit) + limit / 2048
}

/// UDM Context - main context structure for UDM
pub struct UdmContext {
    /// UE list (by pool ID)
    ue_list: RwLock<HashMap<u64, UdmUe>>,
    /// Session list (by pool ID)
    sess_list: RwLock<HashMap<u64, UdmSess>>,
    /// SDM subscription list (by subscription ID)
    sdm_subscription_list: RwLock<HashMap<String, UdmSdmSubscription>>,
    /// udmd#0: EE subscription list (by subscription ID)
    ee_subscription_list: RwLock<HashMap<String, UdmEeSubscription>>,
    /// SUCI hash (SUCI -> pool ID)
    suci_hash: RwLock<HashMap<String, u64>>,
    /// SUPI hash (SUPI -> pool ID)
    supi_hash: RwLock<HashMap<String, u64>>,
    /// #2769: what is left of contexts that went. Taken last, after the three
    /// UE maps.
    remainders: Mutex<UeRemainders>,
    /// #2770: the next [`UdmSdmSubscription::order`].
    next_sdm_order: AtomicU64,
    /// #2769: contexts dropped for the limit since the last warning, and when
    /// that was.
    dropped: Mutex<(Option<Instant>, u64)>,
    /// Home network private keys for SUCI deconcealment (key id -> key)
    hnet_keys: RwLock<HashMap<u8, HnetKey>>,
    /// Next UE ID
    next_ue_id: AtomicUsize,
    /// Next session ID
    next_sess_id: AtomicUsize,
    /// Maximum number of UEs
    max_num_of_ue: usize,
    /// Maximum number of sessions
    max_num_of_sess: usize,
    /// Maximum number of SDM subscriptions
    max_num_of_sdm_subscriptions: usize,
    /// #2788
    max_num_of_ee_subscriptions: usize,
    /// Context initialized flag
    initialized: AtomicBool,
    /// udmd-11: whether the null-scheme SUCI is accepted.
    /// Default true preserves matched-sim behaviour; operator can disable via config.
    allow_null_scheme: AtomicBool,
    /// #3202: whether a UE in Disaster Roaming is authenticated (TS 33.501 §6.1.2).
    allow_disaster_roaming: AtomicBool,
    /// Wave-6 F-04: operator-provisioned Steering-of-Roaming list. `None`
    /// (the default) keeps the byte-identical am-data passthrough.
    sor_steering: RwLock<Option<SorSteeringConfig>>,
    /// Wave-6 F-05: operator-provisioned UE-Parameters-Update list. `None`
    /// (the default) keeps the byte-identical am-data passthrough.
    upu_config: RwLock<Option<UpuConfig>>,
    /// #85: the NRF-registration knobs that were hardcoded in the profile
    /// builder. Sourced from `udm.sbi.nrf_profile` in the YAML.
    nf_profile: RwLock<NfProfileConfig>,
}

/// Operator-configurable parts of the UDM's NFProfile (TS 29.510 §6.1.6.2.2).
///
/// `heart_beat_timer` and `allowed_nf_types` were literals in the profile
/// builder (#85): the heartbeat is a deployment-timing decision, and the
/// allow-list is an access-control decision — an operator adding an NF type that
/// must reach the UDM had to edit Rust to do it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NfProfileConfig {
    /// Seconds between NF heartbeats, advertised to the NRF.
    pub heart_beat_timer: u32,
    /// NF types allowed to consume this UDM's services.
    pub allowed_nf_types: Vec<String>,
    /// The `udmInfo` of `udm.served_subscribers` (#3511).
    pub udm_info: Option<serde_json::Value>,
}

impl Default for NfProfileConfig {
    fn default() -> Self {
        Self {
            heart_beat_timer: 10,
            allowed_nf_types: crate::consumer_gate::profile_consumers(),
            udm_info: None,
        }
    }
}

impl UdmContext {
    /// Create a new UDM context
    pub fn new() -> Self {
        Self {
            ue_list: RwLock::new(HashMap::new()),
            sess_list: RwLock::new(HashMap::new()),
            sdm_subscription_list: RwLock::new(HashMap::new()),
            ee_subscription_list: RwLock::new(HashMap::new()),
            suci_hash: RwLock::new(HashMap::new()),
            supi_hash: RwLock::new(HashMap::new()),
            remainders: Mutex::new(UeRemainders::default()),
            next_sdm_order: AtomicU64::new(1),
            dropped: Mutex::new((None, 0)),
            hnet_keys: RwLock::new(HashMap::new()),
            next_ue_id: AtomicUsize::new(1),
            next_sess_id: AtomicUsize::new(1),
            max_num_of_ue: 0,
            max_num_of_sess: 0,
            max_num_of_sdm_subscriptions: 0,
            max_num_of_ee_subscriptions: 0,
            initialized: AtomicBool::new(false),
            // Default true: accept null-scheme SUCIs (matched-sim uses them).
            allow_null_scheme: AtomicBool::new(true),
            allow_disaster_roaming: AtomicBool::new(false),
            // Default None: no SoR steering → byte-identical am-data passthrough.
            sor_steering: RwLock::new(None),
            // Default None: no UPU config → byte-identical am-data passthrough.
            upu_config: RwLock::new(None),
            // Defaults reproduce the pre-#85 hardcoded profile exactly.
            nf_profile: RwLock::new(NfProfileConfig::default()),
        }
    }

    /// Initialize the UDM context
    pub fn init(&mut self, max_ue: usize, max_sess: usize) {
        if self.initialized.load(Ordering::SeqCst) {
            return;
        }

        self.set_max_ue(max_ue);
        self.max_num_of_sess = max_sess;
        self.initialized.store(true, Ordering::SeqCst);

        log::info!(
            "UDM context initialized with max {} UEs, {} sessions",
            self.max_num_of_ue,
            self.max_num_of_sess
        );
    }

    /// #2769: hold at most `max_ue` UE contexts, and four SDM subscriptions for
    /// each.
    pub fn set_max_ue(&mut self, max_ue: usize) {
        self.max_num_of_ue = max_ue;
        self.max_num_of_sdm_subscriptions = max_ue.saturating_mul(4);
        self.max_num_of_ee_subscriptions = max_ue.saturating_mul(4);
    }

    /// The limit of UE contexts.
    pub fn max_ue(&self) -> usize {
        self.max_num_of_ue
    }

    /// Finalize the UDM context
    pub fn fini(&mut self) {
        if !self.initialized.load(Ordering::SeqCst) {
            return;
        }

        // Remove all UEs (which also removes sessions and subscriptions)
        self.ue_remove_all();

        self.initialized.store(false, Ordering::SeqCst);
        log::info!("UDM context finalized");
    }

    /// Check if context is initialized
    pub fn is_initialized(&self) -> bool {
        self.initialized.load(Ordering::SeqCst)
    }

    // udmd-11: null-scheme SUCI gating ----------------------------------------

    /// Allow or deny the null-scheme SUCI (TS 33.501 §6.12.2).
    /// Default is `true` so the matched-sim still works out-of-the-box.
    pub fn set_allow_null_scheme(&self, allow: bool) {
        self.allow_null_scheme.store(allow, Ordering::SeqCst);
    }

    /// Allow or refuse Disaster Roaming (TS 33.501 §6.1.2). Refused by default.
    pub fn set_allow_disaster_roaming(&self, allow: bool) {
        self.allow_disaster_roaming.store(allow, Ordering::SeqCst);
    }

    /// Whether a UE in Disaster Roaming is authenticated.
    pub fn allows_disaster_roaming(&self) -> bool {
        self.allow_disaster_roaming.load(Ordering::SeqCst)
    }

    /// Returns `true` when the null-scheme SUCI is accepted.
    pub fn get_allow_null_scheme(&self) -> bool {
        self.allow_null_scheme.load(Ordering::SeqCst)
    }

    // #85: NRF-registration profile knobs -----------------------------------

    /// Replace the operator-configurable NFProfile knobs.
    pub fn set_nf_profile_config(&self, config: NfProfileConfig) {
        if let Ok(mut guard) = self.nf_profile.write() {
            *guard = config;
        }
    }

    /// The NFProfile knobs to advertise (defaults when unconfigured).
    pub fn nf_profile_config(&self) -> NfProfileConfig {
        self.nf_profile
            .read()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    // Wave-6 F-04: SoR steering configuration + expected-XMAC store -----------

    /// Provision the operator Steering-of-Roaming list (TS 33.501 §6.14.2.1).
    pub fn set_sor_steering(&self, config: SorSteeringConfig) {
        if let Ok(mut guard) = self.sor_steering.write() {
            *guard = Some(config);
        }
    }

    /// Return the provisioned Steering-of-Roaming list, if any. `None` keeps
    /// the byte-identical am-data passthrough (default-safe).
    pub fn sor_steering(&self) -> Option<SorSteeringConfig> {
        self.sor_steering.read().ok().and_then(|g| g.clone())
    }

    /// Temporarily store the expected SoR-XMAC-I_UE for `supi` (TS 33.501
    /// §6.14.2.1 step 10), creating the UE context if the am-data GET arrives
    /// for a UE not authenticated through this UDM instance (F-04 risk note).
    ///
    /// Lock discipline: `ue_find_by_supi`, `ue_add` and `ue_update` are each
    /// self-contained lock acquisitions — this method never holds one map
    /// guard while taking another (nf-context-lock-deadlocks learning).
    pub fn sor_store_expected_xmac(&self, supi: &str, xmac: [u8; 16], counter: u16) -> bool {
        if let Some(mut ue) = self.ue_find_by_supi(supi) {
            ue.expected_sor_xmac_iue = Some(xmac);
            ue.last_sor_counter = Some(counter);
            ue.ack_awaited_since = Some(Instant::now());
            return self.ue_update(&ue);
        }
        // Create-or-find: `ue_add` accepts the `imsi-...` SUPI via the
        // `supi_from_suci` passthrough, then we pin the expected XMAC.
        if let Some(mut ue) = self.ue_add(supi) {
            ue.expected_sor_xmac_iue = Some(xmac);
            ue.last_sor_counter = Some(counter);
            ue.ack_awaited_since = Some(Instant::now());
            return self.ue_update(&ue);
        }
        false
    }

    /// F-06: peek the outstanding expected SoR-XMAC-I_UE + pinned Counter_SoR
    /// for `supi` (TS 33.501 §6.14.2.1 step 13). `None` when no SoR container is
    /// outstanding for this UE — the ack verify then treats a supplied MAC as an
    /// unexpected ack. Read-only: the single-use clear happens in
    /// [`Self::sor_record_ack`].
    pub fn sor_expected_xmac(&self, supi: &str) -> Option<([u8; 16], u16)> {
        let ue = self.ue_find_by_supi(supi)?;
        let xmac = ue.expected_sor_xmac_iue?;
        Some((xmac, ue.last_sor_counter.unwrap_or(0)))
    }

    /// F-06: record a verified (or `ueNotReachable`) SoR acknowledgement for
    /// `supi` AND clear the expected SoR-XMAC-I_UE (single-use — a replayed ack
    /// then finds nothing to compare and is rejected). Returns `false` when the
    /// UE context is absent (nothing to record). Self-contained lock
    /// acquisitions only (nf-context-lock-deadlocks learning).
    pub fn sor_record_ack(
        &self,
        supi: &str,
        provisioning_time: &str,
        counter: Option<u16>,
        ue_not_reachable: bool,
    ) -> bool {
        if let Some(mut ue) = self.ue_find_by_supi(supi) {
            ue.sor_ack = Some(SorUpuAckState {
                provisioning_time: provisioning_time.to_string(),
                counter,
                ue_not_reachable,
            });
            // Single-use: consume the expected XMAC so a replayed ack fails.
            ue.expected_sor_xmac_iue = None;
            ue.last_sor_counter = None;
            return self.ue_update(&ue);
        }
        false
    }

    // Wave-6 F-05: UPU configuration + expected-XMAC store --------------------

    /// Provision the operator UE-Parameters-Update list (TS 33.501 §6.15.2.1).
    pub fn set_upu_config(&self, config: UpuConfig) {
        if let Ok(mut guard) = self.upu_config.write() {
            *guard = Some(config);
        }
    }

    /// Return the provisioned UE-Parameters-Update list, if any. `None` keeps
    /// the byte-identical am-data passthrough (default-safe).
    pub fn upu_config(&self) -> Option<UpuConfig> {
        self.upu_config.read().ok().and_then(|g| g.clone())
    }

    /// Temporarily store the expected UPU-XMAC-I_UE for `supi` (TS 33.501
    /// §6.15.2.1 step 6), creating the UE context if the am-data GET arrives
    /// for a UE not authenticated through this UDM instance (F-04 risk note).
    ///
    /// Lock discipline: `ue_find_by_supi`, `ue_add` and `ue_update` are each
    /// self-contained lock acquisitions — this method never holds one map
    /// guard while taking another (nf-context-lock-deadlocks learning).
    pub fn upu_store_expected_xmac(&self, supi: &str, xmac: [u8; 16], counter: u16) -> bool {
        if let Some(mut ue) = self.ue_find_by_supi(supi) {
            ue.expected_upu_xmac_iue = Some(xmac);
            ue.last_upu_counter = Some(counter);
            ue.upu_sent = None;
            ue.ack_awaited_since = Some(Instant::now());
            return self.ue_update(&ue);
        }
        // Create-or-find: `ue_add` accepts the `imsi-...` SUPI via the
        // `supi_from_suci` passthrough, then we pin the expected XMAC.
        if let Some(mut ue) = self.ue_add(supi) {
            ue.expected_upu_xmac_iue = Some(xmac);
            ue.last_upu_counter = Some(counter);
            ue.upu_sent = None;
            ue.ack_awaited_since = Some(Instant::now());
            return self.ue_update(&ue);
        }
        false
    }

    /// #2790: what the UE parameters are that `supi` was sent last.
    pub(crate) fn upu_set_sent(&self, supi: &str, sent: Option<UeParameters>) {
        if let Some(mut ue) = self.ue_find_by_supi(supi) {
            ue.upu_sent = sent;
            self.ue_update(&ue);
        }
    }

    /// F-06: peek the outstanding expected UPU-XMAC-I_UE + pinned Counter_UPU
    /// for `supi` (TS 33.501 §6.15.2.1 step 9) — the UPU mirror of
    /// [`Self::sor_expected_xmac`].
    pub fn upu_expected_xmac(&self, supi: &str) -> Option<([u8; 16], u16)> {
        let ue = self.ue_find_by_supi(supi)?;
        let xmac = ue.expected_upu_xmac_iue?;
        Some((xmac, ue.last_upu_counter.unwrap_or(0)))
    }

    /// F-06: record a verified (or `ueNotReachable`) UPU acknowledgement for
    /// `supi` AND clear the expected UPU-XMAC-I_UE (single-use) — the UPU mirror
    /// of [`Self::sor_record_ack`].
    pub fn upu_record_ack(
        &self,
        supi: &str,
        provisioning_time: &str,
        counter: Option<u16>,
        ue_not_reachable: bool,
    ) -> bool {
        if let Some(mut ue) = self.ue_find_by_supi(supi) {
            ue.upu_ack = Some(SorUpuAckState {
                provisioning_time: provisioning_time.to_string(),
                counter,
                ue_not_reachable,
            });
            // Single-use: consume the expected XMAC so a replayed ack fails.
            ue.expected_upu_xmac_iue = None;
            ue.last_upu_counter = None;
            ue.upu_sent = None;
            return self.ue_update(&ue);
        }
        false
    }

    // udmd-07: SDM subscription direct insert ----------------------------------

    /// Store a pre-built SDM subscription (udmd-07). `false` only when the store
    /// is poisoned; see [`Self::sdm_subscription_store`] for a full one.
    pub fn sdm_subscription_insert(&self, sub: UdmSdmSubscription) -> bool {
        self.sdm_subscription_store(sub).is_some()
    }

    /// Store `sub`. A full store refuses nobody (#2770): a lapsed subscription
    /// makes room, else the oldest one of the NF that has the most for one SUPI.
    /// Returns the ones that went, `None` when the store is poisoned.
    pub fn sdm_subscription_store(
        &self,
        mut sub: UdmSdmSubscription,
    ) -> Option<Vec<UdmSdmSubscription>> {
        let mut sdm_list = self.sdm_subscription_list.write().ok()?;
        let limit = self.max_num_of_sdm_subscriptions;
        let mut dropped = Vec::new();
        if limit > 0 && sdm_list.len() >= limit && !sdm_list.contains_key(&sub.id) {
            let now = now_unix_secs();
            let mut newest_first: Vec<&UdmSdmSubscription> = sdm_list.values().collect();
            newest_first.sort_unstable_by_key(|s| std::cmp::Reverse(s.order));
            // How many newer ones the same NF has for the same SUPI.
            let mut newer: HashMap<(&str, Option<&str>), usize> = HashMap::new();
            let mut first_to_go: Vec<_> = newest_first
                .into_iter()
                .map(|s| {
                    let of_the_nf = newer
                        .entry((&s.supi, s.nf_instance_id.as_deref()))
                        .or_default();
                    *of_the_nf += 1;
                    (
                        !s.is_expired(now),
                        std::cmp::Reverse(*of_the_nf),
                        s.order,
                        s.id.as_str(),
                    )
                })
                .collect();
            let room = room_to_make(sdm_list.len(), limit);
            if room < first_to_go.len() {
                first_to_go.select_nth_unstable(room);
                first_to_go.truncate(room);
            }
            let ids: Vec<String> = first_to_go.iter().map(|(.., id)| id.to_string()).collect();
            for id in ids {
                dropped.extend(sdm_list.remove(&id));
            }
        }
        sub.order = self.next_sdm_order.fetch_add(1, Ordering::Relaxed);
        log::debug!("SDM subscription inserted (id={})", sub.id);
        sdm_list.insert(sub.id.clone(), sub);
        Some(dropped)
    }

    /// Change the subscription `id` with `change`: as it was and as it is.
    pub(crate) fn sdm_subscription_modify(
        &self,
        id: &str,
        change: impl FnOnce(&mut UdmSdmSubscription),
    ) -> Option<(UdmSdmSubscription, UdmSdmSubscription)> {
        let mut sdm_list = self.sdm_subscription_list.write().ok()?;
        let sub = sdm_list.get_mut(id)?;
        let before = sub.clone();
        change(sub);
        Some((before, sub.clone()))
    }

    /// Provision a home network private key for SUCI deconcealment.
    pub fn hnet_key_add(&self, key_id: u8, scheme: u8, key: Vec<u8>) {
        if let Ok(mut keys) = self.hnet_keys.write() {
            keys.insert(key_id, HnetKey { scheme, key });
            log::info!("Home network key provisioned (id={key_id}, scheme={scheme})");
        }
    }

    /// Deconceal a SUCI into the SUPI (TS 33.501 §6.12.5).
    ///
    /// - Null scheme (0): scheme output is the cleartext MSIN.
    /// - Profile A (1): ECIES X25519 deconcealment with the provisioned key.
    /// - Profile B (2): ECIES P-256 deconcealment with the provisioned key.
    /// - `imsi-...` strings pass through unchanged.
    pub fn deconceal_suci(&self, suci_or_supi: &str) -> Result<String, SuciError> {
        // imsi-prefix passthrough always allowed (not a concealed SUCI)
        if suci_or_supi.starts_with("imsi-") {
            return Ok(suci_or_supi.to_string());
        }
        let parsed = parse_suci(suci_or_supi).ok_or(SuciError::Malformed)?;
        if parsed.supi_type != 0 {
            log::warn!("SUCI of SUPI type {}: not supported", parsed.supi_type);
            return Err(SuciError::Malformed);
        }
        let profile = match parsed.protection_scheme {
            PROTECTION_SCHEME_NULL => return self.null_scheme_supi(suci_or_supi),
            PROTECTION_SCHEME_PROFILE_A => nextgcore_crypt::ecies::suci_deconceal_profile_a,
            PROTECTION_SCHEME_PROFILE_B => nextgcore_crypt::ecies::suci_deconceal_profile_b,
            other => {
                log::warn!("SUCI with protection scheme {other}: not supported");
                return Err(SuciError::Scheme);
            }
        };

        // Copy the key out of the map; do not hold the guard across crypto calls
        let key_id = parsed.key_id;
        let hnet_key = self
            .hnet_keys
            .read()
            .ok()
            .and_then(|keys| keys.get(&key_id).cloned())
            .filter(|key| key.scheme == parsed.protection_scheme)
            .and_then(|key| <[u8; 32]>::try_from(key.key).ok());
        let Some(hnet_key) = hnet_key else {
            let scheme = parsed.protection_scheme;
            log::warn!("no home network key {key_id} for protection scheme {scheme}");
            return Err(SuciError::KeyIdentifier);
        };

        let scheme_output =
            hex_str_to_bytes(&parsed.scheme_output).ok_or(SuciError::SchemeOutput)?;
        let plaintext = profile(&hnet_key, &scheme_output).map_err(|e| {
            log::warn!("SUCI not de-concealed with home network key {key_id}: {e}");
            SuciError::SchemeOutput
        })?;
        let msin = msin_bcd_to_digits(&plaintext);
        if msin.is_empty() {
            return Err(SuciError::SchemeOutput);
        }
        Ok(format!("imsi-{}{}{}", parsed.mcc, parsed.mnc, msin))
    }

    /// The SUPI of a SUCI with the null scheme, if that is allowed (udmd-11).
    fn null_scheme_supi(&self, suci: &str) -> Result<String, SuciError> {
        if !self.allow_null_scheme.load(Ordering::SeqCst) {
            log::warn!("Null-scheme SUCI rejected (allow_null_scheme=false)");
            return Err(SuciError::Scheme);
        }
        // The routing indicator: 1 to 4 decimal digits (TS 23.003 §2.2B), or left out.
        let routing_indicator = suci.split('-').nth(4).unwrap_or_default();
        if routing_indicator.len() > 4 || !routing_indicator.bytes().all(|b| b.is_ascii_digit()) {
            log::warn!("SUCI with an invalid routing indicator");
            return Err(SuciError::Malformed);
        }
        supi_from_suci(suci).ok_or(SuciError::SchemeOutput)
    }

    /// The context for `suci` (a SUCI or a SUPI), added when there is none.
    pub fn ue_add(&self, suci: &str) -> Option<UdmUe> {
        // Deconceal before taking any write guards (deconceal_suci locks the
        // hnet key map; never hold one map guard while locking another).
        let supi = self
            .deconceal_suci(suci)
            .ok()
            .or_else(|| (!suci.starts_with("suci-")).then(|| suci.to_string()));
        self.ue_add_known(suci, supi)
    }

    /// As [`Self::ue_add`], for a SUCI already de-concealed to `supi`. A full
    /// table never refuses (#2769): see `make_room`.
    pub fn ue_add_known(&self, suci: &str, supi: Option<String>) -> Option<UdmUe> {
        let mut ue_list = self.ue_list.write().ok()?;
        let mut suci_hash = self.suci_hash.write().ok()?;
        let mut supi_hash = self.supi_hash.write().ok()?;

        // Another request for the same UE was faster.
        let known = suci_hash
            .get(suci)
            .or_else(|| supi.as_ref().and_then(|supi| supi_hash.get(supi)));
        if let Some(ue) = known.and_then(|id| ue_list.get(id)) {
            ue.touch();
            return Some(ue.clone());
        }

        self.make_room(&mut ue_list, &mut suci_hash, &mut supi_hash);

        let id = self.next_ue_id.fetch_add(1, Ordering::SeqCst) as u64;
        let mut ue = UdmUe::new(id, suci);
        ue.supi = supi;
        if let Some(ref supi) = ue.supi {
            let left = self.remainders.lock().ok().and_then(|mut r| r.take(supi));
            if let Some(left) = left {
                left.restore(&mut ue);
            }
        }

        suci_hash.insert(suci.to_string(), id);
        if let Some(ref supi) = ue.supi {
            supi_hash.insert(supi.clone(), id);
        }
        ue_list.insert(id, ue.clone());

        // #2656: no line has a SUCI together with its SUPI.
        log::debug!("[{suci}] UDM UE added (id={id})");
        Some(ue)
    }

    /// #2769: make room for one more context: the longest idle one without an
    /// AMF registration goes, else the longest idle registered one, and only
    /// when there is no other one that waits for a SoR or UPU acknowledgement.
    fn make_room(
        &self,
        ue_list: &mut HashMap<u64, UdmUe>,
        suci_hash: &mut HashMap<String, u64>,
        supi_hash: &mut HashMap<String, u64>,
    ) {
        let limit = self.max_num_of_ue.max(1);
        if ue_list.len() < limit {
            return;
        }
        let mut first_to_go: Vec<_> = ue_list
            .values()
            .map(|ue| {
                (
                    ue.awaits_ack(),
                    ue.is_amf_registered(),
                    ue.last_used.load(Ordering::Relaxed),
                    ue.id,
                )
            })
            .collect();
        first_to_go.sort_unstable();
        first_to_go.truncate(room_to_make(ue_list.len(), limit));
        for (.., id) in first_to_go {
            self.release_locked(id, ue_list, suci_hash, supi_hash);
            crate::metrics::ue_context_dropped();
            if let Ok(mut dropped) = self.dropped.lock() {
                dropped.1 += 1;
                if dropped
                    .0
                    .is_none_or(|warned| warned.elapsed() >= Duration::from_secs(60))
                {
                    log::warn!(
                        "All {} UE contexts (global.max.ue) are in use: {} dropped since the \
                         last warning, the longest idle first",
                        self.max_num_of_ue,
                        dropped.1
                    );
                    *dropped = (Some(Instant::now()), 0);
                }
            }
        }
    }

    /// Remove context `id`, keeping its [`UeRemainder`]. Its SDM subscriptions
    /// stay: they are the consumer's, not the context's.
    fn release_locked(
        &self,
        id: u64,
        ue_list: &mut HashMap<u64, UdmUe>,
        suci_hash: &mut HashMap<String, u64>,
        supi_hash: &mut HashMap<String, u64>,
    ) -> bool {
        let Some(ue) = ue_list.remove(&id) else {
            return false;
        };
        if suci_hash.get(&ue.suci) == Some(&id) {
            suci_hash.remove(&ue.suci);
        }
        if let Some(ref supi) = ue.supi {
            if supi_hash.get(supi) == Some(&id) {
                supi_hash.remove(supi);
            }
        }
        if let Ok(mut remainders) = self.remainders.lock() {
            remainders.keep(&ue, self.max_num_of_ue.max(1).saturating_mul(4));
        }
        true
    }

    /// #2769: end context `id`, keeping what only this UDM knows of the UE.
    pub fn ue_release(&self, id: u64) -> bool {
        let (Ok(mut ue_list), Ok(mut suci_hash), Ok(mut supi_hash)) = (
            self.ue_list.write(),
            self.suci_hash.write(),
            self.supi_hash.write(),
        ) else {
            return false;
        };
        self.release_locked(id, &mut ue_list, &mut suci_hash, &mut supi_hash)
    }

    /// #2769: end the contexts without an AMF registration that were not used
    /// for `idle`. Returns how many.
    pub fn ue_release_idle(&self, idle: Duration) -> usize {
        let (Ok(mut ue_list), Ok(mut suci_hash), Ok(mut supi_hash)) = (
            self.ue_list.write(),
            self.suci_hash.write(),
            self.supi_hash.write(),
        ) else {
            return 0;
        };
        let now = uptime_micros();
        let ended: Vec<u64> = ue_list
            .values()
            .filter(|ue| !ue.is_amf_registered() && !ue.awaits_ack())
            .filter(|ue| {
                let unused = now.saturating_sub(ue.last_used.load(Ordering::Relaxed));
                Duration::from_micros(unused) >= idle
            })
            .map(|ue| ue.id)
            .collect();
        for id in &ended {
            self.release_locked(*id, &mut ue_list, &mut suci_hash, &mut supi_hash);
        }
        ended.len()
    }

    /// Remove a UE by ID
    pub fn ue_remove(&self, id: u64) -> Option<UdmUe> {
        let mut ue_list = self.ue_list.write().ok()?;
        let mut suci_hash = self.suci_hash.write().ok()?;
        let mut supi_hash = self.supi_hash.write().ok()?;

        if let Some(ue) = ue_list.remove(&id) {
            suci_hash.remove(&ue.suci);
            if let Some(ref supi) = ue.supi {
                supi_hash.remove(supi);
            }

            // Remove all sessions for this UE
            self.sess_remove_all_for_ue(id);
            // Remove all SDM subscriptions for this UE
            self.sdm_subscription_remove_all_for_ue(id);

            log::debug!("[{}] UDM UE removed (id={})", ue.suci, id);
            return Some(ue);
        }
        None
    }

    /// Remove all UEs
    pub fn ue_remove_all(&self) {
        if let (Ok(mut ue_list), Ok(mut suci_hash), Ok(mut supi_hash)) = (
            self.ue_list.write(),
            self.suci_hash.write(),
            self.supi_hash.write(),
        ) {
            ue_list.clear();
            suci_hash.clear();
            supi_hash.clear();
        }
        if let Ok(mut remainders) = self.remainders.lock() {
            remainders.clear();
        }

        // Clear sessions and subscriptions
        if let Ok(mut sess_list) = self.sess_list.write() {
            sess_list.clear();
        }
        if let Ok(mut sdm_list) = self.sdm_subscription_list.write() {
            sdm_list.clear();
        }
    }

    /// Find UE by SUCI
    pub fn ue_find_by_suci(&self, suci: &str) -> Option<UdmUe> {
        // Canonical lock order is ue_list before the *_hash maps (ue_add /
        // ue_remove / ue_update all take ue_list first). Acquiring suci_hash
        // then ue_list here would invert that and deadlock against a concurrent
        // ue_add (ue_list -> suci_hash) — AB-BA. Acquire ue_list first.
        let ue_list = self.ue_list.read().ok()?;
        let suci_hash = self.suci_hash.read().ok()?;

        let ue = suci_hash.get(suci).and_then(|id| ue_list.get(id))?;
        ue.touch();
        Some(ue.clone())
    }

    /// Find UE by SUPI. A context that went (#2769) is made again from its
    /// `UeRemainder`; its serving AMF is then in the UDR only
    /// (`crate::uecm::serving_amf`).
    pub fn ue_find_by_supi(&self, supi: &str) -> Option<UdmUe> {
        {
            // Canonical lock order: ue_list before supi_hash (see ue_find_by_suci).
            let ue_list = self.ue_list.read().ok()?;
            let supi_hash = self.supi_hash.read().ok()?;
            if let Some(ue) = supi_hash.get(supi).and_then(|id| ue_list.get(id)) {
                ue.touch();
                return Some(ue.clone());
            }
        }
        let left = self
            .remainders
            .lock()
            .is_ok_and(|r| r.by_supi.contains_key(supi));
        left.then(|| self.ue_add_known(supi, Some(supi.to_string())))?
    }

    /// Find UE by context ID
    pub fn ue_find_by_ctx_id(&self, ctx_id: &str) -> Option<UdmUe> {
        let id: u64 = ctx_id.parse().ok()?;
        self.ue_find_by_id(id)
    }

    /// Find UE by pool ID
    pub fn ue_find_by_id(&self, id: u64) -> Option<UdmUe> {
        let ue_list = self.ue_list.read().ok()?;
        ue_list.get(&id).cloned()
    }

    /// Update UE in the context
    pub fn ue_update(&self, ue: &UdmUe) -> bool {
        let mut ue_list = self.ue_list.write().unwrap();
        let mut supi_hash = self.supi_hash.write().unwrap();

        if let Some(existing) = ue_list.get_mut(&ue.id) {
            // Update SUPI hash if SUPI changed
            if existing.supi != ue.supi {
                if let Some(ref old_supi) = existing.supi {
                    supi_hash.remove(old_supi);
                }
                if let Some(ref new_supi) = ue.supi {
                    supi_hash.insert(new_supi.clone(), ue.id);
                }
            }
            *existing = ue.clone();
            return true;
        }
        false
    }

    /// Set SUPI for a UE
    pub fn ue_set_supi(&self, id: u64, supi: &str) -> bool {
        let mut ue_list = self.ue_list.write().unwrap();
        let mut supi_hash = self.supi_hash.write().unwrap();

        if let Some(ue) = ue_list.get_mut(&id) {
            // Remove old SUPI from hash
            if let Some(ref old_supi) = ue.supi {
                supi_hash.remove(old_supi);
            }
            // Set new SUPI
            ue.supi = Some(supi.to_string());
            supi_hash.insert(supi.to_string(), id);
            return true;
        }
        false
    }

    // Session management methods

    /// Add a new session for a UE
    pub fn sess_add(&self, udm_ue_id: u64, psi: u8) -> Option<UdmSess> {
        let mut sess_list = self.sess_list.write().ok()?;

        if sess_list.len() >= self.max_num_of_sess {
            log::error!(
                "Maximum number of sessions [{}] reached",
                self.max_num_of_sess
            );
            return None;
        }

        let id = self.next_sess_id.fetch_add(1, Ordering::SeqCst) as u64;
        let sess = UdmSess::new(id, udm_ue_id, psi);

        sess_list.insert(id, sess.clone());

        log::debug!("[ue_id={udm_ue_id}, psi={psi}] UDM session added (id={id})");
        Some(sess)
    }

    /// Remove a session by ID
    pub fn sess_remove(&self, id: u64) -> Option<UdmSess> {
        let mut sess_list = self.sess_list.write().ok()?;

        if let Some(sess) = sess_list.remove(&id) {
            log::debug!(
                "[ue_id={}, psi={}] UDM session removed (id={})",
                sess.udm_ue_id,
                sess.psi,
                id
            );
            return Some(sess);
        }
        None
    }

    /// Remove all sessions for a UE
    fn sess_remove_all_for_ue(&self, udm_ue_id: u64) {
        if let Ok(mut sess_list) = self.sess_list.write() {
            sess_list.retain(|_, sess| sess.udm_ue_id != udm_ue_id);
        }
    }

    /// Find session by ID
    pub fn sess_find_by_id(&self, id: u64) -> Option<UdmSess> {
        let sess_list = self.sess_list.read().ok()?;
        sess_list.get(&id).cloned()
    }

    /// Find session by PSI for a UE
    pub fn sess_find_by_psi(&self, udm_ue_id: u64, psi: u8) -> Option<UdmSess> {
        let sess_list = self.sess_list.read().ok()?;
        for sess in sess_list.values() {
            if sess.udm_ue_id == udm_ue_id && sess.psi == psi {
                return Some(sess.clone());
            }
        }
        None
    }

    /// Update session in the context
    pub fn sess_update(&self, sess: &UdmSess) -> bool {
        let mut sess_list = self.sess_list.write().unwrap();
        if let Some(existing) = sess_list.get_mut(&sess.id) {
            *existing = sess.clone();
            return true;
        }
        false
    }

    // SDM Subscription management methods

    /// Add a new SDM subscription for a UE
    pub fn sdm_subscription_add(&self, udm_ue_id: u64) -> Option<UdmSdmSubscription> {
        let mut sdm_list = self.sdm_subscription_list.write().ok()?;

        if sdm_list.len() >= self.max_num_of_sdm_subscriptions {
            log::error!(
                "Maximum number of SDM subscriptions [{}] reached",
                self.max_num_of_sdm_subscriptions
            );
            return None;
        }

        let subscription = UdmSdmSubscription::new(udm_ue_id);
        let id = subscription.id.clone();

        sdm_list.insert(id.clone(), subscription.clone());

        log::debug!("[ue_id={udm_ue_id}] SDM subscription added (id={id})");
        Some(subscription)
    }

    /// Remove an SDM subscription by ID
    pub fn sdm_subscription_remove(&self, id: &str) -> Option<UdmSdmSubscription> {
        let mut sdm_list = self.sdm_subscription_list.write().ok()?;

        if let Some(subscription) = sdm_list.remove(id) {
            log::debug!(
                "[ue_id={}] SDM subscription removed (id={})",
                subscription.udm_ue_id,
                id
            );
            return Some(subscription);
        }
        None
    }

    /// Remove all SDM subscriptions for a UE
    fn sdm_subscription_remove_all_for_ue(&self, udm_ue_id: u64) {
        if let Ok(mut sdm_list) = self.sdm_subscription_list.write() {
            sdm_list.retain(|_, sub| sub.udm_ue_id != udm_ue_id);
        }
    }

    /// Find SDM subscription by ID
    pub fn sdm_subscription_find_by_id(&self, id: &str) -> Option<UdmSdmSubscription> {
        let sdm_list = self.sdm_subscription_list.read().ok()?;
        sdm_list.get(id).cloned()
    }

    /// [`Self::ee_subscription_store`], without the ones that lapsed.
    pub fn ee_subscription_insert(&self, sub: UdmEeSubscription) -> bool {
        self.ee_subscription_store(sub).is_some()
    }

    /// Store `sub`, unless there are as many as this UDM holds, or half of that of
    /// the same consumer (#2788): `None`. Returns the lapsed ones that made room.
    pub fn ee_subscription_store(&self, sub: UdmEeSubscription) -> Option<Vec<UdmEeSubscription>> {
        let mut ee_list = self.ee_subscription_list.write().ok()?;
        let limit = self.max_num_of_ee_subscriptions;
        let of_consumer = |list: &HashMap<String, UdmEeSubscription>| {
            let same = |s: &&UdmEeSubscription| s.consumer() == sub.consumer();
            list.values().filter(same).count()
        };
        let full = |list: &HashMap<String, UdmEeSubscription>| {
            limit > 0 && (list.len() >= limit || of_consumer(list) >= limit.div_ceil(2))
        };
        let mut lapsed = Vec::new();
        if full(&ee_list) {
            lapsed = take_expired(&mut ee_list, now_unix_secs());
            if full(&ee_list) {
                log::warn!(
                    "EE subscription refused: {} are held, {} of this consumer, of at most {limit}",
                    ee_list.len(),
                    of_consumer(&ee_list)
                );
                for back in lapsed {
                    ee_list.insert(back.id.clone(), back);
                }
                return None;
            }
        }
        log::debug!("EE subscription inserted (id={})", sub.id);
        ee_list.insert(sub.id.clone(), sub);
        Some(lapsed)
    }

    /// Put `sub` back, which this UDM held before. The limits were applied then.
    pub fn ee_subscription_put(&self, sub: UdmEeSubscription) {
        if let Ok(mut ee_list) = self.ee_subscription_list.write() {
            ee_list.insert(sub.id.clone(), sub);
        }
    }

    /// The IDs of all EE subscriptions, in order.
    pub fn ee_subscription_ids(&self) -> Vec<String> {
        let ee_list = self.ee_subscription_list.read();
        let mut ids: Vec<String> = ee_list
            .map(|list| list.keys().cloned().collect())
            .unwrap_or_default();
        ids.sort();
        ids
    }

    /// udmd#0: Find an EE subscription by ID.
    pub fn ee_subscription_find_by_id(&self, id: &str) -> Option<UdmEeSubscription> {
        let ee_list = self.ee_subscription_list.read().ok()?;
        ee_list.get(id).cloned()
    }

    /// #3628: the subscription that `again` of the same consumer replaces, for the same UE: the
    /// one with `old_id`. Only when there is none, one that is the same: the same callback,
    /// `notifyCorrelationId` and `monitoringConfigurations`. The callback alone is not enough,
    /// as a consumer may use one for several subscriptions.
    pub fn ee_subscription_held(
        &self,
        again: &UdmEeSubscription,
        old_id: Option<&str>,
    ) -> Option<UdmEeSubscription> {
        let ee_list = self.ee_subscription_list.read().ok()?;
        let now = now_unix_secs();
        let of_the_same = |s: &UdmEeSubscription| {
            s.ue_identity == again.ue_identity && s.owner == again.owner && !s.is_expired(now)
        };
        let by_id = old_id.and_then(|id| ee_list.get(id));
        if let Some(held) = by_id.filter(|s| of_the_same(s)) {
            return Some(held.clone());
        }
        let asked = |s: &UdmEeSubscription| -> Option<[serde_json::Value; 2]> {
            let mut body: serde_json::Value = serde_json::from_str(&s.raw).ok()?;
            let members = ["notifyCorrelationId", "monitoringConfigurations"];
            Some(members.map(|member| body[member].take()))
        };
        let wanted = asked(again)?;
        let is_same = |s: &&UdmEeSubscription| {
            of_the_same(s)
                && s.callback_reference == again.callback_reference
                && asked(s).as_ref() == Some(&wanted)
        };
        ee_list.values().find(is_same).cloned()
    }

    /// udmd#0: Remove an EE subscription by ID.
    pub fn ee_subscription_remove(&self, id: &str) -> Option<UdmEeSubscription> {
        let mut ee_list = self.ee_subscription_list.write().ok()?;
        ee_list.remove(id)
    }

    /// Every SDM subscription monitoring `supi` (#83); a lapsed one is told
    /// nothing (#2770).
    ///
    /// Cloned out rather than handed out behind the lock, because the caller then
    /// makes outbound HTTP calls: holding a `RwLock` across an `.await` is how the
    /// notification path would deadlock the subscribe path.
    pub fn sdm_subscriptions_for_supi(&self, supi: &str) -> Vec<UdmSdmSubscription> {
        match self.sdm_subscription_list.read() {
            Ok(list) => {
                let now = now_unix_secs();
                list.values()
                    .filter(|s| s.supi == supi && !s.is_expired(now))
                    .cloned()
                    .collect()
            }
            Err(_) => Vec::new(),
        }
    }

    /// Every SDM subscription (#1836: the state file holds them all).
    pub fn sdm_subscriptions_all(&self) -> Vec<UdmSdmSubscription> {
        match self.sdm_subscription_list.read() {
            Ok(list) => {
                let mut all: Vec<UdmSdmSubscription> = list.values().cloned().collect();
                all.sort_by(|a, b| a.id.cmp(&b.id));
                all
            }
            Err(_) => Vec::new(),
        }
    }

    /// Every EE subscription whose scope covers `supi` (#83).
    ///
    /// Those of the UE, whether made for its SUPI or its GPSI (#2789), and those
    /// for `anyUE`.
    pub fn ee_subscriptions_for_supi(&self, supi: &str) -> Vec<UdmEeSubscription> {
        match self.ee_subscription_list.read() {
            Ok(list) => list
                .values()
                .filter(|s| s.supi.as_deref().is_none_or(|of| of == supi))
                // #2125: a lapsed subscription is reported nothing.
                .filter(|s| !s.is_expired(now_unix_secs()))
                .cloned()
                .collect(),
            Err(_) => Vec::new(),
        }
    }

    /// #2156: every EE subscription with an AMF leg, for the leg renewal.
    pub fn ee_subscriptions_with_amf_leg(&self) -> Vec<UdmEeSubscription> {
        match self.ee_subscription_list.read() {
            Ok(list) => list
                .values()
                .filter(|s| s.amf_leg.is_some())
                .cloned()
                .collect(),
            Err(_) => Vec::new(),
        }
    }

    /// #2125: remove and return every EE subscription lapsed at `now`, so its
    /// AMF leg can be released.
    pub fn ee_subscriptions_take_expired(&self, now: u64) -> Vec<UdmEeSubscription> {
        match self.ee_subscription_list.write() {
            Ok(mut list) => take_expired(&mut list, now),
            Err(_) => Vec::new(),
        }
    }

    /// Set only the AMF leg of EE subscription `id` (#1440), so a concurrent PATCH
    /// of its body is not overwritten. `false` when it is not there.
    pub fn ee_subscription_set_amf_leg(&self, id: &str, leg: Option<AmfEeLeg>) -> bool {
        let Ok(mut list) = self.ee_subscription_list.write() else {
            return false;
        };
        match list.get_mut(id) {
            Some(sub) => {
                sub.restored &= leg.is_none();
                sub.amf_leg = leg;
                true
            }
            None => false,
        }
    }

    /// Replace a stored EE subscription, returning false when it is not there.
    pub fn ee_subscription_update(&self, sub: UdmEeSubscription) -> bool {
        let mut list = match self.ee_subscription_list.write() {
            Ok(l) => l,
            Err(_) => return false,
        };
        match list.get_mut(&sub.id) {
            Some(existing) => {
                // #1440: the AMF leg is owned by `ee_amf` alone; a write-back of a
                // clone read before an await must not restore an older leg.
                let leg = existing.amf_leg.take();
                *existing = sub;
                existing.amf_leg = leg;
                true
            }
            None => false,
        }
    }

    /// Update SDM subscription in the context
    pub fn sdm_subscription_update(&self, subscription: &UdmSdmSubscription) -> bool {
        let mut sdm_list = self.sdm_subscription_list.write().unwrap();
        if let Some(existing) = sdm_list.get_mut(&subscription.id) {
            *existing = subscription.clone();
            return true;
        }
        false
    }

    /// Get UE load percentage
    pub fn get_ue_load(&self) -> i32 {
        let ue_list = self.ue_list.read().unwrap();
        let used = ue_list.len();
        let total = self.max_num_of_ue;
        if total == 0 {
            return 0;
        }
        ((used * 100) / total) as i32
    }

    /// Get number of UEs
    pub fn ue_count(&self) -> usize {
        self.ue_list.read().map(|l| l.len()).unwrap_or(0)
    }

    /// Get number of sessions
    pub fn sess_count(&self) -> usize {
        self.sess_list.read().map(|l| l.len()).unwrap_or(0)
    }

    /// UEs with an AMF registered for 3GPP access (#1334, `/metrics`).
    pub fn amf_registered_ue_count(&self) -> usize {
        self.ue_list
            .read()
            .map(|l| l.values().filter(|ue| ue.amf_instance_id.is_some()).count())
            .unwrap_or(0)
    }

    /// Get number of SDM subscriptions
    pub fn sdm_subscription_count(&self) -> usize {
        self.sdm_subscription_list
            .read()
            .map(|l| l.len())
            .unwrap_or(0)
    }
}

impl Default for UdmContext {
    fn default() -> Self {
        Self::new()
    }
}

/// Global UDM context (thread-safe singleton)
// Tests: this context is process-global, and its lock is
// `crate::test_support::CONTEXT_GUARD` (lib.rs, public so peer crates' tests can take
// it). Any test that reads or writes the SDM/EE subscription lists, or makes a UECM
// call that notifies them, holds it. An `anyUE` EE subscription matches every SUPI, so
// unique per-test SUPIs do not isolate it (#1357).
static GLOBAL_UDM_CONTEXT: std::sync::OnceLock<Arc<RwLock<UdmContext>>> =
    std::sync::OnceLock::new();

/// Get the global UDM context
pub fn udm_self() -> Arc<RwLock<UdmContext>> {
    GLOBAL_UDM_CONTEXT
        .get_or_init(|| Arc::new(RwLock::new(UdmContext::new())))
        .clone()
}

/// Initialize the global UDM context
pub fn udm_context_init(max_ue: usize, max_sess: usize) {
    let ctx = udm_self();
    if let Ok(mut context) = ctx.write() {
        context.init(max_ue, max_sess);
    };
}

/// Finalize the global UDM context
pub fn udm_context_final() {
    let ctx = udm_self();
    if let Ok(mut context) = ctx.write() {
        context.fini();
    };
}

/// Get UE load (for NF instance load reporting)
pub fn get_ue_load() -> i32 {
    let ctx = udm_self();
    if let Ok(context) = ctx.read() {
        return context.get_ue_load();
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_str_to_bytes_refuses_a_multi_byte_character_without_panicking() {
        // The SUCI scheme output reaches this from the AMF (#765).
        assert_eq!(hex_str_to_bytes("a\u{e9}b"), None);
        assert_eq!(hex_str_to_bytes("abc"), None);
        assert_eq!(hex_str_to_bytes("0aFF"), Some(vec![0x0a, 0xff]));
    }

    #[test]
    fn test_udm_context_new() {
        let ctx = UdmContext::new();
        assert!(!ctx.is_initialized());
        assert_eq!(ctx.ue_count(), 0);
        assert_eq!(ctx.sess_count(), 0);
    }

    #[test]
    fn test_udm_context_init_fini() {
        let mut ctx = UdmContext::new();
        ctx.init(100, 200);
        assert!(ctx.is_initialized());
        assert_eq!(ctx.max_num_of_ue, 100);
        assert_eq!(ctx.max_num_of_sess, 200);

        ctx.fini();
        assert!(!ctx.is_initialized());
    }

    #[test]
    fn test_ue_add_remove() {
        let mut ctx = UdmContext::new();
        ctx.init(100, 200);

        let ue = ctx.ue_add("suci-0-001-01-0000-0-0-0000000001").unwrap();
        assert_eq!(ue.suci, "suci-0-001-01-0000-0-0-0000000001");
        assert_eq!(ctx.ue_count(), 1);

        let found = ctx.ue_find_by_suci("suci-0-001-01-0000-0-0-0000000001");
        assert!(found.is_some());

        ctx.ue_remove(ue.id);
        assert_eq!(ctx.ue_count(), 0);
    }

    fn limited(max_ue: usize) -> UdmContext {
        let mut ctx = UdmContext::new();
        ctx.init(max_ue, 200);
        ctx
    }

    fn change(ctx: &UdmContext, supi: &str, f: impl FnOnce(&mut UdmUe)) {
        let mut ue = ctx.ue_find_by_supi(supi).expect("known UE");
        f(&mut ue);
        assert!(ctx.ue_update(&ue));
    }

    /// The SUPIs with a context now; looks nothing up.
    fn held(ctx: &UdmContext) -> Vec<String> {
        let mut supis: Vec<String> = ctx.supi_hash.read().unwrap().keys().cloned().collect();
        supis.sort();
        supis
    }

    /// #2769: a full table serves every further subscriber. The longest idle
    /// context without a registration makes room, then the longest idle
    /// registered one; one that waits for a SoR or UPU acknowledgement stays.
    #[test]
    fn a_full_table_makes_room_2769() {
        let ctx = limited(4);
        for supi in ["imsi-ack", "imsi-reg1", "imsi-reg2", "imsi-new"] {
            ctx.ue_add(supi).unwrap();
        }
        assert!(ctx.sor_store_expected_xmac("imsi-ack", [7; 16], 1));
        for supi in ["imsi-reg1", "imsi-reg2"] {
            change(&ctx, supi, |ue| ue.amf_instance_id = Some("amf".into()));
        }

        ctx.ue_add("imsi-n1").unwrap();
        assert_eq!(
            held(&ctx),
            ["imsi-ack", "imsi-n1", "imsi-reg1", "imsi-reg2"]
        );
        change(&ctx, "imsi-n1", |ue| {
            ue.non_3gpp_amf_instance_id = Some("amf".into())
        });
        ctx.ue_add("imsi-n2").unwrap();
        assert_eq!(held(&ctx), ["imsi-ack", "imsi-n1", "imsi-n2", "imsi-reg2"]);
        for i in 0..20 {
            assert!(ctx.ue_add(&format!("imsi-more{i}")).is_some());
        }
        assert_eq!(ctx.ue_count(), 4);
        assert!(held(&ctx).contains(&"imsi-ack".to_string()));
        assert!(ctx.sor_expected_xmac("imsi-ack").is_some());

        // Nothing but contexts that wait for one: still nobody is refused.
        let ctx = limited(2);
        for i in 0..5u8 {
            assert!(ctx.upu_store_expected_xmac(&format!("imsi-{i}"), [i; 16], 1));
        }
        assert_eq!(held(&ctx), ["imsi-3", "imsi-4"]);
    }

    /// #2769: a context that made room loses nothing that only this UDM knows, and
    /// its SDM subscriptions stay.
    #[test]
    fn a_dropped_context_keeps_what_the_udr_does_not_have_2769() {
        let ctx = limited(1);
        let supi = "imsi-001010000002769";
        ctx.ue_add(supi).unwrap();
        assert!(ctx.sor_store_expected_xmac(supi, [1; 16], 11));
        assert!(ctx.upu_store_expected_xmac(supi, [2; 16], 22));
        change(&ctx, supi, |ue| {
            ue.ausf_instance_id = Some("ausf-b".into());
        });
        let sub = UdmSdmSubscription::for_supi(supi, None, None, vec![]);
        assert!(ctx.sdm_subscription_insert(sub));

        ctx.ue_add("imsi-other").unwrap();
        assert_eq!(held(&ctx), ["imsi-other"]);
        assert_eq!(ctx.sdm_subscriptions_for_supi(supi).len(), 1);
        assert_eq!(ctx.sor_expected_xmac(supi), Some(([1; 16], 11)));
        assert_eq!(ctx.upu_expected_xmac(supi), Some(([2; 16], 22)));
        let ue = ctx.ue_find_by_supi(supi).unwrap();
        assert_eq!(ue.ausf_instance_id.as_deref(), Some("ausf-b"));

        // An acknowledgement is still good for one time only.
        assert!(ctx.sor_record_ack(supi, "t", Some(11), false));
        ctx.ue_add("imsi-other").unwrap();
        assert_eq!(held(&ctx), ["imsi-other"]);
        assert_eq!(ctx.sor_expected_xmac(supi), None);
    }

    /// #2769: what is kept is bounded too, and a UE that left nothing is unknown.
    #[test]
    fn what_dropped_contexts_leave_is_bounded_2769() {
        let ctx = limited(1);
        for i in 0..10 {
            let supi = format!("imsi-{i}");
            ctx.ue_add(&supi).unwrap();
            change(&ctx, &supi, |ue| ue.ausf_instance_id = Some("a".into()));
        }
        let left = ctx.remainders.lock().unwrap();
        assert_eq!(left.by_supi.len(), 4);
        assert_eq!(left.order.len(), 4);
        drop(left);
        assert!(ctx.ue_find_by_supi("imsi-0").is_none());
        assert!(ctx.ue_find_by_supi("imsi-8").is_some());
    }

    /// #2769: a context without a registration ends when it is not used any more.
    #[test]
    fn an_idle_context_without_a_registration_ends_2769() {
        let ctx = limited(10);
        for supi in ["imsi-idle", "imsi-reg", "imsi-ack"] {
            ctx.ue_add(supi).unwrap();
        }
        change(&ctx, "imsi-idle", |ue| {
            ue.ausf_instance_id = Some("a".into())
        });
        change(&ctx, "imsi-reg", |ue| {
            ue.amf_instance_id = Some("amf".into())
        });
        assert!(ctx.sor_store_expected_xmac("imsi-ack", [1; 16], 1));

        assert_eq!(ctx.ue_release_idle(UNREGISTERED_IDLE), 0);
        assert_eq!(ctx.ue_release_idle(Duration::ZERO), 1);
        assert_eq!(held(&ctx), ["imsi-ack", "imsi-reg"]);
        let back = ctx.ue_find_by_supi("imsi-idle").unwrap();
        assert_eq!(back.ausf_instance_id.as_deref(), Some("a"));
    }

    /// Every identity that is not a SUCI is found again under itself.
    #[test]
    fn a_context_of_a_nai_supi_is_found_again() {
        let ctx = limited(10);
        let ue = ctx.ue_add("nai-user@example.org").unwrap();
        let found = ctx.ue_find_by_supi("nai-user@example.org").unwrap();
        assert_eq!(found.id, ue.id);
        assert_eq!(ctx.ue_add("nai-user@example.org").unwrap().id, ue.id);
        assert_eq!(ctx.ue_count(), 1);
    }

    #[test]
    fn test_ue_find_by_ctx_id() {
        let mut ctx = UdmContext::new();
        ctx.init(100, 200);

        let ue = ctx.ue_add("suci-0-001-01-0000-0-0-0000000001").unwrap();
        let found = ctx.ue_find_by_ctx_id(&ue.ctx_id);
        assert!(found.is_some());
        assert_eq!(found.unwrap().suci, ue.suci);
    }

    #[test]
    fn test_sess_add_remove() {
        let mut ctx = UdmContext::new();
        ctx.init(100, 200);

        let ue = ctx.ue_add("suci-0-001-01-0000-0-0-0000000001").unwrap();
        let sess = ctx.sess_add(ue.id, 1).unwrap();
        assert_eq!(sess.psi, 1);
        assert_eq!(sess.udm_ue_id, ue.id);
        assert_eq!(ctx.sess_count(), 1);

        let found = ctx.sess_find_by_psi(ue.id, 1);
        assert!(found.is_some());

        ctx.sess_remove(sess.id);
        assert_eq!(ctx.sess_count(), 0);
    }

    #[test]
    fn test_sdm_subscription_add_remove() {
        let mut ctx = UdmContext::new();
        ctx.init(100, 200);

        let ue = ctx.ue_add("suci-0-001-01-0000-0-0-0000000001").unwrap();
        let sub = ctx.sdm_subscription_add(ue.id).unwrap();
        assert_eq!(sub.udm_ue_id, ue.id);
        assert_eq!(ctx.sdm_subscription_count(), 1);

        let found = ctx.sdm_subscription_find_by_id(&sub.id);
        assert!(found.is_some());

        ctx.sdm_subscription_remove(&sub.id);
        assert_eq!(ctx.sdm_subscription_count(), 0);
    }

    #[test]
    fn test_ue_remove_cascades() {
        let mut ctx = UdmContext::new();
        ctx.init(100, 200);

        let ue = ctx.ue_add("suci-0-001-01-0000-0-0-0000000001").unwrap();
        ctx.sess_add(ue.id, 1);
        ctx.sess_add(ue.id, 2);
        ctx.sdm_subscription_add(ue.id);

        assert_eq!(ctx.sess_count(), 2);
        assert_eq!(ctx.sdm_subscription_count(), 1);

        // Removing UE should cascade to sessions and subscriptions
        ctx.ue_remove(ue.id);
        assert_eq!(ctx.ue_count(), 0);
        assert_eq!(ctx.sess_count(), 0);
        assert_eq!(ctx.sdm_subscription_count(), 0);
    }

    #[test]
    fn test_get_ue_load() {
        let mut ctx = UdmContext::new();
        ctx.init(100, 200);

        assert_eq!(ctx.get_ue_load(), 0);

        ctx.ue_add("suci-0-001-01-0000-0-0-0000000001");
        assert_eq!(ctx.get_ue_load(), 1);

        for i in 2..=50 {
            ctx.ue_add(&format!("suci-0-001-01-0000-0-0-{i:010}"));
        }
        assert_eq!(ctx.get_ue_load(), 50);
    }

    // Wave-6 F-05: UPU config + expected-XMAC store ---------------------------

    #[test]
    fn test_upu_config_accessors() {
        let ctx = UdmContext::new();
        // Default: no UPU config → passthrough (None).
        assert!(ctx.upu_config().is_none());

        ctx.set_upu_config(UpuConfig {
            upu_data_list: serde_json::json!([{"routingId": "1234"}]),
            ack_ind: true,
        });
        let cfg = ctx.upu_config().expect("config provisioned");
        assert!(cfg.ack_ind);
        assert_eq!(cfg.upu_data_list[0]["routingId"], "1234");
    }

    #[test]
    fn test_upu_store_expected_xmac_creates_then_updates() {
        let mut ctx = UdmContext::new();
        ctx.init(100, 200);
        let supi = "imsi-001010000000042";
        let xmac = [0xABu8; 16];

        // No UE yet → create-or-find must create the context and pin the XMAC.
        assert!(ctx.upu_store_expected_xmac(supi, xmac, 0x0001));
        let ue = ctx.ue_find_by_supi(supi).expect("UE created");
        assert_eq!(ue.expected_upu_xmac_iue, Some(xmac));
        assert_eq!(ue.last_upu_counter, Some(0x0001));
        // The SoR expected-XMAC is a SEPARATE slot (independent counters).
        assert_eq!(ue.expected_sor_xmac_iue, None);

        // Second call updates the existing UE in place (no duplicate).
        let xmac2 = [0xCDu8; 16];
        assert!(ctx.upu_store_expected_xmac(supi, xmac2, 0x0002));
        let ue = ctx.ue_find_by_supi(supi).unwrap();
        assert_eq!(ue.expected_upu_xmac_iue, Some(xmac2));
        assert_eq!(ue.last_upu_counter, Some(0x0002));
        assert_eq!(ctx.ue_count(), 1, "no duplicate UE created");
    }

    // ========================================================================
    // SUCI deconcealment (TS 33.501 §6.12 / TS 23.003 §28.7.3)
    // ========================================================================

    #[test]
    fn test_parse_suci() {
        let parsed = parse_suci("suci-0-001-01-0000-1-2-deadbeef").unwrap();
        assert_eq!(parsed.supi_type, 0);
        assert_eq!(parsed.mcc, "001");
        assert_eq!(parsed.mnc, "01");
        assert_eq!(parsed.protection_scheme, 1);
        assert_eq!(parsed.key_id, 2);
        assert_eq!(parsed.scheme_output, "deadbeef");

        assert!(parse_suci("imsi-001010000000001").is_none());
        assert!(parse_suci("suci-0-001-01-0000-0-0").is_none()); // too few parts
    }

    // udmd-11: null-scheme SUCI gating -----------------------------------------

    #[test]
    fn test_null_scheme_gating() {
        let mut ctx = UdmContext::new();
        ctx.init(100, 200);

        // Default: allow_null_scheme=true → null-scheme accepted
        assert!(
            ctx.deconceal_suci("suci-0-001-01-0000-0-0-0000000001")
                .is_ok(),
            "null scheme must be accepted when allow_null_scheme=true (default)"
        );

        // Disable null scheme → rejected
        ctx.set_allow_null_scheme(false);
        assert!(
            ctx.deconceal_suci("suci-0-001-01-0000-0-0-0000000001")
                .is_err(),
            "null scheme must be rejected when allow_null_scheme=false"
        );

        // Profile A/B unaffected by the flag (require key material, fail with no key)
        assert!(
            ctx.deconceal_suci("suci-0-001-01-0000-1-1-deadbeef")
                .is_err(),
            "Profile A without key must still be rejected (no key provisioned)"
        );

        // Re-enable → accepted again
        ctx.set_allow_null_scheme(true);
        assert!(
            ctx.deconceal_suci("suci-0-001-01-0000-0-0-0000000001")
                .is_ok(),
            "null scheme must be accepted after re-enabling"
        );

        // imsi- passthrough always works regardless of flag
        ctx.set_allow_null_scheme(false);
        assert_eq!(
            ctx.deconceal_suci("imsi-001010000000001"),
            Ok("imsi-001010000000001".to_string()),
            "imsi passthrough unaffected by allow_null_scheme"
        );
    }

    #[test]
    fn test_null_scheme_deconcealment() {
        let mut ctx = UdmContext::new();
        ctx.init(100, 200);

        // Null scheme requires no key material
        let supi = ctx
            .deconceal_suci("suci-0-001-01-0000-0-0-0000000001")
            .unwrap();
        assert_eq!(supi, "imsi-001010000000001");

        // imsi passthrough
        assert_eq!(
            ctx.deconceal_suci("imsi-001010000000001").unwrap(),
            "imsi-001010000000001"
        );

        // Non-digit scheme output is rejected for the null scheme
        assert!(ctx.deconceal_suci("suci-0-001-01-0000-0-0-00abc1").is_err());
    }

    /// Encode digits as TBCD (swapped nibbles, 0xF filler) like the UE side.
    fn msin_to_bcd(msin: &str) -> Vec<u8> {
        let digits: Vec<u8> = msin.bytes().map(|b| b - b'0').collect();
        let mut out = Vec::with_capacity(digits.len().div_ceil(2));
        for pair in digits.chunks(2) {
            let low = pair[0];
            let high = if pair.len() > 1 { pair[1] } else { 0xF };
            out.push((high << 4) | low);
        }
        out
    }

    #[test]
    fn test_profile_a_deconcealment() {
        let mut ctx = UdmContext::new();
        ctx.init(100, 200);

        let hn_priv = [0x42u8; 32];
        let hn_pub = nextgcore_crypt::ecies::x25519_public_key(&hn_priv);
        ctx.hnet_key_add(1, PROTECTION_SCHEME_PROFILE_A, hn_priv.to_vec());

        let msin = "0123456789";
        let bcd = msin_to_bcd(msin);
        let (eph_pub, ct, tag) =
            nextgcore_crypt::ecies::ecies_profile_a_encrypt(&hn_pub, &bcd).unwrap();
        let mut scheme_output = Vec::new();
        scheme_output.extend_from_slice(&eph_pub);
        scheme_output.extend_from_slice(&ct);
        scheme_output.extend_from_slice(&tag);
        let hex: String = scheme_output.iter().map(|b| format!("{b:02x}")).collect();

        let suci = format!("suci-0-001-01-0000-1-1-{hex}");
        let supi = ctx.deconceal_suci(&suci).unwrap();
        assert_eq!(supi, format!("imsi-00101{msin}"));

        // ue_add picks up the deconcealed SUPI and indexes it
        let ue = ctx.ue_add(&suci).unwrap();
        assert_eq!(ue.supi.as_deref(), Some(supi.as_str()));
        assert!(ctx.ue_find_by_supi(&supi).is_some());
    }

    #[test]
    fn test_profile_b_deconcealment() {
        let mut ctx = UdmContext::new();
        ctx.init(100, 200);

        let mut hn_pub = [0u8; 33];
        let mut hn_priv = [0u8; 32];
        nextgcore_crypt::ecc::ecc_make_key(&mut hn_pub, &mut hn_priv).unwrap();
        ctx.hnet_key_add(2, PROTECTION_SCHEME_PROFILE_B, hn_priv.to_vec());

        let msin = "0123456789";
        let bcd = msin_to_bcd(msin);
        let (eph_pub, ct, tag) =
            nextgcore_crypt::ecc::ecies_profile_b_encrypt(&hn_pub, &bcd).unwrap();
        let mut scheme_output = Vec::new();
        scheme_output.extend_from_slice(&eph_pub);
        scheme_output.extend_from_slice(&ct);
        scheme_output.extend_from_slice(&tag);
        let hex: String = scheme_output.iter().map(|b| format!("{b:02x}")).collect();

        let suci = format!("suci-0-001-01-0000-2-2-{hex}");
        let supi = ctx.deconceal_suci(&suci).unwrap();
        assert_eq!(supi, format!("imsi-00101{msin}"));
    }

    #[test]
    fn test_deconcealment_failures() {
        let mut ctx = UdmContext::new();
        ctx.init(100, 200);

        // No key provisioned for key id 7
        assert!(ctx.deconceal_suci("suci-0-001-01-0000-1-7-00").is_err());

        // Scheme mismatch: key 1 is Profile A but SUCI claims Profile B
        ctx.hnet_key_add(1, PROTECTION_SCHEME_PROFILE_A, vec![0x42u8; 32]);
        assert!(ctx.deconceal_suci("suci-0-001-01-0000-2-1-00").is_err());

        // Tampered ciphertext: MAC verification must fail
        let hn_priv = [0x42u8; 32];
        let hn_pub = nextgcore_crypt::ecies::x25519_public_key(&hn_priv);
        let bcd = msin_to_bcd("0123456789");
        let (eph_pub, ct, tag) =
            nextgcore_crypt::ecies::ecies_profile_a_encrypt(&hn_pub, &bcd).unwrap();
        let mut scheme_output = Vec::new();
        scheme_output.extend_from_slice(&eph_pub);
        scheme_output.extend_from_slice(&ct);
        scheme_output.extend_from_slice(&tag);
        scheme_output[40] ^= 0xFF; // flip a MAC byte
        let hex: String = scheme_output.iter().map(|b| format!("{b:02x}")).collect();
        assert!(ctx
            .deconceal_suci(&format!("suci-0-001-01-0000-1-1-{hex}"))
            .is_err());
    }

    /// #3201, TS 29.503 Table 6.3.7.3-1: each way a SUCI gives no SUPI has its cause.
    #[test]
    fn a_suci_that_gives_no_supi_has_its_cause_3201() {
        let mut ctx = UdmContext::new();
        ctx.init(100, 200);
        let conceal = |private_key: [u8; 32]| {
            let public_key = nextgcore_crypt::ecies::x25519_public_key(&private_key);
            let (key, text, tag) =
                nextgcore_crypt::ecies::ecies_profile_a_encrypt(&public_key, &msin_to_bcd("01"))
                    .unwrap();
            let output = [&key[..], &text[..], &tag[..]].concat();
            output
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        };
        ctx.hnet_key_add(1, PROTECTION_SCHEME_PROFILE_A, vec![0x42; 32]);
        ctx.set_allow_null_scheme(false);
        let (good, other_key) = (conceal([0x42; 32]), conceal([0x43; 32]));
        let rejected = (403, "AUTHENTICATION_REJECTED");
        let scheme = (501, "UNSUPPORTED_PROTECTION_SCHEME");
        let key_id = (403, "INVALID_HN_PUBLIC_KEY_IDENTIFIER");
        let output = (403, "INVALID_SCHEME_OUTPUT");
        for (suci, expected) in [
            (format!("suci-0-001-01-0000-1-1-{good}"), None),
            (format!("suci-0-001-01-0000-1-1-{other_key}"), Some(output)),
            ("suci-0-001-01-0000-1-1-xyz".to_string(), Some(output)),
            (format!("suci-0-001-01-0000-1-7-{good}"), Some(key_id)),
            (format!("suci-0-001-01-0000-2-1-{good}"), Some(key_id)),
            (format!("suci-0-001-01-0000-3-1-{good}"), Some(scheme)),
            ("suci-0-001-01-0000-0-0-01".to_string(), Some(scheme)),
            (format!("suci-1-001-01-0000-1-1-{good}"), Some(rejected)),
            ("suci-0-001".to_string(), Some(rejected)),
        ] {
            let cause = ctx.deconceal_suci(&suci).err().map(SuciError::problem);
            assert_eq!(cause, expected, "{suci}");
        }
    }

    /// #1334: the gauge counts the UEs with an AMF for 3GPP access.
    #[test]
    fn ues_with_a_3gpp_amf_are_counted() {
        let ctx = limited(4);
        for supi in ["imsi-3gpp", "imsi-non-3gpp", "imsi-none"] {
            ctx.ue_add(supi).unwrap();
        }
        change(&ctx, "imsi-3gpp", |ue| {
            ue.amf_instance_id = Some("a".into())
        });
        change(&ctx, "imsi-non-3gpp", |ue| {
            ue.non_3gpp_amf_instance_id = Some("a".into());
        });
        assert_eq!(ctx.amf_registered_ue_count(), 1);
    }

    /// #2769, #2770: large stores make room for several at once, and still in order.
    #[test]
    fn several_go_at_once() {
        assert_eq!(room_to_make(1024, 1024), 1);
        assert_eq!(room_to_make(100_000, 100_000), 49);

        let ctx = limited(2048);
        for i in 0..2049 {
            ctx.ue_add(&format!("imsi-{i}")).unwrap();
        }
        assert_eq!(ctx.ue_count(), 2047);
        assert!(ctx.ue_find_by_supi("imsi-2").is_some());

        // Down to four subscriptions: each NF keeps its newest.
        let mut ctx = limited(2);
        let subscribe = |ctx: &UdmContext, supi: &str| {
            let sub = UdmSdmSubscription::for_supi(supi, Some("nf".into()), None, Vec::new());
            let id = sub.id.clone();
            (id, ctx.sdm_subscription_store(sub).unwrap().len())
        };
        let mut kept = Vec::new();
        for (supi, many) in [("imsi-a", 4), ("imsi-b", 3), ("imsi-c", 1)] {
            let ids: Vec<_> = (0..many).map(|_| subscribe(&ctx, supi)).collect();
            assert!(ids.iter().all(|(_, dropped)| *dropped == 0));
            kept.push(ids.last().unwrap().0.clone());
        }
        ctx.set_max_ue(1);
        let (new, dropped) = subscribe(&ctx, "imsi-d");
        kept.push(new);
        assert_eq!(dropped, 5);
        assert_eq!(ctx.sdm_subscription_count(), 4);
        assert!(kept
            .iter()
            .all(|id| ctx.sdm_subscription_find_by_id(id).is_some()));
    }

    /// #2788: a consumer has half of the places at most, and a lapsed subscription
    /// frees its own.
    #[test]
    fn ee_subscriptions_are_limited_per_consumer_and_in_all() {
        let mut ctx = UdmContext::new();
        ctx.set_max_ue(1);
        let sub = |owner: Option<&str>, host: &str| {
            let callback = format!("http://{host}/ee");
            let mut sub = UdmEeSubscription::for_ue("anyUE", callback, "{}");
            sub.owner = owner.map(String::from);
            sub
        };
        let store = |sub| ctx.ee_subscription_store(sub).map(|lapsed| lapsed.len());
        assert_eq!(store(sub(Some("a"), "x")), Some(0));
        let mut lapsing = sub(Some("a"), "x");
        lapsing.expiry = Some(1);
        assert_eq!(store(lapsing), Some(0));
        assert_eq!(store(sub(Some("a"), "x")), Some(1), "the lapsed one went");
        assert_eq!(store(sub(Some("a"), "x")), None);
        assert_eq!(
            store(sub(None, "x")),
            Some(0),
            "not verified: by its callback"
        );
        assert_eq!(store(sub(None, "x")), Some(0));
        assert_eq!(store(sub(None, "y")), None, "four in all");
    }
}
