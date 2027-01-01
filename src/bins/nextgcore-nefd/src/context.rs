//! NEF Context Management
//!
//! Network Exposure Function context (TS 23.501 §6.2.5): northbound AF-facing
//! Monitoring Event subscriptions (TS 29.122 §5.3) mapped to the southbound
//! 5GC producer subscriptions they were translated into (AMF
//! Namf_EventExposure per TS 29.518, UDM Nudm_EE per TS 29.503), plus Device
//! Triggering transactions (TS 29.122 §5.10).
//!
//! Both maps are in-memory (`RwLock<HashMap<..>>`) and, when a state file is
//! configured, durable across a restart — see [`NefContext::set_state_file`]
//! (issue #66/#192). With no state file the behaviour is memory-only, which is
//! the shipped default.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use uuid::Uuid;

use crate::af_notify::AfNotify;
use crate::af_policy::AfPolicies;
use crate::af_qos::{AfQosPolicies, QosSession};

/// Southbound 5GC event producer a northbound monitoring subscription was
/// translated to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum SouthboundProducer {
    /// AMF Namf_EventExposure (TS 29.518).
    Amf,
    /// UDM Nudm_EE (TS 29.503).
    Udm,
}

impl SouthboundProducer {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Amf => "AMF",
            Self::Udm => "UDM",
        }
    }
}

/// Reference to the southbound subscription created on behalf of a
/// northbound AF subscription. Kept so producer notifications can be
/// correlated back to the AF and so the producer-side subscription can be
/// torn down when the AF deletes its northbound subscription.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SouthboundRef {
    pub producer: SouthboundProducer,
    /// Producer-assigned subscription ID.
    pub subscription_id: String,
    /// Path to DELETE on the producer to tear the subscription down.
    pub delete_path: String,
    /// #1877 (R27): the producer base URI the subscription was made at, so a
    /// retried DELETE goes there even after the configured URI changes (to a new
    /// producer, which would answer 404 while the old one kept the subscription).
    /// `None` for one recorded before this existed: the configured URI is used.
    #[serde(default)]
    pub producer_base: Option<String>,
    /// The NF instance ID of that producer, when it is known: it can have another address
    /// after a restart.
    #[serde(default)]
    pub producer_id: Option<String>,
}

/// UNIX seconds. Saturates rather than panicking on a clock before the epoch.
pub fn now_unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// A southbound subscribe that could not be attempted yet, retained so the
/// reconciler can retry it (issue #111).
///
/// A monitoring subscription is accepted with `201` when no AMF/UDM URI is
/// configured -- a deployment that has not wired its producers yet -- but such a
/// subscription can never notify, and before #111 it was left in that state
/// FOREVER with the AF believing it held a live subscription. Retaining the built
/// request is what lets the reconciler promote it later without re-deriving the
/// target from the raw AF body.
///
/// Exactly one of `NefMonitoringSubscription::southbound` and `::pending` is
/// `Some` for a stored subscription: `southbound` means live, `pending` means
/// deferred and being retried.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct PendingSouthbound {
    /// Which producer the retry targets.
    pub producer: SouthboundProducer,
    /// Producer resource path for the subscribe.
    pub path: String,
    /// Subscribe body, built when the AF create was handled.
    pub body: serde_json::Value,
    /// UNIX seconds the leg was first deferred, for the expiry deadline. A
    /// pending leg is EXPIRED rather than retried forever, because an AF holding
    /// a subscription that will never notify is worse off than one told it is
    /// gone.
    pub since: u64,
}

/// The external identity the AF used to name its target UE (TS 29.122
/// `MonitoringEventSubscription`).
///
/// Kept so notifications can echo the identity **the AF already knows** instead
/// of the internal SUPI (issue #110). Which member the AF used matters, not just
/// its value: a TS 29.122 `MonitoringEventReport` names the UE with the same
/// member the request did, so echoing `msisdn` for an `externalId` request would
/// be a different (wrong) answer.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum AfTarget {
    /// `msisdn` — an MSISDN in TS 23.003 international format, no leading `+`.
    Msisdn(String),
    /// `externalId` — a GPSI of the form `<local>@<domain>`.
    ExternalId(String),
}

impl AfTarget {
    /// The TS 29.122 member name this identity was supplied in, and must be
    /// echoed in.
    pub fn member(&self) -> &'static str {
        match self {
            Self::Msisdn(_) => "msisdn",
            Self::ExternalId(_) => "externalId",
        }
    }

    /// The identity value as the AF supplied it.
    pub fn value(&self) -> &str {
        match self {
            Self::Msisdn(v) | Self::ExternalId(v) => v,
        }
    }

    /// The TS 29.503 GPSI form used to address the UDM
    /// (`msisdn-<digits>` / `extid-<id>`).
    pub fn gpsi(&self) -> String {
        match self {
            Self::Msisdn(v) => format!("msisdn-{v}"),
            Self::ExternalId(v) => format!("extid-{v}"),
        }
    }
}

/// A northbound TS 29.122 Monitoring Event subscription stored by the NEF.
///
/// PERSISTED (issue #66/#192). When adding a field, give it `#[serde(default)]`
/// unless a record without it is unusable: `restore_from` skips malformed
/// records individually, so a newly-required member silently drops every
/// subscription written by the previous build.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct NefMonitoringSubscription {
    /// NEF-assigned subscription ID. Doubles as the northbound resource ID
    /// and the southbound notify-correlation identifier (it is embedded in
    /// the callback path handed to AMF/UDM).
    pub id: String,
    /// AF identifier from the request path (`{scsAsId}`).
    pub scs_as_id: String,
    /// TS 29.122 MonitoringType requested by the AF.
    pub monitoring_type: String,
    /// AF callback URI that monitoring notifications are forwarded to.
    pub notification_destination: String,
    /// Southbound producer subscription, when one was established.
    pub southbound: Option<SouthboundRef>,
    /// A deferred southbound leg awaiting retry (issue #111). Mutually exclusive
    /// with `southbound`; see [`PendingSouthbound`].
    #[serde(default)]
    pub pending: Option<PendingSouthbound>,
    /// The external identity the AF used to name its target UE, when it used
    /// one (issue #110).
    ///
    /// `None` means the AF targeted by the NextGCore-internal `supi` extension,
    /// in which case notifications carry **no** UE identity at all rather than
    /// the SUPI — see `build_monitoring_notification`.
    #[serde(default)]
    pub af_target: Option<AfTarget>,
    /// The authenticated identity of the client that created this subscription
    /// (issue #110): the verified mTLS peer certificate's NF instance ID, or the
    /// `sub` claim of a verified OAuth2 token.
    ///
    /// `None` when the subscription was created on a listener with no
    /// northbound authentication configured — the shipped default. Ownership
    /// then falls back to the `scsAsId` path segment, which is exactly today's
    /// behaviour, so the default-off path is unchanged.
    #[serde(default)]
    pub owner_id: Option<String>,
    /// Raw MonitoringEventSubscription JSON as received.
    pub raw: String,
    /// The token in the callback URI handed to the producer (#1518):
    /// `notify/{id}/nef-ee-notify/{token}`. Minted with the subscription, so every
    /// subscription made since #1518 has one. `None` only for a record persisted
    /// before then (serde default), whose producer holds the token-less
    /// `notify/{id}`; that URI is served for it alone ([`Self::admits_notify`]).
    #[serde(default)]
    pub notify_token: Option<nextgcore_sbi::callback_auth::CallbackToken>,
    /// #2102: UNIX seconds the live southbound leg lapses at the producer
    /// unless refreshed (AmfEventMode.expiry, TS 29.518; ReportingOptions.expiry
    /// of the UDM EeSubscription, TS 29.503): the expiry the producer confirmed,
    /// else the one requested. `None` for a leg made before #2102, which the
    /// first refresh sweep bounds.
    #[serde(default)]
    pub southbound_expiry: Option<u64>,
    /// #2154: the northbound API the subscription was made on, which decides
    /// the shape of what its consumer is sent (TS 29.122 MonitoringNotification
    /// or TS 29.591 NefEventExposureNotif). T8 for a record from before #2154.
    #[serde(default)]
    pub northbound_api: crate::NorthboundApi,
    /// #2323: the southbound leg asks the AMF for cell changes
    /// (`locationFilterList: [TAI, CELL_ID]`), granted under
    /// `nef.cell_location_afs`. `false` for a record from before #2323, which was
    /// made at TA level.
    #[serde(default)]
    pub cell_location: bool,
    /// #3018: `monitorExpireTime` in UNIX seconds: the subscription ends then.
    #[serde(default)]
    pub expires_at: Option<u64>,
    /// #3018: how many more reports the AF gets, with a `maximumNumberOfReports`.
    #[serde(default)]
    pub reports_left: Option<u32>,
    /// Stored while its southbound subscribe is still on the way, so that a report which
    /// arrives before the answer is not lost. Not persisted until the answer is there.
    #[serde(skip)]
    pub establishing: bool,
    /// #3019: the `Nnef_EventExposure` subscription that this is a part of. `None` for one
    /// made on T8.
    #[serde(default)]
    pub nnef: Option<NnefLeg>,
    /// #3600: the consent of the user to the retrieval of the location.
    #[serde(default)]
    pub consent: crate::consent::Consent,
    /// #3628: when the producer took the southbound leg or its refresh last, in UNIX seconds.
    /// `None` for a record from before that.
    #[serde(default)]
    pub synchronized_at: Option<i64>,
}

/// #3019: what a [`NefMonitoringSubscription`] is in a [`NnefSubscription`]: one event at
/// one UE.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct NnefLeg {
    /// The id of the [`NnefSubscription`].
    pub subscription: String,
    /// The `NefEvent`.
    pub event: String,
    /// The create or change that makes it is not finished. Not persisted until it is.
    #[serde(skip)]
    pub uncommitted: bool,
    /// The number of that change ([`NnefSubscription::change`]).
    #[serde(skip)]
    pub change: u64,
    /// The producer counts the reports too, up to the limit the leg was made with. So it
    /// was before #3019.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub limited_there: bool,
}

impl NnefLeg {
    pub fn new(subscription: &str, event: &str, change: u64) -> Self {
        Self {
            subscription: subscription.to_string(),
            event: event.to_string(),
            uncommitted: true,
            change,
            limited_there: false,
        }
    }
}

/// #3019: an "Individual Network Exposure Event Subscription" (TS 29.591 §5.1.3.3). Its
/// legs are the [`NefMonitoringSubscription`]s whose [`NnefLeg`] names it.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct NnefSubscription {
    pub id: String,
    /// The verified identity that made it (#110).
    pub owner_id: Option<String>,
    /// The `NefEventExposureSubsc` as granted.
    pub representation: serde_json::Value,
    /// Stored while its legs are being made.
    #[serde(skip)]
    pub establishing: bool,
    /// Held by a change or a removal, so that they come one after the other.
    #[serde(skip)]
    pub changing: Arc<tokio::sync::Mutex<()>>,
    /// The number of the create or change that was begun last, and of the one that was
    /// finished last. They differ while one is under way, and after one that failed.
    #[serde(skip)]
    pub change: u64,
    #[serde(skip)]
    pub committed: u64,
    /// What the legs of the change under way have reported, for when it is finished: the
    /// consumer gets nothing of a change that fails. The leg and its notification.
    #[serde(skip)]
    pub held: Vec<(String, serde_json::Value)>,
}

/// #3019: how a [`NnefSubscription`] changes: `kept` are the legs that stay, with the limits
/// they have from now on, and `made` the new ones.
#[derive(Debug, Default)]
pub struct NnefChange {
    pub representation: serde_json::Value,
    pub notif_id: String,
    pub notif_uri: String,
    pub kept: Vec<(String, crate::report_limits::ReportLimits)>,
    pub made: Vec<String>,
}

/// #3019: what became of a [`NnefChange`].
#[derive(Debug, PartialEq)]
pub enum NnefCommit {
    /// Done. These were held until now.
    Done(Vec<(String, serde_json::Value)>),
    /// Nothing is changed: a leg to be kept has come to its end meanwhile.
    LegEnded,
    /// The subscription is gone.
    Gone,
}

/// How many notifications one change holds at most.
const MAX_HELD: usize = 256;

impl NnefSubscription {
    pub fn new(owner_id: Option<String>, representation: serde_json::Value) -> Self {
        Self {
            id: Uuid::new_v4().to_string(),
            owner_id,
            representation,
            establishing: true,
            changing: Arc::default(),
            change: 1,
            committed: 0,
            held: Vec::new(),
        }
    }

    /// Whether `caller` may act on it: the one that made it. One made without a verified
    /// identity is anyone's who knows its id, as nothing else is known of its owner.
    pub fn is_owned_by(&self, caller: Option<&str>) -> bool {
        self.owner_id.is_none() || self.owner_id.as_deref() == caller
    }
}

impl NefMonitoringSubscription {
    /// Whether a producer notification for this subscription may be acted on
    /// (#1518). `presented` is the token in the path, `None` for the token-less
    /// URI of before #1518, which is accepted only while this subscription holds
    /// no token: a subscription made since never handed it out.
    pub fn admits_notify(&self, presented: Option<&str>) -> bool {
        match (presented, &self.notify_token) {
            (Some(token), Some(held)) => held.matches(token),
            (Some(_), None) => false,
            (None, held) => held.is_none(),
        }
    }

    /// The producer this subscription's southbound leg is (or will be) at.
    pub fn producer(&self) -> Option<SouthboundProducer> {
        self.southbound
            .as_ref()
            .map(|s| s.producer)
            .or_else(|| self.pending.as_ref().map(|p| p.producer))
    }

    pub fn new(
        scs_as_id: impl Into<String>,
        monitoring_type: impl Into<String>,
        notification_destination: impl Into<String>,
        raw: impl Into<String>,
    ) -> Self {
        Self {
            id: Uuid::new_v4().to_string(),
            scs_as_id: scs_as_id.into(),
            monitoring_type: monitoring_type.into(),
            notification_destination: notification_destination.into(),
            southbound: None,
            pending: None,
            af_target: None,
            owner_id: None,
            raw: raw.into(),
            notify_token: Some(nextgcore_sbi::callback_auth::CallbackToken::mint()),
            southbound_expiry: None,
            northbound_api: crate::NorthboundApi::default(),
            cell_location: false,
            expires_at: None,
            reports_left: None,
            establishing: false,
            nnef: None,
            consent: Default::default(),
            synchronized_at: None,
        }
    }

    /// Record when it ends by itself (#3018).
    pub fn with_limits(mut self, limits: crate::report_limits::ReportLimits) -> Self {
        self.expires_at = limits.expires_at;
        self.reports_left = limits.max_reports;
        self
    }

    /// Whether its `monitorExpireTime` has passed (#3018).
    pub fn has_expired(&self, now: u64) -> bool {
        self.expires_at.is_some_and(|at| at <= now)
    }

    /// Record that the leg asks for cell changes (#2323).
    pub fn with_cell_location(mut self, cell_location: bool) -> Self {
        self.cell_location = cell_location;
        self
    }

    /// Record the northbound API it was made on (#2154).
    pub fn with_northbound_api(mut self, api: crate::NorthboundApi) -> Self {
        self.northbound_api = api;
        self
    }

    /// Record the external identity the AF used (issue #110).
    pub fn with_af_target(mut self, target: Option<AfTarget>) -> Self {
        self.af_target = target;
        self
    }

    /// Record the authenticated creator (issue #110).
    pub fn with_owner_id(mut self, owner_id: Option<String>) -> Self {
        self.owner_id = owner_id;
        self
    }

    /// Whether `caller` is entitled to act on this subscription (issue #110).
    ///
    /// When the subscription has an authenticated owner, ONLY that identity
    /// matches — the `scsAsId` path segment is caller-supplied and so cannot
    /// confer ownership. Without an authenticated owner (no northbound auth
    /// configured) the check degrades to the historical `scsAsId` comparison,
    /// which is a routing-level check rather than a security one, and is
    /// documented as such.
    pub fn is_owned_by(&self, caller_id: Option<&str>, scs_as_id: &str) -> bool {
        match (&self.owner_id, caller_id) {
            (Some(owner), Some(caller)) => owner == caller,
            // Created under authentication, but this request carries none: the
            // caller cannot prove it is the owner, so it is not.
            (Some(_), None) => false,
            // No authenticated owner recorded. `scsAsId` is all there is.
            (None, _) => self.scs_as_id == scs_as_id,
        }
    }

    /// Whether this is a T8 resource under `{scsAsId}` that the caller may read
    /// (#3022): its own, and one it has been told of.
    pub fn is_t8_of(&self, caller_id: Option<&str>, scs_as_id: &str) -> bool {
        self.northbound_api == crate::NorthboundApi::T8MonitoringEvent
            && self.scs_as_id == scs_as_id
            && !self.establishing
            && self.is_owned_by(caller_id, scs_as_id)
    }
}

/// #2260: one "Individual UE ID Mapping Information Provisioning" (TS 29.522
/// §5.25.2.3), held by the NEF so the AF that made it can read, change and
/// delete it. The mapping itself is in the UDR, under the same id
/// (`/application-data/ueid-mappings/{id}`, TS 29.519 §6.2.27).
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct NefUeIdProvisioning {
    /// The ppId, which is also the UDR's ueMappingId.
    pub id: String,
    /// The `{afId}` path segment it was created under.
    pub af_id: String,
    /// The verified identity of the AF that created it (issue #110), if any.
    pub owner_id: Option<String>,
    /// The `UeIdMappingInfo` as provisioned.
    pub info: serde_json::Value,
    /// When the UDR got the mapping last, in UNIX seconds (#3675). `None`: not known, for one
    /// of an older version.
    #[serde(default)]
    pub synchronized_at: Option<i64>,
}

impl NefUeIdProvisioning {
    /// Same rule as a monitoring subscription's (`is_owned_by`): a verified
    /// owner must be the caller; without one, the `{afId}` must match.
    pub fn is_owned_by(&self, caller_id: Option<&str>, af_id: &str) -> bool {
        match (&self.owner_id, caller_id) {
            (Some(owner), Some(caller)) => owner == caller && self.af_id == af_id,
            (Some(_), None) => false,
            (None, _) => self.af_id == af_id,
        }
    }
}

/// A TS 29.122 §5.10 Device Triggering transaction stored by the NEF.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct NefTriggerTransaction {
    /// NEF-assigned transaction ID.
    pub id: String,
    /// AF identifier from the request path (`{scsAsId}`).
    pub scs_as_id: String,
    /// TS 29.122 DeliveryResult. `UNKNOWN` until a delivery leg exists (see
    /// `handle_device_triggering_create`).
    pub delivery_result: String,
    /// Raw DeviceTriggering JSON as received.
    pub raw: String,
    /// The verified identity of the SCS/AS that created it (#2276). `None` only
    /// for a transaction persisted before #2276, which no caller then owns.
    #[serde(default)]
    pub owner_id: Option<String>,
}

impl NefTriggerTransaction {
    pub fn new(
        scs_as_id: impl Into<String>,
        delivery_result: impl Into<String>,
        raw: impl Into<String>,
    ) -> Self {
        Self {
            id: Uuid::new_v4().to_string(),
            scs_as_id: scs_as_id.into(),
            delivery_result: delivery_result.into(),
            raw: raw.into(),
            owner_id: None,
        }
    }

    /// Whether the verified `caller` owns this transaction under `scs_as_id`
    /// (#2276): it is the identity that created it, through the same
    /// `{scsAsId}`.
    ///
    /// A transaction with no recorded owner (persisted before #2276) is
    /// nobody's, and is denied to every caller, its `{scsAsId}` included (R48
    /// on #2279). Its creator was never verified, so adopting it on the first
    /// verified access would hand it to whoever claims that `{scsAsId}` first.
    /// The operator removes such transactions from the state file; the NEF
    /// names how many there are when it loads them.
    pub fn is_owned_by(&self, caller: &str, scs_as_id: &str) -> bool {
        self.owner_id.as_deref() == Some(caller) && self.scs_as_id == scs_as_id
    }
}

/// NEF context errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NefContextError {
    MaxSubscriptionsReached,
    MaxTransactionsReached,
    LockPoisoned,
}

impl NefContextError {
    pub fn detail(&self) -> &'static str {
        match self {
            Self::MaxSubscriptionsReached => "Maximum number of monitoring subscriptions reached",
            Self::MaxTransactionsReached => {
                "Maximum number of device triggering transactions reached"
            }
            Self::LockPoisoned => "NEF context lock poisoned",
        }
    }

    pub fn cause(&self) -> &'static str {
        match self {
            Self::MaxSubscriptionsReached => "MAX_SUBSCRIPTIONS_REACHED",
            Self::MaxTransactionsReached => "MAX_TRANSACTIONS_REACHED",
            Self::LockPoisoned => "INTERNAL",
        }
    }
}

/// NEF Context
pub struct NefContext {
    /// Northbound monitoring subscriptions (by NEF subscription ID).
    subscriptions: RwLock<HashMap<String, NefMonitoringSubscription>>,
    /// #3019: the `Nnef_EventExposure` subscriptions, by ID.
    nnef_subscriptions: RwLock<HashMap<String, NnefSubscription>>,
    /// Device triggering transactions (by transaction ID).
    transactions: RwLock<HashMap<String, NefTriggerTransaction>>,
    /// #2260: UE ID Mapping Information Provisionings (TS 29.522 §5.25), by ppId.
    ueid_provisionings: RwLock<HashMap<String, NefUeIdProvisioning>>,
    /// #2260: UDR SBI base URI for Nudr_DataRepository application data (the
    /// UE ID mappings, TS 29.519 §6.2.27). None = provisioning refused.
    udr_uri: Option<String>,
    /// AMF SBI base URI for southbound Namf_EventExposure. None = southbound
    /// deferred (subscriptions are stored northbound-only).
    amf_uri: Option<String>,
    /// UDM SBI base URI for southbound Nudm_EE. None = southbound deferred.
    udm_uri: Option<String>,
    /// UDM SBI base URI for Nudm_SDM `id-translation-result`, the GPSI→SUPI
    /// resolution TS 33.501 §5.9.2.3 requires of the NEF (issue #110).
    ///
    /// Separate from [`udm_uri`](Self::udm_uri) only so a deployment can point
    /// identity translation at a different UDM front end; it defaults to the
    /// same value. `None` means GPSI-targeted requests are refused.
    udm_sdm_uri: Option<String>,
    /// Externally routable base URI of this NEF's SBI server, used as the
    /// prefix of the callback URI handed to producers.
    notify_base: Option<String>,
    /// This NEF's NF instance ID (advertised as `nfId` in southbound
    /// subscribe requests).
    nf_instance_id: Option<String>,
    /// #2323: `nef.cell_location_afs`, the verified AF identities that may have
    /// cell-level location reports (TS 29.122 §4.4.2.2.1 operator policy).
    /// Empty: none.
    cell_location_afs: Vec<String>,
    /// `nef.af_policy`: what each AF may monitor. Nothing until it is set.
    af_policies: Arc<AfPolicies>,
    /// `nef.af_notify`: how an AF is called (#3024).
    af_notify: Arc<AfNotify>,
    /// `nef.af_qos`: the QoS each AF may ask for (#3025).
    af_qos: Arc<AfQosPolicies>,
    /// #3025: the AF sessions with QoS, by ID.
    qos_sessions: RwLock<HashMap<String, QosSession>>,
    /// The BSF, which knows the PCF of a UE address. None: no AF session with QoS.
    bsf_uri: Option<String>,
    /// Maximum stored monitoring subscriptions.
    max_subscriptions: usize,
    /// Maximum stored device triggering transactions.
    max_transactions: usize,
    /// Context initialized flag
    initialized: AtomicBool,
    /// Durable snapshot of the two maps above (issue #66/#192). Disabled unless
    /// a state file is configured, in which case the memory-only behaviour is
    /// byte-identical to before.
    ///
    /// `StateStore` rather than the `read_snapshot`/`write_snapshot` free
    /// functions: it enforces "never overwrite a snapshot you could not read"
    /// internally, and a new adopter has no reason to take that obligation on
    /// manually.
    state: nextgcore_core::state_store::StateStore,
}

impl NefContext {
    pub fn new() -> Self {
        Self {
            subscriptions: RwLock::new(HashMap::new()),
            nnef_subscriptions: RwLock::new(HashMap::new()),
            transactions: RwLock::new(HashMap::new()),
            ueid_provisionings: RwLock::new(HashMap::new()),
            udr_uri: None,
            state: nextgcore_core::state_store::StateStore::disabled(),
            amf_uri: None,
            udm_uri: None,
            udm_sdm_uri: None,
            notify_base: None,
            nf_instance_id: None,
            cell_location_afs: Vec::new(),
            af_policies: Default::default(),
            af_notify: Default::default(),
            af_qos: Default::default(),
            qos_sessions: RwLock::new(HashMap::new()),
            bsf_uri: None,
            max_subscriptions: 0,
            max_transactions: 0,
            initialized: AtomicBool::new(false),
        }
    }

    pub fn init(&mut self, max_subscriptions: usize, max_transactions: usize) {
        if self.initialized.load(Ordering::SeqCst) {
            return;
        }
        self.max_subscriptions = max_subscriptions;
        self.max_transactions = max_transactions;
        self.initialized.store(true, Ordering::SeqCst);
        log::info!(
            "NEF context initialized (max {max_subscriptions} subscriptions, {max_transactions} transactions)"
        );
    }

    pub fn fini(&mut self) {
        if !self.initialized.load(Ordering::SeqCst) {
            return;
        }
        if let Ok(mut subs) = self.subscriptions.write() {
            subs.clear();
        }
        if let Ok(mut subs) = self.nnef_subscriptions.write() {
            subs.clear();
        }
        if let Ok(mut txns) = self.transactions.write() {
            txns.clear();
        }
        if let Ok(mut pps) = self.ueid_provisionings.write() {
            pps.clear();
        }
        if let Ok(mut sessions) = self.qos_sessions.write() {
            sessions.clear();
        }
        self.initialized.store(false, Ordering::SeqCst);
    }

    pub fn is_initialized(&self) -> bool {
        self.initialized.load(Ordering::SeqCst)
    }

    /// Set the endpoint configuration (southbound producer URIs, callback
    /// base, own instance ID). Called once from `main()` after context init.
    pub fn set_endpoints(
        &mut self,
        amf_uri: Option<String>,
        udm_uri: Option<String>,
        notify_base: Option<String>,
        nf_instance_id: Option<String>,
    ) {
        self.amf_uri = amf_uri;
        self.udm_uri = udm_uri;
        self.notify_base = notify_base;
        self.nf_instance_id = nf_instance_id;
    }

    /// The base of the callback URIs, once the scheme of the listener is known.
    pub fn set_notify_base(&mut self, notify_base: String) {
        self.notify_base = Some(notify_base);
    }

    /// Point GPSI→SUPI resolution at a UDM (issue #110). Defaults to
    /// [`udm_uri`](Self::udm_uri) when `None` is passed, since it is the same UDM.
    pub fn set_udm_sdm_uri(&mut self, udm_sdm_uri: Option<String>) {
        self.udm_sdm_uri = udm_sdm_uri.or_else(|| self.udm_uri.clone());
    }

    /// #2323: set `nef.cell_location_afs` (startup, and tests).
    pub fn set_cell_location_afs(&mut self, afs: Vec<String>) {
        self.cell_location_afs = afs;
    }

    /// #2323: the AFs allowed cell-level location reports.
    pub fn cell_location_afs(&self) -> Vec<String> {
        self.cell_location_afs.clone()
    }

    /// Set `nef.af_policy` (startup, and tests).
    pub(crate) fn set_af_policies(&mut self, policies: AfPolicies) {
        self.af_policies = Arc::new(policies);
    }

    /// What each AF may monitor.
    pub(crate) fn af_policies(&self) -> Arc<AfPolicies> {
        self.af_policies.clone()
    }

    /// Set `nef.af_notify` (startup, and tests).
    pub(crate) fn set_af_notify(&mut self, af_notify: AfNotify) {
        self.af_notify = Arc::new(af_notify);
    }

    /// How an AF is called at its `notificationDestination`.
    pub(crate) fn af_notify(&self) -> Arc<AfNotify> {
        self.af_notify.clone()
    }

    /// Set `nef.af_qos` and the BSF for it (startup, and tests).
    pub(crate) fn set_af_qos(&mut self, policies: AfQosPolicies, bsf_uri: Option<String>) {
        self.af_qos = Arc::new(policies);
        self.bsf_uri = bsf_uri;
    }

    /// The QoS each AF may ask for.
    pub(crate) fn af_qos(&self) -> Arc<AfQosPolicies> {
        self.af_qos.clone()
    }

    pub fn bsf_uri(&self) -> Option<String> {
        self.bsf_uri.clone()
    }

    /// #2260: point UE ID mapping provisioning at a UDR (`--udr-uri`).
    pub fn set_udr_uri(&mut self, udr_uri: Option<String>) {
        self.udr_uri = udr_uri;
    }

    pub fn udr_uri(&self) -> Option<String> {
        self.udr_uri.clone()
    }

    pub fn amf_uri(&self) -> Option<String> {
        self.amf_uri.clone()
    }

    pub fn udm_uri(&self) -> Option<String> {
        self.udm_uri.clone()
    }

    /// The UDM used for GPSI→SUPI resolution (issue #110).
    pub fn udm_sdm_uri(&self) -> Option<String> {
        self.udm_sdm_uri.clone()
    }

    pub fn notify_base(&self) -> Option<String> {
        self.notify_base.clone()
    }

    pub fn nf_instance_id(&self) -> Option<String> {
        self.nf_instance_id.clone()
    }

    // -- durable state (issue #66/#192) ---------------------------------------

    /// Point this context at a snapshot file and restore any prior state.
    ///
    /// Called once at startup. A snapshot that cannot be read is an **error**:
    /// the caller should refuse to start rather than come up empty and then
    /// overwrite it. `StateStore` also refuses that write itself, so the file
    /// survives either way.
    pub fn set_state_file(
        &mut self,
        path: std::path::PathBuf,
    ) -> Result<usize, nextgcore_core::state_store::StateStoreError> {
        use nextgcore_core::state_store::{Loaded, StateStore};
        self.state = StateStore::new(Some(path));
        match self.state.load()? {
            Loaded::Snapshot(doc) => Ok(self.restore_from(&doc)),
            // First boot: nothing to restore, and persisting is enabled.
            Loaded::Absent => Ok(0),
        }
    }

    /// Serialize the two northbound maps to one snapshot document.
    pub(crate) fn snapshot(&self) -> serde_json::Value {
        let subs: Vec<NefMonitoringSubscription> = self
            .subscriptions
            .read()
            .map(|m| {
                let made = |s: &&NefMonitoringSubscription| {
                    !s.establishing && !s.nnef.as_ref().is_some_and(|leg| leg.uncommitted)
                };
                m.values().filter(made).cloned().collect()
            })
            .unwrap_or_default();
        let nnef: Vec<NnefSubscription> = self
            .nnef_subscriptions
            .read()
            .map(|m| m.values().filter(|s| !s.establishing).cloned().collect())
            .unwrap_or_default();
        let txns: Vec<NefTriggerTransaction> = self
            .transactions
            .read()
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default();
        serde_json::json!({
            "version": 1,
            "subscriptions": subs,
            // #3019: what the legs among `subscriptions` belong to.
            "nnefSubscriptions": nnef,
            "transactions": txns,
            // #2086: the producer-side subscriptions still owed a DELETE.
            "parkedUnsubscribes": crate::southbound_reconcile::snapshot(),
            // #3025: those that exist at the PCF.
            "qosSessions": self
                .qos_sessions()
                .into_iter()
                .filter(|s| s.pcf.is_some())
                .collect::<Vec<_>>(),
            // #2260: the AFs' UE ID mapping provisionings.
            "ueIdProvisionings": self
                .ueid_provisionings
                .read()
                .map(|m| m.values().cloned().collect::<Vec<_>>())
                .unwrap_or_default(),
        })
    }

    /// Restore both maps from a snapshot document, returning how many records
    /// were installed. An individual malformed record is skipped rather than
    /// costing the whole file -- the file itself was already validated as JSON by
    /// the store, so a bad record here means a schema change, not corruption.
    pub(crate) fn restore_from(&self, doc: &serde_json::Value) -> usize {
        let mut restored = 0usize;
        if let Some(arr) = doc.get("subscriptions").and_then(|v| v.as_array()) {
            if let Ok(mut subs) = self.subscriptions.write() {
                for v in arr {
                    match serde_json::from_value::<NefMonitoringSubscription>(v.clone()) {
                        Ok(sub) => {
                            subs.insert(sub.id.clone(), sub);
                            restored += 1;
                        }
                        Err(e) => log::warn!("skipping unreadable NEF subscription record: {e}"),
                    }
                }
            }
        }
        if let Some(arr) = doc.get("qosSessions").and_then(|v| v.as_array()) {
            if let Ok(mut sessions) = self.qos_sessions.write() {
                for v in arr {
                    match serde_json::from_value::<QosSession>(v.clone()) {
                        Ok(session) => {
                            sessions.insert(session.id.clone(), session);
                            restored += 1;
                        }
                        Err(e) => log::warn!("skipping unreadable NEF QoS session record: {e}"),
                    }
                }
            }
        }
        self.restore_nnef(doc);
        let mut ownerless = 0usize;
        if let Some(arr) = doc.get("transactions").and_then(|v| v.as_array()) {
            if let Ok(mut txns) = self.transactions.write() {
                for v in arr {
                    match serde_json::from_value::<NefTriggerTransaction>(v.clone()) {
                        Ok(txn) => {
                            ownerless += usize::from(txn.owner_id.is_none());
                            txns.insert(txn.id.clone(), txn);
                            restored += 1;
                        }
                        Err(e) => log::warn!("skipping unreadable NEF transaction record: {e}"),
                    }
                }
            }
        }
        if let Some(arr) = doc.get("ueIdProvisionings").and_then(|v| v.as_array()) {
            if let Ok(mut pps) = self.ueid_provisionings.write() {
                for v in arr {
                    match serde_json::from_value::<NefUeIdProvisioning>(v.clone()) {
                        Ok(pp) => {
                            pps.insert(pp.id.clone(), pp);
                            restored += 1;
                        }
                        Err(e) => log::warn!("skipping unreadable UE ID provisioning record: {e}"),
                    }
                }
            }
        }
        if ownerless > 0 {
            // R48 on #2279: denied to every caller (`is_owned_by`), so said.
            log::warn!(
                "{ownerless} device triggering transaction(s) in the state file predate #2276 \
                 and have no verified owner: no SCS/AS can read, change or delete them; remove \
                 them from the state file"
            );
        }
        // #2086: and the unsubscribes still owed, so a restart retries them.
        if let Some(arr) = doc.get("parkedUnsubscribes").and_then(|v| v.as_array()) {
            let refs: Vec<SouthboundRef> = arr
                .iter()
                .filter_map(
                    |v| match serde_json::from_value::<SouthboundRef>(v.clone()) {
                        Ok(r) => Some(r),
                        Err(e) => {
                            log::warn!("skipping unreadable parked NEF unsubscribe: {e}");
                            None
                        }
                    },
                )
                .collect();
            restored += refs.len();
            crate::southbound_reconcile::restore(refs);
        }
        restored
    }

    /// #3019: restore the `Nnef_EventExposure` subscriptions, after their legs. A leg from
    /// before them is one of its own, under its old id. What has lost its other half (the
    /// file was cut or edited) is dropped, and a producer subscription is owed its DELETE.
    fn restore_nnef(&self, doc: &serde_json::Value) {
        let mut stored: HashMap<String, NnefSubscription> = doc
            .get("nnefSubscriptions")
            .and_then(|v| v.as_array())
            .into_iter()
            .flatten()
            .filter_map(|v| match serde_json::from_value(v.clone()) {
                Ok(sub) => Some(sub),
                Err(e) => {
                    log::warn!("skipping unreadable Nnef_EventExposure subscription record: {e}");
                    None
                }
            })
            .map(|sub: NnefSubscription| (sub.id.clone(), sub))
            .collect();
        let Ok(mut subs) = self.subscriptions.write() else {
            return;
        };
        for leg in subs.values_mut() {
            if leg.northbound_api == crate::NorthboundApi::NnefEventExposure && leg.nnef.is_none() {
                let sub = crate::nnef_events::from_legacy(leg);
                stored.insert(sub.id.clone(), sub);
            }
        }
        subs.retain(|id, leg| {
            let of = leg.nnef.as_ref().map(|l| &l.subscription);
            let kept = of.is_none_or(|of| stored.contains_key(of));
            if !kept {
                log::warn!(
                    "dropping the leg {id}: its Nnef_EventExposure subscription is not stored"
                );
                if let Some(southbound) = leg.southbound.clone() {
                    crate::southbound_reconcile::owe(southbound);
                }
            }
            kept
        });
        let has_leg = |id: &String| {
            let mut legs = subs.values().filter_map(|leg| leg.nnef.as_ref());
            legs.any(|leg| leg.subscription == *id)
        };
        stored.retain(|id, _| has_leg(id));
        if let Ok(mut nnef) = self.nnef_subscriptions.write() {
            nnef.extend(stored);
        }
    }

    /// #2086: detach the state file (a test's own, so later tests write nowhere).
    #[cfg(test)]
    pub(crate) fn detach_state_file_for_test(&mut self) {
        self.state = nextgcore_core::state_store::StateStore::new(None);
    }

    /// #2086: persist now (the owed-unsubscribe set changed).
    pub(crate) fn persist_now(&self) {
        self.persist();
    }

    /// Snapshot to disk after a mutation. A no-op when no state file is
    /// configured, and refused (loudly) when the previous load failed.
    fn persist(&self) {
        if !self.state.is_enabled() {
            return;
        }
        // #2148/#2151: the snapshot is taken under the store's write lock, so
        // concurrent persists (the #2128 refresh workers, a request) publish in
        // snapshot order.
        if let Err(e) = self.state.persist_with(|| self.snapshot()) {
            // The AF's subscription exists in memory but not on disk: the create
            // was answered successfully and will not survive a restart.
            log::error!("NEF state was NOT persisted: {e}");
        }
    }

    /// #2260: store or replace a UE ID mapping provisioning, and persist. A new
    /// one beyond the subscription cap is refused.
    pub fn ueid_provisioning_put(&self, pp: NefUeIdProvisioning) -> Result<(), NefContextError> {
        {
            let mut pps = self
                .ueid_provisionings
                .write()
                .map_err(|_| NefContextError::LockPoisoned)?;
            if !pps.contains_key(&pp.id) && pps.len() >= self.max_subscriptions {
                return Err(NefContextError::MaxSubscriptionsReached);
            }
            pps.insert(pp.id.clone(), pp);
        }
        self.persist();
        Ok(())
    }

    /// #2260: one provisioning.
    pub fn ueid_provisioning_find(&self, id: &str) -> Option<NefUeIdProvisioning> {
        self.ueid_provisionings.read().ok()?.get(id).cloned()
    }

    /// #2260: every provisioning made for `af_id`.
    pub fn ueid_provisionings_of(&self, af_id: &str) -> Vec<NefUeIdProvisioning> {
        self.ueid_provisionings_where(|p| p.af_id == af_id)
    }

    /// The provisionings that are `wanted`.
    pub fn ueid_provisionings_where(
        &self,
        wanted: impl Fn(&NefUeIdProvisioning) -> bool,
    ) -> Vec<NefUeIdProvisioning> {
        self.ueid_provisionings
            .read()
            .map(|m| m.values().filter(|p| wanted(p)).cloned().collect())
            .unwrap_or_default()
    }

    /// #2260: remove one provisioning, and persist.
    pub fn ueid_provisioning_remove(&self, id: &str) -> Option<NefUeIdProvisioning> {
        let removed = self.ueid_provisionings.write().ok()?.remove(id);
        if removed.is_some() {
            self.persist();
        }
        removed
    }

    /// Insert a monitoring subscription, enforcing the capacity cap.
    pub fn subscription_insert(
        &self,
        sub: NefMonitoringSubscription,
    ) -> Result<(), NefContextError> {
        {
            let mut subs = self
                .subscriptions
                .write()
                .map_err(|_| NefContextError::LockPoisoned)?;
            if subs.len() >= self.max_subscriptions {
                return Err(NefContextError::MaxSubscriptionsReached);
            }
            let id = sub.id.clone();
            subs.insert(id.clone(), sub);
            log::debug!("NEF monitoring subscription inserted (id={id})");
        }
        // The guard MUST be dropped first: persist -> snapshot takes a read lock
        // on this same map, and std RwLock is not reentrant (issue #66/#192).
        self.persist();
        Ok(())
    }

    /// Find a monitoring subscription by NEF subscription ID.
    pub fn subscription_find(&self, id: &str) -> Option<NefMonitoringSubscription> {
        let subs = self.subscriptions.read().ok()?;
        subs.get(id).cloned()
    }

    /// The T8 monitoring subscriptions of an AF (#3022), in the order of their ids: those
    /// [`NefMonitoringSubscription::is_t8_of`] it.
    pub fn subscriptions_of(
        &self,
        caller_id: Option<&str>,
        scs_as_id: &str,
    ) -> Vec<NefMonitoringSubscription> {
        let mut own: Vec<_> = self
            .subscriptions
            .read()
            .map(|subs| {
                subs.values()
                    .filter(|s| s.is_t8_of(caller_id, scs_as_id))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        own.sort_by(|a, b| a.id.cmp(&b.id));
        own
    }

    /// #3019: a `Nnef_EventExposure` subscription whose legs are about to be made. Not
    /// persisted before [`Self::nnef_commit`].
    pub fn nnef_insert(&self, sub: NnefSubscription) {
        if let Ok(mut subs) = self.nnef_subscriptions.write() {
            subs.insert(sub.id.clone(), sub);
        }
    }

    pub fn nnef_find(&self, id: &str) -> Option<NnefSubscription> {
        self.nnef_subscriptions.read().ok()?.get(id).cloned()
    }

    /// The legs of the `Nnef_EventExposure` subscription `id`, in the order of their ids.
    pub fn nnef_legs(&self, id: &str) -> Vec<NefMonitoringSubscription> {
        let of = |s: &&NefMonitoringSubscription| {
            s.nnef.as_ref().is_some_and(|leg| leg.subscription == id)
        };
        let mut legs: Vec<_> = self
            .subscriptions
            .read()
            .map(|subs| subs.values().filter(of).cloned().collect())
            .unwrap_or_default();
        legs.sort_by(|a, b| a.id.cmp(&b.id));
        legs
    }

    /// Begin a change of the subscription `id`: its number.
    pub fn nnef_begin(&self, id: &str) -> Option<u64> {
        let mut subs = self.nnef_subscriptions.write().ok()?;
        let sub = subs.get_mut(id)?;
        sub.held.clear();
        sub.change += 1;
        Some(sub.change)
    }

    /// Hold `notification` of the leg `leg_id` while the change that makes it is under way.
    /// Given back when it is finished and the consumer may have it. One of a change that
    /// failed goes nowhere.
    pub fn nnef_hold(
        &self,
        leg: &NnefLeg,
        leg_id: &str,
        notification: serde_json::Value,
    ) -> Option<serde_json::Value> {
        if !leg.uncommitted {
            return Some(notification);
        }
        let mut subs = self.nnef_subscriptions.write().ok()?;
        let sub = subs.get_mut(&leg.subscription)?;
        if leg.change == sub.committed {
            return Some(notification);
        }
        if leg.change == sub.change {
            if sub.held.len() >= MAX_HELD {
                sub.held.remove(0);
                log::warn!(
                    "Nnef_EventExposure subscription {}: a report is lost",
                    sub.id
                );
            }
            sub.held.push((leg_id.to_string(), notification));
        }
        None
    }

    /// Finish `change` of the subscription `id`, all of it at once.
    pub fn nnef_commit(&self, id: &str, change: &NnefChange) -> NnefCommit {
        let held = {
            let (Ok(mut nnef), Ok(mut subs)) =
                (self.nnef_subscriptions.write(), self.subscriptions.write())
            else {
                return NnefCommit::Gone;
            };
            let Some(sub) = nnef.get_mut(id) else {
                return NnefCommit::Gone;
            };
            if !change.kept.iter().all(|(leg, _)| subs.contains_key(leg)) {
                return NnefCommit::LegEnded;
            }
            for (leg, limits) in &change.kept {
                if let Some(leg) = subs.get_mut(leg) {
                    leg.expires_at = limits.expires_at;
                    leg.reports_left = limits.max_reports;
                    leg.scs_as_id.clone_from(&change.notif_id);
                    leg.notification_destination.clone_from(&change.notif_uri);
                }
            }
            for leg in &change.made {
                if let Some(of) = subs.get_mut(leg).and_then(|leg| leg.nnef.as_mut()) {
                    of.uncommitted = false;
                }
            }
            sub.representation = change.representation.clone();
            sub.establishing = false;
            sub.committed = sub.change;
            std::mem::take(&mut sub.held)
        };
        self.persist();
        NnefCommit::Done(held)
    }

    /// Remove the `Nnef_EventExposure` subscription `id`, without its legs.
    pub fn nnef_remove(&self, id: &str) {
        let removed = match self.nnef_subscriptions.write() {
            Ok(mut subs) => subs.remove(id).is_some(),
            Err(_) => false,
        };
        if removed {
            self.persist();
        }
    }

    /// Remove a monitoring subscription by NEF subscription ID.
    pub fn subscription_remove(&self, id: &str) -> Option<NefMonitoringSubscription> {
        let removed = {
            let mut subs = self.subscriptions.write().ok()?;
            subs.remove(id)
        };
        // Persist the removal too, or a restart resurrects a subscription the AF
        // deleted -- and the NEF would keep forwarding notifications for it.
        if removed.is_some() {
            self.persist();
        }
        removed
    }

    /// The southbound subscribe of `id` is deferred, or it needs none: keep `pending` for
    /// the reconciler.
    pub fn subscription_defer(&self, id: &str, pending: Option<PendingSouthbound>) {
        if let Some(sub) = self
            .subscriptions
            .write()
            .ok()
            .as_mut()
            .and_then(|subs| subs.get_mut(id))
        {
            if sub.consent != crate::consent::Consent::Revoked {
                sub.pending = pending;
                sub.establishing = false;
            }
        }
        self.persist();
    }

    /// #3018: take up to `reports` of the reports subscription `id` has left. Returns how
    /// many may go to the AF, and whether they are the last. A subscription without a
    /// maximum gives all of them.
    pub fn subscription_claim_reports(&self, id: &str, reports: usize) -> (usize, bool) {
        let claimed = {
            let Ok(mut subs) = self.subscriptions.write() else {
                return (0, false);
            };
            let Some(sub) = subs
                .get_mut(id)
                .filter(|s| s.consent != crate::consent::Consent::Revoked)
            else {
                return (0, false);
            };
            let Some(left) = sub.reports_left.as_mut().filter(|_| reports > 0) else {
                return (reports, false);
            };
            let granted = reports.min(*left as usize);
            *left -= granted as u32;
            (granted, granted > 0 && *left == 0)
        };
        self.persist();
        claimed
    }

    /// The monitoring subscriptions for which `wanted` holds.
    pub fn subscriptions_where(
        &self,
        wanted: impl Fn(&NefMonitoringSubscription) -> bool,
    ) -> Vec<NefMonitoringSubscription> {
        let Ok(subs) = self.subscriptions.read() else {
            return Vec::new();
        };
        subs.values().filter(|s| wanted(s)).cloned().collect()
    }

    /// #3600: the user of `id` has taken the consent back. The subscription loses its leg and
    /// its UE. Returns it as it was before, `None` when there was no consent to lose.
    pub fn subscription_revoke_consent(&self, id: &str) -> Option<NefMonitoringSubscription> {
        use crate::consent::Consent;
        let before = {
            let mut subs = self.subscriptions.write().ok()?;
            let sub = subs
                .get_mut(id)
                .filter(|s| matches!(s.consent, Consent::Given { .. }))?;
            let before = sub.clone();
            sub.consent = Consent::Revoked;
            sub.southbound = None;
            sub.southbound_expiry = None;
            sub.pending = None;
            sub.af_target = None;
            let mut raw: serde_json::Value = serde_json::from_str(&sub.raw).unwrap_or_default();
            if let Some(members) = raw.as_object_mut() {
                for ue in ["supi", "msisdn", "externalId"] {
                    members.remove(ue);
                }
            }
            sub.raw = raw.to_string();
            before
        };
        self.persist();
        Some(before)
    }

    /// #3018: the subscriptions that are over at `now`: expired, or with no report left (a
    /// stop between the last report and the removal).
    pub fn subscriptions_over(&self, now: u64) -> Vec<NefMonitoringSubscription> {
        let Ok(subs) = self.subscriptions.read() else {
            return Vec::new();
        };
        subs.values()
            .filter(|s| s.has_expired(now) || s.reports_left == Some(0))
            .cloned()
            .collect()
    }

    /// Every subscription whose southbound leg is still deferred, oldest first
    /// (issue #111). The reconciler's work list.
    ///
    /// Ordered by `pending.since` so an expiry sweep processes the oldest legs
    /// first and the order does not depend on hash iteration.
    pub fn subscriptions_pending(&self) -> Vec<NefMonitoringSubscription> {
        let Ok(subs) = self.subscriptions.read() else {
            return Vec::new();
        };
        let mut pending: Vec<NefMonitoringSubscription> = subs
            .values()
            .filter(|s| s.pending.is_some())
            .cloned()
            .collect();
        pending.sort_by_key(|s| s.pending.as_ref().map(|p| p.since).unwrap_or(0));
        pending
    }

    /// Promote a deferred subscription to live (issue #111): record the producer
    /// reference and clear the pending leg, so the two stay mutually exclusive.
    ///
    /// Returns false when the subscription has gone -- the AF deleted it while the
    /// reconciler was mid-retry -- or its user consent has (#3600), so the caller can
    /// tear the producer-side subscription down instead of leaving it orphaned.
    pub fn subscription_promote(
        &self,
        id: &str,
        southbound: SouthboundRef,
        expiry: Option<u64>,
    ) -> bool {
        let promoted = {
            let Ok(mut subs) = self.subscriptions.write() else {
                return false;
            };
            match subs.get_mut(id) {
                Some(sub) if sub.consent != crate::consent::Consent::Revoked => {
                    sub.southbound = Some(southbound);
                    sub.southbound_expiry = expiry;
                    sub.synchronized_at = i64::try_from(now_unix_secs()).ok();
                    sub.pending = None;
                    sub.establishing = false;
                    true
                }
                _ => false,
            }
        };
        if promoted {
            self.persist();
        }
        promoted
    }

    /// #2102: every subscription with a live southbound leg, soonest expiry
    /// first (an unbounded one, made before #2102, first of all). The refresh
    /// sweep's work list.
    pub fn subscriptions_live(&self) -> Vec<NefMonitoringSubscription> {
        let Ok(subs) = self.subscriptions.read() else {
            return Vec::new();
        };
        let mut live: Vec<NefMonitoringSubscription> = subs
            .values()
            .filter(|s| s.southbound.is_some())
            .cloned()
            .collect();
        live.sort_by_key(|s| (s.southbound_expiry.unwrap_or(0), s.id.clone()));
        live
    }

    /// #2102: record the expiry a refresh of `id`'s southbound leg obtained, if
    /// that leg is still `southbound` (the AF may have deleted the subscription
    /// while the refresh was out). Returns whether it was recorded.
    pub fn subscription_refreshed(
        &self,
        id: &str,
        southbound: &SouthboundRef,
        expiry: u64,
    ) -> bool {
        let refreshed = {
            let Ok(mut subs) = self.subscriptions.write() else {
                return false;
            };
            match subs.get_mut(id) {
                Some(sub) if sub.southbound.as_ref() == Some(southbound) => {
                    sub.southbound_expiry = Some(expiry);
                    sub.synchronized_at = i64::try_from(now_unix_secs()).ok();
                    true
                }
                _ => false,
            }
        };
        if refreshed {
            self.persist();
        }
        refreshed
    }

    /// #3628: put `new` in the place of `id`'s southbound leg `old`. `false` when the
    /// subscription has another leg or none, or is gone.
    pub fn subscription_replace_leg(
        &self,
        id: &str,
        old: &SouthboundRef,
        new: SouthboundRef,
        expiry: u64,
    ) -> bool {
        let is_there = {
            let Ok(mut subs) = self.subscriptions.write() else {
                return false;
            };
            let sub = subs.get_mut(id);
            match sub.filter(|sub| sub.southbound.as_ref() == Some(old)) {
                Some(sub) => {
                    sub.southbound = Some(new);
                    sub.southbound_expiry = Some(expiry);
                    sub.synchronized_at = i64::try_from(now_unix_secs()).ok();
                    true
                }
                None => false,
            }
        };
        if is_there {
            self.persist();
        }
        is_there
    }

    /// Number of stored monitoring subscriptions (NRF `/load` gauge source).
    pub fn subscription_count(&self) -> usize {
        self.subscriptions.read().map(|s| s.len()).unwrap_or(0)
    }

    /// Insert a device triggering transaction, enforcing the capacity cap.
    pub fn transaction_insert(&self, txn: NefTriggerTransaction) -> Result<(), NefContextError> {
        {
            let mut txns = self
                .transactions
                .write()
                .map_err(|_| NefContextError::LockPoisoned)?;
            if txns.len() >= self.max_transactions {
                return Err(NefContextError::MaxTransactionsReached);
            }
            let id = txn.id.clone();
            txns.insert(id.clone(), txn);
            log::debug!("NEF device triggering transaction inserted (id={id})");
        }
        // Guard dropped first -- see subscription_insert.
        self.persist();
        Ok(())
    }

    /// Find a device triggering transaction by transaction ID.
    pub fn transaction_find(&self, id: &str) -> Option<NefTriggerTransaction> {
        let txns = self.transactions.read().ok()?;
        txns.get(id).cloned()
    }

    /// The device triggering transactions stored under `scs_as_id` (#2276).
    pub fn transactions_of(&self, scs_as_id: &str) -> Vec<NefTriggerTransaction> {
        self.transactions
            .read()
            .map(|t| {
                t.values()
                    .filter(|x| x.scs_as_id == scs_as_id)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Replace a stored transaction's DeviceTriggering JSON (#2276). False when
    /// there is no such transaction.
    pub fn transaction_replace(&self, id: &str, raw: String) -> bool {
        let replaced = self
            .transactions
            .write()
            .ok()
            .and_then(|mut t| t.get_mut(id).map(|x| x.raw = raw))
            .is_some();
        if replaced {
            self.persist();
        }
        replaced
    }

    /// Remove a stored transaction (#2276). False when there was none.
    pub fn transaction_remove(&self, id: &str) -> bool {
        let removed = self
            .transactions
            .write()
            .ok()
            .and_then(|mut t| t.remove(id))
            .is_some();
        if removed {
            self.persist();
        }
        removed
    }

    /// #3025: store a new AF session with QoS. As many as monitoring subscriptions fit.
    pub fn qos_session_insert(&self, session: QosSession) -> Result<(), NefContextError> {
        let mut sessions = self
            .qos_sessions
            .write()
            .map_err(|_| NefContextError::LockPoisoned)?;
        if sessions.len() >= self.max_subscriptions {
            return Err(NefContextError::MaxSubscriptionsReached);
        }
        // Not persisted: the PCF does not have it yet.
        sessions.insert(session.id.clone(), session);
        Ok(())
    }

    /// #3025: put `session` in the place of the one with its ID, and persist. False when
    /// there is none.
    pub fn qos_session_replace(&self, session: QosSession) -> bool {
        let replaced = self.qos_sessions.write().is_ok_and(|mut sessions| {
            sessions
                .get_mut(&session.id)
                .map(|stored| *stored = session)
                .is_some()
        });
        if replaced {
            self.persist();
        }
        replaced
    }

    pub fn qos_session_find(&self, id: &str) -> Option<QosSession> {
        self.qos_sessions.read().ok()?.get(id).cloned()
    }

    pub fn qos_sessions(&self) -> Vec<QosSession> {
        self.qos_sessions
            .read()
            .map(|sessions| sessions.values().cloned().collect())
            .unwrap_or_default()
    }

    /// #3025: forget an AF session with QoS, and persist.
    pub fn qos_session_remove(&self, id: &str) -> Option<QosSession> {
        let removed = self.qos_sessions.write().ok()?.remove(id);
        if removed.is_some() {
            self.persist();
        }
        removed
    }

    /// Number of stored device triggering transactions.
    pub fn transaction_count(&self) -> usize {
        self.transactions.read().map(|t| t.len()).unwrap_or(0)
    }
}

impl Default for NefContext {
    fn default() -> Self {
        Self::new()
    }
}

/// Global NEF context
static GLOBAL_NEF_CONTEXT: std::sync::OnceLock<Arc<RwLock<NefContext>>> =
    std::sync::OnceLock::new();

/// Serialises every test, in any module of this crate, that re-initialises or
/// mutates [`GLOBAL_NEF_CONTEXT`]. Declared beside the global rather than inside
/// one `mod tests`, so a second test module cannot miss it (#548: the
/// northbound-auth tests re-ran `nef_context_init` without the lock that
/// `main.rs`'s `mod tests` held).
#[cfg(test)]
pub(crate) static NEF_CONTEXT_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Take [`NEF_CONTEXT_TEST_LOCK`], recovering from a poisoning panic so one
/// failed test does not cascade into every later one.
#[cfg(test)]
pub(crate) fn lock_nef_context_for_test() -> std::sync::MutexGuard<'static, ()> {
    NEF_CONTEXT_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

pub fn nef_self() -> Arc<RwLock<NefContext>> {
    GLOBAL_NEF_CONTEXT
        .get_or_init(|| Arc::new(RwLock::new(NefContext::new())))
        .clone()
}

pub fn nef_context_init(max_subscriptions: usize, max_transactions: usize) {
    let ctx = nef_self();
    if let Ok(mut context) = ctx.write() {
        context.init(max_subscriptions, max_transactions);
    };
}

pub fn nef_context_final() {
    let ctx = nef_self();
    if let Ok(mut context) = ctx.write() {
        context.fini();
    };
}

#[cfg(test)]
mod tests {

    /// Unique snapshot path per test so parallel runs cannot collide.
    fn temp_state_path(tag: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!(
            "nefd-state-{tag}-{}-{nanos}.json",
            std::process::id()
        ))
    }

    /// **Issue #192.** A monitoring subscription and a triggering transaction
    /// survive a restart through the configured snapshot file.
    ///
    /// The failure this prevents: an AF's subscription resource 404s after a NEF
    /// restart and its notifications simply stop, with no termination signal the
    /// AF could act on. NEF consumers are typically external AFs, so the dangling
    /// state is visible outside the operator's network.
    #[test]
    fn subscriptions_and_transactions_survive_a_restart() {
        // #2148: the snapshot carries the process-wide owed-unsubscribe set
        // (#2086), so another test's parked DELETE would be restored with these
        // records: hold the NEF state lock and start from an empty set.
        let _guard = super::lock_nef_context_for_test();
        crate::southbound_reconcile::clear_for_test();
        let path = temp_state_path("restart");
        let _ = std::fs::remove_file(&path);

        let sub_id;
        let txn_id;
        {
            let mut ctx = NefContext::new();
            ctx.init(16, 16);
            ctx.set_state_file(path.clone())
                .expect("first boot is empty");

            let mut sub = NefMonitoringSubscription::new(
                "af-1",
                "LOCATION_REPORTING",
                "https://af.example/notify",
                r#"{"monitoringType":"LOCATION_REPORTING"}"#,
            );
            sub.southbound = Some(SouthboundRef {
                producer: SouthboundProducer::Amf,
                subscription_id: "amf-sub-7".to_string(),
                delete_path: "/namf-evts/v1/subscriptions/amf-sub-7".to_string(),
                producer_base: None,
                producer_id: None,
            });
            sub_id = sub.id.clone();
            ctx.subscription_insert(sub).expect("insert");

            let txn = NefTriggerTransaction {
                id: "txn-1".to_string(),
                scs_as_id: "af-1".to_string(),
                delivery_result: "TRIGGERED".to_string(),
                raw: r#"{"validityPeriod":"x"}"#.to_string(),
                owner_id: Some("af-1".to_string()),
            };
            txn_id = txn.id.clone();
            ctx.transaction_insert(txn).expect("insert txn");
        }

        // Fresh context, same file: the simulated restart.
        let mut restarted = NefContext::new();
        restarted.init(16, 16);
        let restored = restarted
            .set_state_file(path.clone())
            .expect("valid snapshot");
        assert_eq!(restored, 2, "both records must be restored");

        let sub = restarted
            .subscription_find(&sub_id)
            .expect("the subscription must survive the restart");
        assert_eq!(sub.notification_destination, "https://af.example/notify");
        // The southbound reference matters most: without it the NEF cannot tear
        // down the producer-side subscription when the AF deletes its own.
        let sb = sub.southbound.expect("southbound ref must survive");
        assert_eq!(sb.producer, SouthboundProducer::Amf);
        assert_eq!(sb.subscription_id, "amf-sub-7");
        assert_eq!(
            restarted
                .transaction_find(&txn_id)
                .map(|t| t.delivery_result),
            Some("TRIGGERED".to_string())
        );

        let _ = std::fs::remove_file(&path);
    }

    /// **#2163** (R42 on #2158): the API a subscription was made on survives a
    /// restart, so a Nnef_EventExposure subscriber is still notified in the TS
    /// 29.591 shape afterwards; and a record from before #2154, which has no tag,
    /// restores as T8, the shape it was always notified in.
    ///
    /// REVERT-VERIFIED: with `#[serde(skip)]` on `northbound_api`, the snapshot
    /// carries no tag and "the tag is written" fails (and the Nnef subscription
    /// restores as T8).
    ///
    /// #2267: the snapshot carries the process-wide owed-unsubscribe set (#2086),
    /// and a restore counts and re-owes it. Unguarded, a sibling's parked DELETE
    /// was written into this file and restored with these records, so a restart
    /// counted 3, not 2. Like the #192 tests, hold the NEF state lock and start
    /// (and end) with an empty set.
    #[test]
    fn the_subscription_api_tag_survives_a_restart_2163() {
        let _guard = super::lock_nef_context_for_test();
        crate::southbound_reconcile::clear_for_test();
        let path = temp_state_path("api-tag-2163");
        let _ = std::fs::remove_file(&path);
        let (nnef_id, t8_id);
        {
            let mut ctx = NefContext::new();
            ctx.init(16, 16);
            ctx.set_state_file(path.clone()).expect("first boot");
            let nnef = NefMonitoringSubscription::new(
                "notif-2163",
                "UE_REACHABILITY",
                "https://c/n",
                "{}",
            )
            .with_northbound_api(crate::NorthboundApi::NnefEventExposure);
            let t8 =
                NefMonitoringSubscription::new("af-2163", "UE_REACHABILITY", "https://af/n", "{}");
            nnef_id = nnef.id.clone();
            t8_id = t8.id.clone();
            ctx.subscription_insert(nnef).expect("insert");
            ctx.subscription_insert(t8).expect("insert");
        }
        let restart = || {
            let mut restarted = NefContext::new();
            restarted.init(16, 16);
            assert_eq!(restarted.set_state_file(path.clone()).expect("restored"), 2);
            let api = |id: &str| restarted.subscription_find(id).map(|s| s.northbound_api);
            (api(&nnef_id), api(&t8_id))
        };
        assert_eq!(
            restart(),
            (
                Some(crate::NorthboundApi::NnefEventExposure),
                Some(crate::NorthboundApi::T8MonitoringEvent)
            ),
            "both tags survive"
        );

        // A pre-#2154 snapshot: the same records with the tag member removed.
        let mut doc: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        let mut stripped = 0;
        for sub in doc["subscriptions"].as_array_mut().expect("subscriptions") {
            let obj = sub.as_object_mut().expect("object");
            for key in ["northbound_api", "northboundApi"] {
                if obj.remove(key).is_some() {
                    stripped += 1;
                }
            }
        }
        assert_eq!(stripped, 2, "the tag is written: {doc}");
        std::fs::write(&path, doc.to_string()).unwrap();
        assert_eq!(
            restart(),
            (
                Some(crate::NorthboundApi::T8MonitoringEvent),
                Some(crate::NorthboundApi::T8MonitoringEvent)
            ),
            "a record without the tag restores as T8"
        );
        crate::southbound_reconcile::clear_for_test();
        let _ = std::fs::remove_file(&path);
    }

    /// **Issue #192.** A deleted subscription must NOT come back after a restart.
    ///
    /// Persisting inserts but not removals is the subtler half of the bug: the
    /// resource would be resurrected and the NEF would resume forwarding
    /// notifications for a subscription the AF had explicitly deleted. bsfd had
    /// exactly this shape on its DB-delete path.
    #[test]
    fn a_deleted_subscription_is_not_resurrected_by_a_restart() {
        // #2148: the snapshot carries the process-wide owed-unsubscribe set
        // (#2086), so another test's parked DELETE would be restored with these
        // records: hold the NEF state lock and start from an empty set.
        let _guard = super::lock_nef_context_for_test();
        crate::southbound_reconcile::clear_for_test();
        let path = temp_state_path("delete");
        let _ = std::fs::remove_file(&path);

        let sub_id;
        {
            let mut ctx = NefContext::new();
            ctx.init(16, 16);
            ctx.set_state_file(path.clone()).expect("first boot");
            let sub = NefMonitoringSubscription::new("af-1", "T", "https://af/n", "{}");
            sub_id = sub.id.clone();
            ctx.subscription_insert(sub).expect("insert");
            assert!(ctx.subscription_remove(&sub_id).is_some(), "removed");
        }

        let mut restarted = NefContext::new();
        restarted.init(16, 16);
        restarted.set_state_file(path.clone()).expect("valid");
        assert!(
            restarted.subscription_find(&sub_id).is_none(),
            "a deleted subscription must not be resurrected -- the NEF would resume \
             forwarding notifications for it"
        );

        let _ = std::fs::remove_file(&path);
    }

    /// **Issue #192**, memory-only default preserved: with no state file
    /// configured the behaviour is byte-identical to before.
    #[test]
    fn without_a_state_file_nothing_is_persisted() {
        let mut ctx = NefContext::new();
        ctx.init(16, 16);
        let sub = NefMonitoringSubscription::new("af-1", "T", "https://af/n", "{}");
        ctx.subscription_insert(sub).expect("insert still works");
        assert_eq!(ctx.subscription_count(), 1, "memory behaviour unchanged");
        // There is no file to assert about, which IS the property: persist()
        // returns early on a disabled store.
    }

    /// **Issue #192 / #66.** An unreadable snapshot is an ERROR at startup, not a
    /// silent empty boot -- and the file is left intact for recovery.
    #[test]
    fn a_corrupt_snapshot_fails_startup_and_survives() {
        let path = temp_state_path("corrupt");
        let original = r#"{"subscriptions": [{"id": "trunc"#;
        std::fs::write(&path, original).expect("seed");

        let mut ctx = NefContext::new();
        ctx.init(16, 16);
        let err = ctx
            .set_state_file(path.clone())
            .expect_err("a corrupt snapshot must fail rather than boot empty");
        assert!(err.to_string().contains("not valid JSON"), "got {err}");

        // A mutation must not overwrite the file the store could not read.
        let sub = NefMonitoringSubscription::new("af-1", "T", "https://af/n", "{}");
        ctx.subscription_insert(sub)
            .expect("memory insert still works");
        assert_eq!(
            std::fs::read_to_string(&path).expect("read"),
            original,
            "the unreadable snapshot must survive for recovery"
        );

        let _ = std::fs::remove_file(&path);
    }
    use super::*;

    // These tests use local `NefContext` instances (not the process-global
    // context), so they are race-free without a global test lock.

    fn ctx(max_subs: usize, max_txns: usize) -> NefContext {
        let mut context = NefContext::new();
        context.init(max_subs, max_txns);
        context
    }

    fn sub(scs_as_id: &str) -> NefMonitoringSubscription {
        NefMonitoringSubscription::new(
            scs_as_id,
            "LOCATION_REPORTING",
            "http://af.example.com:8080/notify",
            "{}",
        )
    }

    #[test]
    fn subscription_insert_find_remove_roundtrip() {
        let context = ctx(16, 16);
        let s = sub("af-001");
        let id = s.id.clone();

        context.subscription_insert(s).expect("insert");
        assert_eq!(context.subscription_count(), 1);

        let found = context.subscription_find(&id).expect("find");
        assert_eq!(found.scs_as_id, "af-001");
        assert_eq!(found.monitoring_type, "LOCATION_REPORTING");
        assert!(found.southbound.is_none());

        let removed = context.subscription_remove(&id).expect("remove");
        assert_eq!(removed.id, id);
        assert_eq!(context.subscription_count(), 0);
        assert!(context.subscription_find(&id).is_none());
    }

    #[test]
    fn subscription_cap_is_enforced() {
        let context = ctx(1, 1);
        context
            .subscription_insert(sub("af-a"))
            .expect("first insert fits");
        let err = context
            .subscription_insert(sub("af-b"))
            .expect_err("second insert must hit the cap");
        assert_eq!(err, NefContextError::MaxSubscriptionsReached);
        assert_eq!(err.cause(), "MAX_SUBSCRIPTIONS_REACHED");
        assert_eq!(context.subscription_count(), 1);
    }

    #[test]
    fn transaction_cap_is_enforced() {
        let context = ctx(1, 1);
        context
            .transaction_insert(NefTriggerTransaction::new("af-a", "TRIGGERED", "{}"))
            .expect("first insert fits");
        let err = context
            .transaction_insert(NefTriggerTransaction::new("af-a", "TRIGGERED", "{}"))
            .expect_err("second insert must hit the cap");
        assert_eq!(err, NefContextError::MaxTransactionsReached);
        assert_eq!(context.transaction_count(), 1);
    }

    #[test]
    fn transaction_insert_and_find() {
        let context = ctx(4, 4);
        let txn = NefTriggerTransaction::new("af-trig", "TRIGGERED", r#"{"msisdn":"123"}"#);
        let id = txn.id.clone();
        context.transaction_insert(txn).expect("insert");
        let found = context.transaction_find(&id).expect("find");
        assert_eq!(found.scs_as_id, "af-trig");
        assert_eq!(found.delivery_result, "TRIGGERED");
    }

    #[test]
    fn generated_ids_are_unique() {
        let a = sub("af");
        let b = sub("af");
        assert_ne!(a.id, b.id);
    }

    #[test]
    fn init_guards_reinit_and_fini_clears() {
        let mut context = NefContext::new();
        assert!(!context.is_initialized());
        context.init(8, 8);
        assert!(context.is_initialized());
        // Re-init is a guarded no-op (caps unchanged).
        context.init(1, 1);
        context.subscription_insert(sub("af-1")).expect("insert");
        context
            .subscription_insert(sub("af-2"))
            .expect("caps kept from first init");

        context.fini();
        assert!(!context.is_initialized());
        assert_eq!(context.subscription_count(), 0);
    }

    #[test]
    fn uninitialized_context_rejects_inserts() {
        // max caps default to 0 before init, so inserts are rejected.
        let context = NefContext::new();
        let err = context.subscription_insert(sub("af")).expect_err("cap 0");
        assert_eq!(err, NefContextError::MaxSubscriptionsReached);
    }

    #[test]
    fn southbound_producer_strings() {
        assert_eq!(SouthboundProducer::Amf.as_str(), "AMF");
        assert_eq!(SouthboundProducer::Udm.as_str(), "UDM");
    }

    #[test]
    fn error_details_are_stable() {
        assert_eq!(
            NefContextError::MaxTransactionsReached.cause(),
            "MAX_TRANSACTIONS_REACHED"
        );
        assert_eq!(NefContextError::LockPoisoned.cause(), "INTERNAL");
        assert!(!NefContextError::MaxSubscriptionsReached.detail().is_empty());
    }
}
