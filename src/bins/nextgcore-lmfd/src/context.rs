//! LMF Context Management
//!
//! Location Management Function context (TS 23.273)
//! Includes NRPPa (NR Positioning Protocol A) support

use nextgcore_sbi::callback_auth::CallbackToken;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};

use crate::positioning::{
    rtt_ns_to_range_m, solve_aoa, solve_ecid, solve_multi_rtt, solve_tdoa, AoaObservation,
    RttObservation, TdoaObservation, TrpCoord, TrpRegistry,
};

/// Current Unix time in whole seconds (0 when the clock is before the epoch).
pub fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Positioning method (TS 23.273 6.1)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PositioningMethod {
    /// Enhanced Cell ID
    Ecid,
    /// Observed Time Difference of Arrival
    Otdoa,
    /// NR-based positioning (DL-TDOA, UL-TDOA, DL-AoD, UL-AoA, Multi-RTT)
    NrBased,
    /// GNSS (Global Navigation Satellite System)
    Gnss,
    /// WLAN-based
    Wlan,
    /// Bluetooth-based
    Bluetooth,
    /// Barometric pressure sensor
    Sensor,
}

/// NRPPa positioning method detail for NR-based
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NrPositioningMethod {
    DlTdoa,
    UlTdoa,
    DlAoD,
    UlAoA,
    MultiRtt,
}

/// Location estimate
#[derive(Debug, Clone, Default)]
pub struct LocationEstimate {
    /// Latitude in degrees (-90 to 90)
    pub latitude: f64,
    /// Longitude in degrees (-180 to 180)
    pub longitude: f64,
    /// Altitude in meters
    pub altitude: Option<f64>,
    /// Horizontal accuracy in meters
    pub horizontal_accuracy: f64,
    /// Vertical accuracy in meters
    pub vertical_accuracy: Option<f64>,
    /// Positioning method used
    pub method_used: Option<String>,
    /// Timestamp (NTP)
    pub timestamp: u64,
}

/// NRPPa measurement request
#[derive(Debug, Clone)]
pub struct NrppaMeasurementRequest {
    /// Request ID
    pub request_id: u64,
    /// Target UE AMF UE NGAP ID
    pub amf_ue_ngap_id: u64,
    /// Positioning method requested
    pub method: PositioningMethod,
    /// NR positioning sub-method (if NR-based)
    pub nr_method: Option<NrPositioningMethod>,
    /// Target gNB ID
    pub gnb_id: Option<String>,
    /// QoS class (response time requirement)
    pub qos_class: PositioningQos,
    /// State
    pub state: MeasurementState,
}

/// Measurement state
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MeasurementState {
    #[default]
    Pending,
    InProgress,
    Completed,
    Failed,
}

/// NRPPa measurement report from gNB
#[derive(Debug, Clone)]
pub struct NrppaMeasurementReport {
    /// Request ID this report responds to
    pub request_id: u64,
    /// Measurement results (cell-specific)
    pub cell_measurements: Vec<CellMeasurement>,
    /// Computed location estimate
    pub location: Option<LocationEstimate>,
}

/// Cell-level measurement for positioning
#[derive(Debug, Clone)]
pub struct CellMeasurement {
    /// Cell global ID (NR CGI)
    pub nr_cgi: String,
    /// Reference Signal Received Power (dBm)
    pub rsrp: Option<i16>,
    /// Reference Signal Received Quality (dB)
    pub rsrq: Option<i16>,
    /// Timing advance, as an NR Timing Advance command `T_A` (TS 38.213
    /// §4.2, ranged at μ = 1). Only the debug JSON route fills it; the wire
    /// adapters fill `ecid_rtt_ns`.
    pub timing_advance: Option<u32>,
    /// The E-CID timing term as a round trip, in ns (#832). It is decoded from its
    /// own report mapping, where the old code passed the raw report value on as
    /// an NR TA command:
    /// - E-UTRA TADV Type 1 or Type 2 (NRPPa, TS 36.133 §10.3);
    /// - the NR TADV (NRPPa `NR-TADV`, TS 38.133 §13.5.1, #859);
    /// - the E-UTRA UE Rx–Tx (LPP, TS 36.133 §9.1.9.3).
    ///
    /// It is the serving cell's round trip only, never a Multi-RTT range.
    pub ecid_rtt_ns: Option<f64>,
    /// The width of the report bin `ecid_rtt_ns` is the midpoint of, in ns, from the
    /// same mapping call (#865 review). `None` from the debug route, whose value
    /// is exact.
    pub ecid_rtt_width_ns: Option<f64>,
    /// Angle of Arrival (degrees)
    pub aoa: Option<f64>,
    /// Round-trip time (nanoseconds)
    pub rtt_ns: Option<u64>,
    /// NR DL-TDOA reference-signal time difference vs the DL-PRS reference TRP
    /// (nanoseconds, SIGNED; the reference TRP itself reports 0). TS 37.355.
    pub rstd_ns: Option<f64>,
    /// The DL-PRS ID of the reference TRP that `rstd_ns` is relative to, for an
    /// LPP DL-TDOA measurement. Reports with different references are rebased
    /// onto each other before they are solved together (#824 review).
    pub rstd_reference: Option<u8>,
    /// UE Rx–Tx time difference against this TRP (TS 38.215 §5.1.30), signed
    /// nanoseconds: the UE half of a Multi-RTT measurement (LPP
    /// `nr-UE-RxTxTimeDiff-r16`). Not an RTT on its own (#713).
    pub ue_rx_tx_ns: Option<f64>,
    /// gNB Rx–Tx time difference at this TRP (TS 38.215 §5.2.3), signed
    /// nanoseconds: the gNB half of a Multi-RTT measurement (NRPPa
    /// `gNB-RxTxTimeDiff`, TS 38.455). `RTT = ue_rx_tx_ns + gnb_rx_tx_ns`
    /// (TS 38.305 §8.10).
    pub gnb_rx_tx_ns: Option<f64>,
    /// When the Rx–Tx half was measured: the UE's `nr-TimeStamp-r16` (TS 37.355)
    /// for `ue_rx_tx_ns`, the gNB's `TimeStamp` (TS 38.455) for `gnb_rx_tx_ns`.
    /// The two halves of one TRP pair only when these are close (#807).
    pub meas_time: Option<crate::nrppa_positioning::SlotTime>,
    /// The DL-PRS ID (TS 37.355 `dl-PRS-ID-r16`, 0..255) the measurement was made
    /// on, when it is an LPP NR measurement. `nr_cgi` keys by PCI when the UE gave
    /// one; this is the fallback key `prs-<id>` a registry may hold instead (#714).
    pub dl_prs_id: Option<u8>,
    /// The measurement is of an E-UTRA cell (LPP `ECID-SignalMeasurementInformation`,
    /// or an NRPPa E-CID report whose serving cell is an E-UTRA CGI). It decides
    /// whether an E-CID fix is reported as `ECID` or `NR_ECID` (TS 29.572, #715).
    pub eutra: bool,
    /// The NR E-CID report values of an NRPPa E-CID report (NR-TADV, UE Rx-Tx Time
    /// Difference, SS/CSI RSRP and RSRQ, AoA NR; TS 38.455 §9.2.5), as reported
    /// (#859). The adapter has already mapped them into `ecid_rtt_ns`, `rsrp`,
    /// `rsrq` and `aoa` (TS 38.133); the solver reads those, not this. `None` when
    /// none was reported.
    pub nr_ecid: Option<crate::nrppa_uplink::NrEcidReport>,
}

/// #859: a Value Timing Advance NR among `cells` that gave no timing term: the
/// open-ended TIME_ADVANCE_7690 (`TADV ≥ 3150848 T_c`, TS 38.133 Table
/// 13.5.1-1). The NRPPa cell can be anywhere in a joint session's measurements
/// (the LPP leg often comes first), so every cell is looked at.
fn unranged_nr_tadv(cells: &[CellMeasurement]) -> Option<u16> {
    cells.iter().find_map(|c| {
        let v = c.nr_ecid.as_ref()?.nr_tadv?;
        c.ecid_rtt_ns.is_none().then_some(v)
    })
}

/// Positioning QoS requirements
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PositioningQos {
    #[default]
    BestEffort,
    /// Response within 1 second
    LowLatency,
    /// High accuracy (<10m)
    HighAccuracy,
    /// Emergency (E911 compliant)
    Emergency,
}

/// Default of `--position-reuse-secs`.
pub const DEFAULT_POSITION_REUSE_SECS: u64 = 5;

/// UE location context
#[derive(Debug, Clone)]
pub struct UeLocationContext {
    /// SUPI
    pub supi: String,
    /// AMF UE NGAP ID
    pub amf_ue_ngap_id: u64,
    /// The serving cell named by the request `last_location` answered
    /// ([`crate::nlmf::InputData::serving_cell`]); empty when unknown
    pub serving_cell: String,
    /// Last known location
    pub last_location: Option<LocationEstimate>,
    /// The location this UE had BEFORE `last_location` (#104).
    ///
    /// Kept because velocity needs two fixes: these solvers produce position
    /// only (no Doppler), so a single fix has no velocity, and `velocityRequested`
    /// could never be honoured against a store that remembered one. Set by
    /// [`LmfContext::ue_location_update`] when it displaces an existing fix.
    pub previous_location: Option<LocationEstimate>,
    /// Active measurement request ID
    pub active_measurement: Option<u64>,
    /// When `last_location` was stored, for [`LmfContext::ue_locations_reap`].
    pub stored_at: std::time::Instant,
}

/// Periodic-reporting parameters for a deferred LDR (A8, TS 29.572
/// `PeriodicEventInfo` — `reportingAmount`, `reportingInterval` seconds, optional
/// `reportingIntervalMs`). A `Copy` mirror kept in `context` so `LdrContext`
/// stays independent of the `nlmf` serde models.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeriodicReporting {
    /// `ReportingAmount` (TS 29.572, yaml:2083) — number of periodic reports.
    pub reporting_amount: u32,
    /// `ReportingInterval` (TS 29.572, yaml:2089) — interval in **seconds**.
    pub reporting_interval_secs: u32,
    /// `ReportingIntervalMs` (TS 29.572, yaml:2095) — interval in
    /// **milliseconds** (1..999) when a sub-second cadence is requested.
    pub reporting_interval_ms: Option<u32>,
}

/// Registered deferred/periodic/triggered LDR session context (lmfd#1).
/// Keyed by `ldrReference` in `ldr_sessions`; created on `determine-location`
/// or `location-context-transfer`; removed by `cancel-location`.
#[derive(Debug, Clone)]
pub struct LdrContext {
    /// The `ldrReference` that identifies this session (TS 29.572 §6.1.4.2.2).
    pub ldr_reference: String,
    /// `LdrType` enum value (UE_AVAILABLE/PERIODIC/ENTERING_INTO_AREA/…).
    pub ldr_type: String,
    /// HGMLC callback URI for EventNotify (TS 29.572 §6.1.5).
    pub hgmlc_callback_uri: Option<String>,
    /// Target SUPI when known.
    pub supi: Option<String>,
    /// A8: periodic-reporting parameters, present only for `ldrType == PERIODIC`
    /// with a `periodicEventInfo` IE. Drives the EventNotify trigger scheduler.
    pub periodic_event_info: Option<PeriodicReporting>,
    /// #2077: the verified NF instance that created it (DetermineLocation) or
    /// transferred it here (LocationContextTransfer); only it may replace or
    /// cancel it. `None` when made without a verified identity (under `dev`).
    pub owner: Option<String>,
}

/// A stored LDR with the number of the activation that stored it.
#[derive(Debug)]
struct StoredLdr {
    activation: u64,
    ldr: LdrContext,
}

/// An LDR that is stored but not confirmed to its consumer yet (#3088). Ends in
/// [`LmfContext::ldr_activate`] or [`LmfContext::ldr_abandon`].
#[derive(Debug)]
pub struct LdrActivation {
    ldr_reference: String,
    activation: u64,
    /// The LDR it replaced, put back when the activation fails.
    replaced: Option<StoredLdr>,
}

/// Outcome of a pending network-induced positioning procedure (Wave-6 A2,
/// TS 23.273 §6.11.2 5GC-MT-LR). Delivered on the session's completion
/// channel by [`LmfContext::measurement_report`] (fed by the A4 N1/N2 notify
/// callbacks or the A1-relayed NRPPa uplink).
#[derive(Debug, Clone)]
pub enum PositioningOutcome {
    /// A REAL measurement-derived fix (from the geometric solvers only —
    /// never the heuristic placeholder).
    Fix(LocationEstimate),
    /// A report arrived but the solver could not produce a fix
    /// (→ 500 `POSITIONING_FAILED`, TS 29.572 Table 6.1.7.3-1).
    SolverFailed,
    /// The serving gNB refused the only measurement asked for (#3090).
    GnbRefused,
}

/// A pending DetermineLocation correlation session (Wave-6 A2).
///
/// Registered BEFORE the outbound Namf `N1N2MessageTransfer` POST so an
/// uplink report can never race the registration. Indexed by
/// `lcsCorrelationId` (TS 29.572 CorrelationID, 1..255 chars) AND by the LPP
/// `transactionNumber` (TS 37.355 §6.1; wrap-around means the transaction
/// index is last-writer-wins — `lcsCorrelationId` stays unique).
pub struct PositioningSession {
    /// Minted LCS correlation identifier (UUID, TS 29.572 CorrelationID).
    pub lcs_correlation_id: String,
    /// LPP transaction number of the RequestLocationInformation we sent.
    pub lpp_transaction: u8,
    /// Target SUPI when known.
    pub supi: Option<String>,
    /// The UE context the session's N1N2 traffic goes through (the SUPI, else
    /// the GPSI or PEI); only notifications on that UE's subscription act on it
    /// (#1518).
    pub ue_context_id: Option<String>,
    /// The UE's serving cell, as the request named it; empty when it did not.
    serving_cell: String,
    /// The measurement-store request id measurements are reported against.
    pub request_id: u64,
    /// Session creation instant (timeout bookkeeping).
    pub created_at: std::time::Instant,
    /// Where this session's NRPPa leg went (#515): the serving AMF and UE context
    /// the E-CID Measurement Initiation was relayed through, so an ERROR
    /// INDICATION for the gNB's report can go back the same way.
    pub nrppa_peer: Option<NrppaPeer>,
    /// The measurement legs this session waits for (#715, #807). LPP always; the
    /// NRPPa legs once they are solicited.
    expected_legs: Vec<MeasurementLeg>,
    /// The legs that have reported.
    reported_legs: Vec<MeasurementLeg>,
    /// Every measurement the reported legs carried, solved together.
    accumulated: Vec<CellMeasurement>,
    /// One-shot completion channel to the awaiting DetermineLocation handler.
    sender: Option<tokio::sync::oneshot::Sender<PositioningOutcome>>,
    /// The DL-PRS IDs this session's assistance data assigned, with the registry
    /// key of the TRP each names (#911). A measurement on one of them is keyed by
    /// its TRP, whatever PCI it carries.
    dl_prs_keys: HashMap<u8, String>,
    /// The DL-PRS assistance data delivered in this session, for a UE that asks
    /// for it again (#3099).
    dl_prs_assistance: Option<nextgcore_lpp_gen::generated::NR_DL_PRS_AssistanceData_r16>,
    /// The sequence number of the next LPP message to the UE (#3091; TS 37.355
    /// §4.3.2). It ends with the session, as the received one does.
    lpp_next_sequence: u8,
    /// The sequence number of the last LPP message from the UE.
    lpp_received_sequence: Option<u8>,
}

/// One source of measurements for a positioning session (#715, #807).
///
/// A fix may need more than one: an NR E-CID fix takes the serving cell from the
/// UE's LPP report and its timing term from the gNB's NRPPa E-CID measurement
/// (#834 review), and a Multi-RTT range is the UE's Rx–Tx half (LPP) plus the
/// gNB's (NRPPa Measurement, #807). Each leg arrives in its own notification, so the session collects
/// them and solves once every expected leg has reported, or when the response-time
/// budget runs out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MeasurementLeg {
    /// The UE's LPP `ProvideLocationInformation`.
    Lpp,
    /// The serving gNB's NRPPa E-CID measurement.
    NrppaEcid,
    /// The gNB Rx–Tx halves of the NRPPa Measurement procedure, from every
    /// measured gNB, reported together by `multi_rtt` (TS 38.455 §8.5.1).
    NrppaTrp,
}

/// The registry key of TRP `trp_id` of `node` (#911): one per TRP, so a TRP
/// that shares its PCI with another is still told apart.
pub fn trp_key(node: &crate::site_config::NgRanNode, trp_id: u16) -> String {
    format!("trp-{}{}-{:x}-{trp_id}", node.mcc, node.mnc, node.gnb_id)
}

/// `cell` keyed by the TRP its DL-PRS ID names, when that ID is one of `keys`
/// (#911). The UE names a TRP of the assistance data by the DL-PRS ID it was
/// given; the PCI it may also report can be another TRP's.
fn keyed_by_dl_prs(mut cell: CellMeasurement, keys: &HashMap<u8, String>) -> CellMeasurement {
    if let Some(key) = cell.dl_prs_id.and_then(|id| keys.get(&id)) {
        cell.nr_cgi = key.clone();
    }
    cell
}

/// [`multi_rtt_observations`], for the #911 tests outside this module.
#[cfg(test)]
pub(crate) fn multi_rtt_observations_for_test(
    measurements: &[CellMeasurement],
    registry: &TrpRegistry,
) -> Vec<RttObservation> {
    multi_rtt_observations(measurements, registry)
}

/// An LPP Capability Transfer in flight (#906).
struct CapabilityExchange {
    supi: String,
    lpp_transaction: u8,
    /// Everyone waiting on the answer: the request that started the exchange and
    /// any concurrent request for the same UE that joined it.
    waiters: Vec<tokio::sync::oneshot::Sender<()>>,
}

/// A UE's capability report, as kept (#998).
#[derive(Debug, Clone, Copy)]
struct UeCapabilities {
    class: crate::codec_glue::UeLppCapability,
    ecid: crate::codec_glue::EcidFlavours,
    nr: crate::codec_glue::NrMethods,
    at: std::time::Instant,
}

/// A Capability Transfer the UE did not answer (#998).
struct UnansweredExchange {
    supi: String,
    lpp_transaction: u8,
    at: std::time::Instant,
}

/// How long a capability report is used (#998): a day. After that it is asked
/// for again, so a SIM moved to another device, or a UE whose capabilities
/// changed, is not positioned on what the old one said, and the store does not
/// grow without bound.
pub const CAPABILITY_MAX_AGE: std::time::Duration = std::time::Duration::from_secs(24 * 3600);

/// How long a UE that left a `RequestCapabilities` unanswered is not asked again
/// (#906). Five minutes: long enough that a UE without LPP capability support
/// does not cost every request a capability wait, short enough that a UE that
/// was briefly unreachable is asked again soon.
pub const CAPABILITY_RETRY: std::time::Duration = std::time::Duration::from_secs(300);

/// An NRPPa exchange waiting for its answer (#807).
struct NrppaWaiter {
    sender: tokio::sync::oneshot::Sender<Vec<u8>>,
    /// The session of a UE-associated exchange; `None` for a non-UE one.
    session: Option<String>,
    /// The UE context that session positions, resolved when the waiter is
    /// registered (#1518): only a notification on that UE's subscription answers
    /// a UE-associated exchange. `None` for a non-UE exchange, or when the session
    /// is unknown (then nothing answers it).
    ue_context_id: Option<String>,
}

/// The most measurements one positioning session accumulates (#834 review). A
/// session's legs carry tens of cells; this bounds a peer that repeats notifies.
pub const MAX_SESSION_MEASUREMENTS: usize = 512;

/// Whether `cells` already give an E-UTRA E-CID fix (#834 review MINOR 4).
fn eutra_ecid_fix(cells: &[CellMeasurement], registry: &TrpRegistry) -> bool {
    !registry.is_empty()
        && try_real_solve(cells, registry).is_some_and(|f| {
            f.method_used.as_deref() == Some(crate::nlmf::positioning_method::ECID)
        })
}

/// What a leg's report did to its session.
#[derive(Debug, Clone)]
pub enum LegProgress {
    /// Every expected leg is in; the session was solved and completed.
    Completed(Option<LocationEstimate>),
    /// The session waits for more legs.
    Waiting,
    /// No pending session has this request id.
    NoSession,
}

/// Cloneable lookup view of a [`PositioningSession`] (the completion channel
/// is not cloneable and stays in the store).
#[derive(Debug, Clone)]
pub struct PositioningSessionInfo {
    pub lcs_correlation_id: String,
    pub lpp_transaction: u8,
    pub supi: Option<String>,
    pub ue_context_id: Option<String>,
    pub request_id: u64,
    pub nrppa_peer: Option<NrppaPeer>,
}

/// The most AMF notification subscriptions this LMF holds at once (#1518): one
/// per (AMF, UE) positioned, plus one non-UE NRPPa subscription per AMF. Beyond
/// it the oldest is evicted and unsubscribed.
pub const MAX_AMF_SUBSCRIPTIONS: usize = 4096;

/// Which of this LMF's AMF notification callbacks a notification arrived at
/// (#1518).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotifyKind {
    /// N1MessageNotify (TS 29.518 §5.2.2.3.5): `n1NotifyCallbackUri`.
    N1,
    /// N2InfoNotify (TS 29.518 §5.2.2.3.6) and NonUeN2InfoNotify (§5.2.2.4.4):
    /// `n2NotifyCallbackUri`.
    N2,
}

/// The subscription a notification's token belongs to (#1518).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotifyOwner {
    /// The UE context of an N1N2MessageSubscribe; `None` for the non-UE NRPPa
    /// subscription.
    pub ue_context_id: Option<String>,
}

impl NotifyOwner {
    /// The owner of a non-UE NRPPa subscription (NonUeN2InfoSubscribe).
    pub fn non_ue() -> Self {
        Self {
            ue_context_id: None,
        }
    }

    /// The owner of a UE's N1N2 subscription.
    pub fn ue(ue_context_id: &str) -> Self {
        Self {
            ue_context_id: Some(ue_context_id.to_string()),
        }
    }

    /// Whether a notification on this subscription may act for the UE context
    /// `ue_context_id`: only for its own UE.
    pub fn serves(&self, ue_context_id: Option<&str>) -> bool {
        self.ue_context_id.is_some() && self.ue_context_id.as_deref() == ue_context_id
    }
}

/// One of this LMF's notification subscriptions on an AMF (#1518).
#[derive(Debug, Clone)]
pub struct AmfSubscription {
    /// The AMF's id for it; `None` while the create is in flight.
    pub subscription_id: Option<String>,
    /// The AMF it is held on.
    pub amf: crate::namf_client::DiscoveredAmf,
    /// The UE context of an N1N2MessageSubscribe; `None` for the non-UE NRPPa one.
    pub ue_context_id: Option<String>,
    /// The token in its `n1NotifyCallbackUri` (UE subscriptions only).
    pub n1_token: Option<CallbackToken>,
    /// The token in its `n2NotifyCallbackUri`.
    pub n2_token: CallbackToken,
    /// Start order, for evicting the oldest.
    seq: u64,
    /// The store key of the subscription this one is created to replace (#3084).
    replaces: Option<String>,
    /// When it was replaced and its unsubscribe began.
    retired_at: Option<std::time::Instant>,
}

/// How long the tokens of a replaced subscription are still admitted (#3084), for
/// a notification the AMF sent on it just before it was unsubscribed.
const RETIRED_SUBSCRIPTION_GRACE: std::time::Duration = std::time::Duration::from_secs(30);

impl AmfSubscription {
    /// Whether it was replaced so long ago that its tokens are refused.
    fn is_over(&self) -> bool {
        self.retired_at
            .is_some_and(|t| t.elapsed() >= RETIRED_SUBSCRIPTION_GRACE)
    }
}

/// The start order of [`AmfSubscription`]s.
static AMF_SUBSCRIPTION_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// The tokens minted for a subscription being created (#1518), for its URIs.
#[derive(Debug, Clone)]
pub struct SubscriptionStart {
    pub n1_token: Option<CallbackToken>,
    pub n2_token: CallbackToken,
    /// Which start of its key this is, so a late commit or abandon cannot act on
    /// a later subscription of the same key.
    pub seq: u64,
}

/// The serving AMF and UE context an NRPPa exchange is relayed through.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NrppaPeer {
    pub amf: crate::namf_client::DiscoveredAmf,
    pub ue_context_id: String,
}

/// LMF Context
pub struct LmfContext {
    /// UE location contexts (SUPI -> context)
    ue_locations: RwLock<HashMap<String, UeLocationContext>>,
    /// Active measurement requests (request_id -> request)
    measurements: RwLock<HashMap<u64, NrppaMeasurementRequest>>,
    /// Measurement reports (request_id -> report)
    reports: RwLock<HashMap<u64, NrppaMeasurementReport>>,
    /// Next measurement request ID
    next_request_id: AtomicUsize,
    /// Maximum concurrent measurements: positionings in progress, and the debug
    /// routes' requests
    max_measurements: usize,
    /// How many seconds a stored position may answer a new request (#3083).
    position_reuse_secs: std::sync::atomic::AtomicU64,
    /// Supported positioning methods
    supported_methods: Vec<PositioningMethod>,
    /// Context initialized
    initialized: AtomicBool,
    /// Cell coordinate registry (NR-CGI -> geodetic coord) for the real solvers.
    /// Populated via [`LmfContext::set_cell_coord`] from config or tests.
    /// Empty means unconfigured; real solvers fall back to the heuristic placeholder.
    cell_registry: RwLock<HashMap<String, TrpCoord>>,

    /// Position and coverage radius (m) of the NR cells that the Cell ID method
    /// may use, by [`crate::nlmf::InputData::serving_cell`] (#3085).
    serving_cell_areas: RwLock<HashMap<String, (TrpCoord, f64)>>,

    /// What each UE reported in its last LPP `ProvideCapabilities` (#103, #834
    /// review, #906), keyed by SUPI. Absent means no report, which
    /// `UeLppCapability::Unknown` is distinct from `EcidOnly` precisely to
    /// express. An entry older than [`CAPABILITY_MAX_AGE`] counts as absent
    /// (#998).
    ue_capabilities: RwLock<HashMap<String, UeCapabilities>>,
    /// LPP Capability Transfers in flight (#906, TS 37.355 §5.1.1), keyed by the
    /// lcsCorrelationId their `RequestCapabilities` was sent with.
    capability_exchanges: RwLock<HashMap<String, CapabilityExchange>>,
    /// Capability Transfers a UE left unanswered, keyed by their
    /// lcsCorrelationId, for [`CAPABILITY_RETRY`] (#906, #998). A UE in here is
    /// not asked again, and a late answer is still found by the request's
    /// correlation or transaction.
    capability_unanswered: RwLock<HashMap<String, UnansweredExchange>>,
    /// Registered deferred/periodic/triggered LDR sessions (ldrReference -> ctx). lmfd#1.
    ldr_sessions: RwLock<HashMap<String, StoredLdr>>,
    /// The number of the next LDR activation.
    ldr_next_activation: std::sync::atomic::AtomicU64,
    /// A8: running EventNotify trigger tasks (ldrReference -> abort handle). A
    /// PERIODIC LDR spawns a tokio interval task whose `AbortHandle` is stored
    /// here so `cancel-location` and `fini` can stop it (no task leaks on
    /// cancel or shutdown). Only ever taken alone (no lock-order inversion).
    ldr_tasks: RwLock<HashMap<String, (u64, tokio::task::AbortHandle)>>,
    /// Pending DetermineLocation sessions keyed by lcsCorrelationId (A2).
    /// Lock discipline: the session maps below are only ever taken ONE at a
    /// time (acquire → mutate → drop before the next) so no lock ordering
    /// exists to invert (nf-context-lock-deadlocks sweep convention).
    positioning_sessions: RwLock<HashMap<String, PositioningSession>>,
    /// LPP transactionNumber -> lcsCorrelationId (last-writer-wins on wrap).
    positioning_txn_index: RwLock<HashMap<u8, String>>,
    /// Measurement-store request_id -> lcsCorrelationId.
    positioning_request_index: RwLock<HashMap<u64, String>>,
    /// This LMF's notification subscriptions on AMFs (TS 29.518 §5.2.2.3.3
    /// N1N2MessageSubscribe, §5.2.2.4.2 NonUeN2InfoSubscribe), keyed by
    /// "host:port|ueContextId" (or "host:port|non-ue-nrppa"), with the callback
    /// tokens their URIs carry (#1518). In memory only, and capped at
    /// [`MAX_AMF_SUBSCRIPTIONS`].
    amf_subscriptions: RwLock<HashMap<String, AmfSubscription>>,
    /// Advertised base URI for our A4 notify callback routes
    /// (e.g. `http://10.0.0.5:7816`), set at startup from the SBI bind args.
    callback_base: RwLock<Option<String>>,
    /// Our NF instance id (servingLMFIdentification, TS 29.518).
    nf_instance_id: RwLock<Option<String>>,
    /// UP-location subscriptions (`up-subscriptions`, TS 29.572 §6.1.4.8),
    /// keyed by the LMF-minted `subscriptionId` (#104).
    ///
    /// `up-subscribe` used to mint a UUID, echo the body and store NOTHING, and
    /// `up-unsubscribe` ignored the id and always answered 204 — so a consumer
    /// deleting a subscription that never existed was told it succeeded, and a
    /// subscribed consumer's state was unretrievable. Fabricated success in both
    /// directions.
    /// #1865: each with the verified NF Instance ID of the consumer that
    /// created it, the only one that may delete it (`None` under `dev` with no
    /// verified identity).
    up_subscriptions: RwLock<HashMap<String, (crate::nlmf::UpSubscription, Option<String>)>>,
    /// UP-location configurations (`configure-up`, TS 29.572 §6.1.4.7), keyed by
    /// the UE identity the configuration is for (`supi`, else `gpsi`) — #104.
    /// Previously validated and discarded.
    up_configs: RwLock<HashMap<String, crate::nlmf::UpConfig>>,
    /// `Nlmf_DataExposure` subscriptions (TS 29.572 §5.4), keyed by the
    /// LMF-minted `subscriptionId` (#104). The whole service was absent before.
    /// #1865: each with its creator's verified NF Instance ID, as
    /// [`Self::up_subscriptions`].
    exposure_subscriptions: RwLock<
        HashMap<
            String,
            (
                crate::broadcast_exposure::LmfDataExposureSubscription,
                Option<String>,
            ),
        >,
    >,
    /// NRPPa exchanges awaiting their answer, keyed by `(procedure code,
    /// NRPPATransactionID)` (#807). The uplink notify hands a matching
    /// SUCCESSFUL/UNSUCCESSFUL OUTCOME to the waiter instead of the E-CID path.
    /// Taken alone, like every map here.
    nrppa_waiters: RwLock<HashMap<(u8, u16), NrppaWaiter>>,
    /// The NG-RAN nodes the Multi-RTT gNB half is measured on
    /// (`lmf.positioning.ngRanNodes`, #807).
    ng_ran_nodes: RwLock<Vec<crate::site_config::NgRanNode>>,
    /// What each of those nodes said about its TRPs (TS 38.455 §8.2.8), per node.
    trp_info: RwLock<
        Vec<(
            crate::site_config::NgRanNode,
            crate::nrppa_positioning::TrpInfo,
        )>,
    >,
    /// When each node last failed TRP Information Exchange (#903 review): it is
    /// not asked again for [`TRP_INFORMATION_RETRY`], so a silent node does not
    /// cost every request a timeout.
    trp_info_failed: RwLock<HashMap<crate::site_config::NgRanNode, std::time::Instant>>,
    /// When each node's TRP Information was last recorded (#990 review).
    trp_info_at: RwLock<HashMap<crate::site_config::NgRanNode, std::time::Instant>>,
    /// The DL-PRS ID this LMF assigned each TRP (#911), for the life of the
    /// process, so a TRP keeps its ID across sessions.
    dl_prs_ids: RwLock<HashMap<(crate::site_config::NgRanNode, u16), u8>>,
}

/// How long a node that failed TRP Information Exchange is left alone.
pub const TRP_INFORMATION_RETRY: std::time::Duration = std::time::Duration::from_secs(60);

/// How long a node's TRP Information is used before it is asked for again
/// (#990 review): an hour. A TRP's PRS configuration or surveyed position can
/// change with the node's configuration, and the assistance data and the
/// `trp-…` positions are built from it.
pub const TRP_INFORMATION_MAX_AGE: std::time::Duration = std::time::Duration::from_secs(3600);

impl LmfContext {
    pub fn new() -> Self {
        Self {
            ue_locations: RwLock::new(HashMap::new()),
            measurements: RwLock::new(HashMap::new()),
            reports: RwLock::new(HashMap::new()),
            next_request_id: AtomicUsize::new(1),
            max_measurements: 0,
            position_reuse_secs: std::sync::atomic::AtomicU64::new(DEFAULT_POSITION_REUSE_SECS),
            supported_methods: vec![
                PositioningMethod::Ecid,
                PositioningMethod::Otdoa,
                PositioningMethod::NrBased,
                PositioningMethod::Gnss,
            ],
            initialized: AtomicBool::new(false),
            cell_registry: RwLock::new(HashMap::new()),
            serving_cell_areas: RwLock::new(HashMap::new()),
            ue_capabilities: RwLock::new(HashMap::new()),
            capability_exchanges: RwLock::new(HashMap::new()),
            capability_unanswered: RwLock::new(HashMap::new()),
            up_subscriptions: RwLock::new(HashMap::new()),
            up_configs: RwLock::new(HashMap::new()),
            exposure_subscriptions: RwLock::new(HashMap::new()),
            ldr_sessions: RwLock::new(HashMap::new()),
            ldr_next_activation: std::sync::atomic::AtomicU64::new(1),
            ldr_tasks: RwLock::new(HashMap::new()),
            positioning_sessions: RwLock::new(HashMap::new()),
            positioning_txn_index: RwLock::new(HashMap::new()),
            positioning_request_index: RwLock::new(HashMap::new()),
            amf_subscriptions: RwLock::new(HashMap::new()),
            callback_base: RwLock::new(None),
            nf_instance_id: RwLock::new(None),
            nrppa_waiters: RwLock::new(HashMap::new()),
            ng_ran_nodes: RwLock::new(Vec::new()),
            trp_info: RwLock::new(Vec::new()),
            trp_info_failed: RwLock::new(HashMap::new()),
            trp_info_at: RwLock::new(HashMap::new()),
            dl_prs_ids: RwLock::new(HashMap::new()),
        }
    }

    pub fn init(&mut self, max_measurements: usize) {
        if self.initialized.load(Ordering::SeqCst) {
            return;
        }
        self.max_measurements = max_measurements;
        self.initialized.store(true, Ordering::SeqCst);
        log::info!("LMF context initialized with max {max_measurements} concurrent measurements");
    }

    pub fn fini(&mut self) {
        if !self.initialized.load(Ordering::SeqCst) {
            return;
        }
        if let Ok(mut locs) = self.ue_locations.write() {
            locs.clear();
        }
        if let Ok(mut meas) = self.measurements.write() {
            meas.clear();
        }
        if let Ok(mut reps) = self.reports.write() {
            reps.clear();
        }
        if let Ok(mut ldrs) = self.ldr_sessions.write() {
            ldrs.clear();
        }
        // A8: abort every running EventNotify trigger task so no periodic
        // producer outlives the LMF (shutdown-token discipline).
        if let Ok(mut tasks) = self.ldr_tasks.write() {
            for (_ref, (_, handle)) in tasks.drain() {
                handle.abort();
            }
        }
        // Dropping the sessions drops their completion senders, so any
        // still-awaiting DetermineLocation handler unblocks with a recv error.
        if let Ok(mut s) = self.positioning_sessions.write() {
            s.clear();
        }
        if let Ok(mut t) = self.positioning_txn_index.write() {
            t.clear();
        }
        if let Ok(mut r) = self.positioning_request_index.write() {
            r.clear();
        }
        if let Ok(mut a) = self.amf_subscriptions.write() {
            a.clear();
        }
        self.initialized.store(false, Ordering::SeqCst);
        log::info!("LMF context finalized");
    }

    pub fn is_initialized(&self) -> bool {
        self.initialized.load(Ordering::SeqCst)
    }

    pub fn supported_methods(&self) -> &[PositioningMethod] {
        &self.supported_methods
    }

    // ---- #104: UP-location subscriptions and configurations ------------------

    /// Store a UP-location subscription, bound to `owner` (#1865), under a
    /// freshly minted id; returns the id.
    pub fn up_subscription_insert(
        &self,
        sub: crate::nlmf::UpSubscription,
        owner: Option<String>,
    ) -> Option<String> {
        let mut subs = self.up_subscriptions.write().ok()?;
        let id = uuid::Uuid::new_v4().to_string();
        subs.insert(id.clone(), (sub, owner));
        Some(id)
    }

    /// The stored subscription for `id`, if any.
    pub fn up_subscription_find(&self, id: &str) -> Option<crate::nlmf::UpSubscription> {
        self.up_subscriptions
            .read()
            .ok()?
            .get(id)
            .map(|(s, _)| s.clone())
    }

    /// #1865: the owner of UP-location subscription `id`: `None` when the id
    /// is unknown, `Some(None)` when it is ownerless.
    pub fn up_subscription_owner(&self, id: &str) -> Option<Option<String>> {
        self.up_subscriptions
            .read()
            .ok()?
            .get(id)
            .map(|(_, o)| o.clone())
    }

    /// Remove a UP-location subscription. `None` when the id is unknown, which is
    /// what lets `up-unsubscribe` answer 404 instead of a fabricated 204.
    pub fn up_subscription_remove(&self, id: &str) -> Option<crate::nlmf::UpSubscription> {
        self.up_subscriptions
            .write()
            .ok()?
            .remove(id)
            .map(|(s, _)| s)
    }

    pub fn up_subscription_count(&self) -> usize {
        self.up_subscriptions.read().map(|s| s.len()).unwrap_or(0)
    }

    /// Record a UP-location configuration for a UE, keyed by `supi` else `gpsi`.
    /// Returns the key used, so the caller can log what it stored against.
    pub fn up_config_store(&self, config: crate::nlmf::UpConfig) -> Option<String> {
        let key = config.supi.clone().or_else(|| config.gpsi.clone())?;
        self.up_configs.write().ok()?.insert(key.clone(), config);
        Some(key)
    }

    /// The stored UP configuration for a UE identity.
    pub fn up_config_find(&self, ue_id: &str) -> Option<crate::nlmf::UpConfig> {
        self.up_configs.read().ok()?.get(ue_id).cloned()
    }

    // ---- #104: Nlmf_DataExposure subscriptions -------------------------------

    /// Store a data-exposure subscription, bound to `owner` (#1865), under a
    /// freshly minted id.
    pub fn exposure_subscription_insert(
        &self,
        sub: crate::broadcast_exposure::LmfDataExposureSubscription,
        owner: Option<String>,
    ) -> Option<String> {
        let mut subs = self.exposure_subscriptions.write().ok()?;
        let id = uuid::Uuid::new_v4().to_string();
        subs.insert(id.clone(), (sub, owner));
        Some(id)
    }

    pub fn exposure_subscription_find(
        &self,
        id: &str,
    ) -> Option<crate::broadcast_exposure::LmfDataExposureSubscription> {
        self.exposure_subscriptions
            .read()
            .ok()?
            .get(id)
            .map(|(s, _)| s.clone())
    }

    /// #1865: the owner of data-exposure subscription `id`: `None` when the id
    /// is unknown, `Some(None)` when it is ownerless.
    pub fn exposure_subscription_owner(&self, id: &str) -> Option<Option<String>> {
        self.exposure_subscriptions
            .read()
            .ok()?
            .get(id)
            .map(|(_, o)| o.clone())
    }

    /// Replace an existing subscription (the PATCH result). `false` when the id is
    /// unknown, so a modify cannot create a resource at a consumer-chosen id.
    pub fn exposure_subscription_replace(
        &self,
        id: &str,
        sub: crate::broadcast_exposure::LmfDataExposureSubscription,
    ) -> bool {
        let Ok(mut subs) = self.exposure_subscriptions.write() else {
            return false;
        };
        // The replacement keeps the subscription's owner (#1865).
        let Some(entry) = subs.get_mut(id) else {
            return false;
        };
        entry.0 = sub;
        true
    }

    #[cfg(test)]
    pub fn exposure_subscription_count(&self) -> usize {
        self.exposure_subscriptions
            .read()
            .map(|s| s.len())
            .unwrap_or(0)
    }

    pub fn exposure_subscription_remove(
        &self,
        id: &str,
    ) -> Option<crate::broadcast_exposure::LmfDataExposureSubscription> {
        self.exposure_subscriptions
            .write()
            .ok()?
            .remove(id)
            .map(|(s, _)| s)
    }

    /// Is a real positioning measurement source wired (#104)?
    ///
    /// `/capabilities` used to hardcode `nrppaSupported: true` and
    /// `nlsInterfaceSupported: true` while the mainline measure-location path
    /// answered `403 LOCATION_MEASUREMENT_UNKNOWN` for want of one — so an
    /// interop partner selected a method that then failed at request time.
    ///
    /// "Wired" means this LMF has cell/TRP coordinates to solve against: without
    /// them the solvers fall back to a heuristic placeholder and the measurement
    /// path cannot produce a real fix. That makes the advertised flag a function
    /// of configuration rather than a constant, which is the honesty the issue
    /// asks for.
    pub fn measurement_source_available(&self) -> bool {
        self.cell_registry
            .read()
            .map(|r| !r.is_empty())
            .unwrap_or(false)
    }

    /// Create a measurement request (NLs: AMF -> LMF). `None` when
    /// `max_measurements` are in progress. A positioning session's entry goes with
    /// the session ([`Self::positioning_session_take`]); a debug route's has no
    /// session, so its finished entries are dropped here, once the store is full.
    pub fn measurement_request(
        &self,
        amf_ue_ngap_id: u64,
        method: PositioningMethod,
        nr_method: Option<NrPositioningMethod>,
        gnb_id: Option<String>,
        qos: PositioningQos,
    ) -> Option<NrppaMeasurementRequest> {
        let mut measurements = self.measurements.write().ok()?;

        if measurements.len() >= self.max_measurements {
            measurements.retain(|_, m| m.state != MeasurementState::Completed);
            // Lock order as in `measurement_report`: measurements, then reports.
            if let Ok(mut reports) = self.reports.write() {
                reports.retain(|id, _| measurements.contains_key(id));
            }
        }
        if measurements.len() >= self.max_measurements {
            log::error!(
                "Maximum concurrent measurements [{}] reached",
                self.max_measurements
            );
            return None;
        }

        let request_id = self.next_request_id.fetch_add(1, Ordering::SeqCst) as u64;
        let request = NrppaMeasurementRequest {
            request_id,
            amf_ue_ngap_id,
            method,
            nr_method,
            gnb_id,
            qos_class: qos,
            state: MeasurementState::Pending,
        };

        measurements.insert(request_id, request.clone());
        log::info!(
            "Measurement request created: id={request_id} method={method:?} ue_ngap_id={amf_ue_ngap_id}"
        );
        Some(request)
    }

    /// Process a measurement report (NRPPa: gNB -> LMF via AMF).
    ///
    /// A2: when the report belongs to a pending DetermineLocation session
    /// (request_id indexed by [`Self::positioning_session_register`]), the
    /// session is completed with a **strict** outcome: only a real-solver fix
    /// yields [`PositioningOutcome::Fix`]; anything else maps to
    /// [`PositioningOutcome::SolverFailed`] (→ 500 `POSITIONING_FAILED`).
    ///
    /// A7 (lmfd-11): the runtime path NEVER fabricates coordinates. The return
    /// value and the stored [`NrppaMeasurementReport::location`] are exactly the
    /// real-solver fix ([`try_real_solve`]) or `None` — the old heuristic
    /// `compute_location_placeholder` lat/lon 0.0 fallback has been removed from
    /// the runtime path entirely (it now lives under `#[cfg(test)]`). `None`
    /// means "no location fix could be solved" and every caller treats it as
    /// no-fix (debug routes → 404; the MT-LR session → `SolverFailed` → 500).
    pub fn measurement_report(
        &self,
        request_id: u64,
        cell_measurements: Vec<CellMeasurement>,
    ) -> Option<LocationEstimate> {
        // Build the registry snapshot while holding only the cell_registry read
        // lock; drop it before acquiring the write locks below to avoid deadlock.
        let registry = self.build_trp_registry();
        let unranged_nr_tadv = unranged_nr_tadv(&cell_measurements);

        // Scope the store locks so the session completion below runs lock-free.
        let strict_fix = {
            let mut measurements = self.measurements.write().ok()?;
            let mut reports = self.reports.write().ok()?;

            let measurement = measurements.get_mut(&request_id)?;
            measurement.state = MeasurementState::Completed;

            // Real geometric solve (None on empty registry / no solvable set).
            // A7: no placeholder fallback — an unsolvable report yields no fix.
            let strict_fix = if cell_measurements.is_empty() || registry.is_empty() {
                None
            } else {
                try_real_solve(&cell_measurements, &registry)
            };

            let report = NrppaMeasurementReport {
                request_id,
                cell_measurements,
                location: strict_fix.clone(),
            };

            reports.insert(request_id, report);
            strict_fix
        };

        match &strict_fix {
            Some(location) => log::info!(
                "Measurement report processed: id={request_id} method={} accuracy={:.1}m",
                location.method_used.as_deref().unwrap_or("unknown"),
                location.horizontal_accuracy
            ),
            None => {
                log::info!(
                    "Measurement report processed: id={request_id} — no location fix solvable \
                     (empty TRP registry or no solvable measurement set); reporting no fix"
                );
                if let Some(v) = unranged_nr_tadv {
                    log::warn!(
                        "Measurement report {request_id}: the gNB reported Value Timing Advance \
                         NR {v}, the open-ended TADV ≥ 3150848 T_c (TS 38.133 §13.5.1), so it \
                         gives no E-CID timing term (#859)"
                    );
                }
            }
        }

        // A2: complete a pending DetermineLocation session (if any) with the
        // strict outcome — a real fix, else SolverFailed (never a placeholder).
        let outcome = match strict_fix.clone() {
            Some(fix) => PositioningOutcome::Fix(fix),
            None => PositioningOutcome::SolverFailed,
        };
        self.positioning_session_complete_by_request(request_id, outcome);

        strict_fix
    }

    /// Get measurement by request ID
    pub fn measurement_find(&self, request_id: u64) -> Option<NrppaMeasurementRequest> {
        self.measurements.read().ok()?.get(&request_id).cloned()
    }

    /// Get report by request ID
    pub fn report_find(&self, request_id: u64) -> Option<NrppaMeasurementReport> {
        self.reports.read().ok()?.get(&request_id).cloned()
    }

    /// Set how long a stored position may answer a new request; 0 is never.
    pub fn set_position_reuse_secs(&self, secs: u64) {
        self.position_reuse_secs.store(secs, Ordering::Relaxed);
    }

    pub fn position_reuse_secs(&self) -> u64 {
        self.position_reuse_secs.load(Ordering::Relaxed)
    }

    /// Store/update UE location, its serving cell unknown
    pub fn ue_location_update(&self, supi: &str, location: LocationEstimate) -> bool {
        self.ue_location_update_in_cell(supi, location, String::new())
    }

    /// Store/update UE location, measured while `cell` served the UE
    pub fn ue_location_update_in_cell(
        &self,
        supi: &str,
        location: LocationEstimate,
        cell: String,
    ) -> bool {
        if let Ok(mut locs) = self.ue_locations.write() {
            if let Some(ctx) = locs.get_mut(supi) {
                // #104: the displaced fix becomes `previous_location`, giving the
                // two-fix history a velocity can be derived from. Only ever
                // displaced by a NEWER fix, so `previous` is older than `last`.
                ctx.previous_location = ctx.last_location.take();
                ctx.last_location = Some(location);
                ctx.serving_cell = cell;
                ctx.stored_at = std::time::Instant::now();
                return true;
            }
            locs.insert(
                supi.to_string(),
                UeLocationContext {
                    supi: supi.to_string(),
                    amf_ue_ngap_id: 0,
                    serving_cell: cell,
                    last_location: Some(location),
                    previous_location: None,
                    active_measurement: None,
                    stored_at: std::time::Instant::now(),
                },
            );
            return true;
        }
        false
    }

    /// Get UE location
    pub fn ue_location_get(&self, supi: &str) -> Option<UeLocationContext> {
        self.ue_locations.read().ok()?.get(supi).cloned()
    }

    /// Remove the positions of UEs that got no new one for `max_age` (#3083).
    /// Returns how many.
    pub fn ue_locations_reap(&self, max_age: std::time::Duration) -> usize {
        let Ok(mut locs) = self.ue_locations.write() else {
            return 0;
        };
        let before = locs.len();
        locs.retain(|_, l| l.stored_at.elapsed() < max_age);
        before - locs.len()
    }

    /// Return the target UE's stored **per-SUPI** location fix, or `None`.
    ///
    /// A2: this replaces the retired `latest_location` global newest-report
    /// fallback, which could serve a fix computed for a DIFFERENT UE on the
    /// DetermineLocation MT-LR path. Only the UE's own stored fix (with a
    /// real horizontal accuracy > 0) is ever returned; the caller MUST NOT
    /// fabricate a location when this is `None`.
    ///
    /// With it, the serving cell it was measured in (#3083); empty when unknown.
    pub fn stored_fix(&self, supi: &str) -> Option<(LocationEstimate, String)> {
        let ue = self.ue_location_get(supi)?;
        let fix = ue.last_location.filter(|l| l.horizontal_accuracy > 0.0)?;
        Some((fix, ue.serving_cell))
    }

    pub fn measurement_count(&self) -> usize {
        self.measurements.read().map(|m| m.len()).unwrap_or(0)
    }

    // -----------------------------------------------------------------------
    // LDR session store (lmfd#1): deferred/periodic/triggered LDR contexts
    // -----------------------------------------------------------------------

    /// #2077: store `ldr` unless an LDR with its reference exists and `refuse`
    /// refuses its caller against that LDR's owner. The check and the insert are
    /// one critical section, so two callers racing on one reference cannot both
    /// pass a check made before either inserted. `Err` carries the refusal and
    /// nothing changed.
    ///
    /// The caller ends the returned activation with [`Self::ldr_activate`] or
    /// [`Self::ldr_abandon`].
    pub fn register_ldr_unless<R>(
        &self,
        ldr: LdrContext,
        refuse: impl FnOnce(Option<&str>) -> Option<R>,
    ) -> Result<LdrActivation, Option<R>> {
        let Ok(mut l) = self.ldr_sessions.write() else {
            return Err(None);
        };
        if let Some(existing) = l.get(&ldr.ldr_reference) {
            if let Some(refused) = refuse(existing.ldr.owner.as_deref()) {
                return Err(Some(refused));
            }
        }
        let ldr_reference = ldr.ldr_reference.clone();
        let activation = self.ldr_next_activation.fetch_add(1, Ordering::Relaxed);
        let replaced = l.insert(ldr_reference.clone(), StoredLdr { activation, ldr });
        Ok(LdrActivation {
            ldr_reference,
            activation,
            replaced,
        })
    }

    /// #3088: the activation succeeded. Ends the reporting of the LDR it
    /// replaced and starts its own: `start` spawns the task, given the number to
    /// end it with ([`Self::ldr_finish`]). `false`, and nothing starts, when the
    /// LDR was cancelled or replaced meanwhile.
    pub fn ldr_activate(
        &self,
        pending: LdrActivation,
        start: impl FnOnce(u64) -> Option<tokio::task::AbortHandle>,
    ) -> bool {
        // Held until the task is recorded, so a cancel cannot come in between.
        let Ok(l) = self.ldr_sessions.write() else {
            return false;
        };
        if l.get(&pending.ldr_reference).map(|s| s.activation) != Some(pending.activation) {
            return false;
        }
        let Ok(mut tasks) = self.ldr_tasks.write() else {
            return false;
        };
        if let Some((_, old)) = tasks.remove(&pending.ldr_reference) {
            old.abort();
        }
        if let Some(handle) = start(pending.activation) {
            tasks.insert(pending.ldr_reference, (pending.activation, handle));
        }
        true
    }

    /// #3088: the activation failed. Removes its LDR and puts back the one it
    /// replaced, unless that one's reporting has ended meanwhile.
    pub fn ldr_abandon(&self, pending: LdrActivation) {
        let Ok(mut l) = self.ldr_sessions.write() else {
            return;
        };
        if l.get(&pending.ldr_reference).map(|s| s.activation) != Some(pending.activation) {
            return;
        }
        l.remove(&pending.ldr_reference);
        let Some(replaced) = pending.replaced else {
            return;
        };
        let reports = self.ldr_tasks.read().is_ok_and(|t| {
            t.get(&pending.ldr_reference)
                .is_some_and(|(activation, _)| *activation == replaced.activation)
        });
        if reports || replaced.ldr.periodic_event_info.is_none() {
            l.insert(pending.ldr_reference, replaced);
        }
    }

    /// #2077: [`Self::cancel_ldr`] unless `refuse` refuses the caller against the
    /// LDR's owner, checked under the same lock as the removal. `Ok(false)` when
    /// there is no such LDR; `Err` carries the refusal and nothing changed.
    pub fn cancel_ldr_unless<R>(
        &self,
        ldr_reference: &str,
        refuse: impl FnOnce(Option<&str>) -> Option<R>,
    ) -> Result<bool, R> {
        {
            let Ok(mut l) = self.ldr_sessions.write() else {
                return Ok(false);
            };
            let Some(existing) = l.get(ldr_reference) else {
                return Ok(false);
            };
            if let Some(refused) = refuse(existing.ldr.owner.as_deref()) {
                return Err(refused);
            }
            l.remove(ldr_reference);
        }
        if let Ok(mut tasks) = self.ldr_tasks.write() {
            if let Some((_, handle)) = tasks.remove(ldr_reference) {
                handle.abort();
            }
        }
        Ok(true)
    }

    /// Remove an LDR session by `ldrReference`.
    /// Returns `true` if the session existed (it was cancelled), `false` if not
    /// found (→ caller should return 403 LOCATION_SESSION_UNKNOWN).
    /// Used by `cancel-location` (TS 29.572 §6.1.4.3.2).
    ///
    /// A8: also aborts any running EventNotify trigger task for the session so a
    /// PERIODIC producer stops immediately on cancel (wire `cancel` to abort).
    pub fn cancel_ldr(&self, ldr_reference: &str) -> bool {
        let existed = if let Ok(mut l) = self.ldr_sessions.write() {
            l.remove(ldr_reference).is_some()
        } else {
            false
        };
        // Abort the trigger task regardless of `existed` (idempotent).
        if let Ok(mut tasks) = self.ldr_tasks.write() {
            if let Some((_, handle)) = tasks.remove(ldr_reference) {
                handle.abort();
            }
        }
        existed
    }

    /// Look up an LDR session by `ldrReference`. Returns a clone, or `None`.
    pub fn ldr_find(&self, ldr_reference: &str) -> Option<LdrContext> {
        let l = self.ldr_sessions.read().ok()?;
        l.get(ldr_reference).map(|s| s.ldr.clone())
    }

    /// A8: the trigger task of `activation` ends (normal reporting-amount
    /// exhaustion or an auto-cancel after repeated GMLC POST failure): removes
    /// the LDR session and its task handle WITHOUT aborting. An LDR that took
    /// over the reference meanwhile stays. Distinct from [`Self::cancel_ldr`],
    /// which aborts a still-running task from the outside.
    pub fn ldr_finish(&self, ldr_reference: &str, activation: u64) {
        if let Ok(mut l) = self.ldr_sessions.write() {
            if l.get(ldr_reference).map(|s| s.activation) == Some(activation) {
                l.remove(ldr_reference);
            }
        }
        if let Ok(mut tasks) = self.ldr_tasks.write() {
            if tasks.get(ldr_reference).map(|(a, _)| *a) == Some(activation) {
                tasks.remove(ldr_reference);
            }
        }
    }

    /// A8: number of running EventNotify trigger tasks (test/observability).
    pub fn ldr_task_count(&self) -> usize {
        self.ldr_tasks.read().map(|t| t.len()).unwrap_or(0)
    }

    /// A8/#104: is a trigger task armed for this `ldrReference`?
    ///
    /// The per-key form of [`Self::ldr_task_count`]. Needed because #104's
    /// context-transfer criterion is about ONE LDR's trigger resuming, and a count
    /// cannot distinguish "this LDR was re-armed" from "some other test's LDR is
    /// still ticking".
    pub fn ldr_task_is_running(&self, ldr_reference: &str) -> bool {
        self.ldr_tasks
            .read()
            .map(|t| t.contains_key(ldr_reference))
            .unwrap_or(false)
    }

    // -----------------------------------------------------------------------
    // A2: pending DetermineLocation positioning-session store (TS 23.273
    // §6.11.2 correlation; TS 29.572 CorrelationID; TS 37.355 transactionID).
    // -----------------------------------------------------------------------

    /// Register a pending positioning session BEFORE the outbound Namf
    /// N1N2MessageTransfer POST. Mints the `lcsCorrelationId` (UUID — 36
    /// chars, inside the TS 29.572 CorrelationID 1..255 bound) and returns it
    /// with the completion receiver the DetermineLocation handler awaits.
    /// The transaction index is last-writer-wins on `u8` wrap; uniqueness is
    /// carried by the correlation id.
    pub fn positioning_session_register(
        &self,
        supi: Option<String>,
        lpp_transaction: u8,
        request_id: u64,
    ) -> (String, tokio::sync::oneshot::Receiver<PositioningOutcome>) {
        let ue_context_id = supi.clone();
        self.positioning_session_register_for(ue_context_id, supi, lpp_transaction, request_id)
    }

    /// [`Self::positioning_session_register`] for a session whose N1N2 traffic
    /// goes through the UE context `ue_context_id` (#1518), which differs from the
    /// SUPI when the target is named by GPSI or PEI.
    pub fn positioning_session_register_for(
        &self,
        ue_context_id: Option<String>,
        supi: Option<String>,
        lpp_transaction: u8,
        request_id: u64,
    ) -> (String, tokio::sync::oneshot::Receiver<PositioningOutcome>) {
        let corr = uuid::Uuid::new_v4().to_string();
        let (tx, rx) = tokio::sync::oneshot::channel();
        let session = PositioningSession {
            lcs_correlation_id: corr.clone(),
            lpp_transaction,
            supi,
            ue_context_id,
            serving_cell: String::new(),
            request_id,
            created_at: std::time::Instant::now(),
            nrppa_peer: None,
            expected_legs: vec![MeasurementLeg::Lpp],
            reported_legs: Vec::new(),
            accumulated: Vec::new(),
            sender: Some(tx),
            dl_prs_keys: HashMap::new(),
            dl_prs_assistance: None,
            lpp_next_sequence: 0,
            lpp_received_sequence: None,
        };
        if let Ok(mut s) = self.positioning_sessions.write() {
            s.insert(corr.clone(), session);
        }
        if let Ok(mut t) = self.positioning_txn_index.write() {
            t.insert(lpp_transaction, corr.clone());
        }
        if let Ok(mut r) = self.positioning_request_index.write() {
            r.insert(request_id, corr.clone());
        }
        (corr, rx)
    }

    /// Remove a session from all three maps, and its measurement-store entry and
    /// report (#3082). Every end of a session goes through here: completed,
    /// expired or reaped. Returns the removed session.
    fn positioning_session_take(&self, corr: &str) -> Option<PositioningSession> {
        let session = self.positioning_sessions.write().ok()?.remove(corr)?;
        if let Ok(mut t) = self.positioning_txn_index.write() {
            if t.get(&session.lpp_transaction).map(String::as_str) == Some(corr) {
                t.remove(&session.lpp_transaction);
            }
        }
        if let Ok(mut r) = self.positioning_request_index.write() {
            r.remove(&session.request_id);
        }
        // The measurement first: `measurement_report` stores a report only while
        // it holds the measurement, so none can be added after this.
        if let Ok(mut m) = self.measurements.write() {
            m.remove(&session.request_id);
        }
        if let Ok(mut r) = self.reports.write() {
            r.remove(&session.request_id);
        }
        Some(session)
    }

    /// Complete (and remove) a pending session by `lcsCorrelationId`, firing
    /// its completion channel with `outcome`. On a real fix the estimate is
    /// also cached as the UE's stored fix with a REAL capture timestamp so a
    /// later request can honour `ageOfLocationEstimate`. Returns `false` when
    /// no such session exists (fail-closed: unknown correlations are never
    /// ingested globally).
    pub fn positioning_session_complete(&self, corr: &str, outcome: PositioningOutcome) -> bool {
        let Some(mut session) = self.positioning_session_take(corr) else {
            return false;
        };
        if let (PositioningOutcome::Fix(fix), Some(supi)) = (&outcome, session.supi.as_ref()) {
            let mut cached = fix.clone();
            cached.timestamp = unix_now();
            self.ue_location_update_in_cell(supi, cached, session.serving_cell.clone());
        }
        if let Some(tx) = session.sender.take() {
            // A dropped receiver just means the waiter timed out first.
            let _ = tx.send(outcome);
        }
        true
    }

    /// The serving gNB refused its E-CID measurement for session `corr` (#3090):
    /// a session that waits for nothing else ends. Returns whether it did.
    pub fn positioning_session_refused_by_gnb(&self, corr: &str) -> bool {
        let alone = self.positioning_sessions.read().is_ok_and(|s| {
            s.get(corr)
                .is_some_and(|s| s.expected_legs == [MeasurementLeg::NrppaEcid])
        });
        alone && self.positioning_session_complete(corr, PositioningOutcome::GnbRefused)
    }

    /// Complete a pending session by measurement-store `request_id`
    /// (the [`Self::measurement_report`] ingest path).
    pub fn positioning_session_complete_by_request(
        &self,
        request_id: u64,
        outcome: PositioningOutcome,
    ) -> bool {
        let corr = self
            .positioning_request_index
            .read()
            .ok()
            .and_then(|r| r.get(&request_id).cloned());
        match corr {
            Some(corr) => self.positioning_session_complete(&corr, outcome),
            None => false,
        }
    }

    /// Expire (remove) a pending session without firing its channel — the
    /// waiter already timed out (→ 504 `UNREACHABLE_USER`). Returns `true`
    /// when a session was removed.
    pub fn positioning_session_expire(&self, corr: &str) -> bool {
        self.positioning_session_take(corr).is_some()
    }

    /// Look up a pending session by `lcsCorrelationId` (A4 correlation).
    pub fn positioning_session_find(&self, corr: &str) -> Option<PositioningSessionInfo> {
        self.positioning_sessions
            .read()
            .ok()?
            .get(corr)
            .map(|s| PositioningSessionInfo {
                lcs_correlation_id: s.lcs_correlation_id.clone(),
                lpp_transaction: s.lpp_transaction,
                supi: s.supi.clone(),
                ue_context_id: s.ue_context_id.clone(),
                request_id: s.request_id,
                nrppa_peer: s.nrppa_peer.clone(),
            })
    }

    /// Record the serving cell the request named (#3083): the position is stored
    /// with it.
    pub fn positioning_session_set_serving_cell(&self, corr: &str, cell: String) {
        if let Ok(mut sessions) = self.positioning_sessions.write() {
            if let Some(session) = sessions.get_mut(corr) {
                session.serving_cell = cell;
            }
        }
    }

    /// Record where a session's NRPPa leg was relayed (#515).
    pub fn positioning_session_set_nrppa_peer(&self, corr: &str, peer: NrppaPeer) {
        if let Ok(mut sessions) = self.positioning_sessions.write() {
            if let Some(session) = sessions.get_mut(corr) {
                session.nrppa_peer = Some(peer);
            }
        }
    }

    /// Record the DL-PRS IDs session `corr`'s assistance data assigned (#911).
    /// Call it once the assistance data has been delivered, and before the
    /// location request is sent: a UE that never got the data names TRPs by its
    /// posSIBs' IDs, and the report cannot arrive before the request.
    pub fn positioning_session_set_dl_prs_keys(&self, corr: &str, keys: HashMap<u8, String>) {
        if let Ok(mut sessions) = self.positioning_sessions.write() {
            if let Some(session) = sessions.get_mut(corr) {
                session.dl_prs_keys = keys;
            }
        }
    }

    /// The sequence number for the next LPP message to the UE in location session
    /// `corr` (#3091; TS 37.355 §4.3.2). A session this LMF keeps no state for (a
    /// Capability Transfer, MO-LR assistance data) has one message: 0.
    pub fn lpp_next_sequence(&self, corr: &str) -> u8 {
        let Ok(mut sessions) = self.positioning_sessions.write() else {
            return 0;
        };
        sessions.get_mut(corr).map_or(0, |s| {
            let n = s.lpp_next_sequence;
            s.lpp_next_sequence = n.wrapping_add(1);
            n
        })
    }

    /// Record that a message with `sequence` arrived in session `corr`, and say
    /// whether it repeats the last one (#3091; TS 37.355 §4.3.2: "it shall be
    /// discarded"). A message without a sequence number is not checked.
    pub fn lpp_is_duplicate(&self, corr: &str, sequence: Option<u8>) -> bool {
        let (Some(n), Ok(mut sessions)) = (sequence, self.positioning_sessions.write()) else {
            return false;
        };
        sessions
            .get_mut(corr)
            .is_some_and(|s| s.lpp_received_sequence.replace(n) == Some(n))
    }

    /// Keep the DL-PRS assistance data delivered in session `corr` (#3099).
    pub fn positioning_session_set_dl_prs_assistance(
        &self,
        corr: &str,
        data: nextgcore_lpp_gen::generated::NR_DL_PRS_AssistanceData_r16,
    ) {
        if let Ok(mut sessions) = self.positioning_sessions.write() {
            if let Some(session) = sessions.get_mut(corr) {
                session.dl_prs_assistance = Some(data);
            }
        }
    }

    /// The DL-PRS assistance data delivered in session `corr`, if any.
    pub fn positioning_session_dl_prs_assistance(
        &self,
        corr: &str,
    ) -> Option<nextgcore_lpp_gen::generated::NR_DL_PRS_AssistanceData_r16> {
        self.positioning_sessions
            .read()
            .ok()?
            .get(corr)?
            .dl_prs_assistance
            .clone()
    }

    /// Add `leg` to the legs session `corr` waits for. Call it BEFORE the leg is
    /// solicited, so its report cannot arrive first and find the session complete.
    pub fn positioning_session_expect_leg(&self, corr: &str, leg: MeasurementLeg) {
        if let Ok(mut sessions) = self.positioning_sessions.write() {
            if let Some(s) = sessions.get_mut(corr) {
                if !s.expected_legs.contains(&leg) {
                    s.expected_legs.push(leg);
                }
            }
        }
    }

    /// Stop waiting for `leg` (its solicitation failed). When every other leg has
    /// already reported, the session is solved now.
    pub fn positioning_session_withdraw_leg(&self, corr: &str, leg: MeasurementLeg) -> LegProgress {
        let ready = {
            let Ok(mut sessions) = self.positioning_sessions.write() else {
                return LegProgress::NoSession;
            };
            let Some(s) = sessions.get_mut(corr) else {
                return LegProgress::NoSession;
            };
            if s.reported_legs.contains(&leg) {
                return LegProgress::Waiting;
            }
            s.expected_legs.retain(|l| *l != leg);
            Self::all_legs_in(s).then(|| (s.request_id, s.accumulated.clone()))
        };
        match ready {
            Some((request_id, cells)) => {
                LegProgress::Completed(self.measurement_report(request_id, cells))
            }
            None => LegProgress::Waiting,
        }
    }

    fn all_legs_in(s: &PositioningSession) -> bool {
        !s.reported_legs.is_empty() && s.expected_legs.iter().all(|l| s.reported_legs.contains(l))
    }

    /// Report one leg's measurements for the session with measurement-store
    /// `request_id` (#715, #807).
    ///
    /// The measurements are added to the session's. When every expected leg has
    /// reported, all of them are solved together ([`Self::measurement_report`]) and
    /// the session completes. Until then nothing is solved, so a leg that arrives
    /// first (an NR E-CID LPP report with no timing term, a UE-only Multi-RTT
    /// report) can no longer end the session as `SolverFailed` before the leg that
    /// completes it arrives. A leg that reports twice adds its measurements again;
    /// the solvers count each TRP once.
    ///
    /// With no pending session (it already ended, or the request id is not a
    /// session's) nothing is solved and `NoSession` is returned; every caller
    /// resolves the session before reporting a leg (#834 review).
    ///
    /// Bounded: a session holds at most [`MAX_SESSION_MEASUREMENTS`]; more are
    /// dropped and logged. And for a BestEffort or LowLatency request, an E-UTRA
    /// E-CID fix from the LPP leg alone (its UE Rx–Tx is a timing term) completes
    /// the session at once, so a silent gNB does not cost the whole budget; the
    /// NRPPa leg would only refine it. That trial solve runs outside the sessions
    /// lock.
    pub fn measurement_leg_report(
        &self,
        request_id: u64,
        leg: MeasurementLeg,
        cells: Vec<CellMeasurement>,
    ) -> LegProgress {
        let corr = self
            .positioning_request_index
            .read()
            .ok()
            .and_then(|r| r.get(&request_id).cloned());
        let Some(corr) = corr else {
            return LegProgress::NoSession;
        };
        // Taken before the sessions lock, which is held alone.
        let registry = self.build_trp_registry();
        // #907 review: the early E-UTRA E-CID solve trades the gNB's refinement
        // for latency, which a high-accuracy or emergency request does not want.
        let early_solve_allowed = self.measurement_find(request_id).is_some_and(|m| {
            matches!(
                m.qos_class,
                PositioningQos::BestEffort | PositioningQos::LowLatency
            )
        });
        let mut early: Option<Vec<CellMeasurement>> = None;
        let ready = {
            let Ok(mut sessions) = self.positioning_sessions.write() else {
                return LegProgress::NoSession;
            };
            let Some(s) = sessions.get_mut(&corr) else {
                return LegProgress::NoSession;
            };
            let room = MAX_SESSION_MEASUREMENTS.saturating_sub(s.accumulated.len());
            if cells.len() > room {
                log::warn!(
                    "Positioning session {corr}: {} measurement(s) of {leg:?} dropped, the \
                     session holds its maximum of {MAX_SESSION_MEASUREMENTS}",
                    cells.len() - room
                );
            }
            let keys = &s.dl_prs_keys;
            s.accumulated.extend(
                cells
                    .into_iter()
                    .take(room)
                    .map(|c| keyed_by_dl_prs(c, keys)),
            );
            if !s.reported_legs.contains(&leg) {
                s.reported_legs.push(leg);
            }
            if Self::all_legs_in(s) {
                Some(s.accumulated.clone())
            } else if leg == MeasurementLeg::Lpp && early_solve_allowed {
                // Tried below, outside the sessions lock (#907 review).
                early = Some(s.accumulated.clone());
                None
            } else {
                log::info!(
                    "Positioning session {corr}: {leg:?} reported; waiting for {:?}",
                    s.expected_legs
                        .iter()
                        .filter(|l| !s.reported_legs.contains(l))
                        .collect::<Vec<_>>()
                );
                None
            }
        };
        if ready.is_none() {
            if let Some(cells) = early {
                if eutra_ecid_fix(&cells, &registry) {
                    return LegProgress::Completed(self.measurement_report(request_id, cells));
                }
                log::info!(
                    "Positioning session {corr}: {leg:?} reported; waiting for the other legs"
                );
            }
        }
        match ready {
            Some(cells) => LegProgress::Completed(self.measurement_report(request_id, cells)),
            None => LegProgress::Waiting,
        }
    }

    /// The response-time budget of session `corr` ran out (#807): solve with the
    /// legs that did report and complete the session. `None`, and the session left
    /// in place, when no leg reported at all, which the caller answers as
    /// unreachable. A leg that completes the session at the same moment may win;
    /// the outcome that counts is the one sent on the session's channel.
    pub fn positioning_session_solve_now(&self, corr: &str) -> Option<PositioningOutcome> {
        let (request_id, cells, missing) = {
            let sessions = self.positioning_sessions.read().ok()?;
            let s = sessions.get(corr)?;
            if s.reported_legs.is_empty() {
                return None;
            }
            let missing: Vec<MeasurementLeg> = s
                .expected_legs
                .iter()
                .copied()
                .filter(|l| !s.reported_legs.contains(l))
                .collect();
            (s.request_id, s.accumulated.clone(), missing)
        };
        log::info!(
            "Positioning session {corr}: response-time budget expired without {missing:?}; \
             solving with the legs that reported"
        );
        Some(match self.measurement_report(request_id, cells) {
            Some(fix) => PositioningOutcome::Fix(fix),
            None => PositioningOutcome::SolverFailed,
        })
    }

    /// Look up the `lcsCorrelationId` of the newest session that used LPP
    /// `transactionNumber` `txn` (A4 fallback correlation; last-writer-wins).
    pub fn positioning_session_find_by_transaction(&self, txn: u8) -> Option<String> {
        // #834 review: the 8-bit index is last-writer-wins, and a leg routed by it
        // is now merged with that session's other legs. With more than one
        // pending session on the number, which one the leg belongs to cannot be
        // told, so it is refused rather than guessed.
        let pending = self
            .positioning_sessions
            .read()
            .ok()?
            .values()
            .filter(|s| s.lpp_transaction == txn)
            .count();
        if pending > 1 {
            log::warn!(
                "LPP transaction {txn} is used by {pending} pending sessions; a leg \
                 correlated only by it is refused"
            );
            return None;
        }
        let corr = self.positioning_txn_index.read().ok()?.get(&txn).cloned();
        if corr.is_some() {
            log::warn!(
                "LPP leg correlated by its transaction number {txn} alone (no \
                 lcsCorrelationId)"
            );
        }
        corr
    }

    /// Remove the sessions older than `max_age` and their measurement-store
    /// entries (#834 review). A DetermineLocation whose client went away drops
    /// its waiter without expiring the session, which then held its slot for the
    /// life of the process. Returns how many were removed.
    pub fn positioning_session_reap(&self, max_age: std::time::Duration) -> usize {
        let stale: Vec<String> = match self.positioning_sessions.read() {
            Ok(s) => s
                .values()
                .filter(|s| s.created_at.elapsed() > max_age)
                .map(|s| s.lcs_correlation_id.clone())
                .collect(),
            Err(_) => return 0,
        };
        let mut reaped = 0;
        for corr in stale {
            if self.positioning_session_take(&corr).is_some() {
                reaped += 1;
            }
        }
        if reaped > 0 {
            log::info!("Reaped {reaped} positioning session(s) older than {max_age:?}");
        }
        reaped
    }

    /// Number of pending positioning sessions.
    pub fn positioning_session_count(&self) -> usize {
        self.positioning_sessions
            .read()
            .map(|s| s.len())
            .unwrap_or(0)
    }

    // -----------------------------------------------------------------------
    // #807: NRPPa exchanges, NG-RAN nodes and their TRPs
    // -----------------------------------------------------------------------

    /// Register a waiter for the answer to NRPPa procedure `procedure_code` sent
    /// with transaction `txn`. Register BEFORE sending. A waiter for the same pair
    /// replaces the old one, whose receiver then sees the channel closed.
    pub fn nrppa_wait(
        &self,
        procedure_code: u8,
        txn: u16,
        session: Option<&str>,
    ) -> tokio::sync::oneshot::Receiver<Vec<u8>> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        // Resolved before the waiter lock is taken: the two locks are never held
        // together.
        let ue_context_id = session
            .and_then(|corr| self.positioning_session_find(corr))
            .and_then(|info| info.ue_context_id);
        if let Ok(mut w) = self.nrppa_waiters.write() {
            w.insert(
                (procedure_code, txn),
                NrppaWaiter {
                    sender: tx,
                    session: session.map(str::to_string),
                    ue_context_id,
                },
            );
        }
        rx
    }

    /// Hand an answer, which arrived on `owner`'s subscription, to its waiter.
    /// `false` when nobody waits for it, or when the waiter belongs to a
    /// UE-associated exchange of one session and the notification names another
    /// (#903 review): the transaction id alone is not enough to bind a
    /// UE-associated answer to its session.
    ///
    /// #1518: nor is the session, which the sender names. A UE-associated answer
    /// (Positioning Information, Positioning Activation) is delivered only when it
    /// arrived on the subscription of the UE that session positions; on another
    /// UE's, or on the non-UE subscription, it is refused. A non-UE answer (TRP
    /// Information, Measurement) is accepted on any held N2 token, because the AMF
    /// relays a non-UE NRPPa answer through a UE's N1N2 subscription when the LMF
    /// holds no non-UE one (`n1n2_subscription_find_any_n2` in amfd).
    pub fn nrppa_deliver(
        &self,
        procedure_code: u8,
        txn: u16,
        notify_session: Option<&str>,
        owner: &NotifyOwner,
        pdu: Vec<u8>,
    ) -> bool {
        let waiter = {
            let Ok(mut w) = self.nrppa_waiters.write() else {
                return false;
            };
            match w.get(&(procedure_code, txn)) {
                Some(found)
                    if found.session.is_some() && found.session.as_deref() != notify_session =>
                {
                    log::warn!(
                        "NRPPa answer to procedure {procedure_code} transaction {txn} names \
                         session {notify_session:?}, not the waiting {:?}; not delivered",
                        found.session
                    );
                    return false;
                }
                Some(found)
                    if found.session.is_some() && !owner.serves(found.ue_context_id.as_deref()) =>
                {
                    log::warn!(
                        "NRPPa answer to UE-associated procedure {procedure_code} transaction \
                         {txn} arrived on another UE's subscription; not delivered"
                    );
                    return false;
                }
                Some(_) => w.remove(&(procedure_code, txn)),
                None => None,
            }
        };
        match waiter {
            Some(w) => w.sender.send(pdu).is_ok(),
            None => false,
        }
    }

    /// Drop a waiter whose exchange was abandoned (timeout, send failure).
    pub fn nrppa_unwait(&self, procedure_code: u8, txn: u16) {
        if let Ok(mut w) = self.nrppa_waiters.write() {
            w.remove(&(procedure_code, txn));
        }
    }

    /// Set the NG-RAN nodes the Multi-RTT gNB half is measured on.
    pub fn set_ng_ran_nodes(&self, nodes: Vec<crate::site_config::NgRanNode>) {
        if let Ok(mut n) = self.ng_ran_nodes.write() {
            *n = nodes;
        }
    }

    pub fn ng_ran_nodes(&self) -> Vec<crate::site_config::NgRanNode> {
        self.ng_ran_nodes
            .read()
            .map(|n| n.clone())
            .unwrap_or_default()
    }

    /// Record a node's TRP Information (TS 38.455 §8.2.8), replacing what the
    /// node said before. A TRP coordinate the registry does not hold yet is added
    /// under `pci-<pci>`, so a TRP the operator did not configure can still be
    /// ranged against. A configured coordinate is never replaced: the operator's
    /// survey is the reference, and a disagreement is logged.
    pub fn note_trp_information(
        &self,
        node: &crate::site_config::NgRanNode,
        trps: Vec<crate::nrppa_positioning::TrpInfo>,
    ) {
        // #903 review: a PCI on two TRPs (of this node or another) names neither,
        // so no coordinate is learned for it.
        let mut known = self.trp_information();
        known.retain(|(n, _)| n != node);
        let ambiguous = crate::nrppa_positioning::ambiguous_pcis(
            known.iter().map(|(_, t)| t).chain(trps.iter()),
        );
        for t in &trps {
            let (Some(pci), Some(coord)) = (t.pci, t.coord) else {
                continue;
            };
            if ambiguous.contains(&pci) {
                log::warn!("TRP {} of {node:?}: PCI {pci} is on more than one TRP; its position is not used", t.trp_id);
                continue;
            }
            let key = format!("pci-{pci}");
            let configured = self
                .cell_registry
                .read()
                .ok()
                .and_then(|r| r.get(&key).copied());
            match configured {
                None => self.set_cell_coord(key, coord),
                Some(c) if c != coord => log::warn!(
                    "TRP {} of {node:?} reports {coord:?}; the configured {key} is {c:?}, \
                     which is kept",
                    t.trp_id
                ),
                Some(_) => {}
            }
        }
        if let Ok(mut info) = self.trp_info.write() {
            info.retain(|(n, _)| n != node);
            info.extend(trps.into_iter().map(|t| (node.clone(), t)));
        }
        if let Ok(mut at) = self.trp_info_at.write() {
            at.insert(node.clone(), std::time::Instant::now());
        }
    }

    /// Whether `node`'s TRP Information is older than [`TRP_INFORMATION_MAX_AGE`]
    /// (#990 review). A node never heard from is not stale: it is unknown.
    pub fn trp_information_stale(&self, node: &crate::site_config::NgRanNode) -> bool {
        self.trp_info_at
            .read()
            .ok()
            .and_then(|a| a.get(node).copied())
            .is_some_and(|t| t.elapsed() >= TRP_INFORMATION_MAX_AGE)
    }

    /// Test-only: age `node`'s TRP Information past [`TRP_INFORMATION_MAX_AGE`].
    #[cfg(test)]
    pub fn trp_information_age_for_test(&self, node: &crate::site_config::NgRanNode) {
        if let Ok(mut at) = self.trp_info_at.write() {
            at.insert(
                node.clone(),
                std::time::Instant::now() - TRP_INFORMATION_MAX_AGE,
            );
        }
    }

    /// The DL-PRS ID of TRP `trp_id` of `node` (#911): the one it was given
    /// before, else the lowest free one. `None` once all 256 are taken
    /// (`dl-PRS-ID-r16 INTEGER (0..255)`).
    pub fn dl_prs_id_assign(
        &self,
        node: &crate::site_config::NgRanNode,
        trp_id: u16,
    ) -> Option<u8> {
        let mut ids = self.dl_prs_ids.write().ok()?;
        if let Some(id) = ids.get(&(node.clone(), trp_id)) {
            return Some(*id);
        }
        let taken: std::collections::HashSet<u8> = ids.values().copied().collect();
        let free = (0..=255u8).find(|id| !taken.contains(id))?;
        ids.insert((node.clone(), trp_id), free);
        Some(free)
    }

    /// The DL-PRS ID TRP `trp_id` of `node` was given, if any (#911).
    pub fn dl_prs_id_of(&self, node: &crate::site_config::NgRanNode, trp_id: u16) -> Option<u8> {
        self.dl_prs_ids
            .read()
            .ok()?
            .get(&(node.clone(), trp_id))
            .copied()
    }

    /// Record that `node` did not answer TRP Information Exchange.
    pub fn note_trp_information_failed(&self, node: &crate::site_config::NgRanNode) {
        if let Ok(mut f) = self.trp_info_failed.write() {
            f.insert(node.clone(), std::time::Instant::now());
        }
    }

    /// Whether `node` failed TRP Information Exchange within the retry interval.
    pub fn trp_information_backed_off(&self, node: &crate::site_config::NgRanNode) -> bool {
        self.trp_info_failed
            .read()
            .ok()
            .and_then(|f| f.get(node).copied())
            .is_some_and(|t| t.elapsed() < TRP_INFORMATION_RETRY)
    }

    /// Every known TRP with the node it belongs to.
    pub fn trp_information(
        &self,
    ) -> Vec<(
        crate::site_config::NgRanNode,
        crate::nrppa_positioning::TrpInfo,
    )> {
        self.trp_info.read().map(|t| t.clone()).unwrap_or_default()
    }

    // -----------------------------------------------------------------------
    // A2: outbound-leg bookkeeping (AMF subscription cache + self identity).
    // -----------------------------------------------------------------------

    /// The AMF's subscription id for `key` = "host:port|ueContextId", once the AMF
    /// has created it. `None` while the create is in flight or when there is none.
    pub fn amf_subscription_get(&self, key: &str) -> Option<String> {
        self.amf_subscriptions
            .read()
            .ok()?
            .get(key)
            .and_then(|s| s.subscription_id.clone())
    }

    /// Start a subscription for `key` (#1518): mint its callback tokens and hold
    /// them, so the AMF's notifications are admitted from the moment it has the
    /// URIs (it may notify before its 201 reaches this LMF). `None` when `key`
    /// has one in flight: one create per key at a time, and it serves both callers.
    ///
    /// #3084: a UE's subscription that exists is replaced, because the AMF may have
    /// dropped it with the UE context and nothing tells this LMF. The old one stays
    /// admitted while the new one is created, and comes back if that fails. The
    /// non-UE one belongs to no UE context, so it is kept (`None`).
    ///
    /// At [`MAX_AMF_SUBSCRIPTIONS`] the oldest created entry is evicted (its tokens
    /// stop being admitted) and returned, so the caller can unsubscribe it at its
    /// AMF. Entries still in flight are never evicted; when every entry is in
    /// flight the start is refused.
    pub fn amf_subscription_begin(
        &self,
        key: &str,
        amf: &crate::namf_client::DiscoveredAmf,
        ue_context_id: Option<&str>,
    ) -> Option<(SubscriptionStart, Option<AmfSubscription>)> {
        let mut subs = self.amf_subscriptions.write().ok()?;
        subs.retain(|_, s| !s.is_over());
        let mut replaces = match subs.get(key) {
            Some(s) if s.subscription_id.is_none() || ue_context_id.is_none() => return None,
            Some(s) => Some(format!("{key}#{}", s.seq)),
            None => None,
        };
        let mut evicted = None;
        if subs.len() >= MAX_AMF_SUBSCRIPTIONS {
            let oldest = subs
                .iter()
                .filter(|(_, s)| s.subscription_id.is_some())
                .min_by_key(|(_, s)| s.seq)
                .map(|(k, _)| k.clone())?;
            if oldest == key {
                replaces = None;
            }
            // A replaced one is unsubscribed already.
            evicted = subs.remove(&oldest).filter(|s| s.retired_at.is_none());
        }
        if let Some(old_key) = &replaces {
            if let Some(old) = subs.remove(key) {
                subs.insert(old_key.clone(), old);
            }
        }
        let sub = AmfSubscription {
            subscription_id: None,
            amf: amf.clone(),
            ue_context_id: ue_context_id.map(str::to_string),
            n1_token: ue_context_id.map(|_| CallbackToken::mint()),
            n2_token: CallbackToken::mint(),
            seq: AMF_SUBSCRIPTION_SEQ.fetch_add(1, Ordering::Relaxed),
            replaces,
            retired_at: None,
        };
        let start = SubscriptionStart {
            n1_token: sub.n1_token.clone(),
            n2_token: sub.n2_token.clone(),
            seq: sub.seq,
        };
        subs.insert(key.to_string(), sub);
        Some((start, evicted))
    }

    /// The AMF created the subscription `start` began for `key`: record its id.
    /// `false` when that start is no longer held (forgotten, or evicted, while the
    /// create was in flight; R8 m2): the caller then unsubscribes it at the AMF,
    /// which would otherwise go on notifying a URI that answers 404.
    pub fn amf_subscription_created(
        &self,
        key: &str,
        start: &SubscriptionStart,
        subscription_id: impl Into<String>,
    ) -> bool {
        let Ok(mut subs) = self.amf_subscriptions.write() else {
            return false;
        };
        match subs.get_mut(key) {
            Some(s) if s.seq == start.seq && s.subscription_id.is_none() => {
                s.subscription_id = Some(subscription_id.into());
                true
            }
            _ => false,
        }
    }

    /// The subscription `start` replaced for `key` (#3084), for the caller to
    /// unsubscribe, once `start`'s own is created. Its tokens are admitted for
    /// [`RETIRED_SUBSCRIPTION_GRACE`] more.
    pub fn amf_subscription_retire_replaced(
        &self,
        key: &str,
        start: &SubscriptionStart,
    ) -> Option<AmfSubscription> {
        let mut subs = self.amf_subscriptions.write().ok()?;
        let old_key = subs
            .get_mut(key)
            .filter(|s| s.seq == start.seq)?
            .replaces
            .take()?;
        let old = subs.get_mut(&old_key)?;
        old.retired_at = Some(std::time::Instant::now());
        Some(old.clone())
    }

    /// The create `start` began for `key` ended without a subscription: it
    /// failed, or the task running it was cancelled (#1518, R8 M2). Forget the
    /// entry if it is still that start's and still in flight, so the key can be
    /// subscribed again and the entry does not hold a cap slot forever. The
    /// subscription it was to replace takes its place again.
    pub fn amf_subscription_abandon(&self, key: &str, start: &SubscriptionStart) {
        if let Ok(mut subs) = self.amf_subscriptions.write() {
            if subs
                .get(key)
                .is_some_and(|s| s.seq == start.seq && s.subscription_id.is_none())
            {
                let old = subs
                    .remove(key)
                    .and_then(|s| s.replaces)
                    .and_then(|old_key| subs.remove(&old_key));
                if let Some(old) = old {
                    subs.insert(key.to_string(), old);
                }
            }
        }
    }

    /// Forget the subscription for `key`: its create failed, or the AMF no longer
    /// knows the UE (404, so it holds no subscription for it either). Its tokens
    /// are no longer admitted, and the next request subscribes again. The ones it
    /// replaced go with it.
    pub fn amf_subscription_forget(&self, key: &str) {
        if let Ok(mut subs) = self.amf_subscriptions.write() {
            let replaced = format!("{key}#");
            subs.retain(|k, _| k != key && !k.starts_with(&replaced));
        }
    }

    /// Who a notification presented on `token` at the `kind` callback is from
    /// (#1518): the subscription holding that token, created or in flight. `None`
    /// for any other token, which the router answers 404, changing nothing.
    pub fn notify_subscriber(&self, kind: NotifyKind, token: &str) -> Option<NotifyOwner> {
        let subs = self.amf_subscriptions.read().ok()?;
        // Every entry is compared, in constant time, so the answer's timing does
        // not depend on which (if any) holds the token.
        let mut found = None;
        for s in subs.values().filter(|s| !s.is_over()) {
            let held = match kind {
                NotifyKind::N1 => s.n1_token.as_ref(),
                NotifyKind::N2 => Some(&s.n2_token),
            };
            if held.is_some_and(|t| t.matches(token)) {
                found = Some(NotifyOwner {
                    ue_context_id: s.ue_context_id.clone(),
                });
            }
        }
        found
    }

    /// The AMF holding `ue_context_id`'s N1N2 subscription, its serving AMF, when
    /// there is one (#557, R45 m1 on #2254: an answer to a UE's unsolicited
    /// SLPP message goes there, not to any AMF the NRF lists).
    pub fn amf_for_ue(&self, ue_context_id: &str) -> Option<crate::namf_client::DiscoveredAmf> {
        let subs = self.amf_subscriptions.read().ok()?;
        subs.values()
            .filter(|s| s.ue_context_id.as_deref() == Some(ue_context_id))
            .max_by_key(|s| s.seq)
            .map(|s| s.amf.clone())
    }

    /// Whether `key` holds a subscription, created or in flight.
    pub fn amf_subscription_holds(&self, key: &str) -> bool {
        self.amf_subscriptions
            .read()
            .is_ok_and(|s| s.contains_key(key))
    }

    /// #2085: forget every created AMF subscription and return each one's AMF
    /// and resource path, so shutdown can unsubscribe them. Entries still in
    /// flight are left alone (their create commits or abandons them), and so are
    /// replaced ones, which are unsubscribed already.
    pub fn amf_subscriptions_take_created(
        &self,
    ) -> Vec<(crate::namf_client::DiscoveredAmf, String)> {
        let Ok(mut subs) = self.amf_subscriptions.write() else {
            return Vec::new();
        };
        let created: Vec<String> = subs
            .iter()
            .filter(|(_, s)| s.subscription_id.is_some() && s.retired_at.is_none())
            .map(|(k, _)| k.clone())
            .collect();
        created
            .into_iter()
            .filter_map(|k| subs.remove(&k))
            .filter_map(|s| {
                let id = s.subscription_id?;
                Some((
                    s.amf,
                    crate::amf_unsubscribe::subscription_path(s.ue_context_id.as_deref(), &id),
                ))
            })
            .collect()
    }

    /// Number of held AMF subscriptions, created or in flight.
    pub fn amf_subscription_count(&self) -> usize {
        self.amf_subscriptions.read().map(|s| s.len()).unwrap_or(0)
    }

    /// Advertised base URI for the lmfd notify-callback routes.
    pub fn callback_base(&self) -> Option<String> {
        self.callback_base.read().ok()?.clone()
    }

    /// Set the advertised callback base URI (from the SBI bind address).
    pub fn set_callback_base(&self, base: impl Into<String>) {
        if let Ok(mut b) = self.callback_base.write() {
            *b = Some(base.into());
        }
    }

    /// Our NF instance id (used as servingLMFIdentification).
    pub fn nf_instance_id(&self) -> Option<String> {
        self.nf_instance_id.read().ok()?.clone()
    }

    /// Set our NF instance id at startup.
    pub fn set_nf_instance_id(&self, id: impl Into<String>) {
        if let Ok(mut n) = self.nf_instance_id.write() {
            *n = Some(id.into());
        }
    }

    /// Register (or update) a cell geodetic coordinate for use by the real
    /// positioning solvers. `nr_cgi` is the NR-CGI string that matches
    /// [`CellMeasurement::nr_cgi`]. Call this from config loading or tests.
    pub fn set_cell_coord(&self, nr_cgi: impl Into<String>, coord: TrpCoord) {
        if let Ok(mut reg) = self.cell_registry.write() {
            reg.insert(nr_cgi.into(), coord);
        }
    }

    /// Let the Cell ID method use the cell `key` (#3085).
    pub fn set_serving_cell_area(&self, key: String, coord: TrpCoord, radius_m: f64) {
        if let Ok(mut areas) = self.serving_cell_areas.write() {
            areas.insert(key, (coord, radius_m));
        }
    }

    /// The Cell ID position of a UE served by `cell` (TS 38.305 §4.3.4): the cell's,
    /// with its coverage radius as uncertainty. `None` for a cell without
    /// configured coordinates and radius.
    pub fn cell_id_fix(&self, cell: &str) -> Option<LocationEstimate> {
        let (coord, radius_m) = *self.serving_cell_areas.read().ok()?.get(cell)?;
        Some(LocationEstimate {
            latitude: coord.lat_deg,
            longitude: coord.lon_deg,
            altitude: None,
            horizontal_accuracy: radius_m,
            vertical_accuracy: None,
            method_used: Some(crate::nlmf::positioning_method::CELLID.to_string()),
            timestamp: 0,
        })
    }

    /// `supi`'s last capability report, unless it is older than
    /// [`CAPABILITY_MAX_AGE`] (#998).
    fn ue_capabilities_fresh(&self, supi: &str) -> Option<UeCapabilities> {
        self.ue_capabilities
            .read()
            .ok()?
            .get(supi)
            .copied()
            .filter(|c| c.at.elapsed() < CAPABILITY_MAX_AGE)
    }

    /// What this LMF knows about `supi`'s LPP positioning capability (#103).
    ///
    /// `Unknown` unless a `ProvideCapabilities` has been decoded for that UE. Kept on
    /// the context rather than passed through the request path because the capability
    /// exchange and the positioning request are separate LPP transactions, possibly
    /// minutes apart.
    pub fn ue_lpp_capability(&self, supi: &str) -> crate::codec_glue::UeLppCapability {
        self.ue_capabilities_fresh(supi)
            .map(|c| c.class)
            .unwrap_or_default()
    }

    /// The E-CID flavours `supi` reported, or none known.
    pub fn ue_ecid_flavours(&self, supi: &str) -> crate::codec_glue::EcidFlavours {
        self.ue_capabilities_fresh(supi)
            .map(|c| c.ecid)
            .unwrap_or_default()
    }

    /// The NR multilateration methods `supi` reported (#906), or none known.
    pub fn ue_nr_methods(&self, supi: &str) -> crate::codec_glue::NrMethods {
        self.ue_capabilities_fresh(supi)
            .map(|c| c.nr)
            .unwrap_or_default()
    }

    /// Record everything a UE's `ProvideCapabilities` said (#906), and release
    /// whoever waits on a Capability Transfer for it. Reports older than
    /// [`CAPABILITY_MAX_AGE`] are dropped here, so the store holds only UEs
    /// that reported within it (#998).
    pub fn note_ue_capabilities(&self, supi: &str, caps: &crate::codec_glue::ReportedCapabilities) {
        if let Ok(mut c) = self.ue_capabilities.write() {
            c.retain(|_, e| e.at.elapsed() < CAPABILITY_MAX_AGE);
            c.insert(
                supi.to_string(),
                UeCapabilities {
                    class: caps.class,
                    ecid: caps.ecid,
                    nr: caps.nr,
                    at: std::time::Instant::now(),
                },
            );
        }
        if let Ok(mut u) = self.capability_unanswered.write() {
            u.retain(|_, e| e.supi != supi);
        }
        let done: Vec<CapabilityExchange> = match self.capability_exchanges.write() {
            Ok(mut x) => {
                let keys: Vec<String> = x
                    .iter()
                    .filter(|(_, e)| e.supi == supi)
                    .map(|(k, _)| k.clone())
                    .collect();
                keys.iter().filter_map(|k| x.remove(k)).collect()
            }
            Err(_) => Vec::new(),
        };
        for e in done {
            for w in e.waiters {
                let _ = w.send(());
            }
        }
    }

    /// Whether `supi` has reported its capabilities within [`CAPABILITY_MAX_AGE`]:
    /// then they are not asked for again (#906). A report naming nothing this LMF
    /// can request still counts.
    pub fn ue_capabilities_reported(&self, supi: &str) -> bool {
        self.ue_capabilities_fresh(supi).is_some()
    }

    /// Start, or join, the Capability Transfer for `supi` (#906). Returns the
    /// lcsCorrelationId, a receiver that fires when the UE's `ProvideCapabilities`
    /// is recorded, and whether this call started the exchange (and so must send
    /// the `RequestCapabilities`). `None` when the UE need not be asked: it has
    /// reported, or it left a request unanswered less than
    /// [`CAPABILITY_RETRY`] ago.
    pub fn capability_exchange_begin(
        &self,
        supi: &str,
        lpp_transaction: u8,
    ) -> Option<(String, tokio::sync::oneshot::Receiver<()>, bool)> {
        if self.ue_capabilities_reported(supi) {
            return None;
        }
        if let Ok(mut u) = self.capability_unanswered.write() {
            u.retain(|_, e| e.at.elapsed() < CAPABILITY_RETRY);
            if u.values().any(|e| e.supi == supi) {
                return None;
            }
        }
        let (tx, rx) = tokio::sync::oneshot::channel();
        let mut x = self.capability_exchanges.write().ok()?;
        if let Some((corr, e)) = x.iter_mut().find(|(_, e)| e.supi == supi) {
            e.waiters.push(tx);
            return Some((corr.clone(), rx, false));
        }
        let corr = uuid::Uuid::new_v4().to_string();
        x.insert(
            corr.clone(),
            CapabilityExchange {
                supi: supi.to_string(),
                lpp_transaction,
                waiters: vec![tx],
            },
        );
        Some((corr, rx, true))
    }

    /// The UE a `ProvideCapabilities` answers for (#906): the Capability Transfer
    /// named by `lcs_correlation_id`, else the one on `lpp_transaction` (TS 37.355
    /// §5.1.1: the answer is on the request's transaction). An abandoned one
    /// still counts while it is backed off (#998), so a late answer is found
    /// whichever correlation the AMF tags it with.
    pub fn capability_exchange_supi(
        &self,
        lcs_correlation_id: Option<&str>,
        lpp_transaction: Option<u8>,
    ) -> Option<String> {
        let x = self.capability_exchanges.read().ok()?;
        let u = self.capability_unanswered.read().ok()?;
        let live = x.iter().map(|(c, e)| (c, &e.supi, e.lpp_transaction));
        let late = u
            .iter()
            .filter(|(_, e)| e.at.elapsed() < CAPABILITY_RETRY)
            .map(|(c, e)| (c, &e.supi, e.lpp_transaction));
        let all: Vec<(&String, &String, u8)> = live.chain(late).collect();
        if let Some(corr) = lcs_correlation_id {
            if let Some((_, supi, _)) = all.iter().find(|(c, ..)| c.as_str() == corr) {
                return Some((*supi).clone());
            }
        }
        let txn = lpp_transaction?;
        let mut on_txn = all.iter().filter(|(.., t)| *t == txn);
        match (on_txn.next(), on_txn.next()) {
            // Two exchanges on one 8-bit number: the answer names neither.
            (Some((_, supi, _)), None) => Some((*supi).clone()),
            _ => None,
        }
    }

    /// The live Capability Transfer an LPP `Abort` or `Error` on `lpp_transaction`
    /// ends (#998): the one on that transaction, named by `lcs_correlation_id`
    /// when the notification gives one. The transaction must match, so an
    /// `Abort` of the location request is not taken for this one.
    pub fn capability_exchange_on(
        &self,
        lcs_correlation_id: Option<&str>,
        lpp_transaction: u8,
    ) -> Option<String> {
        let x = self.capability_exchanges.read().ok()?;
        let mut on_txn = x
            .iter()
            .filter(|(c, e)| {
                e.lpp_transaction == lpp_transaction
                    && lcs_correlation_id.is_none_or(|l| l == c.as_str())
            })
            .map(|(c, _)| c.clone());
        match (on_txn.next(), on_txn.next()) {
            (Some(c), None) => Some(c),
            _ => None,
        }
    }

    /// Give up on the Capability Transfer `corr` (#906): the UE did not answer in
    /// time, refused it (#998: LPP `Abort` or `Error`), or the request was not
    /// delivered. Whoever waits on it is released. The UE is not asked again for
    /// [`CAPABILITY_RETRY`], and a late answer is still recorded.
    pub fn capability_exchange_abandon(&self, corr: &str) {
        let gone = self
            .capability_exchanges
            .write()
            .ok()
            .and_then(|mut x| x.remove(corr));
        if let (Some(e), Ok(mut u)) = (gone, self.capability_unanswered.write()) {
            u.insert(
                corr.to_string(),
                UnansweredExchange {
                    supi: e.supi,
                    lpp_transaction: e.lpp_transaction,
                    at: std::time::Instant::now(),
                },
            );
            // The waiters' senders drop here: each wait ends at once.
        }
    }

    /// Empty the cell-coordinate registry (#103).
    ///
    /// Test-only, and needed because neither `init` nor `fini` clears it (see
    /// [`PROCESS_STATE_TEST_LOCK`]): a test that needs a KNOWN set of reference
    /// points has to remove whatever a sibling left, or it asserts against a scene it
    /// did not build.
    #[cfg(test)]
    pub fn clear_cell_registry_for_test(&self) {
        if let Ok(mut reg) = self.cell_registry.write() {
            reg.clear();
        }
    }

    /// The centroid of the configured reference points, with the spread around it
    /// (#103).
    ///
    /// Returns `(lat, lon, spread_m)` where the spread is the greatest distance from
    /// the centroid to any point — the honest uncertainty of "somewhere in this
    /// deployment", which is what a GNSS reference location amounts to. `None` when
    /// nothing is configured, so a caller cannot accidentally send (0, 0).
    ///
    /// A single reference point yields a spread of 0, which is correct: the reference
    /// location IS that point.
    pub fn reference_centroid(&self) -> Option<(f64, f64, f64)> {
        let cells = self.cell_registry.read().ok()?;
        if cells.is_empty() {
            return None;
        }
        let n = cells.len() as f64;
        let lat = cells.values().map(|c| c.lat_deg).sum::<f64>() / n;
        let lon = cells.values().map(|c| c.lon_deg).sum::<f64>() / n;
        // Equirectangular metres: exact enough for an uncertainty figure, and the
        // alternative (a geodesic) would be precision the input does not have.
        const M_PER_DEG: f64 = 111_320.0;
        let spread = cells
            .values()
            .map(|c| {
                let dy = (c.lat_deg - lat) * M_PER_DEG;
                let dx = (c.lon_deg - lon) * M_PER_DEG * lat.to_radians().cos();
                dy.hypot(dx)
            })
            .fold(0.0f64, f64::max);
        Some((lat, lon, spread))
    }

    /// How many reference points the registry holds (#103).
    ///
    /// Read by the positioning path to decide two things before spending a
    /// measurement campaign: whether a fix is possible at all (zero points means it
    /// is not, and the request is refused loudly rather than answered with a
    /// fabricated coordinate), and whether a multilateration method is worth
    /// requesting (`select_lpp_method` needs at least three).
    pub fn reference_point_count(&self) -> usize {
        self.cell_registry.read().map(|c| c.len()).unwrap_or(0)
    }

    /// Build an owned [`TrpRegistry`] snapshot from the current cell
    /// coordinates (centroid-anchored origin). The caller drops the read lock
    /// before any write operations.
    pub fn build_trp_registry(&self) -> TrpRegistry {
        if let Ok(cells) = self.cell_registry.read() {
            TrpRegistry::from_entries(cells.iter().map(|(k, v)| (k.clone(), *v)))
        } else {
            TrpRegistry::from_entries(std::iter::empty())
        }
    }
}

/// Compute a location estimate from cell measurements.
///
/// When `registry` is non-empty and contains coordinates for the reported
/// cells, this calls the real geometric solvers from [`crate::positioning`].
/// Solver priority (highest confidence first):
///
/// 1. **Multi-RTT** — if ≥ 3 registry TRPs have a two-sided RTT: `rtt_ns`, or
///    `ue_rx_tx_ns + gnb_rx_tx_ns` (TS 38.305 §8.10, #713).
/// 2. **NR DL-TDOA** — if ≥ 3 cells report `rstd_ns` and are in the registry.
/// 3. **AoA** — if ≥ 2 cells report `aoa` and are in the registry.
/// 4. **ECID** — if the best-RSRP cell has a timing term (`ecid_rtt_ns`, or a
///    debug-route `timing_advance`) and is in the registry.
///
/// On any solver failure or when the registry is empty / has no matching
/// cells, falls back to the heuristic placeholder (lat/lon 0.0, method-based
/// accuracy estimate).
///
/// A7 (lmfd-11): this helper is now **test-only** (`#[cfg(test)]`). The runtime
/// path uses [`try_real_solve`] directly (via
/// [`LmfContext::measurement_report`]) and NEVER falls back to the placeholder —
/// an unsolvable report yields `None`, not a fabricated (0,0) fix. This helper
/// is retained only so the solver-selection tests can assert placeholder shapes.
#[cfg(test)]
fn compute_location(
    method: &PositioningMethod,
    measurements: &[CellMeasurement],
    registry: &TrpRegistry,
) -> LocationEstimate {
    if measurements.is_empty() {
        return LocationEstimate::default();
    }

    if !registry.is_empty() {
        if let Some(est) = try_real_solve(measurements, registry) {
            return est;
        }
    }

    compute_location_placeholder(method, measurements)
}

/// Attempt a real geometric solve using the positioning solvers.
/// Returns `None` when there are insufficient registry-matched measurements.
fn try_real_solve(
    measurements: &[CellMeasurement],
    registry: &TrpRegistry,
) -> Option<LocationEstimate> {
    // --- Multi-RTT (≥3 TRPs with a two-sided RTT known to the registry) ------
    let rtt_obs = multi_rtt_observations(measurements, registry);

    if rtt_obs.len() >= 3 {
        match solve_multi_rtt(registry, &rtt_obs) {
            Ok(est) => {
                return Some(LocationEstimate {
                    latitude: est.lat_deg,
                    longitude: est.lon_deg,
                    altitude: est.height_m,
                    horizontal_accuracy: est.horizontal_uncertainty_m(),
                    vertical_accuracy: None,
                    method_used: Some(est.method.as_spec_str().to_string()),
                    timestamp: 0,
                })
            }
            Err(e) => log::warn!("Multi-RTT solve failed: {e}"),
        }
    }

    // --- NR DL-TDOA (≥3 TRPs with an RSTD known to the registry) ------------
    let (tdoa_obs, rebased) = tdoa_observations(measurements, registry);

    if tdoa_obs.len() >= 3 {
        match solve_tdoa(registry, &tdoa_obs) {
            Ok(est) => {
                // Losing the reporting reference costs one TRP of redundancy; with
                // three TRPs left the residual is zero by construction and says
                // nothing about the error. The reported accuracy is doubled so a
                // consumer does not read that as precision (#824 review).
                let widen = if rebased { 2.0 } else { 1.0 };
                return Some(LocationEstimate {
                    latitude: est.lat_deg,
                    longitude: est.lon_deg,
                    altitude: est.height_m,
                    horizontal_accuracy: est.horizontal_uncertainty_m() * widen,
                    vertical_accuracy: None,
                    method_used: Some(est.method.as_spec_str().to_string()),
                    timestamp: 0,
                });
            }
            Err(e) => log::warn!("DL-TDOA solve failed: {e}"),
        }
    }

    // --- AoA (≥2 cells with aoa known to the registry) ----------------------
    let aoa_obs: Vec<AoaObservation> = measurements
        .iter()
        .filter(|m| m.aoa.is_some() && registry.lookup(&m.nr_cgi).is_some())
        .map(|m| AoaObservation {
            trp_id: m.nr_cgi.clone(),
            azimuth_deg: m.aoa.unwrap(),
        })
        .collect();

    if aoa_obs.len() >= 2 {
        match solve_aoa(registry, &aoa_obs) {
            Ok(est) => {
                return Some(LocationEstimate {
                    latitude: est.lat_deg,
                    longitude: est.lon_deg,
                    altitude: est.height_m,
                    horizontal_accuracy: est.horizontal_uncertainty_m(),
                    vertical_accuracy: None,
                    method_used: Some(est.method.as_spec_str().to_string()),
                    timestamp: 0,
                })
            }
            Err(e) => log::warn!("AoA solve failed: {e}"),
        }
    }

    // --- ECID (serving cell = best RSRP; needs a timing term + registry hit) -
    let serving = measurements
        .iter()
        .filter(|m| {
            (m.ecid_rtt_ns.is_some() || m.timing_advance.is_some())
                && registry.lookup(&m.nr_cgi).is_some()
        })
        .max_by_key(|m| m.rsrp.unwrap_or(i16::MIN))?;

    // #832: a decoded round trip when the wire gave one, ranged with its own bin
    // width; a raw NR TA command only from the debug JSON route.
    let solved = match serving.ecid_rtt_ns {
        Some(rtt) => crate::positioning::solve_ecid_round_trip(
            registry,
            &serving.nr_cgi,
            rtt,
            serving.ecid_rtt_width_ns.unwrap_or(0.0),
        ),
        None => solve_ecid(registry, &serving.nr_cgi, serving.timing_advance, 1),
    };
    match solved {
        Ok(est) => Some(LocationEstimate {
            latitude: est.lat_deg,
            longitude: est.lon_deg,
            altitude: est.height_m,
            horizontal_accuracy: est.horizontal_uncertainty_m(),
            vertical_accuracy: None,
            // TS 29.572 PositioningMethod: E-CID of an E-UTRA serving cell is
            // ECID, of an NR one NR_ECID (#715).
            method_used: Some(
                if serving.eutra {
                    crate::nlmf::positioning_method::ECID
                } else {
                    est.method.as_spec_str()
                }
                .to_string(),
            ),
            timestamp: 0,
        }),
        Err(e) => {
            log::warn!("ECID solve failed: {e}");
            None
        }
    }
}

/// The registry key of the TRP `m` was measured on (#714): `nr_cgi` when the
/// registry holds it, else `prs-<dl_prs_id>`.
///
/// The LPP adapters key a measurement by PCI when the UE gave one, which is what
/// a PCI-keyed registry needs. The DL-TDOA reference can only be keyed by its
/// DL-PRS ID, because `DL-PRS-ID-Info-r16` has no PCI. So a registry keyed by
/// DL-PRS ID would otherwise miss every neighbour that reported a PCI.
fn resolve_trp(m: &CellMeasurement, registry: &TrpRegistry) -> Option<String> {
    if registry.lookup(&m.nr_cgi).is_some() {
        return Some(m.nr_cgi.clone());
    }
    let alias = format!("prs-{}", m.dl_prs_id?);
    registry.lookup(&alias).map(|_| alias)
}

/// The DL-TDOA observations in `measurements`, with element 0 the reference
/// that `solve_tdoa` expects, and whether a reported reference had to be
/// replaced (#714).
///
/// Every RSTD in a report is relative to that report's DL-PRS reference TRP r
/// (TS 38.215 §5.1.29): `rstd_i = t_i − t_r`. So for any TRP j of the same
/// report, `t_i − t_j = rstd_i − rstd_j`, and a report can be re-expressed
/// relative to any TRP the registry knows.
///
/// Measurements are grouped by `rstd_reference`, one group per reference TRP.
/// An MO-LR can carry several LPP reports, and reports may use different
/// references (#824 review). The group with the most known TRPs is the base.
/// Another group joins it through a TRP both hold: the offset
/// `rstd_base(s) − rstd_group(s)` moves the whole group onto the base's
/// reference. A group that shares no known TRP with the base cannot be related
/// to it, and is dropped and logged rather than mixed in. Finally every RSTD is
/// rebased on element 0, the known TRP with the smallest |RSTD|: the reporting
/// reference itself when the registry knows it.
///
/// Before #714 the entries were sorted by |RSTD| and the first one was used as
/// the reference without rebasing. When the registry did not know the true
/// reference, a neighbour with a non-zero RSTD became the reference while the
/// other RSTDs stayed relative to the absent one, and the solver converged to a
/// wrong fix and reported it as valid.
///
/// A TRP reported twice (e.g. once by PCI, once by DL-PRS ID) is used once.
fn tdoa_observations(
    measurements: &[CellMeasurement],
    registry: &TrpRegistry,
) -> (Vec<TdoaObservation>, bool) {
    // One observation and the TRP identity it is joined on. Within a session a
    // DL-PRS ID names exactly one TRP (TS 37.355 associates each `dl-PRS-ID` with a
    // single TRP), while a PCI does not: a multi-TRP cell puts one PCI on several
    // TRPs, and PCIs are reused across sites (#824 review). So two observations are
    // of the same TRP when their DL-PRS IDs are equal, and only an observation
    // without a DL-PRS ID falls back to the registry key.
    struct Obs {
        key: String,
        prs: Option<u8>,
        tdoa_ns: f64,
    }
    fn same(a: &Obs, b: &Obs) -> bool {
        match (a.prs, b.prs) {
            (Some(x), Some(y)) => x == y,
            _ => a.key == b.key,
        }
    }

    // A DL-PRS ID names one TRP across the reports of a session. A neighbour that
    // resolves by its PCI therefore also tells which TRP its DL-PRS ID is, and a
    // reference TRP, which only carries a DL-PRS ID, can be found through it.
    let mut by_prs: HashMap<u8, String> = HashMap::new();
    for m in measurements {
        if let (Some(prs), Some(key)) = (m.dl_prs_id, resolve_trp(m, registry)) {
            by_prs.entry(prs).or_insert(key);
        }
    }
    let resolve = |m: &CellMeasurement| {
        resolve_trp(m, registry).or_else(|| m.dl_prs_id.and_then(|p| by_prs.get(&p).cloned()))
    };
    // A registry key reached from two DL-PRS IDs is two TRPs under one key (a
    // reused PCI, or one PCI across a multi-TRP cell). Its coordinate is right for
    // at most one of them, and which one cannot be told, so the key is not used.
    let mut prs_of_key: HashMap<String, Vec<u8>> = HashMap::new();
    for m in measurements.iter().filter(|m| m.rstd_ns.is_some()) {
        if let (Some(prs), Some(key)) = (m.dl_prs_id, resolve(m)) {
            let ids = prs_of_key.entry(key).or_default();
            if !ids.contains(&prs) {
                ids.push(prs);
            }
        }
    }
    let ambiguous: Vec<String> = prs_of_key
        .into_iter()
        .filter(|(_, ids)| ids.len() > 1)
        .map(|(key, ids)| {
            log::warn!(
                "DL-TDOA: registry key {key} is reached from DL-PRS IDs {ids:?}, i.e. from \
                 more than one TRP; its RSTDs are not used (key the registry by prs-<id> for \
                 multi-TRP cells or reused PCIs)"
            );
            key
        })
        .collect();

    // Per reference, the known TRPs and their RSTDs in report order.
    let mut groups: Vec<(Option<u8>, Vec<Obs>)> = Vec::new();
    for m in measurements {
        let (Some(rstd), Some(key)) = (m.rstd_ns, resolve(m)) else {
            continue;
        };
        if !rstd.is_finite() || ambiguous.contains(&key) {
            continue;
        }
        let g = match groups.iter().position(|(r, _)| *r == m.rstd_reference) {
            Some(g) => g,
            None => {
                groups.push((m.rstd_reference, Vec::new()));
                groups.len() - 1
            }
        };
        let o = Obs {
            key,
            prs: m.dl_prs_id,
            tdoa_ns: rstd,
        };
        if !groups[g].1.iter().any(|b| same(b, &o)) {
            groups[g].1.push(o);
        }
    }
    let Some(base_group) = (0..groups.len()).max_by_key(|&g| groups[g].1.len()) else {
        return (Vec::new(), false);
    };
    let mut obs = groups.swap_remove(base_group).1;
    // Join the other groups through a shared TRP, until no more join.
    loop {
        let joinable = groups.iter().enumerate().find_map(|(g, (_, group))| {
            group.iter().find_map(|o| {
                obs.iter()
                    .find(|b| same(b, o))
                    .map(|b| (g, b.tdoa_ns - o.tdoa_ns))
            })
        });
        let Some((g, offset)) = joinable else {
            break;
        };
        for o in groups.swap_remove(g).1 {
            if !obs.iter().any(|b| same(b, &o)) {
                obs.push(Obs {
                    tdoa_ns: o.tdoa_ns + offset,
                    ..o
                });
            }
        }
    }
    for (reference, group) in &groups {
        log::warn!(
            "DL-TDOA: a report relative to DL-PRS reference {reference:?} shares no known TRP \
             with the others; its {} RSTD(s) are dropped, not mixed in",
            group.len()
        );
    }
    // The solver keys by registry key, so each key may appear once. Two
    // observations with one key and no DL-PRS ID between them are one TRP.
    let mut out: Vec<TdoaObservation> = Vec::new();
    for o in obs {
        if !out.iter().any(|b| b.trp_id == o.key) {
            out.push(TdoaObservation {
                trp_id: o.key,
                tdoa_ns: o.tdoa_ns,
            });
        }
    }
    let mut obs = out;
    let Some(reference) = (0..obs.len()).min_by(|&a, &b| {
        obs[a]
            .tdoa_ns
            .abs()
            .partial_cmp(&obs[b].tdoa_ns.abs())
            .unwrap_or(std::cmp::Ordering::Equal)
    }) else {
        return (obs, false);
    };
    obs.swap(0, reference);
    let base = obs[0].tdoa_ns;
    let rebased = base != 0.0;
    if rebased {
        log::info!(
            "DL-TDOA: the reporting reference TRP is not in the registry; RSTDs rebased \
             on {} ({base} ns)",
            obs[0].trp_id
        );
    }
    for o in &mut obs {
        o.tdoa_ns -= base;
    }
    (obs, rebased)
}

/// The Multi-RTT range observations in `measurements`, one per TRP the registry
/// knows (#713).
///
/// TS 38.305 §8.10 defines the Multi-RTT observable as the sum of the two Rx–Tx
/// time differences of one TRP: the UE's (TS 38.215 §5.1.30, measured on that
/// TRP's DL-PRS and reported over LPP) and the gNB's (TS 38.215 §5.2.3, measured
/// on the UE's UL SRS and reported over NRPPa). With `t` the propagation time,
/// `UE Rx–Tx = t_UE-RX − t_UE-TX` and `gNB Rx–Tx = t_gNB-RX − t_gNB-TX`, so the
/// sum is `2t` whatever the two clocks' offset, and the range is `c·RTT/2`.
///
/// Either half alone is NOT a range: it carries the unknown offset between the UE
/// and the gNB clocks. So a TRP contributes only when:
/// - a measurement carries a two-sided `rtt_ns` already, or
/// - both halves are present for it, in one measurement or two with the same key.
///
/// UE halves without a gNB half are counted and logged, never ranged. A
/// negative sum is a measurement error, not a distance, and that TRP is dropped.
///
/// # Matching the halves (#807)
///
/// The halves arrive in different messages: the UE's in the LPP report, the gNB's
/// in an NRPPa MEASUREMENT RESPONSE. They meet on the TRP: the registry key of each
/// ([`resolve_trp`]), where a UE half reported only by DL-PRS ID finds its TRP
/// through any measurement of the session that carries both that DL-PRS ID and a
/// resolvable key. Then on time: both carry the SFN and slot of that TRP when they
/// were measured (`nr-TimeStamp-r16`, TS 37.355; `TimeStamp`, TS 38.455), and a pair
/// is used only within [`MULTI_RTT_PAIRING_WINDOW_MS`] across the SFN wrap. Of
/// several candidates the closest pair wins. A half with no time stamp (the debug
/// JSON route) pairs on the TRP alone.
fn multi_rtt_observations(
    measurements: &[CellMeasurement],
    registry: &TrpRegistry,
) -> Vec<RttObservation> {
    type Stamp = Option<crate::nrppa_positioning::SlotTime>;
    #[derive(Default)]
    struct Halves {
        rtt_ns: Option<f64>,
        ue: Vec<(f64, Stamp)>,
        gnb: Vec<(f64, Stamp)>,
    }
    // A DL-PRS ID seen with one resolvable key tells which TRP a half reported
    // only by that DL-PRS ID is. A DL-PRS ID seen with two keys names no single
    // TRP (#903 re-review) and aliases nothing.
    let mut keys_of_prs: HashMap<u8, Vec<String>> = HashMap::new();
    for m in measurements {
        if let (Some(prs), Some(key)) = (m.dl_prs_id, resolve_trp(m, registry)) {
            let keys = keys_of_prs.entry(prs).or_default();
            if !keys.contains(&key) {
                keys.push(key);
            }
        }
    }
    let by_prs: HashMap<u8, String> = keys_of_prs
        .into_iter()
        .filter_map(|(prs, keys)| match keys.as_slice() {
            [one] => Some((prs, one.clone())),
            _ => {
                log::warn!("Multi-RTT: DL-PRS ID {prs} is seen with {keys:?}; it aliases nothing");
                None
            }
        })
        .collect();
    // #903 re-review: only a half the UE named by DL-PRS ID alone is aliased. A
    // half that carries a PCI whose key the registry lacks is not moved onto
    // another TRP's key.
    let resolve = |m: &CellMeasurement| {
        resolve_trp(m, registry).or_else(|| {
            if m.nr_cgi.starts_with("prs-") {
                m.dl_prs_id.and_then(|p| by_prs.get(&p).cloned())
            } else {
                None
            }
        })
    };
    // #903 review: a key reached by UE halves of two DL-PRS IDs is two TRPs under
    // one key (a multi-TRP cell, or a reused PCI). Its gNB halves cannot be told
    // apart either, so the key is not ranged, as DL-TDOA does since #824.
    let mut prs_of_key: HashMap<String, Vec<u8>> = HashMap::new();
    for m in measurements.iter().filter(|m| m.ue_rx_tx_ns.is_some()) {
        if let (Some(prs), Some(key)) = (m.dl_prs_id, resolve(m)) {
            let ids = prs_of_key.entry(key).or_default();
            if !ids.contains(&prs) {
                ids.push(prs);
            }
        }
    }
    let ambiguous: Vec<String> = prs_of_key
        .into_iter()
        .filter(|(_, ids)| ids.len() > 1)
        .map(|(key, ids)| {
            log::warn!(
                "Multi-RTT: {key} is reached from DL-PRS IDs {ids:?}, i.e. from more than one \
                 TRP; it is not ranged"
            );
            key
        })
        .collect();
    let mut order: Vec<String> = Vec::new();
    let mut by_trp: HashMap<String, Halves> = HashMap::new();
    for m in measurements {
        if m.rtt_ns.is_none() && m.ue_rx_tx_ns.is_none() && m.gnb_rx_tx_ns.is_none() {
            continue;
        }
        let Some(key) = resolve(m) else {
            continue;
        };
        if ambiguous.contains(&key) {
            continue;
        }
        let h = by_trp.entry(key.clone()).or_insert_with(|| {
            order.push(key);
            Halves::default()
        });
        h.rtt_ns = h.rtt_ns.or(m.rtt_ns.map(|r| r as f64));
        if let Some(ue) = m.ue_rx_tx_ns {
            h.ue.push((ue, m.meas_time));
        }
        if let Some(gnb) = m.gnb_rx_tx_ns {
            h.gnb.push((gnb, m.meas_time));
        }
    }
    let mut obs: Vec<RttObservation> = Vec::new();
    let mut unpaired: Vec<&str> = Vec::new();
    for key in &order {
        let h = &by_trp[key];
        let paired = h.rtt_ns.or_else(|| {
            let mut best: Option<(f64, f64)> = None;
            for (ue, ue_t) in &h.ue {
                for (gnb, gnb_t) in &h.gnb {
                    let dt = match (ue_t, gnb_t) {
                        (Some(a), Some(b)) => a.distance_ms(b),
                        _ => 0.0,
                    };
                    if dt <= MULTI_RTT_PAIRING_WINDOW_MS && best.is_none_or(|(d, _)| dt < d) {
                        best = Some((dt, ue + gnb));
                    }
                }
            }
            if best.is_none() && !h.ue.is_empty() && !h.gnb.is_empty() {
                log::warn!(
                    "Multi-RTT: TRP {key} has both Rx-Tx halves, but their time stamps are \
                     more than {MULTI_RTT_PAIRING_WINDOW_MS} ms apart; not ranged"
                );
            }
            best.map(|(_, rtt)| rtt)
        });
        match paired {
            Some(rtt) if rtt.is_finite() && rtt >= 0.0 => obs.push(RttObservation {
                trp_id: key.to_string(),
                range_m: rtt_ns_to_range_m(rtt),
            }),
            Some(rtt) => log::warn!(
                "Multi-RTT: TRP {key} has a negative or non-finite RTT ({rtt} ns); dropped"
            ),
            None => unpaired.push(key.as_str()),
        }
    }
    if !unpaired.is_empty() {
        log::warn!(
            "Multi-RTT: {} TRP(s) ({}) have no usable pair of Rx-Tx halves; TS 38.305 \
             §8.10 ranges on UE Rx-Tx + gNB Rx-Tx, so they are not ranged",
            unpaired.len(),
            unpaired.join(", ")
        );
    }
    obs
}

/// How far apart, in ms, the UE and gNB Rx–Tx halves of one TRP may have been
/// measured and still be summed into one RTT (#807).
///
/// TS 38.305 §8.10 sums two measurements of one round trip, so the UE must not
/// have moved between them; the range error is up to the distance it moved, and
/// 200 ms is 6 m at 30 m/s. Neither TS 38.305 nor TS 38.455 sets a value: this is
/// the LMF's choice. SFN/slot stamps repeat every 10.24 s, so two halves exactly a
/// whole SFN cycle apart would compare as simultaneous; a session lives at most
/// the 20 s budget plus setup, and both halves are measured inside it on request,
/// which bounds that to the improbable (#903 review MINOR 4).
pub const MULTI_RTT_PAIRING_WINDOW_MS: f64 = 200.0;

/// Heuristic placeholder that returns a lat/lon 0.0 fix with a method-derived
/// accuracy estimate.
///
/// A7 (lmfd-11): this is a **fabrication** (fake 0.0/0.0 coordinates) and is now
/// **test-only** (`#[cfg(test)]`). It is NOT reachable from any served path —
/// the runtime positioning path returns `None` (no fix → 500 POSITIONING_FAILED
/// / 404) rather than a made-up location. Retained only so the solver-selection
/// unit tests can assert the placeholder's shape.
#[cfg(test)]
fn compute_location_placeholder(
    method: &PositioningMethod,
    measurements: &[CellMeasurement],
) -> LocationEstimate {
    let accuracy = match method {
        PositioningMethod::Ecid => {
            // ECID accuracy: ~100-300m typically
            let best_rsrp = measurements
                .iter()
                .filter_map(|m| m.rsrp)
                .max()
                .unwrap_or(-100);
            // Better signal = slightly better accuracy
            200.0 - (best_rsrp as f64 + 100.0).max(0.0) * 2.0
        }
        PositioningMethod::NrBased => {
            // NR DL-TDOA / Multi-RTT: ~3-10m
            if measurements.iter().any(|m| m.rtt_ns.is_some()) {
                5.0 // Multi-RTT
            } else {
                10.0 // TDOA
            }
        }
        PositioningMethod::Otdoa => 15.0,
        PositioningMethod::Gnss => 3.0,
        _ => 100.0,
    };
    LocationEstimate {
        latitude: 0.0,
        longitude: 0.0,
        altitude: None,
        horizontal_accuracy: accuracy,
        vertical_accuracy: None,
        method_used: Some(format!("{method:?}")),
        timestamp: 0,
    }
}

impl Default for LmfContext {
    fn default() -> Self {
        Self::new()
    }
}

/// Global LMF context
static GLOBAL_LMF_CONTEXT: std::sync::OnceLock<Arc<RwLock<LmfContext>>> =
    std::sync::OnceLock::new();

pub fn lmf_self() -> Arc<RwLock<LmfContext>> {
    GLOBAL_LMF_CONTEXT
        .get_or_init(|| Arc::new(RwLock::new(LmfContext::new())))
        .clone()
}

pub fn lmf_context_init(max_measurements: usize) {
    let ctx = lmf_self();
    if let Ok(mut context) = ctx.write() {
        context.init(max_measurements);
        // #103, TEST BUILDS ONLY: empty the cell-coordinate registry.
        //
        // `init` does not clear it (and never did, despite what
        // `PROCESS_STATE_TEST_LOCK`'s doc used to claim), so coordinates written by one
        // test persisted for the life of the binary and every later test's behaviour
        // depended on the ORDER it ran in. That was invisible until #103 made an empty
        // registry change an outcome -- and then it produced four separate flakes at
        // roughly 1 whole-workspace run in 8, each of which passed a first green run.
        //
        // Clearing here makes the registry a function of each test's own seeding, so a
        // test that needs coordinates fails DETERMINISTICALLY without them instead of
        // depending on a sibling. That is the difference between a bug found by a
        // 20-run loop and one found by a single `cargo test`.
        //
        // Production is untouched: `lmf_context_init` runs once at startup, before
        // `site_config::load_into_context` fills the registry.
        #[cfg(test)]
        {
            // It empties process state other tests read, so a test that calls it
            // must hold PROCESS_STATE_TEST_LOCK. One that did not (the OAuth2
            // tests' `start_server`) emptied the registry under a running test
            // and made it flake in CI. `try_lock` succeeding means nobody holds it.
            assert!(
                PROCESS_STATE_TEST_LOCK.try_lock().is_err(),
                "lmf_context_init in a test that does not hold PROCESS_STATE_TEST_LOCK"
            );
            context.clear_cell_registry_for_test();
            // #807: the NG-RAN nodes and their TRPs are process state too.
            context.set_ng_ran_nodes(Vec::new());
            if let Ok(mut info) = context.trp_info.write() {
                info.clear();
            }
            if let Ok(mut f) = context.trp_info_failed.write() {
                f.clear();
            }
            // #1784: and so are the DL-PRS IDs given to them (#911). Left in place,
            // the IDs a test gave another gNB's TRPs (main.rs's gNB 0x911 and
            // 0x1013 tests) made the lowest free ID of a later test depend on the
            // order the tests ran in.
            if let Ok(mut ids) = context.dl_prs_ids.write() {
                ids.clear();
            }
            // #1884: and so are the UEs' last fixes. `fini` clears them, but a test
            // binary never runs it. So a fix one test seeded (main.rs's velocity
            // test caches one for imsi-001010000000103) could answer a later test's
            // DetermineLocation for the same SUPI. When the velocity test ran first,
            // that answer was a 200 from the cache instead of the "no reference
            // points" 500 the later test asserts.
            if let Ok(mut locs) = context.ue_locations.write() {
                locs.clear();
            }
            context.set_position_reuse_secs(DEFAULT_POSITION_REUSE_SECS);
        }
    };
}

/// The ONE agreement about the process-global LMF context, for tests (#308).
///
/// # Correction (#103): what init and fini actually clear
///
/// This doc used to say that `lmf_context_init` "clears the measurement, session and
/// **cell-coordinate** registries for the whole process". **It clears none of them.**
/// `LmfContext::init` early-returns when the context is already initialized and
/// otherwise only records `max_measurements`; `fini` clears UE locations,
/// measurements, reports and LDR sessions, and **not** the cell-coordinate registry.
///
/// So coordinates written by any test persist for the life of the test binary. That
/// makes the lock below MORE necessary rather than less — the sharing is
/// unconditional rather than dependent on a wipe — but the mechanism #308 recorded
/// was wrong, and a test that relied on `init` for isolation would silently inherit
/// a sibling's scene. #103's own assistance-data tests did exactly that and failed
/// on the first run, which is how this was found; they now call
/// [`LmfContext::clear_cell_registry_for_test`].
///
/// `seed_scene_and_build_multi_rtt_lpp` writes coordinates INTO the global registry
/// via [`LmfContext::set_cell_coord`] and never removes them, and `capabilities_body`
/// derives `nrppaSupported` / `nlsInterfaceSupported` from exactly that registry.
///
/// So `test_capabilities_handler_serves_the_derived_body` had a genuine TOCTOU: it
/// reads the served body from `handle_capabilities()` and then recomputes the
/// expected body from the context, and a sibling seeding coordinates between the two
/// reads makes them disagree. Its own doc comment said the equality "holds whatever
/// state a sibling test has left behind" — true of state left behind, false of state
/// changed in the gap, which is why it failed 2 of 20 `cargo test --workspace` runs
/// while `-p nextgcore-lmfd` alone was always green.
///
/// Declared beside the global rather than inside `mod tests` so a sibling module
/// reaches this static instead of declaring a second one, and taken by every test
/// that touches the context — readers included. #308 measured what guarding only the
/// writers is worth: nothing, with a lock to look at.
#[cfg(test)]
pub(crate) static PROCESS_STATE_TEST_LOCK: tokio::sync::Mutex<()> =
    tokio::sync::Mutex::const_new(());

pub fn lmf_context_final() {
    let ctx = lmf_self();
    if let Ok(mut context) = ctx.write() {
        context.fini();
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_lmf_context_new() {
        let ctx = LmfContext::new();
        assert!(!ctx.is_initialized());
        assert_eq!(ctx.measurement_count(), 0);
    }

    #[test]
    fn test_lmf_init_fini() {
        let mut ctx = LmfContext::new();
        ctx.init(256);
        assert!(ctx.is_initialized());
        ctx.fini();
        assert!(!ctx.is_initialized());
    }

    #[test]
    fn test_supported_methods() {
        let ctx = LmfContext::new();
        let methods = ctx.supported_methods();
        assert!(methods.contains(&PositioningMethod::Ecid));
        assert!(methods.contains(&PositioningMethod::NrBased));
    }

    #[test]
    fn test_measurement_request_report() {
        let mut ctx = LmfContext::new();
        ctx.init(256);

        let req = ctx
            .measurement_request(
                1001,
                PositioningMethod::Ecid,
                None,
                Some("gnb-001".to_string()),
                PositioningQos::BestEffort,
            )
            .unwrap();
        assert_eq!(req.method, PositioningMethod::Ecid);
        assert_eq!(req.state, MeasurementState::Pending);

        let found = ctx.measurement_find(req.request_id).unwrap();
        assert_eq!(found.amf_ue_ngap_id, 1001);

        // Submit report
        let cells = vec![CellMeasurement {
            nr_ecid: None,
            nr_cgi: "001-01-0001-01".to_string(),
            rsrp: Some(-80),
            rsrq: Some(-10),
            timing_advance: Some(100),
            aoa: None,
            rtt_ns: None,
            rstd_ns: None,
            ue_rx_tx_ns: None,
            rstd_reference: None,
            ecid_rtt_ns: None,
            ecid_rtt_width_ns: None,
            gnb_rx_tx_ns: None,
            meas_time: None,
            dl_prs_id: None,
            eutra: false,
        }];

        // A7 (lmfd-11): with no TRP registry configured the report cannot be
        // solved to a real fix, so NO (fabricated) location is returned — the
        // runtime path no longer falls back to the (0,0) placeholder. The report
        // is still recorded and the request marked Completed.
        let location = ctx.measurement_report(req.request_id, cells);
        assert!(location.is_none());

        let report = ctx.report_find(req.request_id).unwrap();
        assert_eq!(report.cell_measurements.len(), 1);
        assert!(report.location.is_none());

        let completed = ctx.measurement_find(req.request_id).unwrap();
        assert_eq!(completed.state, MeasurementState::Completed);
    }

    #[test]
    fn test_nr_based_measurement() {
        let mut ctx = LmfContext::new();
        ctx.init(256);

        let req = ctx
            .measurement_request(
                2001,
                PositioningMethod::NrBased,
                Some(NrPositioningMethod::MultiRtt),
                Some("gnb-002".to_string()),
                PositioningQos::HighAccuracy,
            )
            .unwrap();

        let cells = vec![
            CellMeasurement {
                nr_ecid: None,
                nr_cgi: "001-01-0002-01".to_string(),
                rsrp: Some(-75),
                rsrq: Some(-8),
                timing_advance: None,
                aoa: Some(45.0),
                rtt_ns: Some(1000),
                rstd_ns: None,
                ue_rx_tx_ns: None,
                rstd_reference: None,
                ecid_rtt_ns: None,
                ecid_rtt_width_ns: None,
                gnb_rx_tx_ns: None,
                meas_time: None,
                dl_prs_id: None,
                eutra: false,
            },
            CellMeasurement {
                nr_ecid: None,
                nr_cgi: "001-01-0002-02".to_string(),
                rsrp: Some(-85),
                rsrq: Some(-12),
                timing_advance: None,
                aoa: Some(120.0),
                rtt_ns: Some(2000),
                rstd_ns: None,
                ue_rx_tx_ns: None,
                rstd_reference: None,
                ecid_rtt_ns: None,
                ecid_rtt_width_ns: None,
                gnb_rx_tx_ns: None,
                meas_time: None,
                dl_prs_id: None,
                eutra: false,
            },
        ];

        // A7 (lmfd-11): no TRP registry ⇒ no real solve ⇒ no fix returned (the
        // runtime path never fabricates a placeholder estimate). The real
        // solver path with a populated registry is covered by
        // `test_compute_location_multi_rtt_real_solve` and
        // `test_measurement_report_completes_session_with_real_fix`.
        let location = ctx.measurement_report(req.request_id, cells);
        assert!(location.is_none());
    }

    #[test]
    fn test_ue_location_update() {
        let mut ctx = LmfContext::new();
        ctx.init(256);

        let loc = LocationEstimate {
            latitude: 37.7749,
            longitude: -122.4194,
            horizontal_accuracy: 10.0,
            ..Default::default()
        };
        assert!(ctx.ue_location_update("imsi-001010000000001", loc));

        let found = ctx.ue_location_get("imsi-001010000000001").unwrap();
        let loc = found.last_location.unwrap();
        assert!((loc.latitude - 37.7749).abs() < 0.001);
    }

    // -- A8: LDR trigger-task lifecycle -------------------------------------

    pub(super) fn store(ctx: &LmfContext, ldr: LdrContext) -> LdrActivation {
        ctx.register_ldr_unless(ldr, |_| None::<()>)
            .expect("no owner to refuse")
    }

    /// A PERIODIC LDR that waits for the answer to its activation.
    fn pending(ctx: &LmfContext, reference: &str) -> LdrActivation {
        store(
            ctx,
            LdrContext {
                ldr_reference: reference.to_string(),
                ldr_type: "PERIODIC".to_string(),
                hgmlc_callback_uri: Some("http://gmlc/cb".to_string()),
                supi: Some("imsi-2".to_string()),
                periodic_event_info: Some(PeriodicReporting {
                    reporting_amount: 3,
                    reporting_interval_secs: 60,
                    reporting_interval_ms: None,
                }),
                owner: None,
            },
        )
    }

    fn endless() -> tokio::task::JoinHandle<()> {
        tokio::spawn(std::future::pending())
    }

    /// #3088: an activation that fails leaves nothing behind, and one that
    /// replaced a reporting LDR leaves that one as it was.
    #[tokio::test]
    async fn a_failed_activation_leaves_the_earlier_ldr() {
        let mut ctx = LmfContext::new();
        ctx.init(16);
        ctx.ldr_abandon(pending(&ctx, "r"));
        assert!(ctx.ldr_find("r").is_none(), "nothing is stored");

        let first = endless();
        assert!(ctx.ldr_activate(pending(&ctx, "r"), |_| Some(first.abort_handle())));
        ctx.ldr_abandon(pending(&ctx, "r"));
        assert!(ctx.ldr_find("r").is_some(), "the first one is put back");
        assert!(ctx.ldr_task_is_running("r") && !first.is_finished());

        // The first one's reporting ends while the second activation runs.
        let first_number = ctx.ldr_sessions.read().unwrap()["r"].activation;
        let second = pending(&ctx, "r");
        ctx.ldr_finish("r", first_number);
        assert!(ctx.ldr_find("r").is_some(), "the second one stays");
        ctx.ldr_abandon(second);
        assert!(ctx.ldr_find("r").is_none(), "an ended LDR does not return");
        assert_eq!(ctx.ldr_task_count(), 0);
        first.abort();
    }

    /// #3088: an LDR cancelled while its activation runs does not start, and a
    /// replaced one stops when its successor starts.
    #[tokio::test]
    async fn an_activation_starts_only_the_current_ldr() {
        let mut ctx = LmfContext::new();
        ctx.init(16);
        let cancelled = pending(&ctx, "r");
        assert!(ctx.cancel_ldr("r"));
        assert!(!ctx.ldr_activate(cancelled, |_| panic!("cancelled")));

        let (first, second) = (endless(), endless());
        assert!(ctx.ldr_activate(pending(&ctx, "r"), |_| Some(first.abort_handle())));
        assert!(ctx.ldr_activate(pending(&ctx, "r"), |_| Some(second.abort_handle())));
        assert!(first.await.unwrap_err().is_cancelled());
        assert!(!second.is_finished());
        second.abort();
    }

    #[test]
    fn test_register_ldr_carries_periodic_event_info() {
        let ctx = LmfContext::new();
        store(
            &ctx,
            LdrContext {
                ldr_reference: "aa10".to_string(),
                ldr_type: "PERIODIC".to_string(),
                hgmlc_callback_uri: Some("http://gmlc/cb".to_string()),
                supi: Some("imsi-1".to_string()),
                periodic_event_info: Some(PeriodicReporting {
                    reporting_amount: 3,
                    reporting_interval_secs: 60,
                    reporting_interval_ms: None,
                }),
                owner: None,
            },
        );
        let found = ctx.ldr_find("aa10").unwrap();
        let pei = found.periodic_event_info.unwrap();
        assert_eq!(pei.reporting_amount, 3);
        assert_eq!(pei.reporting_interval_secs, 60);
    }

    // A8 risk: task leakage on shutdown. `fini` must abort every running
    // trigger task (shutdown-token discipline). Uses a LOCAL context (never the
    // process-global one) so it is safe under parallel test execution.
    #[tokio::test]
    async fn test_fini_aborts_trigger_tasks() {
        let mut ctx = LmfContext::new();
        ctx.init(16);
        // A never-completing task stands in for a long-interval periodic producer.
        let jh = tokio::spawn(async {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
            }
        });
        assert!(ctx.ldr_activate(pending(&ctx, "ref-shutdown"), |_| Some(jh.abort_handle())));
        assert_eq!(ctx.ldr_task_count(), 1);

        ctx.fini();
        assert_eq!(ctx.ldr_task_count(), 0, "fini must drop all task handles");

        // The task was aborted (awaiting it yields a cancellation JoinError).
        let joined = jh.await;
        assert!(
            joined.is_err() && joined.unwrap_err().is_cancelled(),
            "fini must abort the running trigger task"
        );
    }

    // A8: `cancel_ldr` aborts a running trigger task from the outside.
    #[tokio::test]
    async fn test_cancel_ldr_aborts_trigger_task() {
        let mut ctx = LmfContext::new();
        ctx.init(16);
        let jh = tokio::spawn(async {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
            }
        });
        assert!(ctx.ldr_activate(pending(&ctx, "ref-cancel"), |_| Some(jh.abort_handle())));

        assert!(ctx.cancel_ldr("ref-cancel"), "the LDR session existed");
        assert_eq!(ctx.ldr_task_count(), 0);
        let joined = jh.await;
        assert!(joined.is_err() && joined.unwrap_err().is_cancelled());
    }

    #[test]
    fn test_compute_location_ecid() {
        // Empty registry -> placeholder path (lat/lon 0.0, coarse accuracy).
        let registry = TrpRegistry::from_entries(std::iter::empty());
        let cells = vec![CellMeasurement {
            nr_ecid: None,
            nr_cgi: "test-cell".to_string(),
            rsrp: Some(-70),
            rsrq: None,
            timing_advance: None,
            aoa: None,
            rtt_ns: None,
            rstd_ns: None,
            ue_rx_tx_ns: None,
            rstd_reference: None,
            ecid_rtt_ns: None,
            ecid_rtt_width_ns: None,
            gnb_rx_tx_ns: None,
            meas_time: None,
            dl_prs_id: None,
            eutra: false,
        }];
        let loc = compute_location(&PositioningMethod::Ecid, &cells, &registry);
        assert!(loc.horizontal_accuracy > 50.0); // ECID is coarse
        assert_eq!(loc.latitude, 0.0);
        assert_eq!(loc.longitude, 0.0);
    }

    #[test]
    fn test_compute_location_gnss() {
        // Empty registry -> placeholder path.
        let registry = TrpRegistry::from_entries(std::iter::empty());
        let cells = vec![CellMeasurement {
            nr_ecid: None,
            nr_cgi: "test-cell".to_string(),
            rsrp: None,
            rsrq: None,
            timing_advance: None,
            aoa: None,
            rtt_ns: None,
            rstd_ns: None,
            ue_rx_tx_ns: None,
            rstd_reference: None,
            ecid_rtt_ns: None,
            ecid_rtt_width_ns: None,
            gnb_rx_tx_ns: None,
            meas_time: None,
            dl_prs_id: None,
            eutra: false,
        }];
        let loc = compute_location(&PositioningMethod::Gnss, &cells, &registry);
        assert!(loc.horizontal_accuracy <= 5.0); // GNSS is accurate
    }
}

// ===========================================================================
// Real-solver integration tests (lmfd-08)
// ===========================================================================
// These build a known synthetic scene (4 cells at known ENU offsets from a
// reference origin, a UE at a known geodetic point), feed consistent
// measurements into compute_location via a populated LmfContext registry, and
// assert the returned lat/lon recovers the known position within tolerance.
#[cfg(test)]
mod tests_real_solve {
    use super::*;
    use crate::positioning::{
        enu_to_geodetic, geodetic_to_enu, EnuPoint, TrpCoord, SPEED_OF_LIGHT_M_S,
    };

    const ORIGIN_LAT: f64 = 37.7749;
    const ORIGIN_LON: f64 = -122.4194;

    /// Build a 4-cell scene at known ENU offsets, plus a UE at a known point.
    /// Returns (ctx_with_registry, trp_coords, true_ue_geodetic, true_ue_enu, origin).
    fn scene() -> (
        LmfContext,
        Vec<(String, TrpCoord)>,
        TrpCoord,
        EnuPoint,
        TrpCoord,
    ) {
        let origin = TrpCoord::new(ORIGIN_LAT, ORIGIN_LON, 0.0);
        let trp_enu = [
            (
                "cell-a",
                EnuPoint {
                    e: 0.0,
                    n: 0.0,
                    u: 0.0,
                },
            ),
            (
                "cell-b",
                EnuPoint {
                    e: 1000.0,
                    n: 0.0,
                    u: 0.0,
                },
            ),
            (
                "cell-c",
                EnuPoint {
                    e: 0.0,
                    n: 1000.0,
                    u: 0.0,
                },
            ),
            (
                "cell-d",
                EnuPoint {
                    e: 1000.0,
                    n: 1000.0,
                    u: 0.0,
                },
            ),
        ];
        let entries: Vec<(String, TrpCoord)> = trp_enu
            .iter()
            .map(|(id, p)| (id.to_string(), enu_to_geodetic(*p, origin)))
            .collect();

        let mut ctx = LmfContext::new();
        ctx.init(256);
        for (id, coord) in &entries {
            ctx.set_cell_coord(id.clone(), *coord);
        }

        let true_enu = EnuPoint {
            e: 350.0,
            n: 600.0,
            u: 0.0,
        };
        let true_geo = enu_to_geodetic(true_enu, origin);
        (ctx, entries, true_geo, true_enu, origin)
    }

    /// Horizontal distance (metres) between two geodetic coords via a shared origin.
    fn geo_dist_m(a: TrpCoord, b: TrpCoord) -> f64 {
        let origin = TrpCoord::new(ORIGIN_LAT, ORIGIN_LON, 0.0);
        let pa = geodetic_to_enu(a, origin);
        let pb = geodetic_to_enu(b, origin);
        (pa.e - pb.e).hypot(pa.n - pb.n)
    }

    /// Exact one-way range (m) from a TRP geodetic coord to a UE ENU point.
    fn exact_range_m(trp: TrpCoord, ue_enu: EnuPoint, origin: TrpCoord) -> f64 {
        let p = geodetic_to_enu(trp, origin);
        (ue_enu.e - p.e).hypot(ue_enu.n - p.n)
    }

    // -- Multi-RTT path -------------------------------------------------------
    #[test]
    fn test_compute_location_multi_rtt_real_solve() {
        let (ctx, entries, true_geo, true_enu, origin) = scene();
        let registry = ctx.build_trp_registry();

        // Derive exact RTT (ns) for each cell from the known UE position.
        let cells: Vec<CellMeasurement> = entries
            .iter()
            .map(|(id, coord)| {
                let range_m = exact_range_m(*coord, true_enu, origin);
                // rtt_ns is round-trip; rtt_ns_to_range_m divides by 2.
                let rtt_ns = (range_m * 2.0 / SPEED_OF_LIGHT_M_S * 1e9) as u64;
                CellMeasurement {
                    nr_ecid: None,
                    nr_cgi: id.clone(),
                    rsrp: Some(-80),
                    rsrq: Some(-10),
                    timing_advance: None,
                    aoa: None,
                    rtt_ns: Some(rtt_ns),
                    rstd_ns: None,
                    ue_rx_tx_ns: None,
                    rstd_reference: None,
                    ecid_rtt_ns: None,
                    ecid_rtt_width_ns: None,
                    gnb_rx_tx_ns: None,
                    meas_time: None,
                    dl_prs_id: None,
                    eutra: false,
                }
            })
            .collect();

        let loc = compute_location(&PositioningMethod::NrBased, &cells, &registry);
        let got = TrpCoord::new(loc.latitude, loc.longitude, 0.0);
        let err_m = geo_dist_m(got, true_geo);
        assert!(
            err_m < 50.0,
            "Multi-RTT position error {err_m:.2}m exceeds 50 m tolerance"
        );
        assert!(loc.horizontal_accuracy > 0.0);
        assert_eq!(loc.method_used.as_deref(), Some("MULTI-RTT"));
    }

    // -- NR DL-TDOA path ------------------------------------------------------
    #[test]
    fn test_compute_location_dl_tdoa_real_solve() {
        let (ctx, entries, true_geo, true_enu, origin) = scene();
        let registry = ctx.build_trp_registry();

        // Reference TRP = entries[0] (RSTD 0). Each cell's RSTD is the signed
        // range difference vs the reference, in ns: (range_i − range_ref)/c.
        let ref_range = exact_range_m(entries[0].1, true_enu, origin);
        let cells: Vec<CellMeasurement> = entries
            .iter()
            .map(|(id, coord)| {
                let range_m = exact_range_m(*coord, true_enu, origin);
                let rstd_ns = (range_m - ref_range) / SPEED_OF_LIGHT_M_S * 1e9;
                CellMeasurement {
                    nr_ecid: None,
                    nr_cgi: id.clone(),
                    rsrp: Some(-80),
                    rsrq: None,
                    timing_advance: None,
                    aoa: None,
                    rtt_ns: None,
                    rstd_ns: Some(rstd_ns),
                    ue_rx_tx_ns: None,
                    rstd_reference: None,
                    ecid_rtt_ns: None,
                    ecid_rtt_width_ns: None,
                    gnb_rx_tx_ns: None,
                    meas_time: None,
                    dl_prs_id: None,
                    eutra: false,
                }
            })
            .collect();

        let loc = compute_location(&PositioningMethod::NrBased, &cells, &registry);
        let got = TrpCoord::new(loc.latitude, loc.longitude, 0.0);
        let err_m = geo_dist_m(got, true_geo);
        assert!(
            err_m < 50.0,
            "DL-TDOA position error {err_m:.2}m exceeds 50 m tolerance"
        );
        assert!(loc.horizontal_accuracy > 0.0);
        // Only rstd_ns is set (no rtt/aoa/ta), so the TDOA branch must be what
        // produced the fix.
        assert!(
            loc.method_used.is_some(),
            "expected a method from the DL-TDOA solver"
        );
    }

    // -- ECID path ------------------------------------------------------------
    #[test]
    fn test_compute_location_ecid_real_solve() {
        let (ctx, entries, _true_geo, _true_enu, _origin) = scene();
        let registry = ctx.build_trp_registry();

        // ECID: only one cell (serving), with timing_advance, no rtt_ns.
        let cell_a_coord = entries.iter().find(|(id, _)| id == "cell-a").unwrap().1;
        let ta = 50u32;
        let cells = vec![CellMeasurement {
            nr_ecid: None,
            nr_cgi: "cell-a".to_string(),
            rsrp: Some(-75),
            rsrq: Some(-8),
            timing_advance: Some(ta),
            aoa: None,
            rtt_ns: None,
            rstd_ns: None,
            ue_rx_tx_ns: None,
            rstd_reference: None,
            ecid_rtt_ns: None,
            ecid_rtt_width_ns: None,
            gnb_rx_tx_ns: None,
            meas_time: None,
            dl_prs_id: None,
            eutra: false,
        }];

        let loc = compute_location(&PositioningMethod::Ecid, &cells, &registry);
        // ECID places the estimate exactly on the serving cell.
        assert!(
            (loc.latitude - cell_a_coord.lat_deg).abs() < 1e-9,
            "ECID lat mismatch: {} vs {}",
            loc.latitude,
            cell_a_coord.lat_deg
        );
        assert!(
            (loc.longitude - cell_a_coord.lon_deg).abs() < 1e-9,
            "ECID lon mismatch: {} vs {}",
            loc.longitude,
            cell_a_coord.lon_deg
        );
        assert!(loc.horizontal_accuracy > 0.0);
        assert_eq!(loc.method_used.as_deref(), Some("NR_ECID"));
    }

    // -- AoA path -------------------------------------------------------------
    #[test]
    fn test_compute_location_aoa_real_solve() {
        let (ctx, entries, true_geo, true_enu, origin) = scene();
        let registry = ctx.build_trp_registry();

        // Exact azimuth (clockwise from North) from each cell toward the UE.
        let cells: Vec<CellMeasurement> = entries
            .iter()
            .map(|(id, coord)| {
                let p = geodetic_to_enu(*coord, origin);
                let de = true_enu.e - p.e;
                let dn = true_enu.n - p.n;
                let azimuth_deg = de.atan2(dn).to_degrees();
                CellMeasurement {
                    nr_ecid: None,
                    nr_cgi: id.clone(),
                    rsrp: Some(-80),
                    rsrq: Some(-10),
                    timing_advance: None,
                    aoa: Some(azimuth_deg),
                    rtt_ns: None,
                    rstd_ns: None,
                    ue_rx_tx_ns: None,
                    rstd_reference: None,
                    ecid_rtt_ns: None,
                    ecid_rtt_width_ns: None,
                    gnb_rx_tx_ns: None,
                    meas_time: None,
                    dl_prs_id: None,
                    eutra: false,
                }
            })
            .collect();

        let loc = compute_location(&PositioningMethod::NrBased, &cells, &registry);
        let got = TrpCoord::new(loc.latitude, loc.longitude, 0.0);
        let err_m = geo_dist_m(got, true_geo);
        assert!(
            err_m < 50.0,
            "AoA position error {err_m:.2}m exceeds 50 m tolerance"
        );
        assert_eq!(loc.method_used.as_deref(), Some("UL_AOA"));
    }

    // -- Solver priority: Multi-RTT wins when both rtt_ns and aoa present -----
    #[test]
    fn test_multi_rtt_takes_priority_over_aoa() {
        let (ctx, entries, _true_geo, true_enu, origin) = scene();
        let registry = ctx.build_trp_registry();

        let cells: Vec<CellMeasurement> = entries
            .iter()
            .map(|(id, coord)| {
                let range_m = exact_range_m(*coord, true_enu, origin);
                let rtt_ns = (range_m * 2.0 / SPEED_OF_LIGHT_M_S * 1e9) as u64;
                let p = geodetic_to_enu(*coord, origin);
                let azimuth_deg = (true_enu.e - p.e).atan2(true_enu.n - p.n).to_degrees();
                CellMeasurement {
                    nr_ecid: None,
                    nr_cgi: id.clone(),
                    rsrp: Some(-80),
                    rsrq: None,
                    timing_advance: None,
                    aoa: Some(azimuth_deg),
                    rtt_ns: Some(rtt_ns),
                    rstd_ns: None,
                    ue_rx_tx_ns: None,
                    rstd_reference: None,
                    ecid_rtt_ns: None,
                    ecid_rtt_width_ns: None,
                    gnb_rx_tx_ns: None,
                    meas_time: None,
                    dl_prs_id: None,
                    eutra: false,
                }
            })
            .collect();

        let loc = compute_location(&PositioningMethod::NrBased, &cells, &registry);
        assert_eq!(
            loc.method_used.as_deref(),
            Some("MULTI-RTT"),
            "Multi-RTT should be chosen over AoA when rtt_ns is present"
        );
    }

    // -- Empty registry falls back to placeholder (no lat/lon change) ---------
    #[test]
    fn test_empty_registry_placeholder_fallback() {
        let registry = TrpRegistry::from_entries(std::iter::empty());
        let cells = vec![CellMeasurement {
            nr_ecid: None,
            nr_cgi: "cell-x".to_string(),
            rsrp: Some(-80),
            rsrq: None,
            timing_advance: Some(100),
            aoa: None,
            rtt_ns: None,
            rstd_ns: None,
            ue_rx_tx_ns: None,
            rstd_reference: None,
            ecid_rtt_ns: None,
            ecid_rtt_width_ns: None,
            gnb_rx_tx_ns: None,
            meas_time: None,
            dl_prs_id: None,
            eutra: false,
        }];
        let loc = compute_location(&PositioningMethod::Ecid, &cells, &registry);
        // Placeholder: origin 0/0 with heuristic accuracy.
        assert_eq!(loc.latitude, 0.0);
        assert_eq!(loc.longitude, 0.0);
        assert!(loc.horizontal_accuracy > 50.0);
    }

    // -- Registry API ---------------------------------------------------------
    // -- LDR session store (lmfd#1) -------------------------------------------

    /// A2: measurement_report against a REGISTERED registry completes the
    /// linked session with `PositioningOutcome::Fix` from the real solver
    /// (ECID pins the estimate to the serving cell) and caches the per-SUPI
    /// stored fix with a real capture timestamp.
    #[test]
    fn test_measurement_report_completes_session_with_real_fix() {
        let (ctx, entries, _true_geo, _true_enu, _origin) = scene();
        let cell_a_coord = entries.iter().find(|(id, _)| id == "cell-a").unwrap().1;
        let req = ctx
            .measurement_request(
                77,
                PositioningMethod::Ecid,
                None,
                None,
                PositioningQos::BestEffort,
            )
            .unwrap();
        let (corr, mut rx) = ctx.positioning_session_register(
            Some("imsi-001010000000777".into()),
            21,
            req.request_id,
        );
        let cells = vec![CellMeasurement {
            nr_ecid: None,
            nr_cgi: "cell-a".to_string(),
            rsrp: Some(-75),
            rsrq: Some(-8),
            timing_advance: Some(50),
            aoa: None,
            rtt_ns: None,
            rstd_ns: None,
            ue_rx_tx_ns: None,
            rstd_reference: None,
            ecid_rtt_ns: None,
            ecid_rtt_width_ns: None,
            gnb_rx_tx_ns: None,
            meas_time: None,
            dl_prs_id: None,
            eutra: false,
        }];
        ctx.measurement_report(req.request_id, cells).unwrap();
        match rx.try_recv() {
            Ok(PositioningOutcome::Fix(fix)) => {
                assert!((fix.latitude - cell_a_coord.lat_deg).abs() < 1e-9);
                assert!((fix.longitude - cell_a_coord.lon_deg).abs() < 1e-9);
                assert!(fix.horizontal_accuracy > 0.0);
            }
            other => panic!("expected a real-solver Fix, got {other:?}"),
        }
        assert!(ctx.positioning_session_find(&corr).is_none());
        // Cached per-SUPI with a real timestamp (honest age on later reads).
        let (cached, _) = ctx.stored_fix("imsi-001010000000777").expect("cached");
        assert!(cached.timestamp > 0);
    }

    #[test]
    fn test_ldr_register_cancel() {
        let ctx = LmfContext::new();
        let ldr = LdrContext {
            ldr_reference: "ldr-test-001".to_string(),
            ldr_type: "PERIODIC".to_string(),
            hgmlc_callback_uri: Some("http://gmlc/cb".to_string()),
            supi: Some("imsi-001010000000099".to_string()),
            periodic_event_info: None,
            owner: None,
        };
        // Register: find should return Some
        super::tests::store(&ctx, ldr);
        let found = ctx.ldr_find("ldr-test-001");
        assert!(found.is_some());
        assert_eq!(found.unwrap().ldr_type, "PERIODIC");
        // Cancel: returns true (was present)
        assert!(ctx.cancel_ldr("ldr-test-001"));
        // ldr_find now None
        assert!(ctx.ldr_find("ldr-test-001").is_none());
        // Second cancel: returns false (already gone)
        assert!(!ctx.cancel_ldr("ldr-test-001"));
    }

    #[test]
    fn test_set_cell_coord_and_build_registry() {
        let mut ctx = LmfContext::new();
        ctx.init(256);
        ctx.set_cell_coord("cell-1", TrpCoord::new(37.7749, -122.4194, 0.0));
        ctx.set_cell_coord("cell-2", TrpCoord::new(37.7760, -122.4180, 0.0));
        let reg = ctx.build_trp_registry();
        assert_eq!(reg.len(), 2);
        assert!(reg.lookup("cell-1").is_some());
        assert!(reg.lookup("no-such-cell").is_none());
    }

    // -----------------------------------------------------------------------
    // A2: positioning-session store (insert / complete / expire / indexes)
    // -----------------------------------------------------------------------

    #[test]
    fn test_positioning_session_register_and_complete() {
        let ctx = LmfContext::new();
        let (corr, mut rx) =
            ctx.positioning_session_register(Some("imsi-001010000000001".into()), 7, 42);
        // TS 29.572 CorrelationID bounds: 1..255 chars (UUID = 36).
        assert!((1..=255).contains(&corr.len()));
        assert_eq!(ctx.positioning_session_count(), 1);

        // Both indexes resolve.
        let info = ctx.positioning_session_find(&corr).expect("session");
        assert_eq!(info.lpp_transaction, 7);
        assert_eq!(info.request_id, 42);
        assert_eq!(info.supi.as_deref(), Some("imsi-001010000000001"));
        assert_eq!(
            ctx.positioning_session_find_by_transaction(7).as_deref(),
            Some(corr.as_str())
        );

        // Complete fires the channel and removes the session + indexes.
        let fix = LocationEstimate {
            latitude: 1.0,
            longitude: 2.0,
            horizontal_accuracy: 30.0,
            ..Default::default()
        };
        assert!(ctx.positioning_session_complete(&corr, PositioningOutcome::Fix(fix)));
        match rx.try_recv() {
            Ok(PositioningOutcome::Fix(f)) => assert_eq!(f.latitude, 1.0),
            other => panic!("expected Fix outcome, got {other:?}"),
        }
        assert_eq!(ctx.positioning_session_count(), 0);
        assert!(ctx.positioning_session_find(&corr).is_none());
        assert!(ctx.positioning_session_find_by_transaction(7).is_none());
        // Double-complete: fail-closed false (no orphan ingestion).
        assert!(!ctx.positioning_session_complete(&corr, PositioningOutcome::SolverFailed));
        // The fix was cached per-SUPI with a REAL capture timestamp.
        let (cached, _) = ctx.stored_fix("imsi-001010000000001").expect("cached fix");
        assert!(cached.timestamp > 0);
    }

    #[test]
    fn test_positioning_session_expire_drops_without_firing() {
        let ctx = LmfContext::new();
        let (corr, mut rx) = ctx.positioning_session_register(None, 9, 43);
        assert!(ctx.positioning_session_expire(&corr));
        // The sender was dropped, not fired.
        assert!(matches!(
            rx.try_recv(),
            Err(tokio::sync::oneshot::error::TryRecvError::Closed)
        ));
        // Second expire: nothing left.
        assert!(!ctx.positioning_session_expire(&corr));
        assert_eq!(ctx.positioning_session_count(), 0);
    }

    /// LPP transactionNumber wraps at 256 requests: uniqueness is carried by
    /// the lcsCorrelationId; the txn index is last-writer-wins and never
    /// mis-routes a completion addressed by correlation id.
    #[test]
    fn test_positioning_session_transaction_wrap_uniqueness() {
        let ctx = LmfContext::new();
        let (corr_a, mut rx_a) = ctx.positioning_session_register(None, 5, 100);
        let (corr_b, mut rx_b) = ctx.positioning_session_register(None, 5, 101); // wrapped txn
        assert_ne!(corr_a, corr_b, "correlation ids stay unique across wrap");
        assert_eq!(ctx.positioning_session_count(), 2);
        // #834 review: with two pending sessions on one number, a leg correlated
        // by it alone cannot be told apart, so the fallback refuses it.
        assert_eq!(ctx.positioning_session_find_by_transaction(5), None);
        // Completing the OLD session by correlation id still works and does
        // NOT disturb the newer session's txn index entry.
        assert!(ctx.positioning_session_complete(&corr_a, PositioningOutcome::SolverFailed));
        assert!(matches!(
            rx_a.try_recv(),
            Ok(PositioningOutcome::SolverFailed)
        ));
        assert_eq!(
            ctx.positioning_session_find_by_transaction(5).as_deref(),
            Some(corr_b.as_str())
        );
        assert!(ctx.positioning_session_complete(&corr_b, PositioningOutcome::SolverFailed));
        assert!(rx_b.try_recv().is_ok());
        assert!(ctx.positioning_session_find_by_transaction(5).is_none());
    }

    /// A7 (lmfd-11): measurement_report on a session-linked request with an
    /// EMPTY registry returns NO fix (the placeholder fabrication was removed
    /// from the runtime path) AND completes the session `SolverFailed` — no
    /// fabricated (0,0) coordinate escapes on any path.
    #[test]
    fn test_measurement_report_completes_session_solver_failed_on_empty_registry() {
        let mut ctx = LmfContext::new();
        ctx.init(256);
        let req = ctx
            .measurement_request(
                1,
                PositioningMethod::Ecid,
                None,
                None,
                PositioningQos::BestEffort,
            )
            .unwrap();
        let (corr, mut rx) = ctx.positioning_session_register(None, 11, req.request_id);
        let cells = vec![CellMeasurement {
            nr_ecid: None,
            nr_cgi: "unregistered-cell".to_string(),
            rsrp: Some(-80),
            rsrq: None,
            timing_advance: Some(100),
            aoa: None,
            rtt_ns: None,
            rstd_ns: None,
            ue_rx_tx_ns: None,
            rstd_reference: None,
            ecid_rtt_ns: None,
            ecid_rtt_width_ns: None,
            gnb_rx_tx_ns: None,
            meas_time: None,
            dl_prs_id: None,
            eutra: false,
        }];
        // A7: no fabricated placeholder — an unsolvable report yields None.
        let no_fix = ctx.measurement_report(req.request_id, cells);
        assert!(no_fix.is_none());
        // Strict session outcome: SolverFailed, session removed.
        assert!(matches!(
            rx.try_recv(),
            Ok(PositioningOutcome::SolverFailed)
        ));
        assert!(ctx.positioning_session_find(&corr).is_none());
    }

    /// #1518: the subscription store is capped. At the cap the oldest CREATED
    /// entry is evicted (and handed back for unsubscribing), its tokens refused;
    /// an in-flight entry is never evicted, and with every entry in flight a new
    /// start is refused. One create per key at a time. No token in Debug output.
    ///
    /// REVERT-VERIFIED: with the cap check removed the store grows past it; with
    /// the in-flight filter removed, an in-flight entry is evicted.
    /// R45 m1 on #2254: a UE's serving AMF is the one its subscription is on,
    /// the latest when it has moved.
    #[test]
    fn a_ue_s_serving_amf_is_its_subscription_s_557() {
        let ctx = LmfContext::new();
        let amf = |h: &str| crate::namf_client::DiscoveredAmf {
            host: h.into(),
            port: 80,
            scheme: "http".into(),
            nf_instance_id: None,
        };
        assert_eq!(ctx.amf_for_ue("imsi-1"), None);
        ctx.amf_subscription_begin("a|imsi-1", &amf("10.0.0.1"), Some("imsi-1"))
            .unwrap();
        ctx.amf_subscription_begin("b|imsi-2", &amf("10.0.0.2"), Some("imsi-2"))
            .unwrap();
        assert_eq!(ctx.amf_for_ue("imsi-1"), Some(amf("10.0.0.1")));
        ctx.amf_subscription_begin("c|imsi-1", &amf("10.0.0.3"), Some("imsi-1"))
            .unwrap();
        assert_eq!(
            ctx.amf_for_ue("imsi-1"),
            Some(amf("10.0.0.3")),
            "the latest"
        );
    }

    #[test]
    fn the_subscription_store_is_capped_and_evicts_the_oldest_created_1518() {
        let ctx = LmfContext::new();
        let amf = crate::namf_client::DiscoveredAmf {
            host: "10.0.0.1".into(),
            port: 80,
            scheme: "http".into(),
            nf_instance_id: None,
        };
        let (first, _) = ctx
            .amf_subscription_begin("k-in-flight", &amf, Some("imsi-0"))
            .unwrap();
        assert!(
            ctx.amf_subscription_begin("k-in-flight", &amf, Some("imsi-0"))
                .is_none(),
            "one create per key"
        );
        let (oldest, _) = ctx
            .amf_subscription_begin("k-1", &amf, Some("imsi-1"))
            .unwrap();
        assert!(ctx.amf_subscription_created("k-1", &oldest, "s-1"));
        for i in 2..MAX_AMF_SUBSCRIPTIONS {
            let key = format!("k-{i}");
            let (start, _) = ctx
                .amf_subscription_begin(&key, &amf, Some("imsi-x"))
                .unwrap();
            assert!(ctx.amf_subscription_created(&key, &start, format!("s-{i}")));
        }
        assert_eq!(ctx.amf_subscription_count(), MAX_AMF_SUBSCRIPTIONS);
        let oldest_n1 = oldest.n1_token.clone().unwrap();
        assert!(ctx
            .notify_subscriber(NotifyKind::N1, oldest_n1.as_str())
            .is_some());

        let (_, evicted) = ctx.amf_subscription_begin("k-new", &amf, None).unwrap();
        let evicted = evicted.expect("the oldest created is evicted");
        assert_eq!(evicted.subscription_id.as_deref(), Some("s-1"));
        assert!(!format!("{evicted:?}").contains(oldest_n1.as_str()));
        assert_eq!(ctx.amf_subscription_count(), MAX_AMF_SUBSCRIPTIONS);
        assert!(ctx
            .notify_subscriber(NotifyKind::N1, oldest_n1.as_str())
            .is_none());
        assert_eq!(
            ctx.notify_subscriber(NotifyKind::N2, first.n2_token.as_str()),
            Some(NotifyOwner::ue("imsi-0")),
            "the in-flight entry stays"
        );

        // Every entry in flight: nothing can be evicted, so nothing starts.
        let full = LmfContext::new();
        for i in 0..MAX_AMF_SUBSCRIPTIONS {
            full.amf_subscription_begin(&format!("p-{i}"), &amf, None)
                .unwrap();
        }
        assert!(full.amf_subscription_begin("p-new", &amf, None).is_none());
        assert_eq!(full.amf_subscription_count(), MAX_AMF_SUBSCRIPTIONS);
    }

    /// #3084: a UE's subscription is replaced on the next start. The old token is
    /// admitted until the new subscription exists and a grace time has passed, and a
    /// create that fails leaves the old subscription in place.
    #[test]
    fn a_ue_subscription_is_replaced_1_create_at_a_time() {
        let ctx = LmfContext::new();
        let amf = crate::namf_client::DiscoveredAmf {
            host: "10.0.0.1".into(),
            port: 80,
            scheme: "http".into(),
            nf_instance_id: None,
        };
        let (key, ue) = ("10.0.0.1:80|imsi-1", Some("imsi-1"));
        let admitted = |s: &SubscriptionStart| {
            ctx.notify_subscriber(NotifyKind::N2, s.n2_token.as_str())
                .is_some_and(|o| o.serves(ue))
        };
        let begin = || ctx.amf_subscription_begin(key, &amf, ue).map(|(s, _)| s);

        let first = begin().unwrap();
        assert!(ctx.amf_subscription_created(key, &first, "s-1"));
        assert!(ctx.amf_subscription_retire_replaced(key, &first).is_none());

        // The create fails: the first one is back.
        let failed = begin().expect("the first is replaced");
        assert!(begin().is_none(), "one create at a time");
        assert!(admitted(&first) && admitted(&failed));
        ctx.amf_subscription_abandon(key, &failed);
        assert!(!admitted(&failed));
        assert_eq!(ctx.amf_subscription_get(key).as_deref(), Some("s-1"));

        // It succeeds: the first one is handed out to be unsubscribed.
        let second = begin().unwrap();
        assert!(ctx.amf_subscription_created(key, &second, "s-2"));
        let old = ctx.amf_subscription_retire_replaced(key, &second).unwrap();
        assert_eq!(old.subscription_id.as_deref(), Some("s-1"));
        assert_eq!(ctx.amf_subscription_get(key).as_deref(), Some("s-2"));
        assert!(admitted(&first) && admitted(&second));
        for s in ctx.amf_subscriptions.write().unwrap().values_mut() {
            s.retired_at = s.retired_at.map(|t| t - RETIRED_SUBSCRIPTION_GRACE);
        }
        assert!(!admitted(&first), "its grace time is over");

        // Forgetting drops the current one and the one it replaces.
        let third = begin().unwrap();
        assert_eq!(ctx.amf_subscription_count(), 2, "the first is gone");
        ctx.amf_subscription_forget(key);
        assert!(!admitted(&second) && !admitted(&third));
        assert_eq!(ctx.amf_subscription_count(), 0);

        // Shutdown unsubscribes the current one only.
        let fourth = begin().unwrap();
        assert!(ctx.amf_subscription_created(key, &fourth, "s-4"));
        let fifth = begin().unwrap();
        assert!(ctx.amf_subscription_created(key, &fifth, "s-5"));
        ctx.amf_subscription_retire_replaced(key, &fifth).unwrap();
        let taken = ctx.amf_subscriptions_take_created();
        assert_eq!(taken.len(), 1, "{taken:?}");
        assert!(taken[0].1.ends_with("/s-5"));

        // The non-UE one is kept.
        let (non_ue, _) = ctx.amf_subscription_begin("non-ue", &amf, None).unwrap();
        assert!(ctx.amf_subscription_created("non-ue", &non_ue, "n-1"));
        assert!(ctx.amf_subscription_begin("non-ue", &amf, None).is_none());
    }

    #[test]
    fn test_amf_subscription_cache_and_identity() {
        let ctx = LmfContext::new();
        assert!(ctx.amf_subscription_get("10.0.0.1:80|imsi-1").is_none());
        let amf = crate::namf_client::DiscoveredAmf {
            host: "10.0.0.1".into(),
            port: 80,
            scheme: "http".into(),
            nf_instance_id: None,
        };
        let (start, _) = ctx
            .amf_subscription_begin("10.0.0.1:80|imsi-1", &amf, Some("imsi-1"))
            .expect("first start");
        assert!(
            ctx.amf_subscription_get("10.0.0.1:80|imsi-1").is_none(),
            "no id while the create is in flight"
        );
        assert!(ctx.amf_subscription_created("10.0.0.1:80|imsi-1", &start, "n1n2sub-abc"));
        assert!(
            !ctx.amf_subscription_created("10.0.0.1:80|imsi-1", &start, "again"),
            "a start is committed once"
        );

        // R8 m2: a create that lands after its entry went is not recorded, so the
        // caller unsubscribes it. An abandon or a commit from an earlier start of
        // the key does not touch a later one.
        let (early, _) = ctx.amf_subscription_begin("k-m2", &amf, None).unwrap();
        ctx.amf_subscription_forget("k-m2");
        assert!(!ctx.amf_subscription_created("k-m2", &early, "orphan"));
        let (late, _) = ctx.amf_subscription_begin("k-m2", &amf, None).unwrap();
        ctx.amf_subscription_abandon("k-m2", &early);
        assert!(!ctx.amf_subscription_created("k-m2", &early, "orphan"));
        assert!(ctx
            .notify_subscriber(NotifyKind::N2, late.n2_token.as_str())
            .is_some());
        ctx.amf_subscription_abandon("k-m2", &late);
        assert!(ctx
            .notify_subscriber(NotifyKind::N2, late.n2_token.as_str())
            .is_none());
        assert_eq!(
            ctx.amf_subscription_get("10.0.0.1:80|imsi-1").as_deref(),
            Some("n1n2sub-abc")
        );
        assert!(ctx.callback_base().is_none());
        ctx.set_callback_base("http://127.0.0.1:7816");
        assert_eq!(
            ctx.callback_base().as_deref(),
            Some("http://127.0.0.1:7816")
        );
        ctx.set_nf_instance_id("lmf-test");
        assert_eq!(ctx.nf_instance_id().as_deref(), Some("lmf-test"));
    }
}

/// #713: Multi-RTT ranges on UE Rx–Tx + gNB Rx–Tx (TS 38.305 §8.10), with the UE
/// half decoded from LPP bytes through the real adapter.
#[cfg(test)]
mod tests_multi_rtt_two_sided {
    use super::*;
    use crate::positioning::{enu_to_geodetic, geodetic_to_enu, EnuPoint, SPEED_OF_LIGHT_M_S};

    /// T_c in ns (TS 38.211 §4.1), written out independently of codec_glue.
    const TC_NS: f64 = 1e9 / (480_000.0 * 4_096.0);
    /// TS 38.133 §10.1.25.3: the k0 report value `v` is the bin
    /// `[v − 985025, v − 985024)` T_c, so T lies in bin `floor(T) + 985025` (#1270).
    const MIDPOINT: f64 = 985_024.0;
    const ORIGIN: (f64, f64) = (51.4778, -0.0015);

    /// Four TRPs on a 1 km square and a UE at (350, 600) m. The UE clock runs
    /// `UE_CLOCK_OFFSET_NS` ahead of the gNBs', and the UE transmits its SRS
    /// `SRS_AFTER_PRS_NS` after the gNBs transmit their PRS. So, with t_i the
    /// one-way propagation time to TRP i:
    /// - UE Rx–Tx_i = (t_i + offset) − gap
    /// - gNB Rx–Tx_i = (gap − offset) + t_i
    ///
    /// Neither is a range; their sum is 2·t_i.
    const TRPS: [(u16, f64, f64); 4] = [
        (201, 0.0, 0.0),
        (202, 1000.0, 0.0),
        (203, 0.0, 1000.0),
        (204, 1000.0, 1000.0),
    ];
    const UE: (f64, f64) = (350.0, 600.0);
    const UE_CLOCK_OFFSET_NS: f64 = 3_000.0;
    const SRS_AFTER_PRS_NS: f64 = 1_000.0;

    fn origin() -> TrpCoord {
        TrpCoord::new(ORIGIN.0, ORIGIN.1, 0.0)
    }

    fn registry() -> TrpRegistry {
        TrpRegistry::from_entries(TRPS.iter().map(|(pci, e, n)| {
            (
                format!("pci-{pci}"),
                enu_to_geodetic(
                    EnuPoint {
                        e: *e,
                        n: *n,
                        u: 0.0,
                    },
                    origin(),
                ),
            )
        }))
    }

    fn propagation_ns(e: f64, n: f64) -> f64 {
        (UE.0 - e).hypot(UE.1 - n) / SPEED_OF_LIGHT_M_S * 1e9
    }

    /// The UE's LPP report: each TRP's UE Rx–Tx as a k0 code, (T/T_c) + 985024.
    fn ue_report() -> Vec<CellMeasurement> {
        let cells: Vec<(u16, u32)> = TRPS
            .iter()
            .map(|(pci, e, n)| {
                let ue_rx_tx = propagation_ns(*e, *n) + UE_CLOCK_OFFSET_NS - SRS_AFTER_PRS_NS;
                (*pci, ((ue_rx_tx / TC_NS).floor() + MIDPOINT + 1.0) as u32)
            })
            .collect();
        let bytes = crate::lpp_fixtures::multi_rtt_lpp(&cells, 3);
        crate::codec_glue::decode_lpp_provide_report(&bytes)
            .expect("decodes")
            .1
    }

    /// The gNBs' halves, as their own measurements of the same TRPs.
    fn gnb_report() -> Vec<CellMeasurement> {
        TRPS.iter()
            .map(|(pci, e, n)| CellMeasurement {
                nr_ecid: None,
                nr_cgi: format!("pci-{pci}"),
                rsrp: None,
                rsrq: None,
                timing_advance: None,
                aoa: None,
                rtt_ns: None,
                rstd_ns: None,
                ue_rx_tx_ns: None,
                rstd_reference: None,
                ecid_rtt_ns: None,
                ecid_rtt_width_ns: None,
                gnb_rx_tx_ns: Some(propagation_ns(*e, *n) - UE_CLOCK_OFFSET_NS + SRS_AFTER_PRS_NS),
                meas_time: None,
                dl_prs_id: None,
                eutra: false,
            })
            .collect()
    }

    #[test]
    fn the_ue_half_decodes_signed_with_the_ts_38_133_midpoint() {
        let cells = ue_report();
        assert_eq!(cells.len(), 4);
        for (c, (pci, e, n)) in cells.iter().zip(TRPS) {
            assert_eq!(c.nr_cgi, format!("pci-{pci}"));
            assert_eq!(c.rtt_ns, None, "the UE half is not an RTT");
            let want = propagation_ns(e, n) + UE_CLOCK_OFFSET_NS - SRS_AFTER_PRS_NS;
            let got = c.ue_rx_tx_ns.expect("ue_rx_tx_ns");
            assert!(
                (got - want).abs() <= TC_NS / 2.0 + 1e-9,
                "{pci}: {got} vs {want}"
            );
        }
    }

    #[test]
    fn ranges_are_ue_plus_gnb_rx_tx_over_two() {
        let mut cells = ue_report();
        cells.extend(gnb_report());
        let obs = multi_rtt_observations(&cells, &registry());
        assert_eq!(obs.len(), 4);
        for (o, (pci, e, n)) in obs.iter().zip(TRPS) {
            assert_eq!(o.trp_id, format!("pci-{pci}"));
            let want = (UE.0 - e).hypot(UE.1 - n);
            // One k0 step is T_c ≈ 0.51 ns, ±0.25 ns after rounding: ±0.04 m of range.
            assert!(
                (o.range_m - want).abs() < 0.05,
                "{pci}: {} vs {want}",
                o.range_m
            );
        }
    }

    /// Hand-computed geometry in, the UE position out.
    #[test]
    fn the_solver_recovers_the_ue_from_paired_halves() {
        let mut cells = ue_report();
        cells.extend(gnb_report());
        let fix = try_real_solve(&cells, &registry()).expect("a Multi-RTT fix");
        assert_eq!(fix.method_used.as_deref(), Some("MULTI-RTT"));
        let p = geodetic_to_enu(TrpCoord::new(fix.latitude, fix.longitude, 0.0), origin());
        let err = (p.e - UE.0).hypot(p.n - UE.1);
        assert!(err < 0.1, "position error {err:.3} m");
    }

    /// The issue's scenario: a conformant UE alone. Its Rx–Tx carries the clock
    /// offset and is not a range, so there is no Multi-RTT fix (before #713 these
    /// decoded to ≈ 501 µs, ranges of ≈ 75 km).
    #[test]
    fn the_ue_half_alone_is_never_ranged() {
        let cells = ue_report();
        assert!(multi_rtt_observations(&cells, &registry()).is_empty());
        assert!(try_real_solve(&cells, &registry()).is_none());
    }

    /// Two TRPs paired and two with the UE half only: two ranges, fewer than
    /// trilateration needs, so no Multi-RTT fix.
    #[test]
    fn two_paired_and_two_ue_only_trps_give_no_fix() {
        let mut cells = ue_report();
        cells.extend(
            gnb_report()
                .into_iter()
                .filter(|c| c.nr_cgi == "pci-201" || c.nr_cgi == "pci-202"),
        );
        let obs = multi_rtt_observations(&cells, &registry());
        assert_eq!(
            obs.iter().map(|o| o.trp_id.as_str()).collect::<Vec<_>>(),
            ["pci-201", "pci-202"]
        );
        assert!(try_real_solve(&cells, &registry()).is_none());
    }

    /// A TRP reported many times is aggregated in one pass (#812 review: the
    /// old per-key rescan was quadratic).
    #[test]
    fn repeated_reports_of_one_trp_count_once() {
        let mut cells = Vec::new();
        for _ in 0..1000 {
            cells.extend(ue_report());
        }
        cells.extend(gnb_report());
        assert_eq!(multi_rtt_observations(&cells, &registry()).len(), 4);
    }

    #[test]
    fn the_gnb_half_alone_is_never_ranged() {
        assert!(multi_rtt_observations(&gnb_report(), &registry()).is_empty());
    }

    #[test]
    fn a_negative_round_trip_is_dropped_not_ranged() {
        let mut cells = ue_report();
        cells.extend(gnb_report());
        cells
            .iter_mut()
            .filter(|c| c.nr_cgi == "pci-204" && c.gnb_rx_tx_ns.is_some())
            .for_each(|c| c.gnb_rx_tx_ns = Some(-1e6));
        let obs = multi_rtt_observations(&cells, &registry());
        assert_eq!(
            obs.iter().map(|o| o.trp_id.as_str()).collect::<Vec<_>>(),
            ["pci-201", "pci-202", "pci-203"]
        );
    }
}

/// #714: DL-TDOA reference keying and RSTD rebasing, with the report decoded from
/// LPP bytes through the real adapter.
#[cfg(test)]
mod tests_dl_tdoa_reference {
    use super::*;
    use crate::positioning::{enu_to_geodetic, geodetic_to_enu, EnuPoint, SPEED_OF_LIGHT_M_S};

    /// T_c in ns (TS 38.211 §4.1) and the k0 RSTD of a zero difference
    /// (TS 38.133 §10.1.23.3), written out independently of codec_glue.
    const TC_NS: f64 = 1e9 / (480_000.0 * 4_096.0);
    const MIDPOINT: f64 = 985_024.0;
    const ORIGIN: (f64, f64) = (48.8566, 2.3522);
    /// (DL-PRS ID, PCI, east, north): TRP 1 is the UE's DL-PRS reference.
    const TRPS: [(u8, u16, f64, f64); 4] = [
        (0, 1, 0.0, 0.0),
        (1, 2, 1000.0, 0.0),
        (2, 3, 0.0, 1000.0),
        (3, 4, 1000.0, 1000.0),
    ];
    const UE: (f64, f64) = (350.0, 600.0);

    fn origin() -> TrpCoord {
        TrpCoord::new(ORIGIN.0, ORIGIN.1, 0.0)
    }

    fn registry(key: impl Fn(u8, u16) -> String) -> TrpRegistry {
        TrpRegistry::from_entries(TRPS.iter().map(|(prs, pci, e, n)| {
            (
                key(*prs, *pci),
                enu_to_geodetic(
                    EnuPoint {
                        e: *e,
                        n: *n,
                        u: 0.0,
                    },
                    origin(),
                ),
            )
        }))
    }

    fn range(e: f64, n: f64) -> f64 {
        (UE.0 - e).hypot(UE.1 - n)
    }

    /// What a UE reports: reference DL-PRS ID 0, and each neighbour by DL-PRS ID
    /// and PCI with its RSTD as a k0 code. RSTD_i = (d_i − d_ref)/c.
    fn report() -> Vec<CellMeasurement> {
        let d_ref = range(TRPS[0].2, TRPS[0].3);
        let neighbours: Vec<(u8, Option<u16>, u32)> = TRPS[1..]
            .iter()
            .map(|(prs, pci, e, n)| {
                let rstd = (range(*e, *n) - d_ref) / SPEED_OF_LIGHT_M_S * 1e9;
                (
                    *prs,
                    Some(*pci),
                    ((rstd / TC_NS).floor() + MIDPOINT + 1.0) as u32,
                )
            })
            .collect();
        let bytes = crate::lpp_fixtures::dl_tdoa_lpp(TRPS[0].0, &neighbours, 9);
        crate::codec_glue::decode_lpp_provide_report(&bytes)
            .expect("decodes")
            .1
    }

    fn error_m(fix: &LocationEstimate) -> f64 {
        let p = geodetic_to_enu(TrpCoord::new(fix.latitude, fix.longitude, 0.0), origin());
        (p.e - UE.0).hypot(p.n - UE.1)
    }

    /// The issue's scenario: a PCI-keyed registry. The reference arrives as
    /// `prs-0` (it cannot carry a PCI) and is not found; the neighbours are.
    /// Rebasing on one of them still gives the true position. Before #714 the
    /// neighbour with the smallest |RSTD| became the reference unrebased, and
    /// the fix was wrong.
    #[test]
    fn a_pci_keyed_registry_without_the_reference_still_gets_the_true_fix() {
        let reg = registry(|_, pci| format!("pci-{pci}"));
        let cells = report();
        assert_eq!(cells[0].nr_cgi, "prs-0");
        assert!(reg.lookup("prs-0").is_none());

        let (obs, _) = tdoa_observations(&cells, &reg);
        assert_eq!(obs.len(), 3);
        assert_eq!(obs[0].tdoa_ns, 0.0, "element 0 is the rebased reference");
        // Each rebased RSTD is the true range difference to the new reference.
        let new_ref = TRPS
            .iter()
            .find(|t| format!("pci-{}", t.1) == obs[0].trp_id)
            .unwrap();
        for o in &obs[1..] {
            let t = TRPS
                .iter()
                .find(|t| format!("pci-{}", t.1) == o.trp_id)
                .unwrap();
            let want = (range(t.2, t.3) - range(new_ref.2, new_ref.3)) / SPEED_OF_LIGHT_M_S * 1e9;
            assert!(
                (o.tdoa_ns - want).abs() < TC_NS,
                "{}: {} vs {want}",
                o.trp_id,
                o.tdoa_ns
            );
        }

        let fix = try_real_solve(&cells, &reg).expect("a DL-TDOA fix");
        assert_eq!(fix.method_used.as_deref(), Some("DL_TDOA"));
        assert!(error_m(&fix) < 1.0, "position error {:.3} m", error_m(&fix));
    }

    /// A registry keyed by DL-PRS ID: the neighbours reported a PCI, which the
    /// registry does not hold, so they resolve through their DL-PRS ID.
    #[test]
    fn a_prs_keyed_registry_resolves_neighbours_that_reported_a_pci() {
        let reg = registry(|prs, _| format!("prs-{prs}"));
        let cells = report();
        let (obs, _) = tdoa_observations(&cells, &reg);
        assert_eq!(
            obs.iter().map(|o| o.trp_id.as_str()).collect::<Vec<_>>(),
            ["prs-0", "prs-1", "prs-2", "prs-3"]
        );
        let fix = try_real_solve(&cells, &reg).expect("a DL-TDOA fix");
        assert!(error_m(&fix) < 1.0, "position error {:.3} m", error_m(&fix));
    }

    /// The reference is in the registry: it stays element 0, nothing moves.
    #[test]
    fn a_known_reference_is_used_as_reported() {
        let reg = registry(|prs, pci| {
            if prs == 0 {
                "prs-0".into()
            } else {
                format!("pci-{pci}")
            }
        });
        let cells = report();
        let (obs, _) = tdoa_observations(&cells, &reg);
        assert_eq!(obs[0].trp_id, "prs-0");
        assert_eq!(obs.len(), 4);
        for (o, c) in obs.iter().zip(&cells) {
            assert_eq!(Some(o.tdoa_ns), c.rstd_ns, "{}", o.trp_id);
        }
        let fix = try_real_solve(&cells, &reg).expect("a DL-TDOA fix");
        assert!(error_m(&fix) < 1.0, "position error {:.3} m", error_m(&fix));
    }

    /// A report relative to TRP `reference` (by index into TRPS), with the
    /// neighbours `neighbours` reported by DL-PRS ID and PCI.
    fn report_with(reference: usize, neighbours: &[usize], txn: u8) -> Vec<CellMeasurement> {
        let (rp, _, re, rn) = TRPS[reference];
        let d_ref = range(re, rn);
        let list: Vec<(u8, Option<u16>, u32)> = neighbours
            .iter()
            .map(|&t| {
                let (prs, pci, e, n) = TRPS[t];
                let rstd = (range(e, n) - d_ref) / SPEED_OF_LIGHT_M_S * 1e9;
                (
                    prs,
                    Some(pci),
                    ((rstd / TC_NS).floor() + MIDPOINT + 1.0) as u32,
                )
            })
            .collect();
        let bytes = crate::lpp_fixtures::dl_tdoa_lpp(rp, &list, txn);
        crate::codec_glue::decode_lpp_provide_report(&bytes)
            .expect("decodes")
            .1
    }

    /// A report relative to the TRP at `reference` (east, north; DL-PRS ID
    /// `ref_prs`), with neighbours `(DL-PRS ID, PCI, east, north)`.
    fn report_at(
        ref_prs: u8,
        reference: (f64, f64),
        neighbours: &[(u8, u16, f64, f64)],
        txn: u8,
    ) -> Vec<CellMeasurement> {
        let d_ref = range(reference.0, reference.1);
        let list: Vec<(u8, Option<u16>, u32)> = neighbours
            .iter()
            .map(|&(prs, pci, e, n)| {
                let rstd = (range(e, n) - d_ref) / SPEED_OF_LIGHT_M_S * 1e9;
                (
                    prs,
                    Some(pci),
                    ((rstd / TC_NS).floor() + MIDPOINT + 1.0) as u32,
                )
            })
            .collect();
        let bytes = crate::lpp_fixtures::dl_tdoa_lpp(ref_prs, &list, txn);
        crate::codec_glue::decode_lpp_provide_report(&bytes)
            .expect("decodes")
            .1
    }

    /// #824 re-review MINOR 1: a case only the DL-PRS ID join decides. In a mixed
    /// registry (discouraged, but legal) T3 is both `pci-3` and `prs-2`. Report A
    /// names it by PCI, report B by DL-PRS ID alone, so the two reports reach it
    /// under different keys; joined on the key, B shares nothing with A and is
    /// dropped. Joined on the DL-PRS ID, B joins A through T3, and T4 is added.
    #[test]
    fn only_the_dl_prs_id_joins_reports_that_name_one_trp_by_different_keys() {
        let at = |e: f64, n: f64| enu_to_geodetic(EnuPoint { e, n, u: 0.0 }, origin());
        let reg = TrpRegistry::from_entries(
            TRPS.iter()
                .map(|(prs, pci, e, n)| {
                    let key = if *prs == 0 {
                        "prs-0".to_string()
                    } else {
                        format!("pci-{pci}")
                    };
                    (key, at(*e, *n))
                })
                .chain(std::iter::once((
                    "prs-2".to_string(),
                    at(TRPS[2].2, TRPS[2].3),
                ))),
        );
        let mut cells = report_at(
            0,
            (0.0, 0.0),
            &[(1, 2, 1000.0, 0.0), (2, 3, 0.0, 1000.0)],
            1,
        );
        // Report B: unregistered reference T7 (DL-PRS 9); T3 by DL-PRS 2 with no
        // PCI, and T4.
        let mut b = report_at(
            9,
            (500.0, 1500.0),
            &[(2, 3, 0.0, 1000.0), (3, 4, 1000.0, 1000.0)],
            2,
        );
        for c in &mut b {
            if c.dl_prs_id == Some(2) {
                c.nr_cgi = "prs-2".to_string();
            }
        }
        cells.extend(b);
        let (obs, _) = tdoa_observations(&cells, &reg);
        let mut keys: Vec<&str> = obs.iter().map(|o| o.trp_id.as_str()).collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            ["pci-2", "pci-3", "pci-4", "prs-0"],
            "B joined A through T3"
        );
        let fix = try_real_solve(&cells, &reg).expect("a DL-TDOA fix");
        assert!(error_m(&fix) < 1.0, "position error {:.3} m", error_m(&fix));
    }

    /// #824 review MAJOR: a PCI does not identify a TRP. Report B's neighbour T5'
    /// reuses PCI 2 (T2's) at another site. Joined on the registry key, B was
    /// joined to A through "pci-2" and the fix came out 705 m off with nothing
    /// flagging it. Joined on the DL-PRS ID, B shares no TRP with A, and pci-2,
    /// reached from DL-PRS IDs 1 and 4, is not used: too few TRPs, no fix.
    #[test]
    fn a_reused_pci_is_not_a_shared_trp() {
        let reg = registry(|_, pci| format!("pci-{pci}"));
        let mut cells = report_at(
            0,
            (0.0, 0.0),
            &[(1, 2, 1000.0, 0.0), (2, 3, 0.0, 1000.0)],
            1,
        );
        cells.extend(report_at(
            9,
            (-500.0, 1500.0),
            &[(4, 2, 2000.0, 300.0), (3, 4, 1000.0, 1000.0)],
            2,
        ));
        let (obs, _) = tdoa_observations(&cells, &reg);
        assert!(
            obs.iter().all(|o| o.trp_id != "pci-2"),
            "pci-2 is two TRPs here and must not be used: {:?}",
            obs.iter().map(|o| &o.trp_id).collect::<Vec<_>>()
        );
        assert!(
            try_real_solve(&cells, &reg).is_none(),
            "no fix is the right answer; a wrong one is not"
        );
    }

    /// The single-report form: one PCI on two TRPs of a multi-TRP cell (DL-PRS IDs
    /// 1 and 4). The key is ambiguous and dropped; the other three still solve.
    #[test]
    fn one_pci_on_two_trps_of_one_report_is_dropped() {
        let reg = registry(|prs, pci| {
            if prs == 0 {
                "prs-0".to_string()
            } else {
                format!("pci-{pci}")
            }
        });
        let five = report_at(
            0,
            (0.0, 0.0),
            &[
                (1, 2, 1000.0, 0.0),
                (4, 2, 2000.0, 300.0),
                (2, 3, 0.0, 1000.0),
                (3, 4, 1000.0, 1000.0),
            ],
            3,
        );
        let (obs, _) = tdoa_observations(&five, &reg);
        let keys: Vec<&str> = obs.iter().map(|o| o.trp_id.as_str()).collect();
        assert!(!keys.contains(&"pci-2"), "{keys:?}");
        assert_eq!(keys.len(), 3, "prs-0, pci-3 and pci-4 remain: {keys:?}");
        let fix = try_real_solve(&five, &reg).expect("three unambiguous TRPs solve");
        assert!(error_m(&fix) < 1.0, "position error {:.3} m", error_m(&fix));
    }

    /// #824 review: an MO-LR carrying two LPP reports with different reference
    /// TRPs. Report A is relative to TRP 1 (neighbours PCI 2, 3); report B is
    /// relative to TRP 2 (neighbours PCI 1, 4). Mixed as one set they gave a fix
    /// 69.65 m off. Joined through the TRPs they share, they give the UE.
    #[test]
    fn two_reports_with_different_references_are_joined_not_mixed() {
        let reg = registry(|_, pci| format!("pci-{pci}"));
        let mut cells = report_with(0, &[1, 2], 1);
        cells.extend(report_with(1, &[0, 3], 2));
        let (obs, _) = tdoa_observations(&cells, &reg);
        assert_eq!(
            obs.len(),
            4,
            "all four TRPs, B joined to A through PCI 1 / PCI 2"
        );
        let fix = try_real_solve(&cells, &reg).expect("a DL-TDOA fix");
        assert!(error_m(&fix) < 1.0, "position error {:.3} m", error_m(&fix));
    }

    /// A report that shares no known TRP with the others cannot be related to
    /// them: it is dropped, not mixed in.
    #[test]
    fn a_report_sharing_no_trp_is_dropped() {
        // TRP 1 known as prs-0, TRPs 2..4 by PCI.
        let reg = registry(|prs, pci| {
            if prs == 0 {
                "prs-0".into()
            } else {
                format!("pci-{pci}")
            }
        });
        // A: reference TRP 1, neighbours TRP 2 and 3. B: one RSTD for TRP 4 relative
        // to a reference (DL-PRS 7) no other report names, so it shares no TRP with A.
        let mut cells = report_with(0, &[1, 2], 1);
        cells.push(CellMeasurement {
            nr_ecid: None,
            nr_cgi: "pci-4".into(),
            rsrp: None,
            rsrq: None,
            timing_advance: None,
            aoa: None,
            rtt_ns: None,
            rstd_ns: Some(1234.0),
            ue_rx_tx_ns: None,
            rstd_reference: Some(7),
            ecid_rtt_ns: None,
            ecid_rtt_width_ns: None,
            gnb_rx_tx_ns: None,
            meas_time: None,
            dl_prs_id: Some(3),
            eutra: false,
        });
        let (obs, rebased) = tdoa_observations(&cells, &reg);
        assert_eq!(
            obs.iter().map(|o| o.trp_id.as_str()).collect::<Vec<_>>(),
            ["prs-0", "pci-2", "pci-3"]
        );
        assert!(!rebased);
        let fix = try_real_solve(&cells, &reg).expect("A alone still solves");
        assert!(error_m(&fix) < 1.0, "position error {:.3} m", error_m(&fix));
    }

    /// Losing the reporting reference doubles the reported accuracy (#824 review).
    #[test]
    fn a_rebased_fix_reports_a_wider_accuracy() {
        let known = registry(|prs, pci| {
            if prs == 0 {
                "prs-0".into()
            } else {
                format!("pci-{pci}")
            }
        });
        let unknown = registry(|_, pci| format!("pci-{pci}"));
        // Three TRPs in both cases, so only the rebase differs.
        let cells = report_with(0, &[1, 2], 1);
        let mut unknown_cells = report_with(0, &[1, 2, 3], 1);
        unknown_cells.retain(|c| c.nr_cgi != "pci-2");
        let (_, rebased) = tdoa_observations(&cells, &known);
        assert!(!rebased);
        let (obs, rebased) = tdoa_observations(&unknown_cells, &unknown);
        assert!(rebased);
        assert_eq!(obs.len(), 2, "too few to solve after the rebase");
        let a = try_real_solve(&report_with(0, &[1, 2, 3], 1), &known).unwrap();
        let b = try_real_solve(&report_with(0, &[1, 2, 3], 1), &unknown).unwrap();
        let est = solve_tdoa(
            &unknown,
            &tdoa_observations(&report_with(0, &[1, 2, 3], 1), &unknown).0,
        )
        .unwrap();
        assert!((b.horizontal_accuracy - 2.0 * est.horizontal_uncertainty_m()).abs() < 1e-9);
        assert!(a.horizontal_accuracy.is_finite());
    }

    /// TS 38.133 §10.1.23.3: an open-ended RSTD report value is not decoded.
    #[test]
    fn an_open_ended_rstd_is_not_decoded() {
        let bytes = crate::lpp_fixtures::dl_tdoa_lpp(
            0,
            &[
                (1, Some(2), 0),
                (2, Some(3), 1_970_049),
                (3, Some(4), 985_024),
            ],
            1,
        );
        let (_, cells) = crate::codec_glue::decode_lpp_provide_report(&bytes).unwrap();
        let rstd: Vec<Option<f64>> = cells.iter().map(|c| c.rstd_ns).collect();
        // RSTD_0985024 is [−1, 0) T_c: its midpoint (#1270).
        let tc = 1e9 / (480_000.0 * 4_096.0);
        assert_eq!(rstd, [Some(0.0), None, None, Some(-0.5 * tc)]);
    }

    /// Two entries for one TRP (once by PCI, once by DL-PRS ID) count once.
    #[test]
    fn a_trp_reported_twice_is_used_once() {
        let reg = registry(|_, pci| format!("pci-{pci}"));
        let mut cells = report();
        let dup = cells[1].clone();
        cells.push(dup);
        assert_eq!(tdoa_observations(&cells, &reg).0.len(), 3);
    }
}

/// #715: an E-CID fix names the RAT it was measured on (TS 29.572).
#[cfg(test)]
mod tests_ecid_label {
    use super::*;

    fn serving(eutra: bool) -> CellMeasurement {
        CellMeasurement {
            nr_ecid: None,
            nr_cgi: "cell-1".into(),
            rsrp: Some(-80),
            rsrq: None,
            timing_advance: Some(10),
            aoa: None,
            rtt_ns: None,
            rstd_ns: None,
            ue_rx_tx_ns: None,
            ecid_rtt_ns: None,
            ecid_rtt_width_ns: None,
            gnb_rx_tx_ns: None,
            meas_time: None,
            rstd_reference: None,
            dl_prs_id: None,
            eutra,
        }
    }

    #[test]
    fn an_eutra_serving_cell_is_ecid_and_an_nr_one_nr_ecid() {
        let reg = TrpRegistry::from_entries([("cell-1".to_string(), TrpCoord::new(1.0, 2.0, 0.0))]);
        let label = |eutra| try_real_solve(&[serving(eutra)], &reg).unwrap().method_used;
        assert_eq!(label(true).as_deref(), Some("ECID"));
        assert_eq!(label(false).as_deref(), Some("NR_ECID"));
    }
}

/// #832: the E-CID timing term is decoded from its own report mapping. An NRPPa
/// TADV of 500 is [1000, 1002) T_s (TS 36.133 §10.3.1), a 1001 T_s round trip,
/// so the ring is c·1001·T_s/2 ≈ 4884.5 m plus half the one-way bin width. The
/// old code read 500 as an NR TA command (512 T_c each), a ring of ≈ 19.5 km.
#[cfg(test)]
mod tests_ecid_timing_units {
    use super::*;
    use crate::nrppa_uplink::test_support::{ecid_report, nr_cgi, rsrp, ta1};
    use crate::positioning::SPEED_OF_LIGHT_M_S;

    #[test]
    fn an_nrppa_tadv_is_ranged_in_e_utra_t_s_not_as_an_nr_ta_command() {
        let bytes = ecid_report(
            1,
            42,
            7,
            nr_cgi([0x02, 0xF8, 0x39], 1),
            [0, 0x12, 0x34],
            Some(vec![ta1(500), rsrp(&[60])]),
        );
        let (_, cells) = crate::codec_glue::decode_nrppa_ecid_report(&bytes).unwrap();
        let reg =
            TrpRegistry::from_entries([(cells[0].nr_cgi.clone(), TrpCoord::new(40.0, -74.0, 0.0))]);
        let fix = try_real_solve(&cells, &reg).expect("an E-CID fix");
        // By hand: T_s = 1/(15000·2048) s.
        let ts = 1.0 / (15_000.0 * 2_048.0);
        let want = SPEED_OF_LIGHT_M_S * 1001.0 * ts / 2.0 + SPEED_OF_LIGHT_M_S * 2.0 * ts / 4.0;
        assert!(
            (fix.horizontal_accuracy - want).abs() < 0.01,
            "{} vs {want}",
            fix.horizontal_accuracy
        );
        assert!(
            fix.horizontal_accuracy < 5_000.0,
            "not the ≈19.5 km of an NR TA reading"
        );
        assert_eq!((fix.latitude, fix.longitude), (40.0, -74.0));
    }

    /// #865 review MINOR 1: on a TDD cell (EARFCN 38000, band 38) the UE Rx–Tx
    /// includes N_TA,offset = 624 T_s (TS 36.211 §8.1), which is removed. On an FDD
    /// cell (EARFCN 1850) nothing is. Value 700 is [1400, 1402) T_s.
    #[test]
    fn the_tdd_timing_offset_is_not_ranged() {
        use crate::lpp_fixtures::{ecid_provide, measured_results_element};
        let ts = 1e9 / (15_000.0 * 2_048.0);
        let rtt_on = |earfcn: u16| {
            let bytes = ecid_provide(
                1,
                vec![measured_results_element(
                    7,
                    earfcn,
                    Some(60),
                    None,
                    Some(700),
                )],
            );
            let (_, cells) = crate::codec_glue::decode_lpp_ecid_report(&bytes).unwrap();
            (
                cells[0].ecid_rtt_ns.unwrap(),
                cells[0].ecid_rtt_width_ns.unwrap(),
            )
        };
        let (fdd, w_fdd) = rtt_on(1850);
        let (tdd, w_tdd) = rtt_on(38_000);
        assert!((fdd - 1401.0 * ts).abs() < 1e-9, "{fdd}");
        assert!((tdd - (1401.0 - 624.0) * ts).abs() < 1e-9, "{tdd}");
        assert!((w_fdd - 2.0 * ts).abs() < 1e-9 && (w_tdd - w_fdd).abs() < 1e-12);
        // Band edges: 35999 is FDD (band 32 ends below); 36000 and 60304 (the top
        // of band 54) are TDD; 60305 is not a TDD EARFCN.
        assert!((rtt_on(35_999).0 - fdd).abs() < 1e-9);
        assert!((rtt_on(36_000).0 - tdd).abs() < 1e-9);
        assert!((rtt_on(60_255).0 - tdd).abs() < 1e-9, "band 54 is TDD");
        assert!((rtt_on(60_304).0 - tdd).abs() < 1e-9);
        assert!((rtt_on(60_305).0 - fdd).abs() < 1e-9);
    }

    /// #865 review MINOR 4: with both TADV types present, Type 1 is used whatever
    /// the IE order (TS 36.305 §8.3).
    #[test]
    fn tadv_type_1_is_preferred_over_type_2() {
        use crate::nrppa_uplink::test_support::ta2;
        let ts = 1e9 / (15_000.0 * 2_048.0);
        for measured in [vec![ta2(900), ta1(500)], vec![ta1(500), ta2(900)]] {
            let bytes = ecid_report(
                1,
                42,
                7,
                nr_cgi([0x02, 0xF8, 0x39], 1),
                [0, 0x12, 0x34],
                Some(measured),
            );
            let (_, cells) = crate::codec_glue::decode_nrppa_ecid_report(&bytes).unwrap();
            assert!((cells[0].ecid_rtt_ns.unwrap() - 1001.0 * ts).abs() < 1e-9);
        }
    }

    /// #865 review MINOR 2: the solver ranges with the width the mapping returned,
    /// not a second copy of the table. An 8 T_s bin (value 2048) widens the ring.
    #[test]
    fn the_solver_uses_the_bin_width_it_was_given() {
        let bytes = ecid_report(
            1,
            42,
            7,
            nr_cgi([0x02, 0xF8, 0x39], 1),
            [0, 0x12, 0x34],
            Some(vec![ta1(2048), rsrp(&[60])]),
        );
        let (_, mut cells) = crate::codec_glue::decode_nrppa_ecid_report(&bytes).unwrap();
        let ts = 1e9 / (15_000.0 * 2_048.0);
        assert!((cells[0].ecid_rtt_width_ns.unwrap() - 8.0 * ts).abs() < 1e-9);
        let reg =
            TrpRegistry::from_entries([(cells[0].nr_cgi.clone(), TrpCoord::new(40.0, -74.0, 0.0))]);
        let wide = try_real_solve(&cells, &reg).unwrap().horizontal_accuracy;
        cells[0].ecid_rtt_width_ns = Some(0.0);
        let exact = try_real_solve(&cells, &reg).unwrap().horizontal_accuracy;
        let c = SPEED_OF_LIGHT_M_S * 1e-9;
        assert!(
            (wide - exact - c * 8.0 * ts / 4.0).abs() < 0.01,
            "{wide} {exact}"
        );
    }

    /// #859: a gNB on NR reports its timing term as NR-TADV. Value 1000 is
    /// [128000, 128128) T_c (TS 38.133 Table 13.5.1-1), a round trip of 128064
    /// T_c, so the ring is c·128064·T_c/2 ≈ 9767 m plus a quarter of the bin
    /// (c·128·T_c/4), and the fix is NR_ECID. Before #859 it gave no fix.
    #[test]
    fn an_nr_tadv_gives_an_nr_ecid_fix() {
        use crate::nrppa_uplink::test_support::{nr_tadv, ss_rsrp};
        let bytes = ecid_report(
            1,
            42,
            7,
            nr_cgi([0x02, 0xF8, 0x39], 1),
            [0, 0x12, 0x34],
            Some(vec![nr_tadv(1000), ss_rsrp(&[(7, 620_000, Some(80))])]),
        );
        let (_, cells) = crate::codec_glue::decode_nrppa_ecid_report(&bytes).unwrap();
        let reg =
            TrpRegistry::from_entries([(cells[0].nr_cgi.clone(), TrpCoord::new(40.0, -74.0, 0.0))]);
        let fix = try_real_solve(&cells, &reg).expect("an NR E-CID fix");
        // By hand: T_c = 1/(480000·4096) s.
        let tc = 1.0 / (480_000.0 * 4_096.0);
        let want =
            SPEED_OF_LIGHT_M_S * 128_064.0 * tc / 2.0 + SPEED_OF_LIGHT_M_S * 128.0 * tc / 4.0;
        assert!(
            (fix.horizontal_accuracy - want).abs() < 0.01,
            "{} vs {want}",
            fix.horizontal_accuracy
        );
        assert_eq!(fix.method_used.as_deref(), Some("NR_ECID"));
        assert_eq!((fix.latitude, fix.longitude), (40.0, -74.0));
    }

    /// #1269: two ng-eNBs' E-UTRA AoA reports (NRPPa bytes) solve to the UE. The
    /// report values are TS 36.133 Table 10.2.1-1 bins of the counter-clockwise
    /// angle from North (TS 36.214 §5.2.7). Read as raw degrees, as before, the
    /// bearings were wrong in both scale and sense.
    #[test]
    fn eutra_aoa_reports_solve_to_the_ue() {
        use crate::nrppa_uplink::test_support::{aoa, eutra_cgi};
        use crate::positioning::{enu_to_geodetic, geodetic_to_enu, EnuPoint};
        let origin = TrpCoord::new(48.0, 11.0, 0.0);
        let at = |e: f64, n: f64| enu_to_geodetic(EnuPoint { e, n, u: 0.0 }, origin);
        let ue: (f64, f64) = (400.0, 700.0);
        let mut cells = Vec::new();
        let mut entries = Vec::new();
        for (id, e, n) in [(1u32, 0.0f64, 0.0f64), (2, 1000.0, 0.0)] {
            let cw = (ue.0 - e).atan2(ue.1 - n).to_degrees().rem_euclid(360.0);
            let ccw = (360.0 - cw).rem_euclid(360.0);
            let v = (ccw / 0.5).floor() as u16;
            let bytes = ecid_report(
                1,
                42,
                7,
                eutra_cgi([0x02, 0xF8, 0x39], id),
                [0, 0x12, 0x34],
                Some(vec![aoa(v)]),
            );
            let (_, c) = crate::codec_glue::decode_nrppa_ecid_report(&bytes).unwrap();
            entries.push((c[0].nr_cgi.clone(), at(e, n)));
            cells.extend(c);
        }
        let reg = TrpRegistry::from_entries(entries);
        let fix = try_real_solve(&cells, &reg).expect("an AoA fix");
        let got = geodetic_to_enu(TrpCoord::new(fix.latitude, fix.longitude, 0.0), origin);
        let err = (got.e - ue.0).hypot(got.n - ue.1);
        // A 0.5 degree bin at about 1 km is about 9 m.
        assert!(err < 15.0, "fix {got:?}, {err} m from the UE");
    }

    #[test]
    fn an_open_ended_tadv_gives_no_timing_term() {
        let bytes = ecid_report(
            1,
            42,
            7,
            nr_cgi([0x02, 0xF8, 0x39], 1),
            [0, 0x12, 0x34],
            Some(vec![ta1(7690)]),
        );
        let (_, cells) = crate::codec_glue::decode_nrppa_ecid_report(&bytes).unwrap();
        assert_eq!(cells[0].ecid_rtt_ns, None);
        let reg =
            TrpRegistry::from_entries([(cells[0].nr_cgi.clone(), TrpCoord::new(40.0, -74.0, 0.0))]);
        assert!(try_real_solve(&cells, &reg).is_none());
    }
}

/// #715 review MAJOR: the legs of one session are solved together, once all of them
/// are in or when the budget runs out, and the first one no longer decides alone.
#[cfg(test)]
mod tests_session_legs {
    use super::*;

    fn ctx() -> LmfContext {
        let mut c = LmfContext::new();
        c.init(16);
        c.set_cell_coord("pci-77", TrpCoord::new(40.1, -74.5, 0.0));
        c
    }

    /// The UE's NR E-CID report: the serving cell and its SS-RSRP, no timing term.
    fn lpp_leg() -> Vec<CellMeasurement> {
        vec![cell(Some(-80), None)]
    }

    /// The gNB's E-CID measurement of the same cell, with its timing advance.
    fn nrppa_leg() -> Vec<CellMeasurement> {
        vec![cell(None, Some(100))]
    }

    fn cell(rsrp: Option<i16>, ta: Option<u32>) -> CellMeasurement {
        CellMeasurement {
            nr_ecid: None,
            nr_cgi: "pci-77".to_string(),
            rsrp,
            rsrq: None,
            timing_advance: ta,
            aoa: None,
            rtt_ns: None,
            rstd_ns: None,
            rstd_reference: None,
            ue_rx_tx_ns: None,
            ecid_rtt_ns: None,
            ecid_rtt_width_ns: None,
            gnb_rx_tx_ns: None,
            meas_time: None,
            dl_prs_id: None,
            eutra: false,
        }
    }

    fn session(
        c: &LmfContext,
    ) -> (
        u64,
        String,
        tokio::sync::oneshot::Receiver<PositioningOutcome>,
    ) {
        let req = c
            .measurement_request(
                0,
                PositioningMethod::Ecid,
                None,
                None,
                PositioningQos::BestEffort,
            )
            .unwrap();
        let (corr, rx) = c.positioning_session_register(Some("imsi-1".into()), 3, req.request_id);
        c.positioning_session_expect_leg(&corr, MeasurementLeg::NrppaEcid);
        (req.request_id, corr, rx)
    }

    /// The race the review describes: the LPP report arrives first. It must wait
    /// for the NRPPa leg, and the two together give an NR_ECID fix.
    #[test]
    fn the_lpp_leg_first_waits_for_the_nrppa_leg_and_both_solve() {
        let c = ctx();
        let (request_id, _corr, mut rx) = session(&c);
        assert!(matches!(
            c.measurement_leg_report(request_id, MeasurementLeg::Lpp, lpp_leg()),
            LegProgress::Waiting
        ));
        assert!(
            rx.try_recv().is_err(),
            "the LPP leg alone must not end the session"
        );
        let LegProgress::Completed(Some(fix)) =
            c.measurement_leg_report(request_id, MeasurementLeg::NrppaEcid, nrppa_leg())
        else {
            panic!("both legs in: solved");
        };
        assert_eq!(fix.method_used.as_deref(), Some("NR_ECID"));
        assert!(matches!(rx.try_recv(), Ok(PositioningOutcome::Fix(_))));
    }

    /// The other order gives the same answer.
    #[test]
    fn the_nrppa_leg_first_waits_for_the_lpp_leg() {
        let c = ctx();
        let (request_id, _corr, _rx) = session(&c);
        assert!(matches!(
            c.measurement_leg_report(request_id, MeasurementLeg::NrppaEcid, nrppa_leg()),
            LegProgress::Waiting
        ));
        assert!(matches!(
            c.measurement_leg_report(request_id, MeasurementLeg::Lpp, lpp_leg()),
            LegProgress::Completed(Some(_))
        ));
    }

    /// A gNB that never answers: when the budget runs out, the legs that did
    /// report are solved. Here the LPP leg alone has no timing term: no fix.
    #[test]
    fn budget_expiry_solves_with_the_legs_that_reported() {
        let c = ctx();
        let (request_id, corr, _rx) = session(&c);
        c.measurement_leg_report(request_id, MeasurementLeg::Lpp, lpp_leg());
        assert!(matches!(
            c.positioning_session_solve_now(&corr),
            Some(PositioningOutcome::SolverFailed)
        ));
        assert_eq!(c.positioning_session_count(), 0, "the session is complete");
    }

    /// Nothing reported at all: no outcome, which the caller answers 504.
    #[test]
    fn budget_expiry_with_no_leg_is_no_outcome() {
        let c = ctx();
        let (_request_id, corr, _rx) = session(&c);
        assert!(c.positioning_session_solve_now(&corr).is_none());
        assert_eq!(c.positioning_session_count(), 1);
    }

    /// A leg whose solicitation failed is withdrawn: the session is solved as soon
    /// as the others are in, with no wait for a gNB that was never asked.
    #[test]
    fn a_withdrawn_leg_is_not_waited_for() {
        let c = ctx();
        let (request_id, corr, _rx) = session(&c);
        assert!(matches!(
            c.measurement_leg_report(request_id, MeasurementLeg::Lpp, lpp_leg()),
            LegProgress::Waiting
        ));
        assert!(matches!(
            c.positioning_session_withdraw_leg(&corr, MeasurementLeg::NrppaEcid),
            LegProgress::Completed(None)
        ));
    }
}

/// #903 review MINOR 2: a UE-associated NRPPa answer is delivered only to the
/// waiter of the session the notification names.
#[cfg(test)]
mod tests_nrppa_waiters {
    use super::*;

    #[test]
    fn a_ue_associated_answer_for_another_session_is_not_delivered() {
        let c = LmfContext::new();
        let (corr_a, _done) =
            c.positioning_session_register(Some("imsi-001010000000001".into()), 1, 1);
        let owner = NotifyOwner::ue("imsi-001010000000001");
        let mut rx = c.nrppa_wait(9, 77, Some(&corr_a));
        assert!(!c.nrppa_deliver(9, 77, Some("corr-b"), &owner, vec![1]));
        assert!(!c.nrppa_deliver(9, 77, None, &owner, vec![1]));
        assert!(rx.try_recv().is_err(), "still waiting");
        assert!(c.nrppa_deliver(9, 77, Some(&corr_a), &owner, vec![2]));
        assert_eq!(rx.try_recv().unwrap(), vec![2]);
        // A non-UE waiter takes any (or no) correlation, on any held subscription.
        let mut rx = c.nrppa_wait(11, 78, None);
        assert!(c.nrppa_deliver(11, 78, Some("whatever"), &owner, vec![3]));
        assert_eq!(rx.try_recv().unwrap(), vec![3]);
        let mut rx = c.nrppa_wait(11, 79, None);
        assert!(c.nrppa_deliver(11, 79, None, &NotifyOwner::non_ue(), vec![4]));
        assert_eq!(rx.try_recv().unwrap(), vec![4]);
    }

    /// #1518 (R8 M1): a UE-associated answer is taken only from the subscription
    /// of the UE its session positions. Naming UE B's session on UE A's
    /// subscription, or on the non-UE one, does not answer UE B's waiter.
    ///
    /// REVERT-VERIFIED: without the owner check in `nrppa_deliver`, UE A's
    /// subscription answers UE B's waiter.
    #[test]
    fn a_ue_associated_answer_comes_only_from_that_ues_subscription_1518() {
        let c = LmfContext::new();
        let (corr_b, _done) = c.positioning_session_register_for(
            Some("ue-ctx-b".into()),
            Some("imsi-001010000000002".into()),
            1,
            2,
        );
        let mut rx = c.nrppa_wait(9, 80, Some(&corr_b));
        assert!(!c.nrppa_deliver(9, 80, Some(&corr_b), &NotifyOwner::ue("ue-ctx-a"), vec![1]));
        assert!(!c.nrppa_deliver(9, 80, Some(&corr_b), &NotifyOwner::non_ue(), vec![1]));
        assert!(rx.try_recv().is_err(), "UE B's waiter is still waiting");
        assert!(c.nrppa_deliver(9, 80, Some(&corr_b), &NotifyOwner::ue("ue-ctx-b"), vec![2]));
        assert_eq!(rx.try_recv().unwrap(), vec![2]);

        // A waiter for a session this LMF does not hold is answered by nobody.
        let mut rx = c.nrppa_wait(9, 81, Some("corr-unknown"));
        assert!(!c.nrppa_deliver(
            9,
            81,
            Some("corr-unknown"),
            &NotifyOwner::ue("ue-ctx-b"),
            vec![3]
        ));
        assert!(rx.try_recv().is_err());
    }
}

/// #903 review MAJOR 1, the pairing itself: UE halves of two DL-PRS IDs under one
/// key are two TRPs, so the key is not ranged (it gave (d_A + d_B)/2 before).
#[cfg(test)]
mod tests_multi_rtt_shared_pci {
    use super::*;

    fn half(prs: Option<u8>, ue: Option<f64>, gnb: Option<f64>) -> CellMeasurement {
        CellMeasurement {
            nr_ecid: None,
            nr_cgi: "pci-201".into(),
            rsrp: None,
            rsrq: None,
            timing_advance: None,
            ecid_rtt_ns: None,
            ecid_rtt_width_ns: None,
            aoa: None,
            rtt_ns: None,
            rstd_ns: None,
            rstd_reference: None,
            ue_rx_tx_ns: ue,
            gnb_rx_tx_ns: gnb,
            meas_time: None,
            dl_prs_id: prs,
            eutra: false,
        }
    }

    #[test]
    fn a_key_reached_from_two_dl_prs_ids_is_not_ranged() {
        let reg =
            TrpRegistry::from_entries([("pci-201".to_string(), TrpCoord::new(51.0, 0.0, 0.0))]);
        let one = [
            half(Some(5), Some(1000.0), None),
            half(None, None, Some(1000.0)),
        ];
        assert_eq!(
            multi_rtt_observations(&one, &reg).len(),
            1,
            "one TRP: ranged"
        );
        let two = [
            half(Some(5), Some(1000.0), None),
            half(Some(6), Some(3000.0), None),
            half(None, None, Some(1000.0)),
            half(None, None, Some(3000.0)),
        ];
        assert!(
            multi_rtt_observations(&two, &reg).is_empty(),
            "two TRPs under pci-201: not ranged"
        );
    }
}

/// #903 re-review: which UE halves may be aliased through a DL-PRS ID.
#[cfg(test)]
mod tests_multi_rtt_aliasing {
    use super::*;
    use crate::nrppa_positioning::SlotTime;

    const T: SlotTime = SlotTime {
        sfn: 700,
        slot: 11,
        slots_per_frame: 20,
    };

    fn half(key: &str, prs: Option<u8>, ue: Option<f64>, gnb: Option<f64>) -> CellMeasurement {
        CellMeasurement {
            nr_ecid: None,
            nr_cgi: key.into(),
            rsrp: None,
            rsrq: None,
            timing_advance: None,
            ecid_rtt_ns: None,
            ecid_rtt_width_ns: None,
            aoa: None,
            rtt_ns: None,
            rstd_ns: None,
            rstd_reference: None,
            ue_rx_tx_ns: ue,
            gnb_rx_tx_ns: gnb,
            meas_time: Some(T),
            dl_prs_id: prs,
            eutra: false,
        }
    }

    fn reg() -> TrpRegistry {
        TrpRegistry::from_entries([
            ("pci-202".to_string(), TrpCoord::new(51.0, 0.0, 0.0)),
            ("pci-203".to_string(), TrpCoord::new(51.01, 0.0, 0.0)),
        ])
    }

    fn range_of(obs: &[RttObservation], key: &str) -> Option<f64> {
        obs.iter().find(|o| o.trp_id == key).map(|o| o.range_m)
    }

    /// A half that carries a PCI the registry lacks (pci-201) is not moved onto
    /// pci-202 through a shared DL-PRS ID: pci-202 is ranged on its own halves.
    #[test]
    fn a_half_with_a_pci_is_never_aliased() {
        let cells = [
            half("pci-201", Some(2), Some(9_000.0), None),
            half("pci-202", Some(2), Some(1_000.0), None),
            half("pci-202", None, None, Some(1_000.0)),
        ];
        let want = rtt_ns_to_range_m(2_000.0);
        assert_eq!(
            range_of(&multi_rtt_observations(&cells, &reg()), "pci-202"),
            Some(want)
        );
    }

    /// A DL-PRS ID seen with two keys names no single TRP: a half reported only
    /// by it is not aliased to either.
    #[test]
    fn a_dl_prs_id_seen_with_two_pcis_aliases_nothing() {
        let cells = [
            half("prs-3", Some(3), Some(9_000.0), None),
            half("pci-202", Some(3), Some(1_000.0), None),
            half("pci-203", Some(3), Some(1_000.0), None),
            half("pci-202", None, None, Some(1_000.0)),
        ];
        let want = rtt_ns_to_range_m(2_000.0);
        assert_eq!(
            range_of(&multi_rtt_observations(&cells, &reg()), "pci-202"),
            Some(want)
        );
    }

    /// The legitimate alias still works: a reference-style half named only by
    /// DL-PRS ID finds its TRP through a half that carries both.
    #[test]
    fn a_half_named_only_by_dl_prs_id_is_aliased_once_unambiguous() {
        let cells = [
            half("pci-203", Some(4), None, Some(1_000.0)),
            half("prs-4", Some(4), Some(1_000.0), None),
        ];
        let want = rtt_ns_to_range_m(2_000.0);
        assert_eq!(
            range_of(&multi_rtt_observations(&cells, &reg()), "pci-203"),
            Some(want)
        );
    }
}

/// #834 review MINORs: bounded accumulation, an early E-UTRA E-CID solve, and a
/// reaper for sessions nobody waits on.
#[cfg(test)]
mod tests_session_bounds {
    use super::*;

    fn ctx() -> LmfContext {
        let mut c = LmfContext::new();
        c.init(16);
        c.set_cell_coord("pci-7", TrpCoord::new(40.1, -74.5, 0.0));
        c
    }

    fn cell(eutra: bool, ta: Option<f64>) -> CellMeasurement {
        CellMeasurement {
            nr_ecid: None,
            nr_cgi: "pci-7".to_string(),
            rsrp: Some(-80),
            rsrq: None,
            timing_advance: None,
            ecid_rtt_ns: ta,
            ecid_rtt_width_ns: ta.map(|_| 65.1),
            aoa: None,
            rtt_ns: None,
            rstd_ns: None,
            rstd_reference: None,
            ue_rx_tx_ns: None,
            gnb_rx_tx_ns: None,
            meas_time: None,
            dl_prs_id: None,
            eutra,
        }
    }

    fn session(
        c: &LmfContext,
    ) -> (
        u64,
        String,
        tokio::sync::oneshot::Receiver<PositioningOutcome>,
    ) {
        let req = c
            .measurement_request(
                0,
                PositioningMethod::Ecid,
                None,
                None,
                PositioningQos::BestEffort,
            )
            .unwrap();
        let (corr, rx) = c.positioning_session_register(Some("imsi-1".into()), 4, req.request_id);
        c.positioning_session_expect_leg(&corr, MeasurementLeg::NrppaEcid);
        (req.request_id, corr, rx)
    }

    /// An E-UTRA E-CID LPP report carries the UE Rx–Tx, a timing term: it solves
    /// alone, so a silent gNB does not cost the whole budget.
    #[test]
    fn an_eutra_ecid_lpp_leg_that_solves_completes_the_session() {
        let c = ctx();
        let (request_id, _corr, mut rx) = session(&c);
        let LegProgress::Completed(Some(fix)) = c.measurement_leg_report(
            request_id,
            MeasurementLeg::Lpp,
            vec![cell(true, Some(5_000.0))],
        ) else {
            panic!("solved without waiting for the NRPPa leg");
        };
        assert_eq!(fix.method_used.as_deref(), Some("ECID"));
        assert!(matches!(rx.try_recv(), Ok(PositioningOutcome::Fix(_))));
    }

    /// #907 review MINOR: the early solve is gated on QoS. A high-accuracy request
    /// waits for the gNB's refinement even when the LPP leg alone solves.
    #[test]
    fn a_high_accuracy_session_is_not_solved_early() {
        let c = ctx();
        let req = c
            .measurement_request(
                0,
                PositioningMethod::Ecid,
                None,
                None,
                PositioningQos::HighAccuracy,
            )
            .unwrap();
        let (corr, _rx) = c.positioning_session_register(Some("imsi-2".into()), 5, req.request_id);
        c.positioning_session_expect_leg(&corr, MeasurementLeg::NrppaEcid);
        assert!(matches!(
            c.measurement_leg_report(
                req.request_id,
                MeasurementLeg::Lpp,
                vec![cell(true, Some(5_000.0))]
            ),
            LegProgress::Waiting
        ));
    }

    /// An NR E-CID LPP report (no timing term) still waits for the NRPPa leg.
    #[test]
    fn an_lpp_leg_that_does_not_solve_still_waits() {
        let c = ctx();
        let (request_id, _corr, _rx) = session(&c);
        assert!(matches!(
            c.measurement_leg_report(request_id, MeasurementLeg::Lpp, vec![cell(false, None)]),
            LegProgress::Waiting
        ));
    }

    /// A peer repeating notifies cannot grow a session without bound.
    #[test]
    fn a_session_holds_at_most_max_session_measurements() {
        let c = ctx();
        let (request_id, corr, _rx) = session(&c);
        for _ in 0..3 {
            c.measurement_leg_report(
                request_id,
                MeasurementLeg::NrppaEcid,
                vec![cell(false, None); MAX_SESSION_MEASUREMENTS / 2 + 1],
            );
        }
        let held = c
            .positioning_sessions
            .read()
            .unwrap()
            .get(&corr)
            .map(|s| s.accumulated.len());
        assert_eq!(held, Some(MAX_SESSION_MEASUREMENTS));
    }

    /// #859 review: an NR-TADV that gave no timing term (the open-ended 7690) is
    /// found wherever the NRPPa cell sits; in a joint session the LPP NR E-CID
    /// cell, which has no `nr_ecid`, comes first.
    #[test]
    fn an_unranged_nr_tadv_is_found_behind_an_lpp_cell() {
        let cell = |nr_ecid: Option<crate::nrppa_uplink::NrEcidReport>| CellMeasurement {
            nr_ecid,
            nr_cgi: "pci-7".into(),
            rsrp: Some(-80),
            rsrq: None,
            timing_advance: None,
            ecid_rtt_ns: None,
            ecid_rtt_width_ns: None,
            aoa: None,
            rtt_ns: None,
            rstd_ns: None,
            rstd_reference: None,
            ue_rx_tx_ns: None,
            gnb_rx_tx_ns: None,
            meas_time: None,
            dl_prs_id: None,
            eutra: false,
        };
        let nrppa = cell(Some(crate::nrppa_uplink::NrEcidReport {
            nr_tadv: Some(7690),
            ..Default::default()
        }));
        assert_eq!(unranged_nr_tadv(&[cell(None), nrppa.clone()]), Some(7690));
        assert_eq!(unranged_nr_tadv(std::slice::from_ref(&nrppa)), Some(7690));
        assert_eq!(unranged_nr_tadv(&[cell(None)]), None);
        // A ranged NR-TADV is not reported as unranged.
        let mut ranged = nrppa;
        ranged.ecid_rtt_ns = Some(1.0);
        assert_eq!(unranged_nr_tadv(&[cell(None), ranged]), None);
    }

    /// #3082: `max_measurements` limits the positionings in progress. A session
    /// leaves nothing in the stores however it ends, so with a limit of 2 any
    /// number of them can follow each other, and a third at a time is refused.
    #[test]
    fn a_finished_session_frees_its_measurement_slot() {
        let mut c = LmfContext::new();
        c.init(2);
        c.set_cell_coord("pci-7", TrpCoord::new(40.1, -74.5, 0.0));
        let start = || {
            c.measurement_request(
                0,
                PositioningMethod::Ecid,
                None,
                None,
                PositioningQos::BestEffort,
            )
            .map(|r| {
                let (corr, rx) =
                    c.positioning_session_register(Some("imsi-3082".into()), 1, r.request_id);
                (r.request_id, corr, rx)
            })
        };
        let empty = |how: &str, i: usize| {
            assert_eq!(c.measurement_count(), 0, "{how} {i}");
            assert_eq!(c.reports.read().unwrap().len(), 0, "{how} {i}");
            assert_eq!(c.positioning_session_count(), 0, "{how} {i}");
        };
        for i in 0..10 {
            let (id, _corr, mut rx) = start().unwrap_or_else(|| panic!("solved {i} refused"));
            let done = c.measurement_leg_report(
                id,
                MeasurementLeg::Lpp,
                vec![cell(true, Some(1000.0)), cell(true, Some(1000.0))],
            );
            assert!(matches!(done, LegProgress::Completed(_)), "{i}");
            assert!(rx.try_recv().is_ok(), "{i}: the outcome was delivered");
            empty("solved", i);
        }
        for i in 0..10 {
            let (_id, corr, _rx) = start().unwrap_or_else(|| panic!("expired {i} refused"));
            assert!(c.positioning_session_expire(&corr));
            empty("expired", i);
        }
        let a = start().expect("first");
        let _b = start().expect("second");
        assert!(start().is_none(), "two are in progress");
        assert!(c.positioning_session_expire(&a.1));
        assert!(start().is_some(), "one ended");
    }

    /// #3082: a debug route's measurement has no session. Finished ones make room
    /// when the store is full; ones still waiting for a report do not.
    #[test]
    fn a_full_store_drops_finished_debug_measurements_only() {
        let mut c = LmfContext::new();
        c.init(2);
        let request = || {
            c.measurement_request(
                1,
                PositioningMethod::Ecid,
                None,
                None,
                PositioningQos::BestEffort,
            )
            .map(|r| r.request_id)
        };
        let waiting = request().unwrap();
        for _ in 0..5 {
            let id = request().expect("the finished one made room");
            c.measurement_report(id, Vec::new());
            assert!(c.report_find(id).is_some(), "readable until room is needed");
        }
        let last = request().unwrap();
        assert!(c.measurement_find(waiting).is_some());
        assert_eq!(c.reports.read().unwrap().len(), 0);
        assert!(
            request().is_none(),
            "{waiting} and {last} wait for a report"
        );
    }

    /// #3083: a stored position goes after a limited time, and a new one for the
    /// same UE starts that time again.
    #[test]
    fn stored_positions_expire() {
        let c = ctx();
        let fix = || LocationEstimate {
            horizontal_accuracy: 20.0,
            ..Default::default()
        };
        let age = std::time::Duration::from_millis(200);
        c.ue_location_update("imsi-old", fix());
        c.ue_location_update("imsi-renewed", fix());
        assert_eq!(c.ue_locations_reap(age), 0, "both are new");
        std::thread::sleep(age);
        c.ue_location_update("imsi-renewed", fix());
        assert_eq!(c.ue_locations_reap(age), 1);
        assert!(c.ue_location_get("imsi-old").is_none());
        assert!(c.ue_location_get("imsi-renewed").is_some());
    }

    /// A session older than the reap age goes, with its measurement-store entry;
    /// a young one stays.
    #[test]
    fn stale_sessions_are_reaped() {
        let c = ctx();
        let (old_id, _old, _rx1) = session(&c);
        std::thread::sleep(std::time::Duration::from_millis(30));
        let (young_id, young, _rx2) = session(&c);
        assert_eq!(
            c.positioning_session_reap(std::time::Duration::from_millis(20)),
            1
        );
        assert_eq!(c.positioning_session_count(), 1);
        assert!(c.positioning_session_find(&young).is_some());
        assert!(
            c.measurement_find(old_id).is_none(),
            "its measurement slot is freed"
        );
        assert!(c.measurement_find(young_id).is_some());
    }
}

/// #906: the LPP Capability Transfer registry.
#[cfg(test)]
mod tests_capability_exchange {
    use super::*;
    use crate::codec_glue::{EcidFlavours, NrMethods, ReportedCapabilities, UeLppCapability};

    fn report(class: UeLppCapability) -> ReportedCapabilities {
        ReportedCapabilities {
            class,
            ecid: EcidFlavours::default(),
            nr: NrMethods {
                multi_rtt: false,
                dl_tdoa: true,
            },
            transaction: None,
        }
    }

    /// The first request for a UE starts the exchange; a concurrent one joins it
    /// (no second RequestCapabilities); the answer releases both.
    #[test]
    fn a_concurrent_request_joins_the_exchange_and_both_are_released() {
        let c = LmfContext::new();
        let (corr, mut rx1, started) = c.capability_exchange_begin("imsi-1", 10).unwrap();
        assert!(started);
        let (corr2, mut rx2, started2) = c.capability_exchange_begin("imsi-1", 11).unwrap();
        assert!(!started2, "joined, not a second RequestCapabilities");
        assert_eq!(corr, corr2);
        assert_eq!(
            c.capability_exchange_supi(Some(&corr), None).as_deref(),
            Some("imsi-1")
        );
        c.note_ue_capabilities("imsi-1", &report(UeLppCapability::AdvancedMethods));
        assert!(rx1.try_recv().is_ok());
        assert!(rx2.try_recv().is_ok());
        assert_eq!(
            c.ue_nr_methods("imsi-1"),
            NrMethods {
                multi_rtt: false,
                dl_tdoa: true
            }
        );
        assert!(c.capability_exchange_supi(Some(&corr), None).is_none());
        assert!(
            c.capability_exchange_begin("imsi-1", 12).is_none(),
            "reported: not asked again"
        );
    }

    /// A report naming nothing this LMF can request still counts as reported.
    #[test]
    fn an_unknown_class_report_is_not_asked_for_again() {
        let c = LmfContext::new();
        c.note_ue_capabilities("imsi-2", &report(UeLppCapability::Unknown));
        assert!(c.capability_exchange_begin("imsi-2", 1).is_none());
    }

    /// An unanswered exchange backs off for CAPABILITY_RETRY, per UE.
    #[test]
    fn an_unanswered_exchange_backs_off() {
        let c = LmfContext::new();
        let (corr, _rx, _) = c.capability_exchange_begin("imsi-3", 1).unwrap();
        c.capability_exchange_abandon(&corr);
        assert!(c.capability_exchange_begin("imsi-3", 2).is_none());
        assert!(c.capability_exchange_begin("imsi-4", 3).is_some());
        // Once the back-off has run out, the UE is asked again.
        for e in c.capability_unanswered.write().unwrap().values_mut() {
            e.at = std::time::Instant::now() - CAPABILITY_RETRY;
        }
        assert!(c.capability_exchange_begin("imsi-3", 4).is_some());
    }

    /// #998: an abandoned exchange is still found, by its correlation or its
    /// transaction, while it is backed off, so a late answer that the AMF tags
    /// with the request's own correlation is filed.
    #[test]
    fn an_abandoned_exchange_still_files_a_late_answer() {
        let c = LmfContext::new();
        let (corr, _rx, _) = c.capability_exchange_begin("imsi-7", 21).unwrap();
        c.capability_exchange_abandon(&corr);
        assert_eq!(
            c.capability_exchange_supi(Some(&corr), None).as_deref(),
            Some("imsi-7")
        );
        assert_eq!(
            c.capability_exchange_supi(None, Some(21)).as_deref(),
            Some("imsi-7")
        );
        c.note_ue_capabilities("imsi-7", &report(UeLppCapability::EcidOnly));
        assert_eq!(c.ue_lpp_capability("imsi-7"), UeLppCapability::EcidOnly);
        assert!(
            c.capability_exchange_supi(Some(&corr), None).is_none(),
            "answered: no longer held"
        );
    }

    /// #998: a report older than CAPABILITY_MAX_AGE is not used, the UE is asked
    /// again, and the store drops stale reports.
    #[test]
    fn a_stale_capability_report_is_asked_for_again() {
        let c = LmfContext::new();
        c.note_ue_capabilities("imsi-8", &report(UeLppCapability::AdvancedMethods));
        assert!(c.capability_exchange_begin("imsi-8", 1).is_none());
        c.ue_capabilities
            .write()
            .unwrap()
            .get_mut("imsi-8")
            .unwrap()
            .at = std::time::Instant::now() - CAPABILITY_MAX_AGE;
        assert_eq!(c.ue_lpp_capability("imsi-8"), UeLppCapability::Unknown);
        assert_eq!(c.ue_nr_methods("imsi-8"), NrMethods::default());
        assert!(c.capability_exchange_begin("imsi-8", 2).is_some());
        c.note_ue_capabilities("imsi-9", &report(UeLppCapability::Unknown));
        assert!(
            !c.ue_capabilities.read().unwrap().contains_key("imsi-8"),
            "a stale report is dropped from the store"
        );
    }

    /// #998: an Abort or Error ends the exchange on its own transaction only.
    #[test]
    fn an_abort_is_matched_to_its_exchange_by_transaction() {
        let c = LmfContext::new();
        let (corr, mut rx, _) = c.capability_exchange_begin("imsi-10", 30).unwrap();
        assert!(c.capability_exchange_on(Some(&corr), 31).is_none());
        assert!(c.capability_exchange_on(Some("other"), 30).is_none());
        assert_eq!(c.capability_exchange_on(None, 30), Some(corr.clone()));
        assert_eq!(
            c.capability_exchange_on(Some(&corr), 30),
            Some(corr.clone())
        );
        c.capability_exchange_abandon(&corr);
        assert!(
            matches!(
                rx.try_recv(),
                Err(tokio::sync::oneshot::error::TryRecvError::Closed)
            ),
            "the wait ends at once"
        );
        assert!(
            c.capability_exchange_begin("imsi-10", 32).is_none(),
            "backed off"
        );
    }

    /// An answer without the correlation is found by its transaction, unless two
    /// exchanges share the 8-bit number.
    #[test]
    fn an_answer_is_found_by_transaction_only_when_unambiguous() {
        let c = LmfContext::new();
        c.capability_exchange_begin("imsi-5", 7).unwrap();
        assert_eq!(
            c.capability_exchange_supi(None, Some(7)).as_deref(),
            Some("imsi-5")
        );
        assert!(c.capability_exchange_supi(None, Some(8)).is_none());
        c.capability_exchange_begin("imsi-6", 7).unwrap();
        assert!(c.capability_exchange_supi(None, Some(7)).is_none());
    }
}
