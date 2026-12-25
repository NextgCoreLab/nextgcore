//! LOCAL Nlmf_Location model types (TS 29.572) + TS 23.032 GAD encoding.
//!
//! lmfd-LIB-03 (LOCAL): these serde models and the TS 23.032 `to_gad()` /
//! coordinate-uncertainty encoders are transcribed from
//! `specs/TS29572_Nlmf_Location.yaml` (InputData §6.1.6.2.2, LocationData
//! §6.1.6.2.3, GeographicArea / GAD shapes §6.1.6.2.5-.12) and TS 23.032.
//!
//! NOTE (lmfd-LIB-03 follow-up): this module is intentionally LOCAL to the
//! `nextgcore-lmfd` crate. Once a second consumer needs these types (e.g. the
//! AMF for `Namf_Location`, per lmfd-AMF-01), this whole module SHOULD MOVE to
//! `nextgcore-sbi/src/models/nlmf.rs` and be shared. It is kept here for now so the
//! Wave-3 SBI-surface fixes do not touch shared libs.

use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------------
// TS 29.571 ProblemDetails cause values used by lmfd (lmfd-10).
// ---------------------------------------------------------------------------
/// Spec ProblemDetails `cause` enumerations (TS 29.571 §5.2.7.2 / per-operation
/// tables in TS 29.572). Used to fill `application/problem+json` bodies.
pub mod cause {
    pub const INVALID_MSG_FORMAT: &str = "INVALID_MSG_FORMAT";
    pub const MANDATORY_IE_INCORRECT: &str = "MANDATORY_IE_INCORRECT";
    pub const MANDATORY_IE_MISSING: &str = "MANDATORY_IE_MISSING";
    pub const UNSPECIFIED: &str = "UNSPECIFIED";
    /// TS 29.572 Table 6.1.7.3-1 (specs/29572-j60.txt:7651): 504 Gateway
    /// Timeout — "The user could not be reached in order to perform
    /// positioning procedure."
    pub const UNREACHABLE_USER: &str = "UNREACHABLE_USER";
    pub const POSITIONING_DENIED: &str = "POSITIONING_DENIED";
    /// 403: "The UE cannot be paged during the UE Unaware Positioning procedure."
    pub const PAGING_NOT_ALLOWED: &str = "PAGING_NOT_ALLOWED";
    /// TS 29.572 Table 6.1.7.3-1 (specs/29572-j60.txt:7643): 500 Internal
    /// Server Error — "The positioning procedure failed."
    pub const POSITIONING_FAILED: &str = "POSITIONING_FAILED";
    // lmfd#0: per-operation application errors (TS 29.572 §6.1.7.3-1).
    pub const LOCATION_SESSION_UNKNOWN: &str = "LOCATION_SESSION_UNKNOWN";
    pub const LOCATION_TRANSFER_NOT_SUPPORTED: &str = "LOCATION_TRANSFER_NOT_SUPPORTED";
    pub const INSUFFICIENT_RESOURCES: &str = "INSUFFICIENT_RESOURCES";
    pub const EVENT_REPORT_UNRECOGNIZED: &str = "EVENT_REPORT_UNRECOGNIZED";
    /// TS 29.572 Table 6.1.7.3-1 (`29572-k00.txt:7672`): **501 Not Implemented** —
    /// "The request for creation of a subscription is rejected because none of the
    /// events is supported by the LMF." #103 uses it for the area- and motion-event
    /// deferred LDRs, which this LMF cannot arm.
    pub const UNSUPPORTED_EVENT_TYPE: &str = "UNSUPPORTED_EVENT_TYPE";
    pub const LOCATION_MEASUREMENT_UNKNOWN: &str = "LOCATION_MEASUREMENT_UNKNOWN";
    /// #104: the cause for a `404` on a UP-location subscription that does not
    /// exist (TS 29.572 §6.1.4.9). `up-unsubscribe` previously answered `204` for
    /// any id, so a consumer could not tell a real delete from a no-op.
    pub const SUBSCRIPTION_NOT_FOUND: &str = "SUBSCRIPTION_NOT_FOUND";
}

// ---------------------------------------------------------------------------
// SupportedGADShapes string values (TS 29.572 §6.1.6.3.4): shared with senfd in
// `nextgcore_sbi::gad` since nextgsim#469 C2.
// ---------------------------------------------------------------------------
pub use nextgcore_sbi::gad::shape as gad_shape;

/// `AccuracyFulfilmentIndicator` string values (TS 29.572 §6.1.6.3.x).
pub mod accuracy_fulfilment {
    pub const FULFILLED: &str = "REQUESTED_ACCURACY_FULFILLED";
    pub const NOT_FULFILLED: &str = "REQUESTED_ACCURACY_NOT_FULFILLED";
}

/// `PositioningMethod` string values (TS 29.572 §6.1.6.3.x). Note the spec
/// keeps several non-conforming spellings (e.g. `MULTI-RTT`, `SL_AoA`) for
/// backwards compatibility.
pub mod positioning_method {
    pub const CELLID: &str = "CELLID";
    pub const ECID: &str = "ECID";
    pub const OTDOA: &str = "OTDOA";
    pub const BAROMETRIC_PRESSURE: &str = "BAROMETRIC_PRESSURE";
    pub const WLAN: &str = "WLAN";
    pub const BLUETOOTH: &str = "BLUETOOTH";
    pub const MBS: &str = "MBS";
    pub const MOTION_SENSOR: &str = "MOTION_SENSOR";
    pub const DL_TDOA: &str = "DL_TDOA";
    pub const DL_AOD: &str = "DL_AOD";
    pub const MULTI_RTT: &str = "MULTI-RTT";
    pub const NR_ECID: &str = "NR_ECID";
    pub const UL_TDOA: &str = "UL_TDOA";
    pub const UL_AOA: &str = "UL_AOA";
}

// ---------------------------------------------------------------------------
// InputData (TS 29.572 §6.1.6.2.2) — only the IEs lmfd consumes are typed;
// unknown IEs are tolerated (serde ignores them). The `not: [ecgi, ncgi]`
// mutual exclusion is enforced by the handler, not by serde.
// ---------------------------------------------------------------------------

/// `InputData` — Determine Location request body (TS 29.572 §6.1.6.2.2).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct InputData {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_client_type: Option<String>,
    #[serde(rename = "correlationID", skip_serializing_if = "Option::is_none")]
    pub correlation_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub amf_id: Option<String>,
    #[serde(rename = "locationQoS", skip_serializing_if = "Option::is_none")]
    pub location_qos: Option<LocationQoS>,
    #[serde(rename = "supportedGADShapes", skip_serializing_if = "Option::is_none")]
    pub supported_gad_shapes: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub supi: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pei: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gpsi: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub priority: Option<String>,
    /// `velocityRequested` (TS 29.572 Table 6.1.6.2.2-1; `VelocityRequested`,
    /// §6.1.6.3.11), #2471. A member of `InputData`, not of `LocationQoS`, and
    /// the enumeration string, not a boolean. Kept as a `String` because the
    /// yaml enumeration is open; read it with [`InputData::velocity_is_requested`].
    /// A JSON boolean here is a type error, so the request is answered 400.
    #[serde(rename = "velocityRequested", skip_serializing_if = "Option::is_none")]
    pub velocity_requested: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ldr_type: Option<String>,
    // lmfd#1: additional LDR / MO-LR IEs (TS 29.572 §6.1.6.2.2).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ldr_reference: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ue_location_service_ind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub periodic_event_info: Option<PeriodicEventInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub area_event_info: Option<AreaEventInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub motion_event_info: Option<MotionEventInfo>,
    #[serde(rename = "hgmlcCallBackURI", skip_serializing_if = "Option::is_none")]
    pub hgmlc_call_back_uri: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ecgi: Option<Ecgi>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ncgi: Option<Ncgi>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_resp_time: Option<u32>,
    // A5: MO-LR / assistance flows carry the UE's LPP PDU in a multipart
    // binary body part referenced by these IEs (TS 29.572 §6.1.6.2.2 InputData
    // `lppMessage`/`lppMessageExt`; specs/TS29572_Nlmf_Location.yaml:629-635).
    // `camelCase` maps these to `lppMessage` / `lppMessageExt` on the wire.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lpp_message: Option<RefToBinaryData>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lpp_message_ext: Option<Vec<RefToBinaryData>>,
    #[serde(rename = "supportedFeatures", skip_serializing_if = "Option::is_none")]
    pub supported_features: Option<String>,
    /// #557: the ranging / sidelink positioning results asked for
    /// (TS29572_Nlmf_Location.yaml:574-578, `RangingSlResult`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requested_ranging_sl_result: Option<Vec<String>>,
    /// #557: the UEs the result is relative to (yaml:579-583, `RelatedUe`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub related_ues: Option<Vec<RelatedUe>>,
    /// The LCS capability of the UE (`UeLcsCapability`), #3089.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ue_lcs_cap: Option<UeLcsCapability>,
    /// UE Unaware Positioning is required (TS 23.273 §5.12), #3090.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ue_unaware_ind: Option<bool>,
}

/// `UeLcsCapability` (TS 29.572 §6.1.6.2.23): the member this LMF acts on.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct UeLcsCapability {
    /// Whether the UE supports LPP; `true` when absent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lpp_support: Option<bool>,
}

impl InputData {
    /// Whether LPP messages may be sent to the UE. TS 29.572 §5.2.2.2.2: "If UE
    /// LCS Capability is received in the request indicating LPP is not supported
    /// by the UE, the LMF shall not send LPP messages to the UE in subsequent
    /// positioning procedures." Nor is a UE that must not notice (#3090).
    pub fn lpp_allowed(&self) -> bool {
        let supported = self
            .ue_lcs_cap
            .as_ref()
            .and_then(|c| c.lpp_support)
            .unwrap_or(true);
        supported && !self.ue_unaware()
    }

    /// Whether the UE must not take part in, or be paged for, its positioning
    /// (`ueUnawareInd`; TS 23.273 §5.12).
    pub fn ue_unaware(&self) -> bool {
        self.ue_unaware_ind == Some(true)
    }
}

impl InputData {
    /// The UE's serving cell as this request names it, or empty. The RAT is part
    /// of it, and hex digits compare without regard to case.
    pub fn serving_cell(&self) -> String {
        let (rat, plmn, cell) = match (&self.ncgi, &self.ecgi) {
            (Some(n), _) => ("nr", &n.plmn_id, &n.nr_cell_id),
            (None, Some(e)) => ("eutra", &e.plmn_id, &e.eutra_cell_id),
            (None, None) => return String::new(),
        };
        format!("{rat}-{}-{}-{}", plmn.mcc, plmn.mnc, cell.to_lowercase())
    }
}

/// `RelatedUe` (TS29572_Nlmf_Location.yaml:1805-1815). Both members are
/// required, and the spec spells the first one `applicationlayerId`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RelatedUe {
    #[serde(rename = "applicationlayerId")]
    pub applicationlayer_id: String,
    #[serde(rename = "relatedUeType")]
    pub related_ue_type: String,
}

/// `RangingSlResult` value `RANGING` (yaml:2517-2529).
pub const RANGING_SL_RESULT_RANGING: &str = "RANGING";

/// `RefToBinaryData` (TS 29.571 §5.2.4.6) — references a multipart/related
/// binary body part by the value of its `Content-Id` header (TS 29.500 §6.2).
/// A5: used by [`InputData::lpp_message`] to reference the
/// `binaryDataLppMessage` part carrying the UE's UPER-encoded LPP PDU.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct RefToBinaryData {
    #[serde(rename = "contentId")]
    pub content_id: String,
}

/// `LocationQoS` (TS 29.572 §6.1.6.2.7).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct LocationQoS {
    #[serde(rename = "hAccuracy", skip_serializing_if = "Option::is_none")]
    pub h_accuracy: Option<f64>,
    #[serde(rename = "vAccuracy", skip_serializing_if = "Option::is_none")]
    pub v_accuracy: Option<f64>,
    #[serde(rename = "verticalRequested", skip_serializing_if = "Option::is_none")]
    pub vertical_requested: Option<bool>,
    #[serde(rename = "responseTime", skip_serializing_if = "Option::is_none")]
    pub response_time: Option<String>,
    /// `lcsQosClass` — `BEST_EFFORT` or `ASSURED`
    /// (`TS29572_Nlmf_Location.yaml` `LcsQosClass`), #104.
    ///
    /// Absent from this struct entirely before #104, so the member was never
    /// deserialised: an `ASSURED` request whose accuracy could not be met was
    /// answered `200` with `NOT_FULFILLED` instead of being refused, and the
    /// caller had no way to tell that its accuracy contract had been ignored.
    /// Carried as a `String` because the yaml enumeration is open (`anyOf` with a
    /// forward-compatibility string).
    #[serde(rename = "lcsQosClass", skip_serializing_if = "Option::is_none")]
    pub lcs_qos_class: Option<String>,
    // No `velocityRequested` here: it is an `InputData` member
    // ([`InputData::velocity_requested`]), not a `LocationQoS` one (#2471).
}

/// `LcsQosClass` values (`TS29572_Nlmf_Location.yaml`).
pub mod lcs_qos_class {
    /// Best effort: an unmet accuracy is reported, not refused.
    pub const BEST_EFFORT: &str = "BEST_EFFORT";
    /// Assured: an unmet accuracy means the estimate is discarded
    /// (TS 29.572 §6.1.6.2.7).
    pub const ASSURED: &str = "ASSURED";
}

/// `VelocityRequested` values (TS 29.572 §6.1.6.3.11,
/// `TS29572_Nlmf_Location.yaml` `VelocityRequested`), #2471.
pub mod velocity_requested {
    /// The consumer does not ask for a velocity estimate.
    pub const VELOCITY_IS_NOT_REQUESTED: &str = "VELOCITY_IS_NOT_REQUESTED";
    /// The consumer asks for a velocity estimate.
    pub const VELOCITY_IS_REQUESTED: &str = "VELOCITY_IS_REQUESTED";
}

impl InputData {
    /// Whether this request asks for a `velocityEstimate`: true only for
    /// `velocityRequested` = `VELOCITY_IS_REQUESTED` (#2471).
    ///
    /// The yaml enumeration is open (`anyOf` with a free string), so a value
    /// this LMF does not know is not refused. It is read as not requested,
    /// like an absent member, which is the usual handling of an unknown
    /// value of an extensible enumeration.
    pub fn velocity_is_requested(&self) -> bool {
        self.velocity_requested.as_deref() == Some(velocity_requested::VELOCITY_IS_REQUESTED)
    }
}

/// Derive a TS 29.572 `VelocityEstimate` (§6.1.6.2.17), as a
/// `HorizontalVelocity` (§6.1.6.2.18), from two successive fixes (#104).
///
/// Returns `None` when it is **not derivable** — no previous fix, a non-positive
/// time delta, or an implausible speed — which is the honest answer for a single
/// position fix. The solvers here produce position only (no Doppler), so two
/// fixes are the sole basis for a velocity in this LMF, and saying so is better
/// than reporting a fabricated zero. The fixes carry no altitude, so there is
/// no vertical velocity to report and the horizontal alternative is the honest
/// one.
///
/// #2467: `hSpeed` is in **kilometres per hour**, as TS 29.572 defines it (it was
/// metres per second, 3.6 times too low), rounded to 0.1 km/h; `bearing` is the
/// initial azimuth in whole degrees clockwise from true north. Nothing else is
/// sent: the `velocityType` member lmfd used to add is not in the schema.
pub fn derive_velocity(
    prev_lat: f64,
    prev_lon: f64,
    prev_ts: u64,
    lat: f64,
    lon: f64,
    ts: u64,
) -> Option<nextgcore_sbi::gad::HorizontalVelocity> {
    let dt = ts.checked_sub(prev_ts)? as f64;
    if dt <= 0.0 {
        return None;
    }
    // Great-circle distance (haversine) on a spherical earth. The error against
    // WGS-84 is well under a percent, and a velocity reported to the nearest
    // 0.1 km/h does not need an ellipsoidal geodesic.
    const EARTH_RADIUS_M: f64 = 6_371_000.0;
    let (phi1, phi2) = (prev_lat.to_radians(), lat.to_radians());
    let dphi = phi2 - phi1;
    let dlambda = (lon - prev_lon).to_radians();
    let a = (dphi / 2.0).sin().powi(2) + phi1.cos() * phi2.cos() * (dlambda / 2.0).sin().powi(2);
    let distance = 2.0 * EARTH_RADIUS_M * a.sqrt().asin();
    let speed = distance / dt;
    // A UE moving faster than ~1000 km/h is a bad fix pair, not a velocity.
    if !speed.is_finite() || speed > 280.0 {
        return None;
    }
    // Initial bearing (radians clockwise from north), split into the east and
    // north components the shared conversion takes.
    let y = dlambda.sin() * phi2.cos();
    let x = phi1
        .sin()
        .mul_add(-(phi2.cos() * dlambda.cos()), phi1.cos() * phi2.sin());
    let bearing = y.atan2(x);
    let mut v = nextgcore_sbi::gad::HorizontalVelocity::from_en_mps(
        speed * bearing.sin(),
        speed * bearing.cos(),
    )?;
    v.h_speed = (v.h_speed * 10.0).round() / 10.0;
    Some(v)
}

/// `PlmnId` (TS 29.571).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct PlmnId {
    pub mcc: String,
    pub mnc: String,
}

/// `Ecgi` — E-UTRAN Cell Global Identity (TS 29.571).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Ecgi {
    #[serde(rename = "plmnId")]
    pub plmn_id: PlmnId,
    #[serde(rename = "eutraCellId")]
    pub eutra_cell_id: String,
}

/// `Ncgi` — NR Cell Global Identity (TS 29.571).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Ncgi {
    #[serde(rename = "plmnId")]
    pub plmn_id: PlmnId,
    #[serde(rename = "nrCellId")]
    pub nr_cell_id: String,
}

// ---------------------------------------------------------------------------
// lmfd#1: event-info structs for deferred/periodic/triggered LDR
// (TS 29.572 §6.1.6.2.x, yaml:1321-1400).
// ---------------------------------------------------------------------------

/// `PeriodicEventInfo` — periodic-reporting parameters (TS 29.572).
/// `reportingAmount` and `reportingInterval` are the two M IEs.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct PeriodicEventInfo {
    pub reporting_amount: u32,
    pub reporting_interval: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reporting_interval_ms: Option<u32>,
}

/// `AreaEventInfo` — area-based trigger parameters (TS 29.572).
/// `areaDefinition` is the M IE (array of GAD area descriptions).
/// Fidelity limit: area shapes are opaque `serde_json::Value` here;
/// geometry parsing (TS 23.032 shapes) is E2E-gated (lmfd#0 deferred).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct AreaEventInfo {
    pub area_definition: Vec<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub occurrence_info: Option<String>,
}

/// `MotionEventInfo` — motion-based trigger parameters (TS 29.572).
/// `linearDistance` (metres) is the M IE.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct MotionEventInfo {
    pub linear_distance: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub occurrence_info: Option<String>,
}

/// `UeLocationServiceInd` string values (TS 29.572 yaml:2450-2457).
pub mod ue_location_service_ind {
    pub const LOCATION_ESTIMATE: &str = "LOCATION_ESTIMATE";
    pub const LOCATION_ASSISTANCE_DATA: &str = "LOCATION_ASSISTANCE_DATA";
}

/// `LdrType` string values (TS 29.572 LdrType, yaml:2356-2367) — the class of
/// deferred location request. A8 drives the EventNotify scheduler for
/// `PERIODIC` only; the area/motion triggers need UE-side event detection.
pub mod ldr_type {
    pub const UE_AVAILABLE: &str = "UE_AVAILABLE";
    pub const PERIODIC: &str = "PERIODIC";
    pub const ENTERING_INTO_AREA: &str = "ENTERING_INTO_AREA";
    pub const LEAVING_FROM_AREA: &str = "LEAVING_FROM_AREA";
    pub const BEING_INSIDE_AREA: &str = "BEING_INSIDE_AREA";
    pub const MOTION: &str = "MOTION";
}

/// `ReportedEventType` string values (TS 29.572 ReportedEventType,
/// yaml:2413-2428) — the type of event carried by an EventNotify (A8).
pub mod reported_event_type {
    pub const PERIODIC_EVENT: &str = "PERIODIC_EVENT";
    pub const ENTERING_AREA_EVENT: &str = "ENTERING_AREA_EVENT";
    pub const LEAVING_AREA_EVENT: &str = "LEAVING_AREA_EVENT";
    pub const BEING_INSIDE_AREA_EVENT: &str = "BEING_INSIDE_AREA_EVENT";
    pub const MOTION_EVENT: &str = "MOTION_EVENT";
    pub const MAXIMUM_INTERVAL_EXPIRATION_EVENT: &str = "MAXIMUM_INTERVAL_EXPIRATION_EVENT";
    pub const LOCATION_CANCELLATION_EVENT: &str = "LOCATION_CANCELLATION_EVENT";
    pub const INTERMEDIATE_EVENT: &str = "INTERMEDIATE_EVENT";
    pub const DIRECT_REPORT_EVENT: &str = "DIRECT_REPORT_EVENT";
    pub const CUMULATIVE_EVENT_REPORT: &str = "CUMULATIVE_EVENT_REPORT";
}

/// `TerminationCause` string values (TS 29.572 TerminationCause,
/// yaml:2430-2438) — why an event-reporting (LDR) session ended (A8).
pub mod termination_cause {
    pub const TERMINATION_BY_UE: &str = "TERMINATION_BY_UE";
    pub const TERMINATION_BY_NETWORK: &str = "TERMINATION_BY_NETWORK";
    pub const NORMAL_TERMINATION: &str = "NORMAL_TERMINATION";
}

// ---------------------------------------------------------------------------
// lmfd#0: custom Nlmf_Location operation data types (TS 29.572 §6.1.4.x).
// ---------------------------------------------------------------------------

/// `CancelLocData` — POST /cancel-location request body (TS 29.572 §6.1.4.3.2).
/// M: hgmlcCallBackURI, ldrReference.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct CancelLocData {
    #[serde(rename = "hgmlcCallBackURI")]
    pub hgmlc_call_back_uri: String,
    pub ldr_reference: String,
    #[serde(rename = "lcsCorrelationID", skip_serializing_if = "Option::is_none")]
    pub lcs_correlation_id: Option<String>,
    #[serde(rename = "supportedFeatures", skip_serializing_if = "Option::is_none")]
    pub supported_features: Option<String>,
}

/// `EventReportMessage` — embedded in `LocContextData` (TS 29.572 §6.1.4.5.2).
/// Modelled minimally: `eventClass` is spec-string (M), `eventContent` opaque.
/// Fidelity limit: full EventReport IE parsing is E2E-gated (lmfd#0 deferred).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct EventReportMessage {
    pub event_class: String,
    pub event_content: serde_json::Value,
}

/// `LocContextData` — POST /location-context-transfer request body (TS 29.572
/// §6.1.6.2.30). M: amfId, ldrType, hgmlcCallBackURI, ldrReference,
/// eventReportMessage. Only the IEs lmfd uses are typed.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct LocContextData {
    pub amf_id: String,
    pub ldr_type: String,
    #[serde(rename = "hgmlcCallBackURI")]
    pub hgmlc_call_back_uri: String,
    pub ldr_reference: String,
    pub event_report_message: EventReportMessage,
    #[serde(rename = "locationQoS", skip_serializing_if = "Option::is_none")]
    pub location_qos: Option<LocationQoS>,
    #[serde(rename = "supportedGADShapes", skip_serializing_if = "Option::is_none")]
    pub supported_gad_shapes: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub supi: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gpsi: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub periodic_event_info: Option<PeriodicEventInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ecgi: Option<Ecgi>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ncgi: Option<Ncgi>,
}

/// `LocMeasurementReq` — POST /measure-location request body (TS 29.572 §6.1.4.6.2).
/// All fields optional (no M IEs on the request).
/// Fidelity limit: measure-location 200 requires real PRU/NRPPa measurements not
/// collected by the LMF — handler returns 403 LOCATION_MEASUREMENT_UNKNOWN (honest).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct LocMeasurementReq {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ncgi: Option<Ncgi>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ecgi: Option<Ecgi>,
}

/// Minimal `LocMeasurements` entry (TS 29.572 §6.1.4.6.3).
/// Fidelity limit: full measurement structures (PRU/NRPPa) are E2E-gated.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct LocMeasurements {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub loc_info: Option<String>,
}

/// `LocMeasurementResp` — POST /measure-location 200 response (TS 29.572 §6.1.4.6.3).
/// M: locMeasurements (array).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct LocMeasurementResp {
    pub loc_measurements: Vec<LocMeasurements>,
}

/// `UpConfig` — POST /configure-up request body (TS 29.572 §6.1.4.7.2).
/// M: upNotifyCallBackUri, notifCorrelationId + anyOf[supi, gpsi].
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct UpConfig {
    pub up_notify_call_back_uri: String,
    pub notif_correlation_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub supi: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gpsi: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub amf_reallocation_ind: Option<bool>,
}

/// `UpSubscription` — POST /up-subscriptions request/response body (TS 29.572 §6.1.4.8.x).
/// M: upNotifyCallBackUri, notifCorrelationId, supi.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct UpSubscription {
    pub up_notify_call_back_uri: String,
    pub notif_correlation_id: String,
    pub supi: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gpsi: Option<String>,
}

// ---------------------------------------------------------------------------
// GeographicArea (TS 29.572 §6.1.6.2.5) and its parts: the SBI JSON forms of the
// TS 23.032 shapes, shared with senfd in `nextgcore_sbi::gad` since
// nextgsim#469 C2 (same types, same wire JSON). `encode_gad_*` below give the
// underlying TS 23.032 octet encoding.
// ---------------------------------------------------------------------------
pub use nextgcore_sbi::gad::{GeographicArea, GeographicalCoordinates, UncertaintyEllipse};

/// `PositioningMethodAndUsage` (TS 29.572 §6.1.6.2.x).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct PositioningMethodAndUsage {
    pub method: String,
    pub mode: String,
    pub usage: String,
}

/// `LocationData` — Determine Location response body (TS 29.572 §6.1.6.2.3).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LocationData {
    #[serde(rename = "locationEstimate")]
    pub location_estimate: GeographicArea,
    #[serde(
        rename = "accuracyFulfilmentIndicator",
        skip_serializing_if = "Option::is_none"
    )]
    pub accuracy_fulfilment_indicator: Option<String>,
    #[serde(
        rename = "ageOfLocationEstimate",
        skip_serializing_if = "Option::is_none"
    )]
    pub age_of_location_estimate: Option<u16>,
    #[serde(
        rename = "positioningDataList",
        skip_serializing_if = "Option::is_none"
    )]
    pub positioning_data_list: Option<Vec<PositioningMethodAndUsage>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub altitude: Option<f64>,
    #[serde(rename = "barometricPressure", skip_serializing_if = "Option::is_none")]
    pub barometric_pressure: Option<u32>,
    #[serde(rename = "velocityEstimate", skip_serializing_if = "Option::is_none")]
    pub velocity_estimate: Option<serde_json::Value>,
    #[serde(rename = "civicAddress", skip_serializing_if = "Option::is_none")]
    pub civic_address: Option<serde_json::Value>,
}

/// `LocationDataExt` = `LocationData` + `AddLocationDatas` (TS 29.572
/// §6.1.6.2.x). `AddLocationDatas` (related/SL-UE location) is out of scope for
/// the Wave-3 SBI-surface fix and modelled as an opaque optional extension.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LocationDataExt {
    #[serde(flatten)]
    pub location_data: LocationData,
    #[serde(rename = "addLocationData", skip_serializing_if = "Option::is_none")]
    pub add_location_data: Option<Vec<serde_json::Value>>,
}

// ---------------------------------------------------------------------------
// A8: EventNotify body (TS 29.572 §6.1.5.1, EventNotifyDataExt/EventNotifyData
// yaml:1580-1657) — the LMF-initiated deferred/periodic-LDR report POSTed to
// the HGMLC callback URI.
// ---------------------------------------------------------------------------

/// `EventNotifyData` — one deferred/periodic-LDR event report (TS 29.572
/// EventNotifyData, yaml:1586-1657). M IEs: `reportedEventType`, `ldrReference`.
/// `locationEstimate` is OMITTED (not fabricated) when a tick produced no fix;
/// `terminationCause` marks the final/aborted report. Only the IEs lmfd
/// actually emits are modelled; the rest of the (large) schema is out of scope.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct EventNotifyData {
    /// M — `ReportedEventType` (yaml:2413), e.g. `PERIODIC_EVENT`.
    pub reported_event_type: String,
    /// M — `LdrReference` (yaml:2073) identifying the LDR session.
    pub ldr_reference: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub supi: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gpsi: Option<String>,
    #[serde(rename = "hgmlcCallBackURI", skip_serializing_if = "Option::is_none")]
    pub hgmlc_call_back_uri: Option<String>,
    /// The GAD `GeographicArea` fix for this report (present only on success).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub location_estimate: Option<GeographicArea>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub age_of_location_estimate: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timestamp_of_location_estimate: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub positioning_data_list: Option<Vec<PositioningMethodAndUsage>>,
    /// `servingLMFidentification` (yaml:1625 — note the lower-case `i`).
    #[serde(
        rename = "servingLMFidentification",
        skip_serializing_if = "Option::is_none"
    )]
    pub serving_lmf_identification: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub termination_cause: Option<String>,
}

/// `EventNotifyDataExt` = `EventNotifyData` + `AddEventNotifyDatas` (TS 29.572
/// yaml:1580-1584/1877-1884). The `addEventNotifyDatas` array (related/SL-UE
/// reports) is modelled but left `None` by the periodic producer.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct EventNotifyDataExt {
    #[serde(flatten)]
    pub event_notify_data: EventNotifyData,
    #[serde(
        rename = "addEventNotifyDatas",
        skip_serializing_if = "Option::is_none"
    )]
    pub add_event_notify_datas: Option<Vec<EventNotifyData>>,
}

// ---------------------------------------------------------------------------
// TS 23.032 GAD encoding helpers.
// ---------------------------------------------------------------------------

/// Build a `GeographicArea` from a position estimate (lmfd-04).
///
/// Produces the requested GAD `shape`; unknown/unsupported shape strings fall
/// back to `POINT_UNCERTAINTY_CIRCLE` (the universally-supported default per
/// TS 29.572). `uncertainty_m` is the horizontal uncertainty in metres;
/// `confidence` is the 0..100 % confidence.
pub fn to_gad(
    lat: f64,
    lon: f64,
    uncertainty_m: f64,
    confidence: u8,
    shape: &str,
) -> GeographicArea {
    let point = GeographicalCoordinates { lon, lat };
    match shape {
        gad_shape::POINT => GeographicArea::Point { point },
        gad_shape::POINT_UNCERTAINTY_ELLIPSE => GeographicArea::PointUncertaintyEllipse {
            point,
            uncertainty_ellipse: UncertaintyEllipse {
                semi_major: uncertainty_m,
                semi_minor: uncertainty_m,
                orientation_major: 0,
            },
            confidence: confidence.min(100),
        },
        // POINT_UNCERTAINTY_CIRCLE and anything else default to the circle.
        _ => GeographicArea::PointUncertaintyCircle {
            point,
            uncertainty: uncertainty_m,
        },
    }
}

/// Negotiate a GAD shape against the consumer's `supportedGADShapes` (lmfd-04).
///
/// Defaults to `POINT_UNCERTAINTY_CIRCLE`. Upgrades to
/// `POINT_UNCERTAINTY_ELLIPSE` when the consumer advertises it (and either an
/// ellipse is wanted or the circle is not advertised).
pub fn negotiate_gad_shape(supported: Option<&[String]>, want_ellipse: bool) -> &'static str {
    let supports = |s: &str| supported.map(|v| v.iter().any(|x| x == s)).unwrap_or(false);
    if want_ellipse && supports(gad_shape::POINT_UNCERTAINTY_ELLIPSE) {
        gad_shape::POINT_UNCERTAINTY_ELLIPSE
    } else if supported.is_none() || supports(gad_shape::POINT_UNCERTAINTY_CIRCLE) {
        gad_shape::POINT_UNCERTAINTY_CIRCLE
    } else if supports(gad_shape::POINT) {
        gad_shape::POINT
    } else if supports(gad_shape::POINT_UNCERTAINTY_ELLIPSE) {
        gad_shape::POINT_UNCERTAINTY_ELLIPSE
    } else {
        gad_shape::POINT_UNCERTAINTY_CIRCLE
    }
}

/// TS 23.032 §6.1: encode latitude (degrees) to the 24-bit GAD value, 3 octets
/// big-endian. The MSB is the sign (0 = North, 1 = South); the remaining 23
/// bits encode `N = round(2^23 * |lat| / 90)`, capped at `2^23 - 1`.
pub fn encode_gad_latitude(lat_deg: f64) -> [u8; 3] {
    let mag = lat_deg.abs().min(90.0);
    let mut n = (mag / 90.0 * f64::from(1u32 << 23)).round() as u32;
    let max = (1u32 << 23) - 1;
    if n > max {
        n = max;
    }
    let sign = if lat_deg < 0.0 { 1u32 << 23 } else { 0 };
    let v = sign | n;
    [(v >> 16) as u8, (v >> 8) as u8, v as u8]
}

/// TS 23.032 §6.1: encode longitude (degrees) to the 24-bit two's-complement
/// GAD value, 3 octets big-endian. `X = round(2^24 * lon / 360)` clamped to
/// `[-2^23, 2^23 - 1]`.
pub fn encode_gad_longitude(lon_deg: f64) -> [u8; 3] {
    let lon = lon_deg.clamp(-180.0, 180.0);
    let mut x = (lon / 360.0 * f64::from(1u32 << 24)).round() as i32;
    let max = (1i32 << 23) - 1;
    let min = -(1i32 << 23);
    x = x.clamp(min, max);
    let u = (x as u32) & 0x00ff_ffff;
    [(u >> 16) as u8, (u >> 8) as u8, u as u8]
}

/// TS 23.032 §6.2: encode an uncertainty (metres) to its 7-bit code `k`, where
/// `r = C((1+x)^k - 1)` with `C = 10`, `x = 0.1`. Result clamped to `0..=127`.
pub fn encode_gad_uncertainty(r_m: f64) -> u8 {
    if r_m <= 0.0 {
        return 0;
    }
    const C: f64 = 10.0;
    const X: f64 = 0.1;
    let k = ((r_m / C + 1.0).ln() / (1.0 + X).ln()).round();
    k.clamp(0.0, 127.0) as u8
}

/// Inverse of [`encode_gad_uncertainty`]: TS 23.032 §6.2 `r = C((1+x)^k - 1)`.
pub fn decode_gad_uncertainty(k: u8) -> f64 {
    const C: f64 = 10.0;
    const X: f64 = 0.1;
    C * ((1.0 + X).powi(i32::from(k)) - 1.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    // -- TS 23.032 byte-vector tests (lmfd-LIB-03 acceptance) ---------------

    #[test]
    fn test_encode_gad_latitude_vectors() {
        assert_eq!(encode_gad_latitude(0.0), [0x00, 0x00, 0x00]);
        // 45 deg N -> 2^23 * 0.5 = 0x400000
        assert_eq!(encode_gad_latitude(45.0), [0x40, 0x00, 0x00]);
        // 45 deg S -> sign bit set
        assert_eq!(encode_gad_latitude(-45.0), [0xC0, 0x00, 0x00]);
        // 90 deg N saturates to 2^23 - 1
        assert_eq!(encode_gad_latitude(90.0), [0x7F, 0xFF, 0xFF]);
    }

    #[test]
    fn test_encode_gad_longitude_vectors() {
        assert_eq!(encode_gad_longitude(0.0), [0x00, 0x00, 0x00]);
        // 45 deg E -> 2^24 * 45/360 = 0x200000
        assert_eq!(encode_gad_longitude(45.0), [0x20, 0x00, 0x00]);
        // 90 deg E -> 0x400000
        assert_eq!(encode_gad_longitude(90.0), [0x40, 0x00, 0x00]);
        // 45 deg W -> two's complement of 0x200000 = 0xE00000
        assert_eq!(encode_gad_longitude(-45.0), [0xE0, 0x00, 0x00]);
    }

    #[test]
    fn test_encode_gad_uncertainty_roundtrip() {
        assert_eq!(encode_gad_uncertainty(0.0), 0);
        // k=1 -> r = 10*(1.1 - 1) = 1.0 m exactly
        assert_eq!(encode_gad_uncertainty(1.0), 1);
        assert!((decode_gad_uncertainty(1) - 1.0).abs() < 1e-9);
        // 100 m -> k=25 -> decode ~98.35 m
        let k = encode_gad_uncertainty(100.0);
        assert_eq!(k, 25);
        assert!((decode_gad_uncertainty(k) - 98.347).abs() < 0.01);
        assert_eq!(encode_gad_uncertainty(1.0e9), 127); // saturates
    }

    // -- to_gad / shape tests (lmfd-LIB-03 + lmfd-04 acceptance) ------------

    #[test]
    fn test_to_gad_default_circle_shape() {
        let geo = to_gad(37.5, -122.25, 50.0, 95, gad_shape::POINT_UNCERTAINTY_CIRCLE);
        assert_eq!(geo.shape(), "POINT_UNCERTAINTY_CIRCLE");
        let v = serde_json::to_value(&geo).unwrap();
        assert_eq!(v["shape"], "POINT_UNCERTAINTY_CIRCLE");
        assert_eq!(v["point"]["lat"], 37.5);
        assert_eq!(v["point"]["lon"], -122.25);
        assert_eq!(v["uncertainty"], 50.0);
    }

    #[test]
    fn test_to_gad_ellipse_shape() {
        let geo = to_gad(1.0, 2.0, 30.0, 90, gad_shape::POINT_UNCERTAINTY_ELLIPSE);
        assert_eq!(geo.shape(), "POINT_UNCERTAINTY_ELLIPSE");
        let v = serde_json::to_value(&geo).unwrap();
        assert_eq!(v["shape"], "POINT_UNCERTAINTY_ELLIPSE");
        assert_eq!(v["uncertaintyEllipse"]["semiMajor"], 30.0);
        assert_eq!(v["confidence"], 90);
    }

    #[test]
    fn test_to_gad_unknown_shape_falls_back_to_circle() {
        let geo = to_gad(0.0, 0.0, 10.0, 95, "NOT_A_SHAPE");
        assert_eq!(geo.shape(), "POINT_UNCERTAINTY_CIRCLE");
    }

    #[test]
    fn test_geographic_area_roundtrip() {
        let geo = to_gad(12.34, 56.78, 25.0, 80, gad_shape::POINT_UNCERTAINTY_ELLIPSE);
        let json = serde_json::to_string(&geo).unwrap();
        let back: GeographicArea = serde_json::from_str(&json).unwrap();
        assert_eq!(geo, back);
    }

    #[test]
    fn test_negotiate_gad_shape() {
        // No advertised shapes -> default circle.
        assert_eq!(negotiate_gad_shape(None, false), "POINT_UNCERTAINTY_CIRCLE");
        // Ellipse wanted and advertised -> ellipse.
        let both = vec![
            "POINT_UNCERTAINTY_ELLIPSE".to_string(),
            "POINT_UNCERTAINTY_CIRCLE".to_string(),
        ];
        assert_eq!(
            negotiate_gad_shape(Some(&both), true),
            "POINT_UNCERTAINTY_ELLIPSE"
        );
        // Ellipse wanted but only circle advertised -> circle.
        let circle = vec!["POINT_UNCERTAINTY_CIRCLE".to_string()];
        assert_eq!(
            negotiate_gad_shape(Some(&circle), true),
            "POINT_UNCERTAINTY_CIRCLE"
        );
        // Only POINT advertised -> POINT.
        let point = vec!["POINT".to_string()];
        assert_eq!(negotiate_gad_shape(Some(&point), false), "POINT");
    }

    // -- lmfd#0: operation body parse tests -----------------------------------

    #[test]
    fn test_cancel_loc_data_parse() {
        let json = r#"{
            "hgmlcCallBackURI": "http://gmlc/cancel-cb",
            "ldrReference": "ref-abc",
            "lcsCorrelationID": "corr-001"
        }"#;
        let d: CancelLocData = serde_json::from_str(json).unwrap();
        assert_eq!(d.hgmlc_call_back_uri, "http://gmlc/cancel-cb");
        assert_eq!(d.ldr_reference, "ref-abc");
        assert_eq!(d.lcs_correlation_id.as_deref(), Some("corr-001"));
    }

    #[test]
    fn test_loc_context_data_parse() {
        let json = r#"{
            "amfId": "amf-01",
            "ldrType": "PERIODIC",
            "hgmlcCallBackURI": "http://gmlc/ctx-cb",
            "ldrReference": "ref-def",
            "eventReportMessage": { "eventClass": "SUPPLEMENTARY_SERVICES", "eventContent": {} },
            "supi": "imsi-001010000000042"
        }"#;
        let d: LocContextData = serde_json::from_str(json).unwrap();
        assert_eq!(d.amf_id, "amf-01");
        assert_eq!(d.ldr_type, "PERIODIC");
        assert_eq!(d.event_report_message.event_class, "SUPPLEMENTARY_SERVICES");
        assert_eq!(d.supi.as_deref(), Some("imsi-001010000000042"));
    }

    #[test]
    fn test_up_config_parse() {
        let json = r#"{
            "upNotifyCallBackUri": "http://af/up-notify",
            "notifCorrelationId": "notif-99",
            "supi": "imsi-001010000000077"
        }"#;
        let d: UpConfig = serde_json::from_str(json).unwrap();
        assert_eq!(d.up_notify_call_back_uri, "http://af/up-notify");
        assert_eq!(d.notif_correlation_id, "notif-99");
        assert!(d.supi.is_some());
        assert!(d.gpsi.is_none());
    }

    #[test]
    fn test_loc_measurement_resp_roundtrip() {
        let resp = LocMeasurementResp {
            loc_measurements: vec![LocMeasurements {
                loc_info: Some("info-a".to_string()),
            }],
        };
        let json = serde_json::to_string(&resp).unwrap();
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(v["locMeasurements"][0]["locInfo"], "info-a");
        let back: LocMeasurementResp = serde_json::from_str(&json).unwrap();
        assert_eq!(resp, back);
    }

    #[test]
    fn test_up_subscription_roundtrip() {
        let sub = UpSubscription {
            up_notify_call_back_uri: "http://af/up".to_string(),
            notif_correlation_id: "nc-1".to_string(),
            supi: "imsi-001010000000055".to_string(),
            gpsi: None,
        };
        let json = serde_json::to_string(&sub).unwrap();
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(v["upNotifyCallBackUri"], "http://af/up");
        let back: UpSubscription = serde_json::from_str(&json).unwrap();
        assert_eq!(sub, back);
    }

    // -- lmfd#1: InputData LDR fields parse -----------------------------------

    #[test]
    fn test_input_data_ldr_fields_parse() {
        let json = r#"{
            "supi": "imsi-001010000000088",
            "ldrType": "PERIODIC",
            "ldrReference": "ref-ldr-01",
            "ueLocationServiceInd": "LOCATION_ASSISTANCE_DATA",
            "periodicEventInfo": { "reportingAmount": 5, "reportingInterval": 60 }
        }"#;
        let d: InputData = serde_json::from_str(json).unwrap();
        assert_eq!(d.ldr_type.as_deref(), Some("PERIODIC"));
        assert_eq!(d.ldr_reference.as_deref(), Some("ref-ldr-01"));
        assert_eq!(
            d.ue_location_service_ind.as_deref(),
            Some("LOCATION_ASSISTANCE_DATA")
        );
        let pei = d.periodic_event_info.unwrap();
        assert_eq!(pei.reporting_amount, 5);
        assert_eq!(pei.reporting_interval, 60);
    }

    // -- A5: InputData lppMessage / lppMessageExt (RefToBinaryData) ----------

    #[test]
    fn test_input_data_lpp_message_parse() {
        let json = r#"{
            "supi": "imsi-001010000000123",
            "ueLocationServiceInd": "LOCATION_ESTIMATE",
            "lppMessage": { "contentId": "lpp-1" },
            "lppMessageExt": [ { "contentId": "lpp-ext-1" }, { "contentId": "lpp-ext-2" } ]
        }"#;
        let d: InputData = serde_json::from_str(json).unwrap();
        assert_eq!(d.lpp_message.as_ref().unwrap().content_id, "lpp-1");
        let exts = d.lpp_message_ext.as_ref().unwrap();
        assert_eq!(exts.len(), 2);
        assert_eq!(exts[0].content_id, "lpp-ext-1");
        assert_eq!(exts[1].content_id, "lpp-ext-2");
    }

    #[test]
    fn test_input_data_without_lpp_message() {
        // Absent lppMessage stays None and is skipped on re-serialization.
        let d: InputData = serde_json::from_str(r#"{"supi":"imsi-1"}"#).unwrap();
        assert!(d.lpp_message.is_none());
        assert!(d.lpp_message_ext.is_none());
        let v = serde_json::to_value(&d).unwrap();
        assert!(v.get("lppMessage").is_none());
        assert!(v.get("lppMessageExt").is_none());
    }

    #[test]
    fn test_ref_to_binary_data_camel_case_wire() {
        let r = RefToBinaryData {
            content_id: "lpp-9".to_string(),
        };
        let v = serde_json::to_value(&r).unwrap();
        assert_eq!(v["contentId"], "lpp-9");
        let back: RefToBinaryData = serde_json::from_value(v).unwrap();
        assert_eq!(back, r);
    }

    // -- InputData parse + ecgi/ncgi exclusion (lmfd-03 acceptance) ---------

    #[test]
    fn test_input_data_typed_parse() {
        let body = r#"{
            "externalClientType": "EMERGENCY_SERVICES",
            "correlationID": "corr-1",
            "amfId": "amf-abc",
            "supi": "imsi-001010000000001",
            "locationQoS": { "hAccuracy": 50.0, "verticalRequested": true },
            "supportedGADShapes": ["POINT_UNCERTAINTY_ELLIPSE", "POINT_UNCERTAINTY_CIRCLE"],
            "ldrType": "UE_AVAILABLE",
            "someFutureUnknownIe": { "x": 1 }
        }"#;
        let input: InputData = serde_json::from_str(body).unwrap();
        assert_eq!(input.correlation_id.as_deref(), Some("corr-1"));
        assert_eq!(input.supi.as_deref(), Some("imsi-001010000000001"));
        assert_eq!(input.location_qos.as_ref().unwrap().h_accuracy, Some(50.0));
        assert_eq!(
            input.location_qos.as_ref().unwrap().vertical_requested,
            Some(true)
        );
        assert_eq!(input.supported_gad_shapes.as_ref().unwrap().len(), 2);
        // Unknown IE tolerated; ecgi/ncgi absent.
        assert!(input.ecgi.is_none());
        assert!(input.ncgi.is_none());
    }

    #[test]
    fn test_input_data_ecgi_present() {
        let body = r#"{
            "ecgi": { "plmnId": { "mcc": "001", "mnc": "01" }, "eutraCellId": "0000001" }
        }"#;
        let input: InputData = serde_json::from_str(body).unwrap();
        assert!(input.ecgi.is_some());
        assert!(input.ncgi.is_none());
    }

    #[test]
    fn test_input_data_both_ecgi_ncgi_parse_then_excluded() {
        // serde itself does not enforce `not: [ecgi, ncgi]`; the handler does.
        // This verifies both are observable so the handler can reject them.
        let body = r#"{
            "ecgi": { "plmnId": { "mcc": "001", "mnc": "01" }, "eutraCellId": "0000001" },
            "ncgi": { "plmnId": { "mcc": "001", "mnc": "01" }, "nrCellId": "000000001" }
        }"#;
        let input: InputData = serde_json::from_str(body).unwrap();
        assert!(input.ecgi.is_some() && input.ncgi.is_some());
    }

    // -- LocationDataExt shape (lmfd-02 acceptance) ------------------------

    #[test]
    fn test_location_data_ext_roundtrip() {
        let resp = LocationDataExt {
            location_data: LocationData {
                location_estimate: to_gad(1.0, 2.0, 30.0, 95, gad_shape::POINT_UNCERTAINTY_CIRCLE),
                accuracy_fulfilment_indicator: Some(accuracy_fulfilment::FULFILLED.to_string()),
                age_of_location_estimate: Some(0),
                positioning_data_list: Some(vec![PositioningMethodAndUsage {
                    method: positioning_method::ECID.to_string(),
                    mode: "CONVENTIONAL".to_string(),
                    usage: "SUCCESS_RESULTS_USED_TO_GENERATE_LOCATION".to_string(),
                }]),
                altitude: None,
                barometric_pressure: None,
                velocity_estimate: None,
                civic_address: None,
            },
            add_location_data: None,
        };
        let json = serde_json::to_string(&resp).unwrap();
        // locationEstimate carries a shape discriminator (flattened at top level).
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(v["locationEstimate"]["shape"], "POINT_UNCERTAINTY_CIRCLE");
        assert_eq!(
            v["accuracyFulfilmentIndicator"],
            "REQUESTED_ACCURACY_FULFILLED"
        );
        let back: LocationDataExt = serde_json::from_str(&json).unwrap();
        assert_eq!(resp, back);
    }

    // -- A8: EventNotifyDataExt schema (TS 29.572 yaml:1580-1657) -------------

    // Field-by-field vs the yaml: the two M IEs (reportedEventType, ldrReference)
    // are always present; a per-tick failure report carries NO fabricated
    // locationEstimate; the flattened AddEventNotifyDatas array stays absent.
    #[test]
    fn test_event_notify_data_ext_no_fix_required_ies_only() {
        let no_fix = EventNotifyDataExt {
            event_notify_data: EventNotifyData {
                reported_event_type: reported_event_type::PERIODIC_EVENT.to_string(),
                ldr_reference: "aa01".to_string(),
                supi: Some("imsi-001010000000042".to_string()),
                ..Default::default()
            },
            add_event_notify_datas: None,
        };
        let v = serde_json::to_value(&no_fix).unwrap();
        // M IEs present (TS 29.572 EventNotifyData required list).
        assert_eq!(v["reportedEventType"], "PERIODIC_EVENT");
        assert_eq!(v["ldrReference"], "aa01");
        assert_eq!(v["supi"], "imsi-001010000000042");
        // No fabricated location on a no-fix report.
        assert!(v.get("locationEstimate").is_none());
        assert!(v.get("ageOfLocationEstimate").is_none());
        assert!(v.get("terminationCause").is_none());
        // AddEventNotifyDatas is flattened and omitted when None.
        assert!(v.get("addEventNotifyDatas").is_none());
        let back: EventNotifyDataExt = serde_json::from_value(v).unwrap();
        assert_eq!(back, no_fix);
    }

    // A successful (final) report: GAD locationEstimate + honest age 0 +
    // positioningDataList + servingLMFidentification (note lower-case i) +
    // terminationCause NORMAL_TERMINATION, all round-tripping byte-stable.
    #[test]
    fn test_event_notify_data_ext_fix_and_final_termination() {
        let fix = EventNotifyDataExt {
            event_notify_data: EventNotifyData {
                reported_event_type: reported_event_type::PERIODIC_EVENT.to_string(),
                ldr_reference: "bb02".to_string(),
                supi: Some("imsi-001010000000043".to_string()),
                location_estimate: Some(to_gad(
                    37.5,
                    -122.3,
                    30.0,
                    95,
                    gad_shape::POINT_UNCERTAINTY_CIRCLE,
                )),
                age_of_location_estimate: Some(0),
                positioning_data_list: Some(vec![PositioningMethodAndUsage {
                    method: positioning_method::NR_ECID.to_string(),
                    mode: "CONVENTIONAL".to_string(),
                    usage: "SUCCESS_RESULTS_USED_TO_GENERATE_LOCATION".to_string(),
                }]),
                serving_lmf_identification: Some("lmf-1".to_string()),
                termination_cause: Some(termination_cause::NORMAL_TERMINATION.to_string()),
                ..Default::default()
            },
            add_event_notify_datas: None,
        };
        let v = serde_json::to_value(&fix).unwrap();
        assert_eq!(v["reportedEventType"], "PERIODIC_EVENT");
        assert_eq!(v["ldrReference"], "bb02");
        assert_eq!(v["locationEstimate"]["shape"], "POINT_UNCERTAINTY_CIRCLE");
        assert_eq!(v["locationEstimate"]["point"]["lat"], 37.5);
        assert_eq!(v["ageOfLocationEstimate"], 0);
        assert_eq!(v["positioningDataList"][0]["method"], "NR_ECID");
        // yaml:1625 spells this `servingLMFidentification` (lower-case i).
        assert_eq!(v["servingLMFidentification"], "lmf-1");
        assert_eq!(v["terminationCause"], "NORMAL_TERMINATION");
        let back: EventNotifyDataExt = serde_json::from_value(v).unwrap();
        assert_eq!(back, fix);
    }

    // AddEventNotifyDatas flattens into the same object (TS 29.572 yaml:1580).
    #[test]
    fn test_event_notify_data_ext_add_datas_flattened() {
        let ext = EventNotifyDataExt {
            event_notify_data: EventNotifyData {
                reported_event_type: reported_event_type::PERIODIC_EVENT.to_string(),
                ldr_reference: "cc03".to_string(),
                ..Default::default()
            },
            add_event_notify_datas: Some(vec![EventNotifyData {
                reported_event_type: reported_event_type::INTERMEDIATE_EVENT.to_string(),
                ldr_reference: "cc03".to_string(),
                ..Default::default()
            }]),
        };
        let v = serde_json::to_value(&ext).unwrap();
        assert_eq!(v["reportedEventType"], "PERIODIC_EVENT");
        assert_eq!(
            v["addEventNotifyDatas"][0]["reportedEventType"],
            "INTERMEDIATE_EVENT"
        );
    }

    /// nextgsim#469 C2: the exact bytes of every GAD shape lmfd sends, pinned
    /// before the types moved to `nextgcore_sbi::gad`, so the move cannot
    /// change lmfd's wire JSON (field order included). Each also reads back.
    #[test]
    fn the_gad_wire_json_is_pinned_469() {
        let p = GeographicalCoordinates {
            lon: -122.25,
            lat: 37.5,
        };
        let e = UncertaintyEllipse {
            semi_major: 12.5,
            semi_minor: 7.0,
            orientation_major: 45,
        };
        let cases: Vec<(GeographicArea, &str)> = vec![
            (
                GeographicArea::Point { point: p },
                r#"{"shape":"POINT","point":{"lon":-122.25,"lat":37.5}}"#,
            ),
            (
                GeographicArea::PointUncertaintyCircle {
                    point: p,
                    uncertainty: 50.0,
                },
                r#"{"shape":"POINT_UNCERTAINTY_CIRCLE","point":{"lon":-122.25,"lat":37.5},"uncertainty":50.0}"#,
            ),
            (
                GeographicArea::PointUncertaintyEllipse {
                    point: p,
                    uncertainty_ellipse: e,
                    confidence: 95,
                },
                r#"{"shape":"POINT_UNCERTAINTY_ELLIPSE","point":{"lon":-122.25,"lat":37.5},"uncertaintyEllipse":{"semiMajor":12.5,"semiMinor":7.0,"orientationMajor":45},"confidence":95}"#,
            ),
            (
                GeographicArea::Polygon {
                    point_list: vec![
                        p,
                        GeographicalCoordinates { lon: 1.0, lat: 2.0 },
                        GeographicalCoordinates { lon: 3.0, lat: 4.0 },
                    ],
                },
                r#"{"shape":"POLYGON","pointList":[{"lon":-122.25,"lat":37.5},{"lon":1.0,"lat":2.0},{"lon":3.0,"lat":4.0}]}"#,
            ),
            (
                GeographicArea::PointAltitude {
                    point: p,
                    altitude: 30.0,
                },
                r#"{"shape":"POINT_ALTITUDE","point":{"lon":-122.25,"lat":37.5},"altitude":30.0}"#,
            ),
            (
                GeographicArea::PointAltitudeUncertainty {
                    point: p,
                    altitude: -12.5,
                    uncertainty_ellipse: e,
                    uncertainty_altitude: 3.5,
                    confidence: 95,
                    v_confidence: None,
                },
                r#"{"shape":"POINT_ALTITUDE_UNCERTAINTY","point":{"lon":-122.25,"lat":37.5},"altitude":-12.5,"uncertaintyEllipse":{"semiMajor":12.5,"semiMinor":7.0,"orientationMajor":45},"uncertaintyAltitude":3.5,"confidence":95}"#,
            ),
            (
                GeographicArea::PointAltitudeUncertainty {
                    point: p,
                    altitude: 30.0,
                    uncertainty_ellipse: e,
                    uncertainty_altitude: 3.5,
                    confidence: 68,
                    v_confidence: Some(90),
                },
                r#"{"shape":"POINT_ALTITUDE_UNCERTAINTY","point":{"lon":-122.25,"lat":37.5},"altitude":30.0,"uncertaintyEllipse":{"semiMajor":12.5,"semiMinor":7.0,"orientationMajor":45},"uncertaintyAltitude":3.5,"confidence":68,"vConfidence":90}"#,
            ),
            (
                GeographicArea::EllipsoidArc {
                    point: p,
                    inner_radius: 100,
                    uncertainty_radius: 20.0,
                    offset_angle: 10,
                    included_angle: 90,
                    confidence: 80,
                },
                r#"{"shape":"ELLIPSOID_ARC","point":{"lon":-122.25,"lat":37.5},"innerRadius":100,"uncertaintyRadius":20.0,"offsetAngle":10,"includedAngle":90,"confidence":80}"#,
            ),
        ];
        for (area, wire) in cases {
            assert_eq!(
                serde_json::to_string(&area).unwrap(),
                wire,
                "{}",
                area.shape()
            );
            let back: GeographicArea = serde_json::from_str(wire).unwrap();
            assert_eq!(back, area, "{}", area.shape());
            assert!(wire.starts_with(&format!(r#"{{"shape":"{}""#, area.shape())));
        }
    }
}
