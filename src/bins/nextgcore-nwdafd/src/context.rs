//! NWDAF Context Management
//!
//! Network Data Analytics Function context (TS 23.288)
//! Manages analytics subscriptions, ML models, and data collection
//!
//! The two consumer-facing subscription maps and the THRESHOLD edge state are
//! durable when a state file is configured (issue #66/#192); everything else —
//! the sample window, the NRF collector's own subscription — is rebuilt at boot.
//! See [`NwdafContext::set_state_file`] for the format and its compatibility
//! rules.

use crate::analytics::AnalyticsEngine;
use std::collections::HashMap;
#[cfg(feature = "sensing")]
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, RwLock};

/// G2-3 (supported-events honesty): the analytics events this NWDAF actually
/// supports — i.e., has a live data collector and computation path for. This is
/// the SINGLE SOURCE OF TRUTH; the three wire surfaces all derive from it:
///
/// 1. NRF `NFProfile.nwdafInfo.eventIds` advertisement
///    (TS 29.510 `NwdafInfo`, `main.rs::build_nf_profile`) so consumers
///    discover only supported analytics;
/// 2. `Nnwdaf_AnalyticsInfo` GET: an unsupported event returns **204 No
///    Content** (TS 29.520 §4.3.2.2.2 "requested Analytics data does not
///    exist"), never a fabricated 200 (`sbi_handler.rs`);
/// 3. `Nnwdaf_EventsSubscription`: unsupported events are declared failed in
///    the 201/200 body via `failEventReports[]` with
///    `NwdafFailureCode` = `UNAVAILABLE_DATA` (`sbi_handler.rs`), and the
///    notification dispatcher skips them entirely
///    (`notification_dispatcher.rs::build_event_notifications`).
///
/// Adding a new collector later only requires adding its variant here (plus
/// the actual computation arm in `compute_event_infos`).
///
/// Initially only NF_LOAD has a live data path (G2-1: NRF-sourced samples).
pub const SUPPORTED_EVENTS: &[AnalyticsId] = &[AnalyticsId::NfLoad];

/// Analytics event types defined in TS 29.520 `NwdafEvent` (Rel-16/17/18).
///
/// The wire tokens returned by [`as_str`](Self::as_str) / accepted by
/// [`from_str`](Self::from_str) are the exact 3GPP enumeration values. The Rust
/// identifiers are spelled out for clarity (`UeCommunication`, `SliceLoadLevel`)
/// rather than the abbreviated forms used previously. Variants beyond the
/// original nine are accepted-and-carried so a conformant consumer's `event` is
/// not blanket-rejected, even where no analytics computation exists for them
/// yet (the dispatcher emits an empty per-event `*Infos` array in that case).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AnalyticsId {
    /// NF load analytics (`NF_LOAD`)
    NfLoad,
    /// Network performance analytics (`NETWORK_PERFORMANCE`)
    NetworkPerformance,
    /// UE mobility analytics (`UE_MOBILITY`)
    UeMobility,
    /// UE communication patterns (`UE_COMMUNICATION`)
    UeCommunication,
    /// Abnormal behaviour detection (`ABNORMAL_BEHAVIOUR`)
    AbnormalBehaviour,
    /// Service experience analytics (`SERVICE_EXPERIENCE`)
    ServiceExperience,
    /// QoS sustainability analytics (`QOS_SUSTAINABILITY`)
    QosSustainability,
    /// Slice load-level analytics (`SLICE_LOAD_LEVEL`)
    SliceLoadLevel,
    /// User data congestion analytics (`USER_DATA_CONGESTION`)
    UserDataCongestion,
    /// Network-slice-instance load level (`NSI_LOAD_LEVEL`, Rel-17)
    NsiLoadLevel,
    /// Session-management congestion (`SM_CONGESTION`, Rel-17)
    SmCongestion,
    /// Dispersion analytics (`DISPERSION`, Rel-17)
    Dispersion,
    /// Redundant-transmission experience (`RED_TRANS_EXP`, Rel-17)
    RedTransExp,
    /// WLAN performance analytics (`WLAN_PERFORMANCE`, Rel-17)
    WlanPerformance,
    /// Data-network performance (`DN_PERFORMANCE`, Rel-17)
    DnPerformance,
    /// PDU session traffic analytics (`PDU_SESSION_TRAFFIC`, Rel-18)
    PduSessionTraffic,
    // The nine tokens below complete the TS 29.520 `NwdafEvent` enumeration
    // (issue #108). None has a collector in this build, so each is
    // `is_supported() == false` and is reported per-event via
    // `failEventReports` — but being *recognised* is what lets a subscription
    // mixing them with NF_LOAD succeed for the part we can serve, instead of
    // being rejected wholesale.
    /// PFD determination analytics (`PFD_DETERMINATION`, Rel-17)
    PfdDetermination,
    /// End-to-end data-volume transfer time (`E2E_DATA_VOL_TRANS_TIME`, Rel-17)
    E2eDataVolTransTime,
    /// UE movement behaviour (`MOVEMENT_BEHAVIOUR`, Rel-18)
    MovementBehaviour,
    /// Location accuracy analytics (`LOC_ACCURACY`, Rel-18)
    LocAccuracy,
    /// Relative UE proximity (`RELATIVE_PROXIMITY`, Rel-18)
    RelativeProximity,
    /// Signalling storm analytics (`SIGNALLING_STORM`, Rel-18)
    SignallingStorm,
    /// QoS policy assistance (`QOS_POLICY_ASSIST`, Rel-18)
    QosPolicyAssist,
    /// Abnormal uplink/downlink traffic (`ABNORMAL_UP_TRAFFIC`, Rel-18)
    AbnormalUpTraffic,
    /// Traffic pattern analytics (`TRAFFIC_PATTERN`, Rel-18)
    TrafficPattern,
}

impl AnalyticsId {
    /// Every TS 29.520 `NwdafEvent` token this binary recognises, in
    /// declaration order. Used by the round-trip conformance test and as the
    /// authoritative iteration source.
    pub const ALL: &'static [AnalyticsId] = &[
        Self::NfLoad,
        Self::NetworkPerformance,
        Self::UeMobility,
        Self::UeCommunication,
        Self::AbnormalBehaviour,
        Self::ServiceExperience,
        Self::QosSustainability,
        Self::SliceLoadLevel,
        Self::UserDataCongestion,
        Self::NsiLoadLevel,
        Self::SmCongestion,
        Self::Dispersion,
        Self::RedTransExp,
        Self::WlanPerformance,
        Self::DnPerformance,
        Self::PduSessionTraffic,
        Self::PfdDetermination,
        Self::E2eDataVolTransTime,
        Self::MovementBehaviour,
        Self::LocAccuracy,
        Self::RelativeProximity,
        Self::SignallingStorm,
        Self::QosPolicyAssist,
        Self::AbnormalUpTraffic,
        Self::TrafficPattern,
    ];

    /// The TS 29.520 **`NwdafEvent`** token for this event.
    ///
    /// This is the spelling used by Nnwdaf_EventsSubscription
    /// (`eventSubscriptions[].event`), Nnwdaf_MLModelProvision
    /// (`mLEventSubscs[].mLEvent`) and `NwdafInfo.nwdafEvents`.
    ///
    /// NOT the spelling for Nnwdaf_AnalyticsInfo (issue #175): that API types its
    /// `event-id` as `EventId`, a different 24-value enumeration. Use
    /// [`as_event_id`](Self::as_event_id) there.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::NfLoad => "NF_LOAD",
            Self::NetworkPerformance => "NETWORK_PERFORMANCE",
            Self::UeMobility => "UE_MOBILITY",
            Self::UeCommunication => "UE_COMMUNICATION",
            Self::AbnormalBehaviour => "ABNORMAL_BEHAVIOUR",
            Self::ServiceExperience => "SERVICE_EXPERIENCE",
            Self::QosSustainability => "QOS_SUSTAINABILITY",
            Self::SliceLoadLevel => "SLICE_LOAD_LEVEL",
            Self::UserDataCongestion => "USER_DATA_CONGESTION",
            Self::NsiLoadLevel => "NSI_LOAD_LEVEL",
            Self::SmCongestion => "SM_CONGESTION",
            Self::Dispersion => "DISPERSION",
            Self::RedTransExp => "RED_TRANS_EXP",
            Self::WlanPerformance => "WLAN_PERFORMANCE",
            Self::DnPerformance => "DN_PERFORMANCE",
            Self::PduSessionTraffic => "PDU_SESSION_TRAFFIC",
            Self::PfdDetermination => "PFD_DETERMINATION",
            Self::E2eDataVolTransTime => "E2E_DATA_VOL_TRANS_TIME",
            Self::MovementBehaviour => "MOVEMENT_BEHAVIOUR",
            Self::LocAccuracy => "LOC_ACCURACY",
            Self::RelativeProximity => "RELATIVE_PROXIMITY",
            Self::SignallingStorm => "SIGNALLING_STORM",
            Self::QosPolicyAssist => "QOS_POLICY_ASSIST",
            Self::AbnormalUpTraffic => "ABNORMAL_UP_TRAFFIC",
            Self::TrafficPattern => "TRAFFIC_PATTERN",
        }
    }

    /// Parse a TS 29.520 **`NwdafEvent`** token (the counterpart of
    /// [`as_str`](Self::as_str)).
    ///
    /// Accepts all 25 `NwdafEvent` values. NOT for the Nnwdaf_AnalyticsInfo
    /// `event-id` query parameter, which is an `EventId` — use
    /// [`from_event_id`](Self::from_event_id) there (issue #175).
    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            "NF_LOAD" => Some(Self::NfLoad),
            "NETWORK_PERFORMANCE" => Some(Self::NetworkPerformance),
            "UE_MOBILITY" => Some(Self::UeMobility),
            "UE_COMMUNICATION" => Some(Self::UeCommunication),
            "ABNORMAL_BEHAVIOUR" => Some(Self::AbnormalBehaviour),
            "SERVICE_EXPERIENCE" => Some(Self::ServiceExperience),
            "QOS_SUSTAINABILITY" => Some(Self::QosSustainability),
            "SLICE_LOAD_LEVEL" => Some(Self::SliceLoadLevel),
            "USER_DATA_CONGESTION" => Some(Self::UserDataCongestion),
            "NSI_LOAD_LEVEL" => Some(Self::NsiLoadLevel),
            "SM_CONGESTION" => Some(Self::SmCongestion),
            "DISPERSION" => Some(Self::Dispersion),
            "RED_TRANS_EXP" => Some(Self::RedTransExp),
            "WLAN_PERFORMANCE" => Some(Self::WlanPerformance),
            "DN_PERFORMANCE" => Some(Self::DnPerformance),
            "PDU_SESSION_TRAFFIC" => Some(Self::PduSessionTraffic),
            "PFD_DETERMINATION" => Some(Self::PfdDetermination),
            "E2E_DATA_VOL_TRANS_TIME" => Some(Self::E2eDataVolTransTime),
            "MOVEMENT_BEHAVIOUR" => Some(Self::MovementBehaviour),
            "LOC_ACCURACY" => Some(Self::LocAccuracy),
            "RELATIVE_PROXIMITY" => Some(Self::RelativeProximity),
            "SIGNALLING_STORM" => Some(Self::SignallingStorm),
            "QOS_POLICY_ASSIST" => Some(Self::QosPolicyAssist),
            "ABNORMAL_UP_TRAFFIC" => Some(Self::AbnormalUpTraffic),
            "TRAFFIC_PATTERN" => Some(Self::TrafficPattern),
            _ => None,
        }
    }

    /// The TS 29.520 **`EventId`** token for this event, or `None` when `EventId`
    /// has no value for it (issue #175).
    ///
    /// `EventId` (`TS29520_Nnwdaf_AnalyticsInfo.yaml:939-1004`) is a DIFFERENT
    /// enumeration from `NwdafEvent`, and the difference is not cosmetic:
    ///
    /// | | `NwdafEvent` (25) | `EventId` (24) |
    /// |---|---|---|
    /// | slice load level | `SLICE_LOAD_LEVEL` | `LOAD_LEVEL_INFORMATION` |
    /// | PFD determination | `PFD_DETERMINATION` | *(absent)* |
    ///
    /// `EventId` is the type of the Nnwdaf_AnalyticsInfo `event-id` query
    /// parameter (`yaml:35-40`) and of `NwdafInfo.eventIds` in the NRF profile
    /// (`TS29510_Nnrf_NFManagement.yaml` `NwdafInfo`). `NwdafInfo` also carries a
    /// separate `nwdafEvents` member typed `NwdafEvent`, which is how an event
    /// with no `EventId` value can still be advertised — see
    /// `main.rs::build_nf_profile`.
    pub fn as_event_id(&self) -> Option<&'static str> {
        Some(match self {
            // The one token whose EventId spelling differs from its NwdafEvent
            // spelling. Getting this wrong is what made a conformant
            // `event-id=LOAD_LEVEL_INFORMATION` a 400 before #175.
            Self::SliceLoadLevel => "LOAD_LEVEL_INFORMATION",
            // Not an EventId value: PFD determination analytics are
            // subscribe/notify-only, and `AnalyticsData` has no member for them
            // either (see `analytics_data_key`).
            Self::PfdDetermination => return None,
            // Every other token is spelled identically in both enumerations.
            other => other.as_str(),
        })
    }

    /// Parse a TS 29.520 **`EventId`** token — the enumeration the
    /// Nnwdaf_AnalyticsInfo `event-id` query parameter is typed as (issue #175).
    ///
    /// Accepts exactly `EventId`'s 24 values, so `LOAD_LEVEL_INFORMATION` is
    /// recognised (it was rejected `400 INVALID_ANALYTICS_TYPE` before #175,
    /// which is the spec's own token for that API) and the two `NwdafEvent`-only
    /// spellings `SLICE_LOAD_LEVEL` / `PFD_DETERMINATION` are NOT — accepting a
    /// token the called API does not define is the mirror-image of the same
    /// confusion.
    ///
    /// The exact-inverse property (`from_event_id(as_event_id(e)) == Some(e)` for
    /// every token with an `EventId` value, and no `EventId` value maps to two
    /// tokens) is asserted by `test_event_id_and_nwdaf_event_are_distinct_enums`.
    pub fn from_event_id(s: &str) -> Option<Self> {
        match s {
            "LOAD_LEVEL_INFORMATION" => Some(Self::SliceLoadLevel),
            // Reject the NwdafEvent-only spellings on this surface.
            "SLICE_LOAD_LEVEL" | "PFD_DETERMINATION" => None,
            other => Self::from_str(other),
        }
    }

    /// G2-3: whether this event has a live collector/computation in this
    /// build (membership in [`SUPPORTED_EVENTS`], the single source of truth).
    pub fn is_supported(&self) -> bool {
        SUPPORTED_EVENTS.contains(self)
    }

    /// Whether `Nnwdaf_AnalyticsInfo` serves this event in this process: the
    /// [`SUPPORTED_EVENTS`], plus UE_MOBILITY while the `amf-mobility` feature
    /// is serving it (nextgsim#466, decided at start-up). The EventsSubscription
    /// surface keeps [`is_supported`](Self::is_supported): it has no `tgtUe`, which
    /// TS 29.520 §4.2.2.2.2 requires for UE_MOBILITY (`29520-k00.txt:3217-3221`),
    /// so it would accept a subscription it could never notify.
    pub fn is_served_by_analytics_info(&self) -> bool {
        if self.is_supported() {
            return true;
        }
        #[cfg(feature = "amf-mobility")]
        if *self == Self::UeMobility && crate::amf_mobility::serving() {
            return true;
        }
        // nextgsim#465: USER_DATA_CONGESTION from RAN cell reports, while the
        // d441a demo is active.
        #[cfg(feature = "demo-d441a-congestion-loop")]
        if *self == Self::UserDataCongestion && crate::ran_congestion::serving() {
            return true;
        }
        false
    }

    /// The per-event payload member name in a TS 29.520 `EventNotification`
    /// body, i.e. what `Nnwdaf_EventsSubscription_Notify` emits.
    ///
    /// Read off `components.schemas.EventNotification` in
    /// `TS29520_Nnwdaf_EventsSubscription.yaml` (yaml:802-966), never inferred
    /// from the token name — several are abbreviated differently from what the
    /// token suggests (`dataVlTrnsTmInfos`, `movBehavInfos`, `abnorBehavrs`).
    ///
    /// THIS IS NOT INTERCHANGEABLE WITH [`analytics_data_key`](Self::analytics_data_key)
    /// (issue #172). The two service APIs name the same analytics differently, so
    /// one shared accessor cannot be right for both — which is exactly how the
    /// pre-#172 `infos_key()` was wrong on one surface or the other for seven
    /// tokens. See `analytics_data_key` for the divergence table.
    ///
    /// Every one of the 25 `NwdafEvent` tokens maps to a distinct member here,
    /// and those 25 are exactly the payload members of `EventNotification`
    /// (its other 11 members are envelope fields: `event`, `start`, `expiry`,
    /// `timeStampGen`, `failNotifyCode`, `rvWaitTime`, `anaMetaInfo`,
    /// `accuInfo`, `cancelAccuInd`, `pauseInd`, `resumeInd`). The bijection is
    /// asserted by `test_infos_keys_match_the_spec_for_every_token`.
    pub fn notification_infos_key(&self) -> &'static str {
        match self {
            Self::NfLoad => "nfLoadLevelInfos",
            // Issue #172: NSI_LOAD_LEVEL has its OWN member; it used to share
            // SLICE_LOAD_LEVEL's, so a consumer would have looked for
            // `nsiLoadLevelInfos` and found nothing.
            Self::NsiLoadLevel => "nsiLoadLevelInfos",
            // Issue #172: singular, and an OBJECT not an array — see
            // `notification_payload_is_single_object`.
            Self::SliceLoadLevel => "sliceLoadLevelInfo",
            Self::NetworkPerformance => "nwPerfs",
            Self::UeMobility => "ueMobs",
            Self::UeCommunication => "ueComms",
            Self::QosSustainability => "qosSustainInfos",
            Self::AbnormalBehaviour => "abnorBehavrs",
            Self::ServiceExperience => "svcExps",
            Self::UserDataCongestion => "userDataCongInfos",
            Self::Dispersion => "disperInfos",
            Self::RedTransExp => "redTransInfos",
            // Issue #172: was `wlanPerfInfos`, which the yaml does not define.
            Self::WlanPerformance => "wlanInfos",
            Self::DnPerformance => "dnPerfInfos",
            // Issue #172: was `smcInfos`, which the yaml does not define.
            Self::SmCongestion => "smccExps",
            Self::PduSessionTraffic => "pduSesTrafInfos",
            Self::PfdDetermination => "pfdDetermInfos",
            Self::E2eDataVolTransTime => "dataVlTrnsTmInfos",
            Self::MovementBehaviour => "movBehavInfos",
            Self::LocAccuracy => "locAccInfos",
            Self::RelativeProximity => "relProxInfos",
            Self::SignallingStorm => "signalStormInfos",
            Self::QosPolicyAssist => "qosPolAssistInfos",
            Self::AbnormalUpTraffic => "abnormalTrafficInfos",
            Self::TrafficPattern => "trafficPatternInfos",
        }
    }

    /// The per-event payload member name in a TS 29.520 `AnalyticsData` body,
    /// i.e. what an `Nnwdaf_AnalyticsInfo` GET returns — or `None` when
    /// `AnalyticsData` defines no member for this event.
    ///
    /// Read off `components.schemas.AnalyticsData` in
    /// `TS29520_Nnwdaf_AnalyticsInfo.yaml` (yaml:212-361).
    ///
    /// WHY THIS IS A SEPARATE ACCESSOR (issue #172). The two service APIs do not
    /// agree, so the single shared `infos_key()` this replaced was necessarily
    /// wrong on one surface or the other:
    ///
    /// | token | `EventNotification` | `AnalyticsData` |
    /// |---|---|---|
    /// | `SLICE_LOAD_LEVEL` | `sliceLoadLevelInfo` (object) | `sliceLoadLevelInfos` (array) |
    /// | `QOS_POLICY_ASSIST` | `qosPolAssistInfos` | `qosPlyAsstInfos` |
    /// | `ABNORMAL_UP_TRAFFIC` | `abnormalTrafficInfos` | `abnormalTraffic` |
    /// | `PFD_DETERMINATION` | `pfdDetermInfos` | *(no member)* |
    ///
    /// `PFD_DETERMINATION` is `None` because it is not even an `EventId` value:
    /// the AnalyticsInfo API's enum has 24 tokens where `NwdafEvent` has 25, so
    /// PFD determination analytics are subscribe/notify-only. A GET for it must
    /// fail closed rather than invent a member name (see `sbi_handler`).
    ///
    /// The 24 `Some` values are exactly the payload members of `AnalyticsData`
    /// (its other 7 are envelope fields: `start`, `expiry`, `timeStampGen`,
    /// `anaMetaInfo`, `accuInfo`, `cancelAccuInd`, `suppFeat`).
    pub fn analytics_data_key(&self) -> Option<&'static str> {
        Some(match self {
            Self::NfLoad => "nfLoadLevelInfos",
            Self::NsiLoadLevel => "nsiLoadLevelInfos",
            // An ARRAY here, unlike the notify surface's singular object.
            Self::SliceLoadLevel => "sliceLoadLevelInfos",
            Self::NetworkPerformance => "nwPerfs",
            Self::UeMobility => "ueMobs",
            Self::UeCommunication => "ueComms",
            Self::QosSustainability => "qosSustainInfos",
            Self::AbnormalBehaviour => "abnorBehavrs",
            Self::ServiceExperience => "svcExps",
            Self::UserDataCongestion => "userDataCongInfos",
            Self::Dispersion => "disperInfos",
            Self::RedTransExp => "redTransInfos",
            Self::WlanPerformance => "wlanInfos",
            Self::DnPerformance => "dnPerfInfos",
            Self::SmCongestion => "smccExps",
            Self::PduSessionTraffic => "pduSesTrafInfos",
            Self::E2eDataVolTransTime => "dataVlTrnsTmInfos",
            Self::MovementBehaviour => "movBehavInfos",
            Self::LocAccuracy => "locAccInfos",
            Self::RelativeProximity => "relProxInfos",
            Self::SignallingStorm => "signalStormInfos",
            // Differs from the notify surface's `qosPolAssistInfos`.
            Self::QosPolicyAssist => "qosPlyAsstInfos",
            // Differs from the notify surface's `abnormalTrafficInfos`.
            Self::AbnormalUpTraffic => "abnormalTraffic",
            Self::TrafficPattern => "trafficPatternInfos",
            // Not an `EventId` value: no AnalyticsData member exists.
            Self::PfdDetermination => return None,
        })
    }

    /// Whether this event's `EventNotification` payload is a SINGLE object
    /// rather than an array (issue #172).
    ///
    /// True only for `SLICE_LOAD_LEVEL`, whose notify member
    /// `sliceLoadLevelInfo` is a bare `SliceLoadLevelInformation`
    /// (`TS29520_Nnwdaf_EventsSubscription.yaml:835-836`) while every other
    /// payload member — including its own `AnalyticsData` counterpart
    /// `sliceLoadLevelInfos` — is a `minItems: 1` array. This is a *shape*
    /// difference, not just a name, so it cannot be handled by the key alone.
    pub fn notification_payload_is_single_object(&self) -> bool {
        matches!(self, Self::SliceLoadLevel)
    }
}

// ── durable representation (issue #66/#192) ─────────────────────────────────
//
// `AnalyticsId` reaches the durable snapshot through `EventSubscription.event`
// and `MlProvSubscription.ml_events`, so THIS CODEC IS A COMPATIBILITY SURFACE,
// not boilerplate: `StateStore` refuses to overwrite a snapshot it cannot parse
// (#190), so changing the representation between builds makes nwdafd FAIL
// STARTUP after an upgrade rather than reset quietly.
//
// Two decisions, both deliberate:
//
// 1. The token is the **TS 29.520 spelling** (`NF_LOAD`), never the Rust variant
//    name (`NfLoad`). The spec text is the stable contract; the Rust identifier
//    is ours to rename, and renaming one has no business invalidating an
//    operator's snapshot.
//
// 2. It DELEGATES to `as_str`/`from_str` instead of carrying 25
//    `#[serde(rename = "…")]` attributes. Attributes would be a second copy of
//    the token table with nothing to catch it drifting from the wire codec —
//    `test_analytics_id_token_round_trip` only exercises `as_str`/`from_str`.
//    Delegating makes the on-disk token definitionally the wire token, so the
//    existing yaml-pinned test guards the snapshot too.
//
// `as_str` (`NwdafEvent`) rather than `as_event_id` (`EventId`): the latter is
// partial — `PFD_DETERMINATION` has no `EventId` spelling and so could not be
// encoded at all — and both persisted sites are typed `NwdafEvent` upstream.
impl serde::Serialize for AnalyticsId {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> serde::Deserialize<'de> for AnalyticsId {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let token = <String as serde::Deserialize>::deserialize(deserializer)?;
        Self::from_str(&token).ok_or_else(|| {
            serde::de::Error::custom(format!("{token:?} is not a TS 29.520 NwdafEvent token"))
        })
    }
}

/// TS 29.520 `NotificationMethod` — how the consumer is notified for an event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotificationMethod {
    /// `PERIODIC` — notify once per reporting period.
    Periodic,
    /// `THRESHOLD` — notify when a threshold is crossed.
    ///
    /// Threshold evaluation itself is deferred (remediation item nwafd-07); the
    /// dispatcher currently fires periodically regardless of method. The value
    /// is parsed and carried so the evaluation pass can be added without a
    /// wire-surface change.
    Threshold,
}

impl NotificationMethod {
    pub fn from_wire(s: &str) -> Option<Self> {
        match s {
            "PERIODIC" => Some(Self::Periodic),
            "THRESHOLD" => Some(Self::Threshold),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Periodic => "PERIODIC",
            Self::Threshold => "THRESHOLD",
        }
    }
}

/// Durable representation: the TS 29.520 token, emitted by the same codec the
/// wire uses. Same reasoning as [`AnalyticsId`]'s impl above — see that comment
/// before changing either.
impl serde::Serialize for NotificationMethod {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> serde::Deserialize<'de> for NotificationMethod {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let token = <String as serde::Deserialize>::deserialize(deserializer)?;
        Self::from_wire(&token).ok_or_else(|| {
            serde::de::Error::custom(format!(
                "{token:?} is not a TS 29.520 NotificationMethod token"
            ))
        })
    }
}

/// TS 29.520 `MatchingDirection` — the direction in which a measured analytic
/// must cross a threshold for a `THRESHOLD` event to fire (nwafd-07).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MatchingDirection {
    /// `ASCENDING` — fire when the value rises to/above the threshold.
    Ascending,
    /// `DESCENDING` — fire when the value falls to/below the threshold.
    Descending,
    /// `CROSSED` — fire when the value crosses the threshold in either
    /// direction relative to the previously observed value.
    Crossed,
}

impl MatchingDirection {
    pub fn from_wire(s: &str) -> Option<Self> {
        match s {
            "ASCENDING" => Some(Self::Ascending),
            "DESCENDING" => Some(Self::Descending),
            "CROSSED" => Some(Self::Crossed),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Ascending => "ASCENDING",
            Self::Descending => "DESCENDING",
            Self::Crossed => "CROSSED",
        }
    }
}

/// One entry of TS 29.520 `NnwdafEventsSubscription.eventSubscriptions[]`
/// (`EventSubscription`).
///
/// PERSISTED (issue #66/#192). When adding a field, give it `#[serde(default)]`
/// unless a record without it is genuinely unusable: `restore_from` skips
/// malformed records individually, so a newly-required member silently drops
/// EVERY subscription written by the previous build.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct EventSubscription {
    /// The analytics event (`event`, NwdafEvent).
    pub event: AnalyticsId,
    /// `notificationMethod` (PERIODIC / THRESHOLD); `None` = unspecified.
    #[serde(default)]
    pub notification_method: Option<NotificationMethod>,
    /// `repetitionPeriod` in seconds.
    #[serde(default)]
    pub rep_period_secs: Option<u64>,
    /// Load-level threshold (`loadLevelThreshold` / `nfLoadLvlThds`), carried
    /// for the deferred THRESHOLD evaluation (nwafd-07); not yet evaluated.
    #[serde(default)]
    pub load_level_threshold: Option<u64>,
    /// Additional `nfLoadLvlThds[]` entries beyond the first (issue #108).
    ///
    /// TS 29.520 `EventSubscription.nfLoadLvlThds` is a LIST of `ThresholdLevel`
    /// and a THRESHOLD notification fires when any of them is crossed. Only
    /// `[0]` used to be read. Kept as an overflow list beside the existing
    /// scalar rather than replacing it, so the many call sites and tests that
    /// read `load_level_threshold` for the primary threshold keep working;
    /// [`Self::load_level_thresholds`] is the accessor evaluation should use.
    #[serde(default)]
    pub extra_load_level_thresholds: Vec<u64>,
    /// `matchingDir` (ASCENDING / DESCENDING / CROSSED), carried for nwafd-07.
    ///
    /// Persisted as the received string, which is why [`MatchingDirection`] is
    /// NOT part of the durable tree and needs no codec of its own.
    #[serde(default)]
    pub matching_dir: Option<String>,
    /// Per-event slice filters (`snssais`).
    #[serde(default)]
    pub snssais: Vec<SNssai>,
    /// Per-event NF-instance filter (`nfInstanceIds`, TS 29.520
    /// `EventSubscription`); empty = no filter (G2-1).
    #[serde(default)]
    pub nf_instance_ids: Vec<String>,
    /// Per-event NF-type filter (`nfTypes`, TS 29.520 `EventSubscription`);
    /// empty = no filter (G2-1).
    #[serde(default)]
    pub nf_types: Vec<String>,
    /// `nfSetIds`; empty = no filter (#2892).
    #[serde(default)]
    pub nf_set_ids: Vec<String>,
    /// `tgtUe` as received. It limits nothing here: what would is refused (#2892).
    #[serde(default)]
    pub tgt_ue: Option<serde_json::Value>,
    /// `extraReportReq` as received; its analytics target period is taken anew for each
    /// report (#2885).
    #[serde(default)]
    pub extra_report_req: Option<serde_json::Value>,
}

impl EventSubscription {
    /// A bare periodic subscription to a single event, used by the convenience
    /// [`AnalyticsSubscription::new`] constructor and by tests.
    pub fn periodic(event: AnalyticsId) -> Self {
        Self {
            event,
            notification_method: Some(NotificationMethod::Periodic),
            rep_period_secs: None,
            load_level_threshold: None,
            extra_load_level_thresholds: Vec::new(),
            matching_dir: None,
            snssais: Vec::new(),
            nf_instance_ids: Vec::new(),
            nf_types: Vec::new(),
            nf_set_ids: Vec::new(),
            tgt_ue: None,
            extra_report_req: None,
        }
    }

    /// The parsed `matchingDir` (nwafd-07). When it is omitted "the default value is
    /// CROSSED" (TS 29.520 Table 5.1.6.2.3-1); an unknown token is taken as such.
    pub fn matching_direction(&self) -> MatchingDirection {
        self.matching_dir
            .as_deref()
            .and_then(MatchingDirection::from_wire)
            .unwrap_or(MatchingDirection::Crossed)
    }

    /// Every configured load-level threshold, primary first (issue #108).
    ///
    /// THRESHOLD evaluation must consider all of `nfLoadLvlThds[]`, not just the
    /// first entry, so this is the accessor the dispatcher uses.
    pub fn load_level_thresholds(&self) -> Vec<u64> {
        self.load_level_threshold
            .into_iter()
            .chain(self.extra_load_level_thresholds.iter().copied())
            .collect()
    }
}

/// Key for the THRESHOLD edge-detection state: one previous level per
/// `(subscription, event, NF instance)`.
///
/// The instance is part of the key (issue #108) because thresholds are evaluated
/// per reported instance. Without it, two instances of the same NF type sharing a
/// subscription would overwrite each other's previous level and
/// `ASCENDING`/`DESCENDING` would fire or suppress on the wrong history.
fn event_level_key(subscription_id: &str, event: AnalyticsId, nf_instance_id: &str) -> String {
    format!(
        "{subscription_id}\u{1f}{}\u{1f}{nf_instance_id}",
        event.as_str()
    )
}

/// A level that was compared with thresholds: event, NF instance, level.
pub type SeenLevel = (AnalyticsId, String, f64);

/// The subscription an [`event_level_key`] belongs to.
fn event_level_subscription(key: &str) -> &str {
    key.split('\u{1f}').next().unwrap_or(key)
}

/// How many of `subs` have not ended.
fn live_subscriptions(subs: &HashMap<String, AnalyticsSubscription>) -> usize {
    subs.values()
        .filter(|s| s.termination_cause().is_none())
        .count()
}

/// S-NSSAI (Single Network Slice Selection Assistance Information)
///
/// PERSISTED (issue #66/#192). The field names are already the TS 29.571
/// spelling, so the derive emits `{"sst": .., "sd": ..}` with no renames. `sd`
/// stays a `u32` rather than the wire's hex string: a snapshot is not a wire
/// surface, and the integer is lossless.
#[derive(Debug, Clone, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct SNssai {
    /// Slice/Service Type (SST)
    pub sst: u8,
    /// Slice Differentiator (SD) - optional 24-bit value
    #[serde(default)]
    pub sd: Option<u32>,
}

impl SNssai {
    /// TS 29.571 `Snssai`: `sd` is six hexadecimal digits, and left out without one.
    pub fn to_wire(&self) -> serde_json::Value {
        match self.sd {
            Some(sd) => serde_json::json!({ "sst": self.sst, "sd": format!("{sd:06x}") }),
            None => serde_json::json!({ "sst": self.sst }),
        }
    }
}

impl Default for SNssai {
    fn default() -> Self {
        Self { sst: 1, sd: None }
    }
}

/// Analytics subscription (TS 29.520 `NnwdafEventsSubscription`).
///
/// A single subscription record may carry multiple events via
/// [`events`](Self::events), matching the spec `eventSubscriptions[]` array.
///
/// PERSISTED (issue #66/#192) — see [`EventSubscription`] for the rule on
/// adding a field. `subscription_id`, `notification_uri`, `expiry`, `active` and
/// `notification_correlation_id` are deliberately NOT defaulted: a record
/// missing any of them cannot serve the consumer that created it (the
/// correlation ID is echoed in every Notify body), so skipping it is the honest
/// outcome.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct AnalyticsSubscription {
    /// Unique subscription ID
    pub subscription_id: String,
    /// Per-event subscriptions (`eventSubscriptions[]`, minItems 1).
    pub events: Vec<EventSubscription>,
    /// Target SUPI (for UE-specific analytics)
    #[serde(default)]
    pub target_supi: Option<String>,
    /// Target S-NSSAI (for slice-specific analytics)
    #[serde(default)]
    pub target_snssai: Option<SNssai>,
    /// Event tokens the consumer asked for that are outside the TS 29.520
    /// `NwdafEvent` enumeration entirely (issue #108).
    ///
    /// Carried rather than rejected: the enumeration's yaml `anyOf` includes a
    /// free-form string alternative expressly for forward compatibility, so a
    /// consumer requesting a newer analytics type must still get the events it
    /// *is* entitled to. These surface per-event in `failEventReports`.
    #[serde(default)]
    pub unknown_events: Vec<String>,
    /// Notification URI for analytics reports (`notificationURI`)
    pub notification_uri: String,
    /// Subscription expiry time (Unix timestamp); `u64::MAX` is no time limit.
    pub expiry: u64,
    /// Subscription active flag
    pub active: bool,
    /// Notification correlation ID (`notifCorrId`, echoed in every Notify body)
    pub notification_correlation_id: String,
    /// The period of the events that have none of their own (None = once). A request
    /// always gives one; this is for a record of an older state file.
    pub repetition_period_secs: Option<u64>,
    /// Unix timestamp of the last successfully dispatched notification.
    #[serde(default)]
    pub last_notification_time: Option<u64>,
    /// When each event, by its place in `events`, was last reported (#2881).
    #[serde(default)]
    pub event_reports: std::collections::BTreeMap<usize, u64>,
    /// `evtReq`, whose method and period go before those of the events.
    #[serde(default)]
    pub evt_req: crate::reporting::EvtReq,
    /// #2891: notifications that failed since the last one that did not.
    #[serde(skip)]
    pub backoff: crate::reporting::Backoff,
    /// Changes with each PUT.
    #[serde(skip)]
    pub revision: u64,
    /// `evtReq.maxReportNbr` (TS 29.523 `ReportingInformation`): stop after this
    /// many notifications. `None` = unlimited (issue #108).
    #[serde(default)]
    pub max_report_nbr: Option<u64>,
    /// Notifications successfully dispatched so far, counted against
    /// [`Self::max_report_nbr`].
    #[serde(default)]
    pub reports_sent: u64,
    /// Set once a termination notification carrying `termCause` has been sent,
    /// so it is emitted exactly once (issue #108).
    ///
    /// Only read, from a state file written before #2878: such a subscription is
    /// not restored. Now it is removed once the notice is dealt with.
    #[serde(default)]
    pub termination_notified: bool,
    /// How many termination notices the consumer did not take (#2878).
    #[serde(default)]
    pub termination_tries: u32,
    /// #1865: the verified NF Instance ID of the consumer that created this
    /// subscription, the only one that may update or delete it (TS 33.501
    /// §13.4.1). `None` when created with no verified identity (`dev`) or
    /// restored from a state file written before #1865.
    #[serde(default)]
    pub owner: Option<String>,
}

/// TS 29.520 `TerminationCause` — why the NWDAF stopped reporting.
///
/// Before issue #108 a subscription simply vanished from
/// `get_all_active_subscriptions` when its bespoke `expiryTime` passed, with no
/// notification at all: a consumer could not tell a deliberate termination from
/// a lost subscription, so it could not re-subscribe deterministically.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TerminationCause {
    /// The monitoring duration (`evtReq.monDur`) elapsed.
    MonitoringDurationExpiry,
    /// The requested number of reports (`evtReq.maxReportNbr`) was reached.
    MaxNumberOfReportsReached,
}

impl TerminationCause {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::MonitoringDurationExpiry => "MONITORING_DURATION_EXPIRY",
            Self::MaxNumberOfReportsReached => "MAX_NUMBER_OF_REPORTS_REACHED",
        }
    }
}

impl AnalyticsSubscription {
    /// Convenience constructor for a single-event, periodic subscription.
    pub fn new(
        subscription_id: String,
        analytics_id: AnalyticsId,
        notification_uri: String,
        expiry: u64,
    ) -> Self {
        Self::new_with_events(
            subscription_id,
            vec![EventSubscription::periodic(analytics_id)],
            notification_uri,
            expiry,
        )
    }

    /// Full constructor carrying the parsed `eventSubscriptions[]`.
    pub fn new_with_events(
        subscription_id: String,
        events: Vec<EventSubscription>,
        notification_uri: String,
        expiry: u64,
    ) -> Self {
        let notification_correlation_id = format!("corr-{}", uuid::Uuid::new_v4());
        Self {
            subscription_id,
            events,
            target_supi: None,
            target_snssai: None,
            unknown_events: Vec::new(),
            notification_uri,
            expiry,
            active: true,
            notification_correlation_id,
            repetition_period_secs: Some(60),
            last_notification_time: None,
            event_reports: std::collections::BTreeMap::new(),
            evt_req: crate::reporting::EvtReq::default(),
            backoff: crate::reporting::Backoff::default(),
            revision: 0,
            max_report_nbr: None,
            reports_sent: 0,
            termination_notified: false,
            termination_tries: 0,
            owner: None,
        }
    }

    /// Returns true if any event in this subscription matches `analytics_id`.
    pub fn covers(&self, analytics_id: AnalyticsId) -> bool {
        self.events.iter().any(|e| e.event == analytics_id)
    }

    pub fn with_target_supi(mut self, supi: String) -> Self {
        self.target_supi = Some(supi);
        self
    }

    pub fn with_target_snssai(mut self, snssai: SNssai) -> Self {
        self.target_snssai = Some(snssai);
        self
    }

    pub fn is_expired(&self) -> bool {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("value expected")
            .as_secs();
        now > self.expiry
    }

    /// Why this subscription should stop reporting, or `None` while it is live
    /// (issue #108).
    ///
    /// Both causes are checked here rather than at the two former call sites so
    /// `is_due_for_notification` and the dispatcher's termination pass cannot
    /// disagree about whether a subscription is finished.
    pub fn termination_cause(&self) -> Option<TerminationCause> {
        if self
            .max_report_nbr
            .is_some_and(|max| self.reports_sent >= max)
            || (self.evt_req.notif_method == Some(crate::reporting::EvtNotifMethod::OneTime)
                && self.reports_sent > 0)
        {
            return Some(TerminationCause::MaxNumberOfReportsReached);
        }
        if self.is_expired() {
            return Some(TerminationCause::MonitoringDurationExpiry);
        }
        None
    }

    /// Whether something of this subscription may be reported now: it is active, has
    /// not ended, waits for no retry, and has an event that is due (`crate::reporting`).
    pub fn is_due_for_notification(&self) -> bool {
        let now = unix_now();
        self.active
            && self.termination_cause().is_none()
            && !self.backoff.waits(now)
            && (0..self.events.len()).any(|i| self.event_is_due(i, now))
    }
}

/// Seconds of the epoch.
pub fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or(std::time::Duration::ZERO)
        .as_secs()
}

/// Stored Nnwdaf_MLModelProvision subscription (TS 29.520 `NwdafMLModelProvSubsc`).
///
/// nwafd-05: the bespoke REST `/models` registry was removed in favour of the
/// spec Subscribe/Notify resource. A consumer (e.g. an AnLF) subscribes for ML
/// model availability for one or more `NwdafEvent`s; the NWDAF delivers an
/// `NwdafMLModelProvNotif` callback carrying the model file address(es).
///
/// PERSISTED (issue #66/#192) — see [`EventSubscription`] for the rule on adding
/// a field. `notified` and `delivered_sha256` are persisted because they are
/// what stops a delivered model being re-POSTed to every consumer after every
/// restart.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct MlProvSubscription {
    /// Unique subscription ID (`{subscriptionId}` in the resource URI).
    pub subscription_id: String,
    /// Consumer callback URI (`notifUri`, mandatory).
    pub notif_uri: String,
    /// Notification correlation ID (`notifCorreId`, optional — spec casing).
    #[serde(default)]
    pub notif_corr_id: Option<String>,
    /// Subscribed ML events (`mLEventSubscs[].mLEvent`, minItems 1).
    pub ml_events: Vec<AnalyticsId>,
    /// Whether a "model available" callback has been dispatched at least once.
    /// Kept for snapshots written before `delivered_sha256` existed.
    #[serde(default)]
    pub notified: bool,
    /// The sha256 of the model version this consumer was last notified of
    /// (nextgsim#468). The subscription is pending while this is not the active
    /// version's, so a new model is notified once per subscription
    /// (TS 23.288 §6.2E.2 step 13).
    #[serde(default)]
    pub delivered_sha256: Option<String>,
    /// The negotiated `suppFeats` (TS 29.500 §6.6.2), when the consumer sent
    /// one (nextgsim#468).
    #[serde(default)]
    pub supp_feats: Option<String>,
    /// `mlEvRepCon.mlAccuracyThreshold` per event, kept with ModelProvisionExt.
    #[serde(default)]
    pub accuracy_thresholds: Vec<crate::ml_service::EventAccuracyThreshold>,
    /// The subscribing NWDAF's instance id, from its `User-Agent:
    /// NWDAF-<nfInstanceId>` (TS 29.500 Table 5.2.2.2-1), when it sent one
    /// (nextgsim#468: the threshold of the AnLF that registers a model).
    #[serde(default)]
    pub consumer_id: Option<String>,
    /// #1865: the verified NF Instance ID of the consumer that created this
    /// subscription, the only one that may update or delete it. Never the
    /// self-declared `User-Agent` ([`Self::consumer_id`]). `None` when created
    /// with no verified identity (`dev`) or restored from before #1865.
    #[serde(default)]
    pub owner: Option<String>,
    /// `mlEvRepCon.modelMetric`, kept with FederatedLearning (nextgsim#482):
    /// the FL server gives its clients the same metric (TS 23.288 §6.2C.2.2
    /// NOTE 1). Not written when absent, so a snapshot is as before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_metric: Option<String>,
}

impl MlProvSubscription {
    pub fn new(
        subscription_id: String,
        notif_uri: String,
        notif_corr_id: Option<String>,
        ml_events: Vec<AnalyticsId>,
    ) -> Self {
        Self {
            subscription_id,
            notif_uri,
            notif_corr_id,
            ml_events,
            notified: false,
            delivered_sha256: None,
            supp_feats: None,
            accuracy_thresholds: Vec::new(),
            consumer_id: None,
            owner: None,
            model_metric: None,
        }
    }

    /// A subscription from a parsed `NwdafMLModelProvSubsc`.
    pub fn from_parsed(
        subscription_id: String,
        parsed: crate::ml_service::ParsedMlProvSubsc,
    ) -> Self {
        let mut sub = Self::new(
            subscription_id,
            parsed.notif_uri,
            parsed.notif_corr_id,
            parsed.ml_events,
        );
        sub.supp_feats = parsed.supp_feats;
        sub.accuracy_thresholds = parsed.accuracy_thresholds;
        sub.model_metric = parsed.model_metric;
        sub
    }

    /// Whether this subscription negotiated ModelProvisionExt (feature 4).
    pub fn model_provision_ext(&self) -> bool {
        self.supp_feats.as_deref().is_some_and(|f| {
            crate::ml_service::supp_feats_has(f, crate::ml_service::FEATURE_MODEL_PROVISION_EXT)
        })
    }
}

/// State of the NWDAF's own Nnrf_NFManagement NFStatusSubscribe subscription
/// at the NRF (TS 29.510 §5.2.2.5) — the G2-1 NF_LOAD data-collection channel.
#[derive(Debug, Clone)]
pub struct NrfStatusSubscription {
    /// NRF-assigned `subscriptionId`.
    pub subscription_id: String,
    /// Absolute expiry (Unix seconds) parsed from the NRF's `validityTime`,
    /// when the NRF returned one. `None` = no expiry communicated.
    pub validity_unix: Option<u64>,
}

/// Where the G2-1 NRF collector subscribes and where the NRF must deliver
/// NFStatusNotify callbacks. Set once at startup by `main()`; read by the
/// dispatcher tick for (re-)subscription.
#[derive(Debug, Clone)]
pub struct NrfCollectorConfig {
    /// NRF base URI (e.g., `http://127.0.0.1:7777`).
    pub nrf_uri: String,
    /// Our absolute `nfStatusNotificationUri` callback.
    pub callback_uri: String,
}

// #233: a `DataSource` registry used to live here -- the struct plus
// `add_data_source`, `get_data_sources`, `data_source_count` and the
// `data_sources` map. It was dead: `add_data_source` had NO caller at all, so
// `data_sources` was always empty and the two readers could only ever report
// nothing. Removed rather than left as ~40 lines that read as a working
// data-source inventory and would keep attracting fixes that cannot matter.
//
// Two details the issue got slightly wrong, both in the direction of it being
// MORE dead than reported. #233 says the grep hits are "its definitions and its
// own tests"; there were no tests — the five definitions were the only references
// in the crate, which is why deleting them needed no test changes. And
// `get_data_sources` ended in `.expect("value expected")` where every sibling
// reader uses `unwrap_or`, so a poisoned lock would have PANICKED the NWDAF on a
// read of a map that was structurally always empty.
//
// The pre-check #233 asked for came out clean: nothing claims an inventory this
// was meant to feed. `build_nf_profile` never mentioned data sources, and the two
// docs-book pages that say "data source" (`concepts/ai-stack.md:63`,
// `configuration/nwdaf.md:73`) describe the G2-1 NRF collector -- "the only data
// source is the NRF's view of NF load" -- which is `nrf_collector.rs` and is
// untouched here. Wiring a producer instead would have been a feature, and #233
// says so: it would need its own issue rather than a silent expansion of this one.
// It was also correctly EXCLUDED from #192's snapshot, since persisting it would
// have snapshotted nothing.

/// Why durable state could not be loaded (issue #66/#192).
#[derive(Debug, thiserror::Error)]
pub enum NwdafStateError {
    /// The snapshot file itself could not be read or parsed.
    #[error(transparent)]
    Store(#[from] nextgcore_core::state_store::StateStoreError),
    /// The snapshot was written by a newer build.
    ///
    /// Refused rather than partially restored: restoring only the members this
    /// build recognises and then persisting would rewrite a newer-format file in
    /// the older format, destroying the parts it could not read. That is the same
    /// data-loss shape [`nextgcore_core::state_store`] exists to prevent, reached
    /// by downgrade instead of by corruption.
    #[error(
        "state file {path} was written by a newer nwdafd (snapshot version {found}; this build \
         understands {supported}). Refusing to restore or overwrite it — persisting in the older \
         format would discard what this build cannot read. Run the newer build, or move the file \
         aside to start fresh."
    )]
    UnsupportedVersion {
        path: std::path::PathBuf,
        found: u64,
        supported: u64,
    },
}

/// NWDAF Context - main context structure
pub struct NwdafContext {
    /// NF instance ID
    pub nf_instance_id: String,
    /// Analytics subscriptions (subscription_id -> subscription)
    analytics_subscriptions: RwLock<HashMap<String, AnalyticsSubscription>>,
    /// Nnwdaf_MLModelProvision subscriptions (subscription_id -> subscription)
    ml_prov_subscriptions: RwLock<HashMap<String, MlProvSubscription>>,
    /// Last observed analytic level per `(subscription_id, event)`, keyed
    /// `"{sub_id}\u{1f}{EVENT_TOKEN}"`. Drives THRESHOLD edge detection
    /// (nwafd-07) so `CROSSED`/`ASCENDING`/`DESCENDING` can compare against the
    /// previous value rather than re-firing on every cycle.
    event_levels: RwLock<HashMap<String, f64>>,
    /// #2896: counts the load samples, so that thresholds are looked at after each.
    load_samples: AtomicU64,
    /// #2894: which NFs the NRF notified of while their profiles are read.
    pub(crate) nrf_reads: crate::nrf_collector::NrfReads,
    /// Data sources (nf_instance_id -> source)
    /// The analytics engine (G2-1): sample store + computation, shared by the
    /// Nnwdaf_AnalyticsInfo handler, the notification dispatcher and the NRF
    /// NFStatusNotify ingestion path so samples actually accumulate.
    ///
    /// LOCK ORDER (nf-context-lock-deadlocks): always take the outer context
    /// `RwLock` (read) FIRST, then this `Mutex` — never the reverse.
    engine: Mutex<AnalyticsEngine>,
    /// Our own NFStatusSubscribe subscription at the NRF (G2-1), if active.
    nrf_status_subscription: RwLock<Option<NrfStatusSubscription>>,
    /// NRF collector configuration (G2-1), set by `main()` at startup.
    nrf_collector_config: RwLock<Option<NrfCollectorConfig>>,
    /// This NF's own SBI base URI (e.g. `http://10.0.0.5:7777`), set by `main()`
    /// at startup from the bound address.
    ///
    /// Needed because `Nnwdaf_MLModelProvision` notifies consumers of a model
    /// URL that must resolve back to *this* NF (issue #109); the placeholder it
    /// replaced was a hardcoded `http://nwdaf/...` that nothing served.
    sbi_base_uri: RwLock<Option<String>>,
    /// The MTLF's provisioned model versions (nextgsim#468), following the
    /// active predictor. LOCK ORDER: taken after `engine` is RELEASED, never
    /// while holding it.
    model_store: Mutex<crate::model_store::ModelStore>,
    /// The FL server, if this NWDAF runs one (nextgsim#482). It is told of every
    /// change of the ML-provision subscriptions, with only the outer lock held.
    #[cfg(feature = "hfl")]
    fl_server: std::sync::OnceLock<std::sync::Arc<crate::fl::server::Server>>,
    /// #2893: set when the analytics of a UE need the consent of its user.
    #[cfg(feature = "amf-mobility")]
    consent_gate: std::sync::OnceLock<Arc<crate::user_consent::ConsentGate>>,
    /// Next internal ID generator
    next_id: AtomicUsize,
    /// Maximum subscriptions
    max_subscriptions: usize,
    /// Context initialized flag
    initialized: AtomicBool,
    /// Durable snapshot of the two subscription maps plus the THRESHOLD edge
    /// state (issue #66/#192). Disabled unless a state file is configured, in
    /// which case the memory-only behaviour is byte-identical to before.
    ///
    /// `StateStore` rather than the `read_snapshot`/`write_snapshot` free
    /// functions: it enforces "never overwrite a snapshot you could not read"
    /// internally, and a new adopter has no reason to take that obligation on
    /// manually.
    state: nextgcore_core::state_store::StateStore,
    /// Set by the mutators whose persist is DEFERRED to the end of the
    /// dispatcher tick (see [`NwdafContext::flush_state_if_dirty`]); cleared by
    /// any write of the snapshot.
    dirty: AtomicBool,
    /// Bounded ISAC sensing-result store (issue #16, non-normative 6G).
    /// LOCK ORDER (nf-context-lock-deadlocks): outer context RwLock (read)
    /// FIRST, then only this lock — never while holding another interior lock.
    #[cfg(feature = "sensing")]
    sensing_results: RwLock<VecDeque<nextgcore_proto::SensingResult>>,
    /// NF-owned event broker for `SbiEventCategory::Isac` publications
    /// (issue #16). Same lock-order rule as `sensing_results`.
    #[cfg(feature = "sensing")]
    event_broker: Mutex<nextgcore_sbi::pubsub::EventBroker>,
    /// Running total of ingested sensing results — the value behind the
    /// `nextgcore_metrics::ai_native::ISAC_SENSING_RESULTS` counter.
    #[cfg(feature = "sensing")]
    sensing_ingested_total: AtomicU64,
}

impl NwdafContext {
    pub fn new(nf_instance_id: String) -> Self {
        Self {
            nf_instance_id,
            analytics_subscriptions: RwLock::new(HashMap::new()),
            ml_prov_subscriptions: RwLock::new(HashMap::new()),
            event_levels: RwLock::new(HashMap::new()),
            load_samples: AtomicU64::new(0),
            nrf_reads: Default::default(),
            engine: Mutex::new(AnalyticsEngine::new()),
            nrf_status_subscription: RwLock::new(None),
            nrf_collector_config: RwLock::new(None),
            sbi_base_uri: RwLock::new(None),
            model_store: Mutex::new(crate::model_store::ModelStore::new()),
            #[cfg(feature = "hfl")]
            fl_server: std::sync::OnceLock::new(),
            #[cfg(feature = "amf-mobility")]
            consent_gate: std::sync::OnceLock::new(),
            next_id: AtomicUsize::new(1),
            max_subscriptions: 0,
            initialized: AtomicBool::new(false),
            state: nextgcore_core::state_store::StateStore::disabled(),
            dirty: AtomicBool::new(false),
            #[cfg(feature = "sensing")]
            sensing_results: RwLock::new(VecDeque::new()),
            #[cfg(feature = "sensing")]
            event_broker: Mutex::new(nextgcore_sbi::pubsub::EventBroker::new()),
            #[cfg(feature = "sensing")]
            sensing_ingested_total: AtomicU64::new(0),
        }
    }

    #[cfg(feature = "amf-mobility")]
    pub(crate) fn set_consent_gate(&self, gate: Arc<crate::user_consent::ConsentGate>) {
        let _ = self.consent_gate.set(gate);
    }

    /// `None` when no consent is required.
    #[cfg(feature = "amf-mobility")]
    pub(crate) fn consent_gate(&self) -> Option<Arc<crate::user_consent::ConsentGate>> {
        self.consent_gate.get().cloned()
    }

    pub fn init(&mut self, max_subscriptions: usize) {
        if self.initialized.load(Ordering::SeqCst) {
            return;
        }
        self.max_subscriptions = max_subscriptions;
        self.initialized.store(true, Ordering::SeqCst);
        log::info!(
            "NWDAF context initialized: instance={}, max_subscriptions={}",
            self.nf_instance_id,
            max_subscriptions
        );
    }

    /// Bounded ISAC store capacity (issue #16); matches the ~100-sample house
    /// style of `AnalyticsEngine::MAX_SAMPLES`.
    #[cfg(feature = "sensing")]
    const MAX_SENSING_RESULTS: usize = 100;

    /// Ingest one sensing result into the bounded ring buffer and return the
    /// running ingest total (the `ISAC_SENSING_RESULTS` metric value).
    #[cfg(feature = "sensing")]
    pub fn push_sensing_result(&self, result: nextgcore_proto::SensingResult) -> u64 {
        let mut buf = self
            .sensing_results
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        while buf.len() >= Self::MAX_SENSING_RESULTS {
            buf.pop_front();
        }
        buf.push_back(result);
        // Counter bumped while the buffer lock is held so sensing_snapshot()
        // can never observe a pushed result alongside a stale total.
        self.sensing_ingested_total.fetch_add(1, Ordering::SeqCst) + 1
    }

    /// Snapshot of the sensing store: (total ingested, buffered count,
    /// latest result if any).
    #[cfg(feature = "sensing")]
    pub fn sensing_snapshot(&self) -> (u64, usize, Option<nextgcore_proto::SensingResult>) {
        let buf = self
            .sensing_results
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        // Counter read while the buffer lock is held — pairs with the locked
        // increment in push_sensing_result for a consistent view.
        let total = self.sensing_ingested_total.load(Ordering::SeqCst);
        (total, buf.len(), buf.back().cloned())
    }

    /// Publish an `SbiEventCategory::Isac` event on the NF-owned broker and
    /// return the number of matched subscribers.
    #[cfg(feature = "sensing")]
    pub fn publish_isac_event(&self, event_type: &str, payload: String) -> usize {
        let mut broker = self
            .event_broker
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let event = nextgcore_sbi::SbiEvent::new(
            broker.alloc_event_id(),
            nextgcore_sbi::SbiEventCategory::Isac,
            event_type,
            self.nf_instance_id.clone(),
            payload,
        );
        broker.publish(&event).len()
    }

    /// Access the NF-owned event broker (tests/introspection).
    #[cfg(feature = "sensing")]
    pub fn lock_event_broker(&self) -> MutexGuard<'_, nextgcore_sbi::pubsub::EventBroker> {
        self.event_broker
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub fn fini(&mut self) {
        if !self.initialized.load(Ordering::SeqCst) {
            return;
        }
        // The reports since the last tick.
        self.flush_state_if_dirty();
        // Issue #66/#192: DISABLE the store before clearing anything. `fini`
        // empties every map, and the notification dispatcher is a detached task
        // that can tick during shutdown — so a persist reached afterwards would
        // write an empty snapshot over a good one and lose every subscription.
        // Disabling makes `persist` a no-op, which is the only ordering that
        // cannot lose data regardless of what runs next.
        self.state = nextgcore_core::state_store::StateStore::disabled();
        self.dirty.store(false, Ordering::SeqCst);
        #[cfg(feature = "sensing")]
        {
            let mut buf = self
                .sensing_results
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            buf.clear();
            drop(buf);
            self.sensing_ingested_total.store(0, Ordering::SeqCst);
        }
        if let Ok(mut subs) = self.analytics_subscriptions.write() {
            subs.clear();
        }
        if let Ok(mut subs) = self.ml_prov_subscriptions.write() {
            subs.clear();
        }
        if let Ok(mut levels) = self.event_levels.write() {
            levels.clear();
        }
        if let Ok(engine) = self.engine.get_mut() {
            *engine = AnalyticsEngine::new();
        }
        if let Ok(mut sub) = self.nrf_status_subscription.write() {
            *sub = None;
        }
        self.initialized.store(false, Ordering::SeqCst);
        log::info!("NWDAF context finalized");
    }

    /// Lock the shared analytics engine (G2-1).
    ///
    /// LOCK ORDER: callers must already hold (or not need) the outer context
    /// `RwLock`; never acquire the outer lock while holding this guard.
    /// A poisoned mutex is recovered (`into_inner`) rather than panicking on a
    /// runtime-reachable path.
    pub fn lock_engine(&self) -> MutexGuard<'_, AnalyticsEngine> {
        self.engine
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// The active NFStatusSubscribe subscription at the NRF, if any (G2-1).
    pub fn nrf_status_subscription(&self) -> Option<NrfStatusSubscription> {
        self.nrf_status_subscription
            .read()
            .ok()
            .and_then(|s| s.clone())
    }

    /// Record (or clear) the NFStatusSubscribe subscription state (G2-1).
    pub fn set_nrf_status_subscription(&self, sub: Option<NrfStatusSubscription>) {
        if let Ok(mut slot) = self.nrf_status_subscription.write() {
            *slot = sub;
        }
    }

    /// The NRF collector configuration, if `main()` armed it (G2-1).
    pub fn nrf_collector_config(&self) -> Option<NrfCollectorConfig> {
        self.nrf_collector_config
            .read()
            .ok()
            .and_then(|c| c.clone())
    }

    /// Arm the NRF collector (G2-1): stores where to subscribe and the
    /// callback URI the NRF must POST NFStatusNotify to.
    /// Record this NF's own SBI base URI (issue #109).
    pub fn set_sbi_base_uri(&self, base: impl Into<String>) {
        if let Ok(mut guard) = self.sbi_base_uri.write() {
            *guard = Some(base.into());
        }
    }

    /// This NF's own SBI base URI.
    ///
    /// Falls back to a loopback default when `main()` has not set one (unit
    /// tests). That is a *local* address rather than a plausible-looking remote
    /// one on purpose: a URL that only resolves on this host is obviously wrong
    /// in a deployment, whereas the old `http://nwdaf/...` placeholder looked
    /// routable and silently 404'd.
    pub fn sbi_base_uri(&self) -> String {
        self.sbi_base_uri
            .read()
            .ok()
            .and_then(|guard| guard.clone())
            .unwrap_or_else(|| "http://127.0.0.1:7777".to_string())
    }

    /// The model version provisioned for the active prediction model, or
    /// `None` when that model has no fixed-window linear form and so cannot be
    /// provisioned (issue #109).
    ///
    /// nextgsim#468: publishes a new version into the store when the active
    /// predictor's export differs from the newest version, so a predictor
    /// swapped at runtime becomes v2 and is notified. `None` is the signal that
    /// `nnwdaf-mlmodelprovision` must not be advertised and no notification
    /// sent.
    pub fn current_model_version(&self) -> Option<crate::model_store::ModelVersion> {
        let (coefficients, intercept) = {
            let engine = self.lock_engine();
            engine.predictor().linear_form()?
        };
        if coefficients.is_empty() {
            return None;
        }
        let mut store = self
            .model_store
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        use crate::model_store::Publish;
        match store.publish(&coefficients, intercept, &self.nf_instance_id) {
            Ok((version, Publish::New)) => {
                log::info!(
                    "MLModelProvision: model v{} published sha256={} ({} bytes)",
                    version.version,
                    version.sha256,
                    version.bytes.len()
                );
                Some(version)
            }
            Ok((version, Publish::Reactivated)) => {
                log::info!(
                    "MLModelProvision: model v{} active again sha256={}",
                    version.version,
                    version.sha256
                );
                Some(version)
            }
            Ok((version, Publish::Unchanged)) => Some(version),
            Err(e) => {
                // Logged once per failing export, not on every tick and GET.
                if e.first {
                    log::error!(
                        "MLModelProvision: the active model cannot be published, so none is \
                         provisioned or advertised: {}",
                        e.reason
                    );
                }
                None
            }
        }
    }

    /// A retained model version by its sha256 address (nextgsim#468). The
    /// active predictor is published first, so its address resolves even
    /// before the first notification.
    pub fn model_version(&self, sha256: &str) -> Option<crate::model_store::ModelVersion> {
        let _ = self.current_model_version();
        self.model_store
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(sha256)
            .cloned()
    }

    /// A retained model version by its `modelUniqueId` (nextgsim#468).
    pub fn model_version_by_unique_id(&self, id: u64) -> Option<crate::model_store::ModelVersion> {
        let _ = self.current_model_version();
        self.model_store
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get_by_unique_id(id)
            .cloned()
    }

    /// The `mlAccuracyThreshold` (percent) NWDAF `consumer_id`'s own
    /// ML-provision subscription set for `event` (nextgsim#468), if any; the
    /// lowest when it holds several (an older one left by a restart, #1474).
    /// Other consumers' subscriptions do not count.
    pub fn ml_prov_accuracy_threshold(&self, event: AnalyticsId, consumer_id: &str) -> Option<u8> {
        self.ml_prov_subscriptions
            .read()
            .ok()?
            .values()
            .filter(|s| s.consumer_id.as_deref() == Some(consumer_id))
            .flat_map(|s| s.accuracy_thresholds.iter())
            .filter(|t| t.event == event)
            .map(|t| t.threshold)
            .min()
    }

    /// Whether this NWDAF can currently provision a model artefact: exactly
    /// when [`current_model_version`](Self::current_model_version) has one, so
    /// the NF profile never advertises `nnwdaf-mlmodelprovision` for a model
    /// that could not be published.
    pub fn can_provision_model(&self) -> bool {
        self.current_model_version().is_some()
    }

    pub fn set_nrf_collector_config(&self, config: NrfCollectorConfig) {
        if let Ok(mut slot) = self.nrf_collector_config.write() {
            *slot = Some(config);
        }
    }

    /// Stop the collector: it does not subscribe again. What it had is returned (#2895).
    pub fn disarm_nrf_collector(&self) -> Option<(NrfCollectorConfig, NrfStatusSubscription)> {
        let config = self.nrf_collector_config.write().ok()?.take();
        let subscription = self.nrf_status_subscription.write().ok()?.take();
        config.zip(subscription)
    }

    pub fn is_initialized(&self) -> bool {
        self.initialized.load(Ordering::SeqCst)
    }

    // ── durable state (issue #66/#192) ───────────────────────────────────────

    /// Snapshot document version.
    ///
    /// Bump ONLY for a change no `#[serde(default)]` can absorb — a renamed or
    /// re-typed member. A bump makes every older snapshot unreadable to this
    /// build, so adding a defaulted field is almost always the better move.
    pub const SNAPSHOT_VERSION: u64 = 1;

    /// Point this context at a snapshot file and restore any prior state,
    /// returning how many records were installed.
    ///
    /// Call once at startup, **after** [`init`](Self::init) (the capacity cap
    /// must be known) and **before** the SBI server can accept a subscription,
    /// so a restored record is never shadowed by a fresh one.
    ///
    /// A snapshot that cannot be read is an **error**: the caller should refuse
    /// to start rather than come up empty and answer "no such subscription" for
    /// subscriptions that exist. `StateStore` additionally refuses to overwrite
    /// such a file, so it survives for recovery either way.
    ///
    /// # The snapshot is a compatibility surface
    ///
    /// ```json
    /// {
    ///   "version": 1,
    ///   "analyticsSubscriptions": [ { "subscription_id": "…",
    ///                                 "events": [ { "event": "NF_LOAD",
    ///                                               "notification_method": "PERIODIC" } ] } ],
    ///   "mlProvSubscriptions":    [ { "ml_events": ["NF_LOAD"] } ],
    ///   "eventLevels":            { "sub-1\u001fNF_LOAD\u001famf-1": 42.0 }
    /// }
    /// ```
    ///
    /// Enums are written as their TS 29.520 tokens by the same codec the wire
    /// uses — see the comment on `impl Serialize for AnalyticsId`. Records are
    /// sorted by ID so two writes of equal state produce equal bytes.
    ///
    /// `eventLevels` keys are [`event_level_key`]'s three-part key, whose
    /// separators are unit separators, so on disk they appear escaped
    /// (`"sub-1\u001fNF_LOAD\u001famf-1"`).
    pub fn set_state_file(&mut self, path: std::path::PathBuf) -> Result<usize, NwdafStateError> {
        use nextgcore_core::state_store::{Loaded, StateStore};
        self.state = StateStore::new(Some(path.clone()));
        match self.state.load()? {
            Loaded::Snapshot(doc) => {
                let restored = self.restore_from(&doc, &path);
                if restored.is_err() {
                    // Belt and braces: the store is NOT poisoned here (the load
                    // itself succeeded), so a caller that logs this error and
                    // carries on would otherwise be free to overwrite a snapshot
                    // this build cannot fully read. Disable persisting instead.
                    self.state = StateStore::disabled();
                }
                restored
            }
            // First boot: nothing to restore, and persisting is enabled.
            Loaded::Absent => Ok(0),
        }
    }

    /// Serialize the durable maps to one snapshot document.
    ///
    /// Takes read locks on all three maps, which is why every caller must have
    /// dropped its write guard first: `std::sync::RwLock` is not reentrant.
    fn snapshot(&self) -> serde_json::Value {
        let mut subs: Vec<AnalyticsSubscription> = self
            .analytics_subscriptions
            .read()
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default();
        subs.sort_by(|a, b| a.subscription_id.cmp(&b.subscription_id));

        let mut ml_subs: Vec<MlProvSubscription> = self
            .ml_prov_subscriptions
            .read()
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default();
        ml_subs.sort_by(|a, b| a.subscription_id.cmp(&b.subscription_id));

        // BTreeMap for a stable key order. The levels come from JSON numbers
        // (`extract_levels` reads them with `as_f64`), so they are always finite
        // and cannot serialise as the `null` that a NaN would become.
        let levels: std::collections::BTreeMap<String, f64> = self
            .event_levels
            .read()
            .map(|m| m.iter().map(|(k, v)| (k.clone(), *v)).collect())
            .unwrap_or_default();

        serde_json::json!({
            "version": Self::SNAPSHOT_VERSION,
            "analyticsSubscriptions": subs,
            "mlProvSubscriptions": ml_subs,
            "eventLevels": levels,
        })
    }

    /// Restore the durable maps from a snapshot document.
    ///
    /// An individual malformed record is skipped rather than costing the whole
    /// file — the file was already validated as JSON by the store, so a bad
    /// record means a schema change, not corruption. A *newer* document version
    /// is refused outright; see [`NwdafStateError::UnsupportedVersion`].
    ///
    /// The capacity cap is deliberately NOT applied here. Dropping a restored
    /// subscription would leave a consumer holding a resource URI that 404s
    /// while our own snapshot says it exists; being temporarily over the cap
    /// (which then refuses new subscriptions until enough are deleted) is the
    /// honest failure.
    fn restore_from(
        &self,
        doc: &serde_json::Value,
        path: &std::path::Path,
    ) -> Result<usize, NwdafStateError> {
        // An absent version cannot be from the future, so treat it as this
        // build's — that keeps a hand-written snapshot usable.
        let found = doc
            .get("version")
            .and_then(|v| v.as_u64())
            .unwrap_or(Self::SNAPSHOT_VERSION);
        if found > Self::SNAPSHOT_VERSION {
            return Err(NwdafStateError::UnsupportedVersion {
                path: path.to_path_buf(),
                found,
                supported: Self::SNAPSHOT_VERSION,
            });
        }

        let mut restored = 0usize;
        // #2879: what is dropped here must leave the file, too.
        let mut dropped = false;
        if let Some(arr) = doc.get("analyticsSubscriptions").and_then(|v| v.as_array()) {
            if let Ok(mut subs) = self.analytics_subscriptions.write() {
                for v in arr {
                    match serde_json::from_value::<AnalyticsSubscription>(v.clone()) {
                        // #2878: it ended and its consumer was told: nothing is
                        // left to do for it.
                        Ok(sub)
                            if sub.termination_notified && sub.termination_cause().is_some() =>
                        {
                            log::info!("not restoring ended subscription {}", sub.subscription_id);
                            dropped = true;
                        }
                        Ok(mut sub) => {
                            sub.revision = crate::reporting::next_revision();
                            subs.insert(sub.subscription_id.clone(), sub);
                            restored += 1;
                        }
                        Err(e) => {
                            log::warn!("skipping unreadable NWDAF analytics subscription: {e}")
                        }
                    }
                }
            }
        }
        if let Some(arr) = doc.get("mlProvSubscriptions").and_then(|v| v.as_array()) {
            if let Ok(mut subs) = self.ml_prov_subscriptions.write() {
                for v in arr {
                    match serde_json::from_value::<MlProvSubscription>(v.clone()) {
                        Ok(sub) => {
                            subs.insert(sub.subscription_id.clone(), sub);
                            restored += 1;
                        }
                        Err(e) => log::warn!("skipping unreadable NWDAF ML-prov subscription: {e}"),
                    }
                }
            }
        }
        // THRESHOLD edge state. Restored so a level already past its threshold
        // does not read as a fresh crossing after a restart: `threshold_crossed`
        // fires on `previous == None`, so losing this re-alarms every THRESHOLD
        // subscription whose instance is currently above the threshold.
        if let Some(map) = doc.get("eventLevels").and_then(|v| v.as_object()) {
            let held: std::collections::HashSet<String> = self
                .analytics_subscriptions
                .read()
                .map(|subs| subs.keys().cloned().collect())
                .unwrap_or_default();
            if let Ok(mut levels) = self.event_levels.write() {
                for (k, v) in map {
                    if !held.contains(event_level_subscription(k)) {
                        dropped = true;
                        continue;
                    }
                    match v.as_f64() {
                        Some(level) => {
                            levels.insert(k.clone(), level);
                        }
                        None => {
                            let key = &k;
                            log::warn!("skipping unreadable NWDAF event level for key {key}");
                        }
                    }
                }
            }
        }
        if dropped {
            self.mark_dirty();
        }
        Ok(restored)
    }

    /// Write the snapshot now. A no-op when no state file is configured, and
    /// refused (loudly) when the previous load failed.
    ///
    /// Used by the consumer-facing CRUD paths: the 201/204 has already been
    /// answered, so the record must be durable before the response is acted on.
    /// A full-store write also makes any deferred mutation durable, so it clears
    /// the dirty flag.
    fn persist(&self) {
        if !self.state.is_enabled() {
            return;
        }
        // #2151: snapshot under the store's write lock, so concurrent persists
        // publish in snapshot order.
        if let Err(e) = self.state.persist_with(|| {
            self.dirty.store(false, Ordering::SeqCst);
            self.snapshot()
        }) {
            // The consumer's subscription exists in memory but not on disk: the
            // request was answered successfully and will not survive a restart.
            // Error, not warn — this is the promise being quietly broken.
            log::error!("NWDAF state was NOT persisted: {e}");
        }
    }

    /// Note that durable state changed, to be written by the next
    /// [`flush_state_if_dirty`](Self::flush_state_if_dirty).
    ///
    /// Used by the per-tick bookkeeping mutators instead of [`persist`](Self::persist)
    /// — see `flush_state_if_dirty` for why.
    fn mark_dirty(&self) {
        if self.state.is_enabled() {
            self.dirty.store(true, Ordering::SeqCst);
        }
    }

    /// Write the snapshot if a deferred mutation is pending. Called once at the
    /// end of each notification-dispatcher tick.
    ///
    /// WHY THESE ARE DEFERRED. `with_revision`,
    /// `remove_ended_subscription`, `mark_ml_prov_notified` and
    /// `set_event_level` are called *per subscription per tick*, and
    /// `StateStore::persist` rewrites the entire store with two `fsync`s. At the
    /// shipped `--max-subscriptions 1024` a synchronous persist per call would
    /// rewrite a ~500 KB file up to 1024 times per 30 s tick — half a gigabyte
    /// of writes to record counter bumps.
    ///
    /// The window this opens is one tick wide and so is its worst case: a crash
    /// inside it can repeat one notification, or let a subscription exceed
    /// `maxReportNbr` by that tick's reports. It CANNOT resurrect a deleted
    /// subscription — that path persists synchronously. And because the
    /// dispatcher ticks unconditionally, a future call site that forgets to
    /// flush is still covered by the next tick.
    pub fn flush_state_if_dirty(&self) {
        if self.dirty.swap(false, Ordering::SeqCst) {
            if let Err(e) = self.state.persist_with(|| self.snapshot()) {
                log::error!("NWDAF state was NOT persisted: {e}");
            }
        }
    }

    /// Whether durable state is configured (introspection/tests).
    pub fn state_is_enabled(&self) -> bool {
        self.state.is_enabled()
    }

    /// Add an analytics subscription. `None` when `max_subscriptions` are live
    /// (#2878: one that has ended and waits for its termination notice does not
    /// count), or when twice that many are held, so that the ended ones are
    /// bounded too.
    pub fn add_subscription(&self, mut subscription: AnalyticsSubscription) -> Option<String> {
        subscription.revision = crate::reporting::next_revision();
        let sub_id = {
            let mut subs = self.analytics_subscriptions.write().ok()?;

            if live_subscriptions(&subs) >= self.max_subscriptions
                || subs.len() >= self.max_subscriptions.saturating_mul(2)
            {
                log::error!(
                    "Maximum analytics subscriptions [{}] reached",
                    self.max_subscriptions
                );
                return None;
            }

            let sub_id = subscription.subscription_id.clone();
            subs.insert(sub_id.clone(), subscription);

            log::info!("Analytics subscription added: {sub_id}");
            sub_id
        };
        // The guard MUST be dropped first: persist -> snapshot takes a read lock
        // on this same map, and std RwLock is not reentrant (issue #66/#192).
        self.persist();
        Some(sub_id)
    }

    /// Remove an analytics subscription
    pub fn remove_subscription(&self, subscription_id: &str) -> Option<AnalyticsSubscription> {
        let removed = {
            let mut subs = self.analytics_subscriptions.write().ok()?;
            subs.remove(subscription_id)
        };
        // Persist the removal too, or a restart resurrects a subscription the
        // consumer deleted and the NWDAF resumes POSTing analytics for it.
        if removed.is_some() {
            log::info!("Analytics subscription removed: {subscription_id}");
            self.forget_event_levels(subscription_id);
            self.persist();
        }
        removed
    }

    /// Replace an existing analytics subscription (PUT). Returns false if the
    /// subscription does not exist (so the handler can answer 404).
    pub fn update_subscription(&self, mut subscription: AnalyticsSubscription) -> bool {
        subscription.revision = crate::reporting::next_revision();
        let id = subscription.subscription_id.clone();
        // #2879: the levels belong to the thresholds they were compared with.
        let watched = |s: &AnalyticsSubscription| -> Vec<_> {
            let of = |e: &EventSubscription| (e.event, e.load_level_thresholds());
            s.events.iter().map(of).collect()
        };
        let mut same_thresholds = false;
        let replaced = {
            let Ok(mut subs) = self.analytics_subscriptions.write() else {
                return false;
            };
            match subs.entry(subscription.subscription_id.clone()) {
                std::collections::hash_map::Entry::Occupied(mut e) => {
                    same_thresholds = watched(e.get()) == watched(&subscription);
                    e.insert(subscription);
                    true
                }
                std::collections::hash_map::Entry::Vacant(_) => false,
            }
        };
        // Guard dropped first -- see add_subscription.
        if replaced {
            if !same_thresholds {
                self.forget_event_levels(&id);
            }
            self.persist();
        }
        replaced
    }

    /// Get analytics subscription by ID
    pub fn get_subscription(&self, subscription_id: &str) -> Option<AnalyticsSubscription> {
        self.analytics_subscriptions
            .read()
            .ok()?
            .get(subscription_id)
            .cloned()
    }

    /// Get all active subscriptions for a specific analytics type
    pub fn get_analytics(&self, analytics_id: AnalyticsId) -> Vec<AnalyticsSubscription> {
        self.analytics_subscriptions
            .read()
            .map(|subs| {
                subs.values()
                    .filter(|s| s.covers(analytics_id) && s.active && !s.is_expired())
                    .cloned()
                    .collect()
            })
            .expect("value expected")
    }

    /// Install the FL server (nextgsim#482, start-up; the first one stays).
    #[cfg(feature = "hfl")]
    pub fn install_fl_server(&self, server: std::sync::Arc<crate::fl::server::Server>) {
        let _ = self.fl_server.set(server);
    }

    /// The FL server, if one runs.
    #[cfg(feature = "hfl")]
    pub fn fl_server(&self) -> Option<std::sync::Arc<crate::fl::server::Server>> {
        self.fl_server.get().cloned()
    }

    /// The Nnwdaf_MLModelProvision features served: FederatedLearning too while
    /// an FL server runs (nextgsim#482).
    pub fn ml_prov_supported_features(&self) -> &'static str {
        #[cfg(feature = "hfl")]
        if self.fl_server.get().is_some() {
            return crate::ml_service::MLMODELPROVISION_FL_FEATURES;
        }
        crate::ml_service::MLMODELPROVISION_SUPPORTED_FEATURES
    }

    /// The ML-provision subscriptions `keep` accepts, by id.
    #[cfg(feature = "hfl")]
    pub fn ml_prov_subscriptions_matching(
        &self,
        keep: impl Fn(&MlProvSubscription) -> bool,
    ) -> Vec<MlProvSubscription> {
        let subs = self
            .ml_prov_subscriptions
            .read()
            .unwrap_or_else(|p| p.into_inner());
        let mut out: Vec<_> = subs.values().filter(|s| keep(s)).cloned().collect();
        out.sort_by(|a, b| a.subscription_id.cmp(&b.subscription_id));
        out
    }

    /// Add an Nnwdaf_MLModelProvision subscription (nwafd-05).
    pub fn add_ml_prov_subscription(&self, sub: MlProvSubscription) -> Option<String> {
        #[cfg(feature = "hfl")]
        let added = self.fl_server.get().map(|s| (s, sub.clone()));
        let id = {
            let mut subs = self.ml_prov_subscriptions.write().ok()?;
            if subs.len() >= self.max_subscriptions {
                log::error!(
                    "Maximum ML-provision subscriptions [{}] reached",
                    self.max_subscriptions
                );
                return None;
            }
            let id = sub.subscription_id.clone();
            subs.insert(id.clone(), sub);
            log::info!("ML-provision subscription added: {id}");
            id
        };
        // Guard dropped first -- see add_subscription.
        self.persist();
        #[cfg(feature = "hfl")]
        if let Some((server, sub)) = added {
            server.on_subscribed(&sub);
        }
        Some(id)
    }

    /// Get an Nnwdaf_MLModelProvision subscription by ID.
    pub fn get_ml_prov_subscription(&self, subscription_id: &str) -> Option<MlProvSubscription> {
        self.ml_prov_subscriptions
            .read()
            .ok()?
            .get(subscription_id)
            .cloned()
    }

    /// Replace an existing ML-provision subscription (PUT). Returns false if the
    /// subscription does not exist (so the handler can answer 404).
    pub fn update_ml_prov_subscription(&self, sub: MlProvSubscription) -> bool {
        #[cfg(feature = "hfl")]
        let updated = self.fl_server.get().map(|s| (s, sub.clone()));
        let replaced = {
            let Ok(mut subs) = self.ml_prov_subscriptions.write() else {
                return false;
            };
            match subs.entry(sub.subscription_id.clone()) {
                std::collections::hash_map::Entry::Occupied(mut e) => {
                    e.insert(sub);
                    true
                }
                std::collections::hash_map::Entry::Vacant(_) => false,
            }
        };
        // Guard dropped first -- see add_subscription.
        if replaced {
            self.persist();
            #[cfg(feature = "hfl")]
            if let Some((server, sub)) = updated {
                server.on_subscribed(&sub);
                server.consumers_changed();
            }
        }
        replaced
    }

    /// Remove an ML-provision subscription (DELETE).
    pub fn remove_ml_prov_subscription(&self, subscription_id: &str) -> Option<MlProvSubscription> {
        let removed = {
            let mut subs = self.ml_prov_subscriptions.write().ok()?;
            subs.remove(subscription_id)
        };
        // Removals are persisted too -- otherwise the one-shot "model available"
        // callback is re-sent after a restart to a consumer that unsubscribed.
        if removed.is_some() {
            self.persist();
            #[cfg(feature = "hfl")]
            if let Some(server) = self.fl_server.get() {
                server.consumers_changed();
            }
        }
        removed
    }

    /// The ML-provision subscriptions that have not been notified of the model
    /// version `active_sha256` (nextgsim#468). Used by the dispatcher.
    pub fn get_pending_ml_prov_subscriptions(
        &self,
        active_sha256: &str,
    ) -> Vec<MlProvSubscription> {
        self.ml_prov_subscriptions
            .read()
            .map(|subs| {
                subs.values()
                    .filter(|s| s.delivered_sha256.as_deref() != Some(active_sha256))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Mark an ML-provision subscription as notified of model `sha256`.
    ///
    /// Durable, but written by the dispatcher's end-of-tick flush rather than
    /// here — see [`flush_state_if_dirty`](Self::flush_state_if_dirty).
    pub fn mark_ml_prov_notified(&self, subscription_id: &str, sha256: &str) {
        let changed = {
            match self.ml_prov_subscriptions.write() {
                Ok(mut subs) => match subs.get_mut(subscription_id) {
                    Some(sub) => {
                        sub.notified = true;
                        sub.delivered_sha256 = Some(sha256.to_string());
                        true
                    }
                    None => false,
                },
                Err(_) => false,
            }
        };
        if changed {
            self.mark_dirty();
        }
    }

    /// Adopt subscriptions restored from a snapshot written before
    /// `delivered_sha256` existed (nextgsim#468): one marked `notified` holds a
    /// `.../models/{event}/{subscriptionId}` URL, which serves the active model,
    /// so it is recorded as holding the active version rather than re-notified
    /// on upgrade. Called once at startup, after the predictor is selected.
    /// Returns how many were adopted.
    pub fn adopt_legacy_ml_prov_deliveries(&self) -> usize {
        let Some(active) = self.current_model_version() else {
            return 0;
        };
        let adopted = match self.ml_prov_subscriptions.write() {
            Ok(mut subs) => subs
                .values_mut()
                .filter(|s| s.notified && s.delivered_sha256.is_none())
                .map(|s| s.delivered_sha256 = Some(active.sha256.clone()))
                .count(),
            Err(_) => 0,
        };
        if adopted > 0 {
            self.mark_dirty();
            self.flush_state_if_dirty();
        }
        adopted
    }

    pub fn ml_prov_subscription_count(&self) -> usize {
        self.ml_prov_subscriptions
            .read()
            .map(|s| s.len())
            .unwrap_or(0)
    }

    /// Last observed analytic level for a `(subscription, event, instance)`, or
    /// `None` if this is the first observation (nwafd-07 edge detection).
    pub fn get_event_level(
        &self,
        subscription_id: &str,
        event: AnalyticsId,
        nf_instance_id: &str,
    ) -> Option<f64> {
        let key = event_level_key(subscription_id, event, nf_instance_id);
        self.event_levels.read().ok()?.get(&key).copied()
    }

    /// Record the latest observed analytic level for a
    /// `(subscription, event, instance)`.
    /// Durable, but written by the dispatcher's end-of-tick flush rather than
    /// here. Besides the write-amplification reason given on
    /// [`flush_state_if_dirty`](Self::flush_state_if_dirty), this one is called
    /// from `build_event_notifications` while the engine mutex is held, and
    /// `persist` -> `snapshot` takes read locks on both subscription maps —
    /// persisting here would introduce an engine-mutex-then-map order against the
    /// documented context-read-then-engine one.
    pub fn set_event_level(
        &self,
        subscription_id: &str,
        event: AnalyticsId,
        nf_instance_id: &str,
        level: f64,
    ) {
        let key = event_level_key(subscription_id, event, nf_instance_id);
        let changed = match self.event_levels.write() {
            Ok(mut levels) => levels.insert(key, level) != Some(level),
            Err(_) => false,
        };
        if changed {
            self.mark_dirty();
        }
    }

    /// Get all active, non-expired subscriptions (for the notification dispatcher)
    pub fn get_all_active_subscriptions(&self) -> Vec<AnalyticsSubscription> {
        self.analytics_subscriptions
            .read()
            .map(|subs| {
                subs.values()
                    // Issue #108: a subscription that has just hit a stop
                    // condition stays visible until its termCause notification
                    // has gone out, otherwise it disappears silently — which is
                    // the defect. `is_due_for_notification` still gates the
                    // ordinary reports, so a terminating subscription emits its
                    // termination and nothing else.
                    .filter(|s| s.active)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Change the held subscription `sub`, unless a PUT replaced it since `sub` was read.
    ///
    /// Durable, but written by the dispatcher's end-of-tick flush rather than
    /// here — see [`flush_state_if_dirty`](Self::flush_state_if_dirty). Losing
    /// this in a crash costs at most a repeated report; `reports_sent` is what
    /// makes `maxReportNbr` hold across a restart.
    pub(crate) fn with_revision(
        &self,
        sub: &AnalyticsSubscription,
        change: impl FnOnce(&mut AnalyticsSubscription),
    ) {
        let changed = self.analytics_subscriptions.write().is_ok_and(|mut subs| {
            let held = subs.get_mut(&sub.subscription_id);
            match held.filter(|held| held.revision == sub.revision) {
                Some(held) => {
                    change(held);
                    true
                }
                None => false,
            }
        });
        if changed {
            self.mark_dirty();
        }
    }

    /// Store the levels of `sub` that were looked at, unless it is gone or replaced.
    pub fn note_levels(&self, sub: &AnalyticsSubscription, levels: &[SeenLevel]) {
        let Ok(subs) = self.analytics_subscriptions.read() else {
            return;
        };
        let held = subs.get(&sub.subscription_id);
        if held.is_some_and(|held| held.revision == sub.revision) {
            for (event, instance, level) in levels {
                self.set_event_level(&sub.subscription_id, *event, instance, *level);
            }
        }
    }

    /// #2879: drop the levels of an NF instance that is gone, in all subscriptions.
    pub fn forget_instance_levels(&self, nf_instance_id: &str) {
        let removed = self.event_levels.write().is_ok_and(|mut levels| {
            let before = levels.len();
            levels.retain(|key, _| key.rsplit('\u{1f}').next() != Some(nf_instance_id));
            levels.len() != before
        });
        if removed {
            self.mark_dirty();
        }
    }

    pub fn note_load_sample(&self) {
        self.load_samples.fetch_add(1, Ordering::SeqCst);
    }

    /// How many load samples there have been.
    pub fn load_samples(&self) -> u64 {
        self.load_samples.load(Ordering::SeqCst)
    }

    /// Count a termination notice that ended subscription `subscription_id` did
    /// not take, and return how many were tried. Durable at the end of the tick,
    /// see [`flush_state_if_dirty`](Self::flush_state_if_dirty).
    pub fn note_termination_try(&self, subscription_id: &str) -> u32 {
        let tries = match self.analytics_subscriptions.write() {
            Ok(mut subs) => match subs.get_mut(subscription_id) {
                Some(sub) if sub.termination_cause().is_some() => {
                    sub.termination_tries = sub.termination_tries.saturating_add(1);
                    sub.termination_tries
                }
                _ => 0,
            },
            Err(_) => 0,
        };
        if tries > 0 {
            self.mark_dirty();
        }
        tries
    }

    /// #2878: remove subscription `subscription_id` once its termination notice
    /// is dealt with (TS 29.523 §5.6.2.4: it "ceases to exist"). One that a PUT
    /// extended meanwhile has not ended and stays.
    ///
    /// Written by the dispatcher's end-of-tick flush, not here: many can end in
    /// one tick. A crash before it repeats the notice, it brings nothing back.
    pub fn remove_ended_subscription(&self, subscription_id: &str) -> bool {
        let removed = match self.analytics_subscriptions.write() {
            Ok(mut subs) => {
                let ended = subs
                    .get(subscription_id)
                    .is_some_and(|s| s.termination_cause().is_some());
                ended && subs.remove(subscription_id).is_some()
            }
            Err(_) => false,
        };
        if removed {
            log::info!("Analytics subscription ended and removed: {subscription_id}");
            self.forget_event_levels(subscription_id);
            self.mark_dirty();
        }
        removed
    }

    /// Drop the THRESHOLD levels of a subscription that is gone.
    fn forget_event_levels(&self, subscription_id: &str) {
        if let Ok(mut levels) = self.event_levels.write() {
            levels.retain(|key, _| event_level_subscription(key) != subscription_id);
        }
    }

    /// How many analytics subscriptions have not ended (#2878): what the
    /// capacity limit and the load sent to the NRF count.
    pub fn live_subscription_count(&self) -> usize {
        self.analytics_subscriptions
            .read()
            .map(|subs| live_subscriptions(&subs))
            .unwrap_or(0)
    }

    /// How many are held, with the ended ones whose termination notice is pending.
    pub fn subscription_count(&self) -> usize {
        self.analytics_subscriptions
            .read()
            .map(|s| s.len())
            .unwrap_or(0)
    }
}

impl Default for NwdafContext {
    fn default() -> Self {
        Self::new("nwdaf-instance-1".to_string())
    }
}

/// Global NWDAF context (thread-safe singleton)
static GLOBAL_NWDAF_CONTEXT: std::sync::OnceLock<Arc<RwLock<NwdafContext>>> =
    std::sync::OnceLock::new();

/// Get the global NWDAF context
pub fn nwdaf_self() -> Arc<RwLock<NwdafContext>> {
    GLOBAL_NWDAF_CONTEXT
        .get_or_init(|| Arc::new(RwLock::new(NwdafContext::default())))
        .clone()
}

/// Initialize the global NWDAF context
pub fn nwdaf_context_init(nf_instance_id: String, max_subscriptions: usize) {
    let ctx = nwdaf_self();
    if let Ok(mut context) = ctx.write() {
        context.nf_instance_id = nf_instance_id;
        context.init(max_subscriptions);
    };
}

/// Finalize the global NWDAF context
pub fn nwdaf_context_final() {
    let ctx = nwdaf_self();
    if let Ok(mut context) = ctx.write() {
        context.fini();
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_analytics_id_conversion() {
        assert_eq!(AnalyticsId::NfLoad.as_str(), "NF_LOAD");
        assert_eq!(AnalyticsId::from_str("NF_LOAD"), Some(AnalyticsId::NfLoad));
        assert_eq!(AnalyticsId::from_str("INVALID"), None);
    }

    /// nwafd-01: every TS 29.520 `NwdafEvent` token round-trips both ways, and
    /// the two previously-wrong tokens are now correct while the old abbreviated
    /// spellings are rejected.
    #[test]
    fn test_analytics_id_token_round_trip() {
        // Full spec token list this binary recognises.
        let tokens = [
            "NF_LOAD",
            "NETWORK_PERFORMANCE",
            "UE_MOBILITY",
            "UE_COMMUNICATION",
            "ABNORMAL_BEHAVIOUR",
            "SERVICE_EXPERIENCE",
            "QOS_SUSTAINABILITY",
            "SLICE_LOAD_LEVEL",
            "USER_DATA_CONGESTION",
            "NSI_LOAD_LEVEL",
            "SM_CONGESTION",
            "DISPERSION",
            "RED_TRANS_EXP",
            "WLAN_PERFORMANCE",
            "DN_PERFORMANCE",
            "PDU_SESSION_TRAFFIC",
            // Issue #108: the remaining nine `NwdafEvent` tokens, completing the
            // enumeration at 25. Read off
            // TS29520_Nnwdaf_EventsSubscription.yaml, not inferred.
            "PFD_DETERMINATION",
            "E2E_DATA_VOL_TRANS_TIME",
            "MOVEMENT_BEHAVIOUR",
            "LOC_ACCURACY",
            "RELATIVE_PROXIMITY",
            "SIGNALLING_STORM",
            "QOS_POLICY_ASSIST",
            "ABNORMAL_UP_TRAFFIC",
            "TRAFFIC_PATTERN",
        ];
        assert_eq!(
            tokens.len(),
            25,
            "TS 29.520 NwdafEvent defines exactly 25 tokens"
        );

        // from_str(t).as_str() == t for every spec token.
        for t in tokens {
            let id = AnalyticsId::from_str(t)
                .unwrap_or_else(|| panic!("spec token {t} must be accepted by from_str"));
            assert_eq!(id.as_str(), t, "token {t} must round-trip back to itself");
        }

        // ALL covers exactly the token list, as_str() in declaration order.
        let from_all: Vec<&str> = AnalyticsId::ALL.iter().map(|e| e.as_str()).collect();
        assert_eq!(from_all, tokens, "ALL must enumerate every token in order");

        // The two corrected tokens are accepted.
        assert_eq!(
            AnalyticsId::from_str("UE_COMMUNICATION"),
            Some(AnalyticsId::UeCommunication)
        );
        assert_eq!(
            AnalyticsId::from_str("SLICE_LOAD_LEVEL"),
            Some(AnalyticsId::SliceLoadLevel)
        );

        // The old abbreviated tokens are rejected.
        assert_eq!(AnalyticsId::from_str("UE_COMM"), None);
        assert_eq!(AnalyticsId::from_str("SLICE_LOAD"), None);
    }

    /// **The issue #175 table test.** `EventId` and `NwdafEvent` are DIFFERENT
    /// enumerations, and each parse/emit pair is pinned against its own yaml so
    /// the two cannot drift back together.
    ///
    /// Sources: `TS29520_Nnwdaf_AnalyticsInfo.yaml:939-1004` (`EventId`, 24
    /// values, the type of the `event-id` query parameter at `yaml:35-40`) and
    /// `TS29520_Nnwdaf_EventsSubscription.yaml` (`NwdafEvent`, 25 values).
    #[test]
    fn test_event_id_and_nwdaf_event_are_distinct_enums() {
        // The EventId enumeration, transcribed from the yaml in its own order.
        let event_id_tokens = [
            "LOAD_LEVEL_INFORMATION",
            "NETWORK_PERFORMANCE",
            "NF_LOAD",
            "SERVICE_EXPERIENCE",
            "UE_MOBILITY",
            "UE_COMMUNICATION",
            "QOS_SUSTAINABILITY",
            "ABNORMAL_BEHAVIOUR",
            "USER_DATA_CONGESTION",
            "NSI_LOAD_LEVEL",
            "SM_CONGESTION",
            "DISPERSION",
            "RED_TRANS_EXP",
            "WLAN_PERFORMANCE",
            "DN_PERFORMANCE",
            "PDU_SESSION_TRAFFIC",
            "E2E_DATA_VOL_TRANS_TIME",
            "MOVEMENT_BEHAVIOUR",
            "LOC_ACCURACY",
            "RELATIVE_PROXIMITY",
            "SIGNALLING_STORM",
            "QOS_POLICY_ASSIST",
            "TRAFFIC_PATTERN",
            "ABNORMAL_UP_TRAFFIC",
        ];
        assert_eq!(event_id_tokens.len(), 24, "EventId defines 24 values");
        assert_eq!(AnalyticsId::ALL.len(), 25, "NwdafEvent defines 25");

        // Every EventId value is accepted on the AnalyticsInfo surface.
        for t in event_id_tokens {
            assert!(
                AnalyticsId::from_event_id(t).is_some(),
                "EventId value {t} must be accepted as an event-id"
            );
        }

        // The two NwdafEvent-only spellings are REJECTED there: accepting a token
        // the called API does not define is the mirror image of the #175 defect.
        assert_eq!(AnalyticsId::from_event_id("SLICE_LOAD_LEVEL"), None);
        assert_eq!(AnalyticsId::from_event_id("PFD_DETERMINATION"), None);
        // ...while both remain valid NwdafEvent values on the notify surface.
        assert_eq!(
            AnalyticsId::from_str("SLICE_LOAD_LEVEL"),
            Some(AnalyticsId::SliceLoadLevel)
        );
        assert_eq!(
            AnalyticsId::from_str("PFD_DETERMINATION"),
            Some(AnalyticsId::PfdDetermination)
        );
        // And LOAD_LEVEL_INFORMATION is NOT a NwdafEvent value.
        assert_eq!(AnalyticsId::from_str("LOAD_LEVEL_INFORMATION"), None);

        // The one token whose spelling differs between the enums.
        assert_eq!(
            AnalyticsId::from_event_id("LOAD_LEVEL_INFORMATION"),
            Some(AnalyticsId::SliceLoadLevel),
            "LOAD_LEVEL_INFORMATION is EventId's name for slice load level"
        );
        assert_eq!(
            AnalyticsId::SliceLoadLevel.as_event_id(),
            Some("LOAD_LEVEL_INFORMATION")
        );
        assert_eq!(AnalyticsId::SliceLoadLevel.as_str(), "SLICE_LOAD_LEVEL");

        // PFD_DETERMINATION has no EventId spelling at all.
        assert_eq!(AnalyticsId::PfdDetermination.as_event_id(), None);

        // Exact inverse: as_event_id round-trips for every token that has one,
        // and the 24 emitted spellings are exactly the EventId enumeration with
        // no token sharing another's spelling.
        let mut emitted: Vec<&str> = Vec::new();
        for event in AnalyticsId::ALL {
            match event.as_event_id() {
                Some(token) => {
                    assert_eq!(
                        AnalyticsId::from_event_id(token),
                        Some(*event),
                        "as_event_id/from_event_id must be inverses for {}",
                        event.as_str()
                    );
                    emitted.push(token);
                }
                None => assert_eq!(
                    *event,
                    AnalyticsId::PfdDetermination,
                    "only PFD_DETERMINATION lacks an EventId spelling, not {}",
                    event.as_str()
                ),
            }
        }
        emitted.sort_unstable();
        let mut expected = event_id_tokens;
        expected.sort_unstable();
        assert_eq!(
            emitted, expected,
            "the emitted EventId spellings must be exactly the EventId enumeration"
        );

        // Every token still round-trips on the NwdafEvent surface (#108's
        // contract is untouched by the new pair).
        for event in AnalyticsId::ALL {
            assert_eq!(AnalyticsId::from_str(event.as_str()), Some(*event));
        }
    }

    /// **The issue #172 table test.** Every token's payload member name is
    /// pinned against BOTH TS 29.520 schemas, transcribed from the yaml rather
    /// than inferred, so the next added collector cannot inherit a wrong key.
    ///
    /// The table below is the whole point: the two service APIs name the same
    /// analytics differently for four tokens, which is why one shared
    /// `infos_key()` was necessarily wrong on one surface or the other. Sources:
    /// `TS29520_Nnwdaf_EventsSubscription.yaml:802-966` (`EventNotification`) and
    /// `TS29520_Nnwdaf_AnalyticsInfo.yaml:212-361` (`AnalyticsData`).
    #[test]
    fn test_infos_keys_match_the_spec_for_every_token() {
        // (token, EventNotification member, AnalyticsData member or None)
        let spec: &[(AnalyticsId, &str, Option<&str>)] = &[
            (
                AnalyticsId::NfLoad,
                "nfLoadLevelInfos",
                Some("nfLoadLevelInfos"),
            ),
            (AnalyticsId::NetworkPerformance, "nwPerfs", Some("nwPerfs")),
            (AnalyticsId::UeMobility, "ueMobs", Some("ueMobs")),
            (AnalyticsId::UeCommunication, "ueComms", Some("ueComms")),
            (
                AnalyticsId::AbnormalBehaviour,
                "abnorBehavrs",
                Some("abnorBehavrs"),
            ),
            (AnalyticsId::ServiceExperience, "svcExps", Some("svcExps")),
            (
                AnalyticsId::QosSustainability,
                "qosSustainInfos",
                Some("qosSustainInfos"),
            ),
            // ── the four #172 divergences ─────────────────────────────────────
            // Shape differs too: singular OBJECT on notify, array in AnalyticsData.
            (
                AnalyticsId::SliceLoadLevel,
                "sliceLoadLevelInfo",
                Some("sliceLoadLevelInfos"),
            ),
            // Was sharing SLICE_LOAD_LEVEL's member; it has its own on both.
            (
                AnalyticsId::NsiLoadLevel,
                "nsiLoadLevelInfos",
                Some("nsiLoadLevelInfos"),
            ),
            // Was `wlanPerfInfos`, which neither schema defines.
            (AnalyticsId::WlanPerformance, "wlanInfos", Some("wlanInfos")),
            // Was `smcInfos`, which neither schema defines.
            (AnalyticsId::SmCongestion, "smccExps", Some("smccExps")),
            // ── divergences #172 did not list, found by diffing both schemas ──
            (
                AnalyticsId::QosPolicyAssist,
                "qosPolAssistInfos",
                Some("qosPlyAsstInfos"),
            ),
            (
                AnalyticsId::AbnormalUpTraffic,
                "abnormalTrafficInfos",
                Some("abnormalTraffic"),
            ),
            // Not an `EventId` value at all → no AnalyticsData member exists.
            (AnalyticsId::PfdDetermination, "pfdDetermInfos", None),
            // ── the rest, identical on both surfaces ──────────────────────────
            (
                AnalyticsId::UserDataCongestion,
                "userDataCongInfos",
                Some("userDataCongInfos"),
            ),
            (AnalyticsId::Dispersion, "disperInfos", Some("disperInfos")),
            (
                AnalyticsId::RedTransExp,
                "redTransInfos",
                Some("redTransInfos"),
            ),
            (
                AnalyticsId::DnPerformance,
                "dnPerfInfos",
                Some("dnPerfInfos"),
            ),
            (
                AnalyticsId::PduSessionTraffic,
                "pduSesTrafInfos",
                Some("pduSesTrafInfos"),
            ),
            (
                AnalyticsId::E2eDataVolTransTime,
                "dataVlTrnsTmInfos",
                Some("dataVlTrnsTmInfos"),
            ),
            (
                AnalyticsId::MovementBehaviour,
                "movBehavInfos",
                Some("movBehavInfos"),
            ),
            (AnalyticsId::LocAccuracy, "locAccInfos", Some("locAccInfos")),
            (
                AnalyticsId::RelativeProximity,
                "relProxInfos",
                Some("relProxInfos"),
            ),
            (
                AnalyticsId::SignallingStorm,
                "signalStormInfos",
                Some("signalStormInfos"),
            ),
            (
                AnalyticsId::TrafficPattern,
                "trafficPatternInfos",
                Some("trafficPatternInfos"),
            ),
        ];

        assert_eq!(
            spec.len(),
            AnalyticsId::ALL.len(),
            "the spec table must cover every recognised NwdafEvent token"
        );

        for (event, notify_key, data_key) in spec {
            assert_eq!(
                event.notification_infos_key(),
                *notify_key,
                "{} EventNotification member",
                event.as_str()
            );
            assert_eq!(
                event.analytics_data_key(),
                *data_key,
                "{} AnalyticsData member",
                event.as_str()
            );
        }

        // Bijection: 25 distinct EventNotification members (its other 11
        // properties are envelope fields), and 24 distinct AnalyticsData ones —
        // no token may silently share another's member, which is the defect that
        // hid NSI_LOAD_LEVEL behind SLICE_LOAD_LEVEL.
        let notify: std::collections::BTreeSet<&str> = AnalyticsId::ALL
            .iter()
            .map(|e| e.notification_infos_key())
            .collect();
        assert_eq!(notify.len(), 25, "every token needs its OWN notify member");
        let data: std::collections::BTreeSet<&str> = AnalyticsId::ALL
            .iter()
            .filter_map(|e| e.analytics_data_key())
            .collect();
        assert_eq!(
            data.len(),
            24,
            "24 AnalyticsData members: every token but PFD_DETERMINATION, none shared"
        );

        // Only SLICE_LOAD_LEVEL's notify payload is a single object.
        for event in AnalyticsId::ALL {
            assert_eq!(
                event.notification_payload_is_single_object(),
                *event == AnalyticsId::SliceLoadLevel,
                "{} payload shape",
                event.as_str()
            );
        }

        // The pre-#172 spellings are gone from both surfaces.
        for wrong in ["wlanPerfInfos", "smcInfos"] {
            assert!(
                !notify.contains(wrong) && !data.contains(wrong),
                "{wrong} is not defined by either schema"
            );
        }
    }

    /// G2-3 honesty: `SUPPORTED_EVENTS` is non-empty, a strict subset of the
    /// recognised `NwdafEvent` tokens, and `is_supported()` reads it — the
    /// single source of truth the three wire surfaces derive from.
    #[test]
    fn test_honesty_supported_events_single_source_of_truth() {
        assert!(
            !SUPPORTED_EVENTS.is_empty(),
            "at least one supported event (NF_LOAD has a live G2-1 collector)"
        );
        for e in SUPPORTED_EVENTS {
            assert!(
                AnalyticsId::ALL.contains(e),
                "every supported event must be a recognised NwdafEvent"
            );
            assert!(e.is_supported(), "is_supported must read SUPPORTED_EVENTS");
        }
        // Initially exactly NF_LOAD (G2-3): update this alongside a new
        // collector, never independently.
        assert_eq!(SUPPORTED_EVENTS, &[AnalyticsId::NfLoad]);
        // A collector-less event must NOT claim support.
        assert!(!AnalyticsId::UeMobility.is_supported());
    }

    #[test]
    fn test_nwdaf_context_new() {
        let ctx = NwdafContext::new("nwdaf-test".to_string());
        assert!(!ctx.is_initialized());
        assert_eq!(ctx.subscription_count(), 0);
    }

    #[test]
    fn test_nwdaf_context_init_fini() {
        let mut ctx = NwdafContext::new("nwdaf-test".to_string());
        ctx.init(100);
        assert!(ctx.is_initialized());
        ctx.fini();
        assert!(!ctx.is_initialized());
    }

    #[test]
    fn test_add_remove_subscription() {
        let mut ctx = NwdafContext::new("nwdaf-test".to_string());
        ctx.init(100);

        let sub = AnalyticsSubscription::new(
            "sub-1".to_string(),
            AnalyticsId::NfLoad,
            "http://localhost:8080/notify".to_string(),
            u64::MAX,
        );

        let sub_id = ctx.add_subscription(sub).unwrap();
        assert_eq!(sub_id, "sub-1");
        assert_eq!(ctx.subscription_count(), 1);

        let removed = ctx.remove_subscription("sub-1");
        assert!(removed.is_some());
        assert_eq!(ctx.subscription_count(), 0);
    }

    /// nwafd-05: ML-provision subscriptions are stored, updated and removed
    /// through the dedicated Subscribe/Notify store (no bespoke `/models`
    /// registry remains).
    #[test]
    fn test_ml_prov_subscription_crud() {
        let mut ctx = NwdafContext::new("nwdaf-test".to_string());
        ctx.init(100);

        let sub = MlProvSubscription::new(
            "mlsub-1".to_string(),
            "http://anlf.local/ml-notify".to_string(),
            Some("corr-1".to_string()),
            vec![AnalyticsId::NfLoad, AnalyticsId::UeMobility],
        );
        let id = ctx.add_ml_prov_subscription(sub).unwrap();
        assert_eq!(id, "mlsub-1");
        assert_eq!(ctx.ml_prov_subscription_count(), 1);

        // Update (PUT) replaces the events; updating a missing id returns false.
        let updated = MlProvSubscription::new(
            "mlsub-1".to_string(),
            "http://anlf.local/ml-notify".to_string(),
            Some("corr-1".to_string()),
            vec![AnalyticsId::NfLoad],
        );
        assert!(ctx.update_ml_prov_subscription(updated));
        assert_eq!(
            ctx.get_ml_prov_subscription("mlsub-1")
                .unwrap()
                .ml_events
                .len(),
            1
        );
        let absent = MlProvSubscription::new(
            "nope".to_string(),
            "http://x/y".to_string(),
            None,
            vec![AnalyticsId::NfLoad],
        );
        assert!(!ctx.update_ml_prov_subscription(absent));

        assert!(ctx.remove_ml_prov_subscription("mlsub-1").is_some());
        assert_eq!(ctx.ml_prov_subscription_count(), 0);
    }

    /// Issue #108: a subscription terminates for a NAMED reason, and the two
    /// reasons are distinguishable — `maxReportNbr` reached vs monitoring
    /// duration elapsed. Before this it just vanished with no `termCause`, so a
    /// consumer could not tell a deliberate termination from a lost subscription.
    #[test]
    fn test_termination_cause_is_named_and_distinguishes_its_two_reasons() {
        let live = |max: Option<u64>, sent: u64| {
            let mut sub = AnalyticsSubscription::new(
                "s1".into(),
                AnalyticsId::NfLoad,
                "http://x/y".into(),
                u64::MAX, // not expired
            );
            sub.max_report_nbr = max;
            sub.reports_sent = sent;
            sub
        };

        // Live: no cause, and reporting is due.
        let sub = live(Some(3), 1);
        assert_eq!(sub.termination_cause(), None);
        assert!(sub.is_due_for_notification());

        // maxReportNbr reached → that cause, and no longer due.
        let sub = live(Some(3), 3);
        assert_eq!(
            sub.termination_cause(),
            Some(TerminationCause::MaxNumberOfReportsReached)
        );
        assert!(
            !sub.is_due_for_notification(),
            "maxReportNbr is a stop condition, not just a counter"
        );

        // Monitoring duration elapsed → the other cause.
        let mut expired = live(None, 0);
        expired.expiry = 1; // 1970
        assert_eq!(
            expired.termination_cause(),
            Some(TerminationCause::MonitoringDurationExpiry)
        );

        // The two are distinct on the wire.
        assert_eq!(
            TerminationCause::MaxNumberOfReportsReached.as_str(),
            "MAX_NUMBER_OF_REPORTS_REACHED"
        );
        assert_eq!(
            TerminationCause::MonitoringDurationExpiry.as_str(),
            "MONITORING_DURATION_EXPIRY"
        );

        // Unlimited reporting never terminates on count.
        let unlimited = live(None, 10_000);
        assert_eq!(unlimited.termination_cause(), None);
    }

    /// Issue #108: a terminating subscription must stay visible until its
    /// termCause notification has gone out — disappearing silently is the defect.
    #[test]
    fn test_terminating_subscription_stays_visible_until_notified() {
        let mut ctx = NwdafContext::new("nwdaf-test".to_string());
        ctx.init(100);
        let mut sub = AnalyticsSubscription::new(
            "s-term".into(),
            AnalyticsId::NfLoad,
            "http://x/y".into(),
            1, // already expired
        );
        sub.notification_correlation_id = "corr-term".into();
        ctx.add_subscription(sub);

        assert_eq!(
            ctx.get_all_active_subscriptions().len(),
            1,
            "an expired subscription is still listed so its termCause can be sent"
        );

        assert!(ctx.remove_ended_subscription("s-term"));
        assert_eq!(ctx.subscription_count(), 0, "then it is gone");
    }

    /// #2878: only live subscriptions count towards the limit and the load. Ended
    /// ones that wait for their termination notice are bounded at the same number.
    #[test]
    fn ended_subscriptions_do_not_use_up_the_limit() {
        let mut ctx = NwdafContext::new("nwdaf-test".to_string());
        ctx.init(2);
        let add = |id: &str, expiry: u64| {
            ctx.add_subscription(AnalyticsSubscription::new(
                id.into(),
                AnalyticsId::NfLoad,
                "http://x/y".into(),
                expiry,
            ))
            .is_some()
        };
        assert!(add("ended-1", 1) && add("ended-2", 1));
        assert!(add("live-1", u64::MAX) && add("live-2", u64::MAX));
        assert_eq!(ctx.live_subscription_count(), 2);
        assert!(!add("live-3", u64::MAX), "two are live");
        assert!(ctx.remove_ended_subscription("ended-1"));
        assert!(!add("live-3", u64::MAX), "still two");
        assert!(ctx.remove_subscription("live-1").is_some());
        assert!(add("ended-3", 1) && add("ended-4", 1));
        assert!(!add("live-3", u64::MAX), "four are held, the bound");
        assert!(ctx.get_subscription("live-2").is_some());
    }

    /// #2878: a subscription that a PUT extended while its termination notice was
    /// on the way has not ended: it stays.
    #[test]
    fn a_subscription_extended_meanwhile_is_not_removed() {
        let mut ctx = NwdafContext::new("nwdaf-test".to_string());
        ctx.init(2);
        let sub = |expiry| {
            AnalyticsSubscription::new(
                "sub-1".into(),
                AnalyticsId::NfLoad,
                "http://x/y".into(),
                expiry,
            )
        };
        ctx.add_subscription(sub(1)).expect("added");
        assert!(ctx.update_subscription(sub(u64::MAX)));
        assert_eq!(ctx.note_termination_try("sub-1"), 0);
        assert!(!ctx.remove_ended_subscription("sub-1"));
        assert!(ctx.get_subscription("sub-1").is_some());
    }

    /// #2878: a state file from before holds ended subscriptions whose consumer was
    /// told. They and their levels are not restored; one that ended while the NWDAF
    /// was down is, so that its consumer is still told.
    #[test]
    fn ended_subscriptions_are_not_restored_once_notified() {
        let path = temp_state_path("ended-2878");
        {
            let ctx = ctx_with_state(&path);
            for (id, expiry, notified) in [
                ("told", 1, true),
                ("untold", 1, false),
                ("live", u64::MAX, false),
            ] {
                let mut sub = rich_subscription(id);
                sub.expiry = expiry;
                sub.termination_notified = notified;
                ctx.add_subscription(sub).expect("stored");
                ctx.set_event_level(id, AnalyticsId::NfLoad, "amf-1", 42.0);
            }
            ctx.flush_state_if_dirty();
        }
        for restart in 1..=2 {
            let ctx = ctx_with_state(&path);
            let held = |id: &str| {
                let level = ctx.get_event_level(id, AnalyticsId::NfLoad, "amf-1");
                (ctx.get_subscription(id).is_some(), level.is_some())
            };
            assert_eq!(held("told"), (false, false), "restart {restart}");
            assert_eq!(held("untold"), (true, true), "restart {restart}");
            assert_eq!(held("live"), (true, true), "restart {restart}");
            ctx.flush_state_if_dirty();
        }
        let file = std::fs::read_to_string(&path).expect("state file");
        assert!(!file.contains("\"told\""), "gone from the file too");
        let _ = std::fs::remove_file(&path);
    }

    /// A dispatched notification counts against `maxReportNbr` (issue #108).
    #[test]
    fn test_dispatched_notifications_count_against_max_report_nbr() {
        let mut ctx = NwdafContext::new("nwdaf-test".to_string());
        ctx.init(100);
        let mut sub = AnalyticsSubscription::new(
            "s-count".into(),
            AnalyticsId::NfLoad,
            "http://x/y".into(),
            u64::MAX,
        );
        sub.max_report_nbr = Some(2);
        sub.repetition_period_secs = None;
        ctx.add_subscription(sub);

        ctx.note_delivery(&ctx.get_subscription("s-count").unwrap(), &[0], unix_now());
        assert_eq!(ctx.get_subscription("s-count").unwrap().reports_sent, 1);
        assert_eq!(
            ctx.get_subscription("s-count").unwrap().termination_cause(),
            None
        );

        ctx.note_delivery(&ctx.get_subscription("s-count").unwrap(), &[0], unix_now());
        assert_eq!(ctx.get_subscription("s-count").unwrap().reports_sent, 2);
        assert_eq!(
            ctx.get_subscription("s-count").unwrap().termination_cause(),
            Some(TerminationCause::MaxNumberOfReportsReached),
            "the second report reaches the limit"
        );
    }

    /// nwafd-07: per-(subscription, event, instance) level state round-trips and
    /// is keyed so nothing on the same subscription collides.
    #[test]
    fn test_event_level_state() {
        let ctx = NwdafContext::new("nwdaf-test".to_string());
        assert_eq!(
            ctx.get_event_level("s1", AnalyticsId::NfLoad, "amf-1"),
            None
        );
        ctx.set_event_level("s1", AnalyticsId::NfLoad, "amf-1", 42.0);
        ctx.set_event_level("s1", AnalyticsId::UeMobility, "amf-1", 7.0);
        assert_eq!(
            ctx.get_event_level("s1", AnalyticsId::NfLoad, "amf-1"),
            Some(42.0)
        );
        assert_eq!(
            ctx.get_event_level("s1", AnalyticsId::UeMobility, "amf-1"),
            Some(7.0)
        );
        assert_eq!(
            ctx.get_event_level("s2", AnalyticsId::NfLoad, "amf-1"),
            None
        );

        // Issue #108: two instances under ONE subscription+event must not share
        // edge state, or ASCENDING/DESCENDING fires on the wrong history.
        ctx.set_event_level("s1", AnalyticsId::NfLoad, "amf-2", 99.0);
        assert_eq!(
            ctx.get_event_level("s1", AnalyticsId::NfLoad, "amf-1"),
            Some(42.0),
            "the second instance must not overwrite the first"
        );
        assert_eq!(
            ctx.get_event_level("s1", AnalyticsId::NfLoad, "amf-2"),
            Some(99.0)
        );
    }

    /// nwafd-07: `matchingDir` parses to the typed enum and defaults to
    /// CROSSED when omitted or unrecognised.
    #[test]
    fn test_matching_direction_default() {
        let mut e = EventSubscription::periodic(AnalyticsId::NfLoad);
        assert_eq!(e.matching_direction(), MatchingDirection::Crossed);
        e.matching_dir = Some("DESCENDING".to_string());
        assert_eq!(e.matching_direction(), MatchingDirection::Descending);
        e.matching_dir = Some("CROSSED".to_string());
        assert_eq!(e.matching_direction(), MatchingDirection::Crossed);
        e.matching_dir = Some("bogus".to_string());
        assert_eq!(e.matching_direction(), MatchingDirection::Crossed);
    }

    // ── durable state (issue #66/#192) ───────────────────────────────────────

    /// Unique snapshot path per test so parallel runs cannot collide.
    fn temp_state_path(tag: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!(
            "nextgcore-nwdaf-state-{}-{tag}-{nanos}.json",
            std::process::id()
        ))
    }

    /// A context with a state file already armed.
    fn ctx_with_state(path: &std::path::Path) -> NwdafContext {
        let mut ctx = NwdafContext::new("nwdaf-test".to_string());
        ctx.init(100);
        ctx.set_state_file(path.to_path_buf())
            .expect("arming a fresh state file must succeed");
        ctx
    }

    /// A subscription with every nested member populated, so a round-trip
    /// exercises the whole persisted tree rather than just the top level.
    fn rich_subscription(id: &str) -> AnalyticsSubscription {
        let mut sub = AnalyticsSubscription::new_with_events(
            id.to_string(),
            vec![
                EventSubscription {
                    event: AnalyticsId::NfLoad,
                    notification_method: Some(NotificationMethod::Threshold),
                    rep_period_secs: Some(30),
                    load_level_threshold: Some(80),
                    extra_load_level_thresholds: vec![90, 95],
                    matching_dir: Some("DESCENDING".to_string()),
                    snssais: vec![SNssai {
                        sst: 2,
                        sd: Some(0x0a_bc_de),
                    }],
                    nf_instance_ids: vec!["amf-1".to_string()],
                    nf_types: vec!["AMF".to_string()],
                    nf_set_ids: vec!["set1.amfset".to_string()],
                    tgt_ue: Some(serde_json::json!({"anyUe": true})),
                    extra_report_req: Some(serde_json::json!({"offsetPeriod": -60})),
                },
                EventSubscription::periodic(AnalyticsId::SliceLoadLevel),
            ],
            "http://consumer.local/notify".to_string(),
            u64::MAX,
        );
        sub.target_supi = Some("imsi-001010000000001".to_string());
        sub.target_snssai = Some(SNssai { sst: 1, sd: None });
        sub.unknown_events = vec!["SOME_REL_19_EVENT".to_string()];
        sub.max_report_nbr = Some(7);
        sub.reports_sent = 3;
        sub
    }

    /// **Issue #192, the acceptance criterion.** Both subscription maps and the
    /// THRESHOLD edge state survive a simulated restart through the same state
    /// file, with the nested tree intact.
    ///
    /// The nested assertions are the point: a top-level-only check would pass
    /// even if `events[].event` had silently become `null`, and it is the events
    /// that decide what the restored subscription actually reports.
    #[test]
    fn subscriptions_survive_a_restart() {
        let path = temp_state_path("restart");

        {
            let ctx = ctx_with_state(&path);
            ctx.add_subscription(rich_subscription("sub-1"))
                .expect("stored");
            ctx.add_ml_prov_subscription(MlProvSubscription::new(
                "mlsub-1".to_string(),
                "http://anlf.local/ml-notify".to_string(),
                Some("corr-ml".to_string()),
                vec![AnalyticsId::NfLoad, AnalyticsId::UeMobility],
            ))
            .expect("stored");
            // Pin that the two CREATES reached disk by themselves. Without this,
            // the flush below would cover for them: it rewrites the whole store,
            // so the restore assertions would pass even with no persist on the
            // create paths at all.
            let doc: serde_json::Value =
                serde_json::from_str(&std::fs::read_to_string(&path).expect("snapshot exists"))
                    .expect("valid JSON");
            assert_eq!(doc["analyticsSubscriptions"][0]["subscription_id"], "sub-1");
            assert_eq!(doc["mlProvSubscriptions"][0]["subscription_id"], "mlsub-1");

            ctx.set_event_level("sub-1", AnalyticsId::NfLoad, "amf-1", 42.5);
            ctx.flush_state_if_dirty();
        }

        // A brand-new context, as after a process restart.
        let restored = ctx_with_state(&path);

        let sub = restored
            .get_subscription("sub-1")
            .expect("the subscription must come back");
        assert_eq!(sub.notification_uri, "http://consumer.local/notify");
        assert_eq!(sub.target_supi.as_deref(), Some("imsi-001010000000001"));
        assert_eq!(sub.target_snssai, Some(SNssai { sst: 1, sd: None }));
        assert_eq!(sub.unknown_events, vec!["SOME_REL_19_EVENT".to_string()]);
        assert_eq!(sub.max_report_nbr, Some(7));
        assert_eq!(
            sub.reports_sent, 3,
            "reports_sent is what makes maxReportNbr hold across a restart"
        );

        assert_eq!(sub.events.len(), 2, "both eventSubscriptions[] entries");
        let e = &sub.events[0];
        assert_eq!(e.event, AnalyticsId::NfLoad);
        assert_eq!(e.notification_method, Some(NotificationMethod::Threshold));
        assert_eq!(e.rep_period_secs, Some(30));
        assert_eq!(e.load_level_threshold, Some(80));
        assert_eq!(e.extra_load_level_thresholds, vec![90, 95]);
        assert_eq!(e.matching_direction(), MatchingDirection::Descending);
        assert_eq!(
            e.snssais,
            vec![SNssai {
                sst: 2,
                sd: Some(0x0a_bc_de)
            }]
        );
        assert_eq!(e.nf_instance_ids, vec!["amf-1".to_string()]);
        assert_eq!(e.nf_types, vec!["AMF".to_string()]);
        assert_eq!(sub.events[1].event, AnalyticsId::SliceLoadLevel);

        let ml = restored
            .get_ml_prov_subscription("mlsub-1")
            .expect("the ML-provision subscription must come back");
        assert_eq!(ml.notif_uri, "http://anlf.local/ml-notify");
        assert_eq!(ml.notif_corr_id.as_deref(), Some("corr-ml"));
        assert_eq!(
            ml.ml_events,
            vec![AnalyticsId::NfLoad, AnalyticsId::UeMobility]
        );

        assert_eq!(
            restored.get_event_level("sub-1", AnalyticsId::NfLoad, "amf-1"),
            Some(42.5),
            "THRESHOLD edge state must survive too"
        );

        let _ = std::fs::remove_file(&path);
    }

    /// **The removal half.** Persisting inserts but not removals resurrects a
    /// resource the consumer explicitly deleted, and the NWDAF resumes POSTing
    /// analytics for it — which reads as correct operation rather than as an
    /// outage, so nothing investigates it.
    ///
    /// Revert-verified: dropping the `persist()` from `remove_subscription` fails
    /// the "gone from disk" assertion below, and likewise for
    /// `remove_ml_prov_subscription`.
    ///
    /// Each removal is checked ON DISK immediately, not only after the restart.
    /// Checking only at the end let the two removals cover for each other — the
    /// ML removal's `persist` rewrites the whole store, which by then no longer
    /// holds the deleted analytics subscription either, so the test passed with
    /// the analytics `persist` deleted. That is a green test proving nothing.
    #[test]
    fn a_deleted_subscription_is_not_resurrected_by_a_restart() {
        let path = temp_state_path("removal");

        /// The IDs currently in the snapshot, per map.
        fn on_disk(path: &std::path::Path) -> (Vec<String>, Vec<String>) {
            let raw = std::fs::read_to_string(path).expect("snapshot exists");
            let doc: serde_json::Value = serde_json::from_str(&raw).expect("valid JSON");
            let ids = |key: &str| -> Vec<String> {
                doc[key]
                    .as_array()
                    .expect("an array")
                    .iter()
                    .map(|v| v["subscription_id"].as_str().expect("an id").to_string())
                    .collect()
            };
            (ids("analyticsSubscriptions"), ids("mlProvSubscriptions"))
        }

        {
            let ctx = ctx_with_state(&path);
            ctx.add_subscription(rich_subscription("keep")).expect("in");
            ctx.add_subscription(rich_subscription("drop")).expect("in");
            ctx.add_ml_prov_subscription(MlProvSubscription::new(
                "ml-keep".to_string(),
                "http://a/1".to_string(),
                None,
                vec![AnalyticsId::NfLoad],
            ))
            .expect("in");
            ctx.add_ml_prov_subscription(MlProvSubscription::new(
                "ml-drop".to_string(),
                "http://a/2".to_string(),
                None,
                vec![AnalyticsId::NfLoad],
            ))
            .expect("in");
            assert_eq!(
                on_disk(&path),
                (
                    vec!["drop".to_string(), "keep".to_string()],
                    vec!["ml-drop".to_string(), "ml-keep".to_string()]
                ),
                "all four creates persisted synchronously, sorted by id"
            );

            assert!(ctx.remove_subscription("drop").is_some());
            assert_eq!(
                on_disk(&path).0,
                vec!["keep".to_string()],
                "the analytics removal must reach disk on its own, with no later \
                 write covering for it"
            );

            assert!(ctx.remove_ml_prov_subscription("ml-drop").is_some());
            assert_eq!(
                on_disk(&path).1,
                vec!["ml-keep".to_string()],
                "and likewise the ML-provision removal"
            );
        }

        let restored = ctx_with_state(&path);
        assert!(restored.get_subscription("keep").is_some());
        assert!(
            restored.get_subscription("drop").is_none(),
            "a deleted analytics subscription must not come back"
        );
        assert!(restored.get_ml_prov_subscription("ml-keep").is_some());
        assert!(
            restored.get_ml_prov_subscription("ml-drop").is_none(),
            "a deleted ML-provision subscription must not come back"
        );

        let _ = std::fs::remove_file(&path);
    }

    /// **The representation decision, pinned.** The on-disk token is the TS
    /// 29.520 spelling, not the Rust variant name.
    ///
    /// This is the assertion that fails if someone swaps the hand-written codec
    /// for `#[derive(Serialize)]` — which would write `"NfLoad"` and make every
    /// existing snapshot unreadable. Because the store refuses to overwrite a
    /// snapshot it cannot parse, that mistake surfaces as nwdafd FAILING STARTUP
    /// after an upgrade, at the operator's site rather than here.
    #[test]
    fn the_on_disk_enum_representation_is_the_ts_29520_token() {
        let path = temp_state_path("tokens");
        {
            let ctx = ctx_with_state(&path);
            ctx.add_subscription(rich_subscription("sub-1"))
                .expect("stored");
        }

        let raw = std::fs::read_to_string(&path).expect("the snapshot was written");
        let doc: serde_json::Value = serde_json::from_str(&raw).expect("valid JSON");

        let event = &doc["analyticsSubscriptions"][0]["events"][0];
        assert_eq!(
            event["event"], "NF_LOAD",
            "the NwdafEvent token, never the Rust variant name `NfLoad`"
        );
        assert_eq!(
            event["notification_method"], "THRESHOLD",
            "the NotificationMethod token, never `Threshold`"
        );
        assert_eq!(
            doc["analyticsSubscriptions"][0]["events"][1]["event"], "SLICE_LOAD_LEVEL",
            "the NwdafEvent spelling, not AnalyticsInfo's LOAD_LEVEL_INFORMATION"
        );
        assert_eq!(doc["version"], 1, "the document carries its version");
        // The Rust identifiers must appear nowhere in the file.
        for rust_name in ["NfLoad", "Threshold", "SliceLoadLevel", "Periodic"] {
            assert!(
                !raw.contains(rust_name),
                "{rust_name} is a Rust identifier and must not reach the snapshot"
            );
        }

        let _ = std::fs::remove_file(&path);
    }

    /// **The only test that can catch a representation change.** Every other
    /// test here writes and reads with the same build, so it passes whatever the
    /// format is. This one restores a snapshot literal committed in the source,
    /// which is what an operator's file looks like after an upgrade.
    ///
    /// If this fails, the format changed: either restore compatibility, or bump
    /// `SNAPSHOT_VERSION` and accept that older snapshots stop loading.
    #[test]
    fn a_committed_fixture_snapshot_still_loads() {
        // Written by the build at commit bd90166 + this change. Do NOT regenerate
        // it to make a failure go away -- that is the failure.
        const FIXTURE: &str = r#"{
          "version": 1,
          "analyticsSubscriptions": [
            {
              "subscription_id": "fixture-sub",
              "events": [
                {
                  "event": "NF_LOAD",
                  "notification_method": "THRESHOLD",
                  "rep_period_secs": 30,
                  "load_level_threshold": 80,
                  "extra_load_level_thresholds": [90, 95],
                  "matching_dir": "DESCENDING",
                  "snssais": [{"sst": 2, "sd": 703710}],
                  "nf_instance_ids": ["amf-1"],
                  "nf_types": ["AMF"]
                }
              ],
              "target_supi": "imsi-001010000000001",
              "target_snssai": {"sst": 1, "sd": null},
              "unknown_events": ["SOME_REL_19_EVENT"],
              "notification_uri": "http://consumer.local/notify",
              "expiry": 18446744073709551615,
              "active": true,
              "notification_correlation_id": "corr-fixture",
              "repetition_period_secs": 60,
              "last_notification_time": 1756900000,
              "max_report_nbr": 7,
              "reports_sent": 3,
              "termination_notified": false
            }
          ],
          "mlProvSubscriptions": [
            {
              "subscription_id": "fixture-mlsub",
              "notif_uri": "http://anlf.local/ml-notify",
              "notif_corr_id": "corr-ml",
              "ml_events": ["NF_LOAD", "UE_MOBILITY"],
              "notified": true
            }
          ],
          "eventLevels": {"fixture-sub\u001fNF_LOAD\u001famf-1": 42.5}
        }"#;

        let path = temp_state_path("fixture");
        std::fs::write(&path, FIXTURE).expect("write fixture");

        let ctx = ctx_with_state(&path);

        let sub = ctx
            .get_subscription("fixture-sub")
            .expect("the committed fixture must still restore");
        assert_eq!(sub.events[0].event, AnalyticsId::NfLoad);
        assert_eq!(
            sub.events[0].notification_method,
            Some(NotificationMethod::Threshold)
        );
        assert_eq!(
            sub.events[0].matching_direction(),
            MatchingDirection::Descending
        );
        assert_eq!(
            sub.events[0].snssais,
            vec![SNssai {
                sst: 2,
                sd: Some(703_710)
            }]
        );
        assert_eq!(sub.notification_correlation_id, "corr-fixture");
        assert_eq!(sub.reports_sent, 3);
        assert_eq!(sub.last_notification_time, Some(1_756_900_000));

        let ml = ctx
            .get_ml_prov_subscription("fixture-mlsub")
            .expect("the ML-provision record must restore too");
        assert_eq!(
            ml.ml_events,
            vec![AnalyticsId::NfLoad, AnalyticsId::UeMobility]
        );
        assert!(ml.notified, "the one-shot flag must survive");

        assert_eq!(
            ctx.get_event_level("fixture-sub", AnalyticsId::NfLoad, "amf-1"),
            Some(42.5)
        );

        let _ = std::fs::remove_file(&path);
    }

    /// The realistic future break is an ADDED field, not a renamed token: an old
    /// snapshot read by a new binary fails `missing field` per record, and
    /// records are skipped individually, so every subscription would vanish with
    /// only a warn each. The `#[serde(default)]`s prevent that; this pins them.
    #[test]
    fn an_older_snapshot_missing_optional_members_still_loads() {
        // Only the members a record cannot do without.
        const MINIMAL: &str = r#"{
          "version": 1,
          "analyticsSubscriptions": [
            {
              "subscription_id": "minimal-sub",
              "events": [{"event": "NF_LOAD"}],
              "notification_uri": "http://consumer.local/notify",
              "expiry": 18446744073709551615,
              "active": true,
              "notification_correlation_id": "corr-min",
              "repetition_period_secs": 60
            }
          ],
          "mlProvSubscriptions": [
            {
              "subscription_id": "minimal-ml",
              "notif_uri": "http://anlf.local/n",
              "ml_events": ["NF_LOAD"]
            }
          ]
        }"#;

        let path = temp_state_path("minimal");
        std::fs::write(&path, MINIMAL).expect("write");

        let ctx = ctx_with_state(&path);

        let sub = ctx
            .get_subscription("minimal-sub")
            .expect("a record with only its required members must still load");
        assert_eq!(sub.events[0].event, AnalyticsId::NfLoad);
        assert_eq!(sub.events[0].notification_method, None);
        assert!(sub.events[0].snssais.is_empty());
        assert_eq!(sub.reports_sent, 0);
        assert!(!sub.termination_notified);
        assert!(sub.unknown_events.is_empty());

        let ml = ctx
            .get_ml_prov_subscription("minimal-ml")
            .expect("likewise for ML-provision");
        assert!(!ml.notified);
        assert_eq!(ml.notif_corr_id, None);

        let _ = std::fs::remove_file(&path);
    }

    /// A snapshot from a NEWER build is refused rather than partially restored.
    ///
    /// Restoring what this build recognises and then persisting would rewrite the
    /// newer file in the older format, discarding whatever it could not read —
    /// the same data-loss shape #190 exists to prevent, reached by downgrade
    /// instead of by corruption. So: startup fails, the file is untouched, and
    /// persisting is disabled even if the caller ignores the error.
    #[test]
    fn a_newer_snapshot_version_is_refused() {
        let path = temp_state_path("newer");
        let original = r#"{"version": 999, "analyticsSubscriptions": [], "somethingNew": 1}"#;
        std::fs::write(&path, original).expect("write");

        let mut ctx = NwdafContext::new("nwdaf-test".to_string());
        ctx.init(100);
        let err = ctx
            .set_state_file(path.clone())
            .expect_err("a newer snapshot must not be restored");
        assert!(
            matches!(
                err,
                NwdafStateError::UnsupportedVersion {
                    found: 999,
                    supported: 1,
                    ..
                }
            ),
            "got {err:?}"
        );

        // Even a caller that logs and carries on cannot destroy the file.
        assert!(
            !ctx.state_is_enabled(),
            "persisting must be disabled after a refused load"
        );
        ctx.add_subscription(rich_subscription("later"))
            .expect("in");
        assert_eq!(
            std::fs::read_to_string(&path).expect("read"),
            original,
            "the newer snapshot must survive untouched"
        );

        let _ = std::fs::remove_file(&path);
    }

    /// An unreadable snapshot is an error at startup, not a silent empty boot,
    /// and the file survives for recovery (issue #66/#190).
    #[test]
    fn a_corrupt_snapshot_fails_startup_and_survives() {
        let path = temp_state_path("corrupt");
        // Truncated JSON: the realistic corruption (a partial write, a container
        // killed mid-rename).
        let original = r#"{"version": 1, "analyticsSubscriptions": [{"subscription_i"#;
        std::fs::write(&path, original).expect("write");

        let mut ctx = NwdafContext::new("nwdaf-test".to_string());
        ctx.init(100);
        let err = ctx
            .set_state_file(path.clone())
            .expect_err("a corrupt snapshot must fail rather than boot empty");
        assert!(matches!(err, NwdafStateError::Store(_)), "got {err:?}");
        assert_eq!(ctx.subscription_count(), 0);

        // The store poisons itself, so a later mutation cannot overwrite the file.
        ctx.add_subscription(rich_subscription("later"))
            .expect("in");
        assert_eq!(
            std::fs::read_to_string(&path).expect("read"),
            original,
            "the unreadable snapshot must survive for recovery"
        );

        let _ = std::fs::remove_file(&path);
    }

    /// The shipped default: no state file means no file operations at all, and
    /// behaviour is byte-identical to before #192.
    #[test]
    fn without_a_state_file_nothing_is_persisted() {
        let mut ctx = NwdafContext::new("nwdaf-test".to_string());
        ctx.init(100);
        assert!(!ctx.state_is_enabled());

        ctx.add_subscription(rich_subscription("sub-1"))
            .expect("in");
        ctx.set_event_level("sub-1", AnalyticsId::NfLoad, "amf-1", 1.0);
        ctx.note_delivery(&ctx.get_subscription("sub-1").unwrap(), &[0], unix_now());
        ctx.note_termination_try("sub-1");
        // A no-op rather than a panic or a write: there is no path to write to,
        // which IS the property.
        ctx.flush_state_if_dirty();
        assert!(ctx.remove_subscription("sub-1").is_some());
        assert_eq!(ctx.subscription_count(), 0);
    }

    /// The `event_levels` half, asserted through the consumer-visible effect
    /// rather than through storage.
    ///
    /// `threshold_crossed` fires whenever the previous level is `None`, so an
    /// instance sitting above its threshold re-alarms after every restart if the
    /// edge state is lost — a duplicate alarm that reads as a real new crossing.
    #[test]
    fn a_threshold_does_not_refire_after_a_restart() {
        use crate::notification_dispatcher::threshold_crossed;

        let path = temp_state_path("threshold");
        let threshold = 80.0;
        let current = 92.0; // already above, and it already fired before the restart

        {
            let ctx = ctx_with_state(&path);
            ctx.add_subscription(rich_subscription("sub-1"))
                .expect("in");
            // The crossing that fired: no history, level above the threshold.
            assert!(threshold_crossed(
                None,
                current,
                threshold,
                MatchingDirection::Ascending
            ));
            ctx.set_event_level("sub-1", AnalyticsId::NfLoad, "amf-1", current);
            ctx.flush_state_if_dirty();
        }

        let restored = ctx_with_state(&path);
        let prev = restored.get_event_level("sub-1", AnalyticsId::NfLoad, "amf-1");
        assert_eq!(prev, Some(current), "the edge state must be restored");
        assert!(
            !threshold_crossed(prev, current, threshold, MatchingDirection::Ascending),
            "a level that was already above its threshold must not re-alarm after a restart"
        );

        let _ = std::fs::remove_file(&path);
    }

    /// The dispatcher's bookkeeping is deferred to one write per tick, and the
    /// flush is what makes it durable.
    ///
    /// Both halves are asserted: before the flush the file still holds the old
    /// counter (so the deferral is real, not an accident), and after it the
    /// counter survives a restart — which is what keeps `maxReportNbr` honest.
    #[test]
    fn deferred_bookkeeping_is_written_by_the_tick_flush() {
        let path = temp_state_path("deferred");

        let ctx = ctx_with_state(&path);
        ctx.add_subscription(rich_subscription("sub-1"))
            .expect("in");
        let on_disk = |label: &str| -> u64 {
            let raw = std::fs::read_to_string(&path).expect("snapshot exists");
            let doc: serde_json::Value = serde_json::from_str(&raw).expect("valid JSON");
            doc["analyticsSubscriptions"][0]["reports_sent"]
                .as_u64()
                .unwrap_or_else(|| panic!("{label}: reports_sent is a number"))
        };
        assert_eq!(
            on_disk("after create"),
            3,
            "the create persisted synchronously"
        );

        ctx.note_delivery(&ctx.get_subscription("sub-1").unwrap(), &[0], unix_now());
        assert_eq!(
            ctx.get_subscription("sub-1").expect("present").reports_sent,
            4,
            "in memory immediately"
        );
        assert_eq!(
            on_disk("before flush"),
            3,
            "deferred: a per-subscription persist here would rewrite the whole \
             store once per subscription per tick"
        );

        ctx.flush_state_if_dirty();
        assert_eq!(on_disk("after flush"), 4, "the tick flush wrote it");

        // And a second flush with nothing pending is a no-op.
        ctx.flush_state_if_dirty();
        assert_eq!(on_disk("after idle flush"), 4);

        drop(ctx);
        let restored = ctx_with_state(&path);
        assert_eq!(
            restored
                .get_subscription("sub-1")
                .expect("present")
                .reports_sent,
            4
        );

        let _ = std::fs::remove_file(&path);
    }

    /// **The shutdown trap.** `fini()` clears every map, and the notification
    /// dispatcher is a detached task that can tick during shutdown — so a persist
    /// reached after `fini` would write an empty snapshot over a good one and
    /// lose every subscription.
    ///
    /// Revert-verified: removing the `StateStore::disabled()` from `fini` fails
    /// this test.
    #[test]
    fn fini_cannot_overwrite_a_good_snapshot_with_an_empty_one() {
        let path = temp_state_path("fini");

        let mut ctx = ctx_with_state(&path);
        ctx.add_subscription(rich_subscription("sub-1"))
            .expect("in");
        let good = std::fs::read_to_string(&path).expect("snapshot written");

        ctx.fini();
        assert_eq!(ctx.subscription_count(), 0, "fini clears the maps");
        // Anything the dispatcher might still reach after fini must not write.
        ctx.flush_state_if_dirty();
        ctx.set_event_level("sub-1", AnalyticsId::NfLoad, "amf-1", 1.0);
        ctx.flush_state_if_dirty();

        assert_eq!(
            std::fs::read_to_string(&path).expect("read"),
            good,
            "an emptied context must never be written over a good snapshot"
        );

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn test_get_analytics_by_type() {
        let mut ctx = NwdafContext::new("nwdaf-test".to_string());
        ctx.init(100);

        ctx.add_subscription(AnalyticsSubscription::new(
            "sub-1".to_string(),
            AnalyticsId::NfLoad,
            "http://localhost:8080".to_string(),
            u64::MAX,
        ));

        ctx.add_subscription(AnalyticsSubscription::new(
            "sub-2".to_string(),
            AnalyticsId::UeMobility,
            "http://localhost:8080".to_string(),
            u64::MAX,
        ));

        let nf_load_subs = ctx.get_analytics(AnalyticsId::NfLoad);
        assert_eq!(nf_load_subs.len(), 1);

        let mobility_subs = ctx.get_analytics(AnalyticsId::UeMobility);
        assert_eq!(mobility_subs.len(), 1);
    }
}

/// nextgsim#468: per-version ML-provision delivery state across a restart.
#[cfg(test)]
mod ml_prov_delivery_468_tests {
    use super::*;

    fn temp_state_path(tag: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!(
            "nextgcore-nwdaf-468-{}-{tag}-{nanos}.json",
            std::process::id()
        ))
    }

    fn restored(tag: &str, notified: bool) -> (NwdafContext, std::path::PathBuf) {
        let doc = serde_json::json!({
            "version": 1,
            "analyticsSubscriptions": [],
            "mlProvSubscriptions": [{
                "subscription_id": "legacy-ml",
                "notif_uri": "http://anlf.local/n",
                "ml_events": ["NF_LOAD"],
                "notified": notified
            }]
        });
        let path = temp_state_path(tag);
        std::fs::write(&path, doc.to_string()).expect("write");
        let mut ctx = NwdafContext::new("nwdaf-468".to_string());
        ctx.init(16);
        ctx.set_state_file(path.clone()).expect("restore");
        (ctx, path)
    }

    /// A subscription an older build already notified (it holds the #109 URL,
    /// which serves the active model) is not re-notified on upgrade, and the
    /// adoption is written to the snapshot.
    #[test]
    fn a_legacy_notified_record_is_adopted_not_renotified() {
        let (ctx, path) = restored("adopt", true);
        let active = ctx.current_model_version().expect("v1");
        assert_eq!(
            ctx.get_pending_ml_prov_subscriptions(&active.sha256).len(),
            1
        );

        assert_eq!(ctx.adopt_legacy_ml_prov_deliveries(), 1);
        assert!(ctx
            .get_pending_ml_prov_subscriptions(&active.sha256)
            .is_empty());
        let doc: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(
            doc["mlProvSubscriptions"][0]["delivered_sha256"],
            active.sha256.as_str()
        );
        assert_eq!(ctx.adopt_legacy_ml_prov_deliveries(), 0, "idempotent");
        let _ = std::fs::remove_file(&path);
    }

    /// A predictor whose export cannot be published is not advertised either:
    /// the profile gate and the provisioning path agree (review of #1454).
    #[test]
    fn an_unpublishable_model_is_not_advertised() {
        struct TooWide;
        impl crate::ml_service::InferenceModel for TooWide {
            fn model_id(&self) -> &str {
                "too-wide"
            }
            fn predict_series(&self, _: &[f64]) -> Option<(f64, f64)> {
                None
            }
            fn linear_form(&self) -> Option<(Vec<f64>, f64)> {
                Some((vec![0.01; crate::analytics::MAX_SAMPLES + 1], 0.0))
            }
        }
        let mut ctx = NwdafContext::new("nwdaf-468".to_string());
        ctx.init(16);
        assert!(ctx.can_provision_model(), "the default OLS predictor");
        ctx.lock_engine().set_predictor(Box::new(TooWide));
        assert!(ctx.current_model_version().is_none());
        assert!(!ctx.can_provision_model());
    }

    /// One the older build never got through to stays pending.
    #[test]
    fn a_legacy_undelivered_record_stays_pending() {
        let (ctx, path) = restored("pending", false);
        assert_eq!(ctx.adopt_legacy_ml_prov_deliveries(), 0);
        let active = ctx.current_model_version().expect("v1");
        assert_eq!(
            ctx.get_pending_ml_prov_subscriptions(&active.sha256).len(),
            1
        );
        let _ = std::fs::remove_file(&path);
    }

    /// The delivered version survives a restart, so the same model is not
    /// re-POSTed; a different model after the restart is.
    #[test]
    fn the_delivered_version_survives_a_restart() {
        let path = temp_state_path("restart");
        let sha = {
            let mut ctx = NwdafContext::new("nwdaf-468".to_string());
            ctx.init(16);
            ctx.set_state_file(path.clone()).expect("arm");
            ctx.add_ml_prov_subscription(MlProvSubscription::new(
                "ml-r".into(),
                "http://anlf.local/n".into(),
                None,
                vec![AnalyticsId::NfLoad],
            ));
            let v1 = ctx.current_model_version().unwrap();
            ctx.mark_ml_prov_notified("ml-r", &v1.sha256);
            ctx.flush_state_if_dirty();
            v1.sha256
        };
        let mut ctx = NwdafContext::new("nwdaf-468".to_string());
        ctx.init(16);
        ctx.set_state_file(path.clone()).expect("restore");
        let v1 = ctx.current_model_version().unwrap();
        assert_eq!(v1.sha256, sha, "the same predictor is the same address");
        assert!(ctx.get_pending_ml_prov_subscriptions(&v1.sha256).is_empty());
        assert_eq!(
            ctx.get_pending_ml_prov_subscriptions("another-model").len(),
            1
        );
        let _ = std::fs::remove_file(&path);
    }
}
