//! GMM Message Building
//!
//! Port of src/amf/gmm-build.c - GMM message building functions for 5G NAS

use crate::context::{AmfUe, Guti5gs, NEXTGCORE_AUTN_LEN};
use bytes::{BufMut, BytesMut};
use std::sync::atomic::{AtomicBool, Ordering};
// nas-06: the conformant 5GMM encoder library. amfd is migrating its hand-rolled
// builders onto nextgcore-nas message-by-message (Phase 1 = the cause-only builders).
use nextgcore_nas::common::types as nextgcore_types;
use nextgcore_nas::fiveg::ie::{FiveGsIdentityType, PduSessionStatus};
use nextgcore_nas::fiveg::message as nextgcore_msg;
use nextgcore_nas::fiveg::types as nextgcore_ftypes;

// ============================================================================
// Constants
// ============================================================================

/// Extended protocol discriminator for 5GMM
pub const NEXTGCORE_NAS_EXTENDED_PROTOCOL_DISCRIMINATOR_5GMM: u8 = 0x7e;
/// Extended protocol discriminator for 5GSM
pub const NEXTGCORE_NAS_EXTENDED_PROTOCOL_DISCRIMINATOR_5GSM: u8 = 0x2e;

/// Security header types
pub mod security_header {
    pub const PLAIN_NAS_MESSAGE: u8 = 0x00;
    pub const INTEGRITY_PROTECTED: u8 = 0x01;
    pub const INTEGRITY_PROTECTED_AND_CIPHERED: u8 = 0x02;
    pub const INTEGRITY_PROTECTED_WITH_NEW_5G_NAS_SECURITY_CONTEXT: u8 = 0x03;
    pub const INTEGRITY_PROTECTED_AND_CIPHERED_WITH_NEW_5G_NAS_SECURITY_CONTEXT: u8 = 0x04;
}

/// 5GS message types
pub mod message_type {
    pub const REGISTRATION_REQUEST: u8 = 0x41;
    pub const REGISTRATION_ACCEPT: u8 = 0x42;
    pub const REGISTRATION_COMPLETE: u8 = 0x43;
    pub const REGISTRATION_REJECT: u8 = 0x44;
    pub const DEREGISTRATION_REQUEST_FROM_UE: u8 = 0x45;
    pub const DEREGISTRATION_ACCEPT_FROM_UE: u8 = 0x46;
    pub const DEREGISTRATION_REQUEST_TO_UE: u8 = 0x47;
    pub const DEREGISTRATION_ACCEPT_TO_UE: u8 = 0x48;
    pub const SERVICE_REQUEST: u8 = 0x4c;
    pub const SERVICE_REJECT: u8 = 0x4d;
    pub const SERVICE_ACCEPT: u8 = 0x4e;
    pub const CONFIGURATION_UPDATE_COMMAND: u8 = 0x54;
    pub const CONFIGURATION_UPDATE_COMPLETE: u8 = 0x55;
    pub const AUTHENTICATION_REQUEST: u8 = 0x56;
    pub const AUTHENTICATION_RESPONSE: u8 = 0x57;
    pub const AUTHENTICATION_REJECT: u8 = 0x58;
    pub const AUTHENTICATION_FAILURE: u8 = 0x59;
    pub const AUTHENTICATION_RESULT: u8 = 0x5a;
    pub const IDENTITY_REQUEST: u8 = 0x5b;
    pub const IDENTITY_RESPONSE: u8 = 0x5c;
    pub const SECURITY_MODE_COMMAND: u8 = 0x5d;
    pub const SECURITY_MODE_COMPLETE: u8 = 0x5e;
    pub const SECURITY_MODE_REJECT: u8 = 0x5f;
    pub const GMM_STATUS: u8 = 0x64;
    pub const NOTIFICATION: u8 = 0x65;
    pub const NOTIFICATION_RESPONSE: u8 = 0x66;
    pub const UL_NAS_TRANSPORT: u8 = 0x67;
    pub const DL_NAS_TRANSPORT: u8 = 0x68;
    /// UAV tracking report — **sim-private, NOT 3GPP-conformant** (Wave 4,
    /// T4.3 — honest reframe). Per TS 24.501 v18 §8.2.10 / §9.11.3.40 there is
    /// no UE-originated UAV position/tracking NAS message: real-time UAV
    /// tracking / Remote-ID is application-layer (USS/UTM over the user plane),
    /// and network-based UAV location uses LCS (TS 23.273). This unassigned code
    /// carries a sim-only position report for a self-contained geofence demo;
    /// it has no conformant NAS equivalent. (Conformant UAS registration/UUAA
    /// uses the Service-level-AA container, IEI 0x72.) Kept in sync with the
    /// nextgsim UE (`UAV_TRACKING_REPORT_MSG_TYPE`). See
    /// `.context/WAVE6-DOWNGRADED-FEATURES.md` §6.
    pub const UAV_TRACKING_REPORT: u8 = 0x6a;
}

/// 5GMM cause codes
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum GmmCause {
    IllegalUe = 3,
    PeiNotAccepted = 5,
    IllegalMe = 6,
    FiveGsServicesNotAllowed = 7,
    UeIdentityCannotBeDerivedByTheNetwork = 9,
    ImplicitlyDeregistered = 10,
    PlmnNotAllowed = 11,
    TrackingAreaNotAllowed = 12,
    RoamingNotAllowedInThisTrackingArea = 13,
    NoSuitableCellsInTrackingArea = 15,
    MacFailure = 20,
    SynchFailure = 21,
    Congestion = 22,
    UeSecurityCapabilitiesMismatch = 23,
    SecurityModeRejectedUnspecified = 24,
    NonFiveGAuthenticationUnacceptable = 26,
    N1ModeNotAllowed = 27,
    RestrictedServiceArea = 28,
    RedirectionToEpcRequired = 31,
    LaaiNotAllowed = 35,
    NoNetworkSlicesAvailable = 62,
    MaximumNumberOfPduSessionsReached = 65,
    InsufficientResourcesForSpecificSliceAndDnn = 67,
    InsufficientResourcesForSpecificSlice = 69,
    NgksiAlreadyInUse = 71,
    Non3gppAccessTo5gcnNotAllowed = 72,
    ServingNetworkNotAuthorized = 73,
    TemporarilyNotAuthorized = 74,
    PermanentlyNotAuthorized = 75,
    NotAuthorizedForThisCag = 76,
    WirelessanNotAllowed = 77,
    PayloadWasNotForwarded = 90,
    DnnNotSupportedOrNotSubscribedInTheSlice = 91,
    InsufficientUserPlaneResourcesForThePduSession = 92,
    SemanticallyIncorrectMessage = 95,
    InvalidMandatoryInformation = 96,
    MessageTypeNonExistentOrNotImplemented = 97,
    MessageTypeNotCompatibleWithTheProtocolState = 98,
    InformationElementNonExistentOrNotImplemented = 99,
    ConditionalIeError = 100,
    MessageNotCompatibleWithTheProtocolState = 101,
    ProtocolErrorUnspecified = 111,
    RequestAccepted = 0,
}

impl From<u8> for GmmCause {
    fn from(value: u8) -> Self {
        match value {
            3 => GmmCause::IllegalUe,
            5 => GmmCause::PeiNotAccepted,
            6 => GmmCause::IllegalMe,
            7 => GmmCause::FiveGsServicesNotAllowed,
            9 => GmmCause::UeIdentityCannotBeDerivedByTheNetwork,
            10 => GmmCause::ImplicitlyDeregistered,
            11 => GmmCause::PlmnNotAllowed,
            12 => GmmCause::TrackingAreaNotAllowed,
            13 => GmmCause::RoamingNotAllowedInThisTrackingArea,
            15 => GmmCause::NoSuitableCellsInTrackingArea,
            20 => GmmCause::MacFailure,
            21 => GmmCause::SynchFailure,
            22 => GmmCause::Congestion,
            23 => GmmCause::UeSecurityCapabilitiesMismatch,
            24 => GmmCause::SecurityModeRejectedUnspecified,
            26 => GmmCause::NonFiveGAuthenticationUnacceptable,
            27 => GmmCause::N1ModeNotAllowed,
            28 => GmmCause::RestrictedServiceArea,
            31 => GmmCause::RedirectionToEpcRequired,
            35 => GmmCause::LaaiNotAllowed,
            62 => GmmCause::NoNetworkSlicesAvailable,
            65 => GmmCause::MaximumNumberOfPduSessionsReached,
            67 => GmmCause::InsufficientResourcesForSpecificSliceAndDnn,
            69 => GmmCause::InsufficientResourcesForSpecificSlice,
            71 => GmmCause::NgksiAlreadyInUse,
            72 => GmmCause::Non3gppAccessTo5gcnNotAllowed,
            73 => GmmCause::ServingNetworkNotAuthorized,
            74 => GmmCause::TemporarilyNotAuthorized,
            75 => GmmCause::PermanentlyNotAuthorized,
            76 => GmmCause::NotAuthorizedForThisCag,
            77 => GmmCause::WirelessanNotAllowed,
            90 => GmmCause::PayloadWasNotForwarded,
            91 => GmmCause::DnnNotSupportedOrNotSubscribedInTheSlice,
            92 => GmmCause::InsufficientUserPlaneResourcesForThePduSession,
            95 => GmmCause::SemanticallyIncorrectMessage,
            96 => GmmCause::InvalidMandatoryInformation,
            97 => GmmCause::MessageTypeNonExistentOrNotImplemented,
            98 => GmmCause::MessageTypeNotCompatibleWithTheProtocolState,
            99 => GmmCause::InformationElementNonExistentOrNotImplemented,
            100 => GmmCause::ConditionalIeError,
            101 => GmmCause::MessageNotCompatibleWithTheProtocolState,
            111 => GmmCause::ProtocolErrorUnspecified,
            0 => GmmCause::RequestAccepted,
            _ => GmmCause::ProtocolErrorUnspecified,
        }
    }
}

/// Mobile identity types
pub mod mobile_identity_type {
    pub const NO_IDENTITY: u8 = 0;
    pub const SUCI: u8 = 1;
    pub const GUTI: u8 = 2;
    pub const IMEI: u8 = 3;
    pub const S_TMSI: u8 = 4;
    pub const IMEISV: u8 = 5;
    pub const MAC_ADDRESS: u8 = 6;
    pub const EUI64: u8 = 7;
}

/// Registration type values
pub mod registration_type {
    pub const INITIAL: u8 = 1;
    pub const MOBILITY_UPDATING: u8 = 2;
    pub const PERIODIC_UPDATING: u8 = 3;
    pub const EMERGENCY: u8 = 4;
    const DISASTER_ROAMING_MOBILITY_UPDATING: u8 = 6;
    const DISASTER_ROAMING_INITIAL: u8 = 7;

    /// The procedure asked for in `octet`, the 5GS registration type of a REGISTRATION
    /// REQUEST. The two for disaster roaming are an initial registration and a mobility
    /// update (TS 24.501 §5.5.1.2, §5.5.1.3), and the unused value is an initial registration
    /// (Table 9.11.3.7.1).
    pub(crate) fn procedure(octet: u8) -> u8 {
        match octet & 0x07 {
            0 | DISASTER_ROAMING_INITIAL => INITIAL,
            DISASTER_ROAMING_MOBILITY_UPDATING => MOBILITY_UPDATING,
            other => other,
        }
    }

    /// Whether `octet` asks for disaster roaming.
    pub(crate) fn for_disaster_roaming(octet: u8) -> bool {
        matches!(
            octet & 0x07,
            DISASTER_ROAMING_INITIAL | DISASTER_ROAMING_MOBILITY_UPDATING
        )
    }
}

/// Deregistration reason
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeregistrationReason {
    UeSwitchOff,
    UeNotSwitchOff,
    ReregistrationRequired,
}

/// Configuration update command parameters
#[derive(Debug, Clone, Default)]
pub struct ConfigurationUpdateCommandParam {
    /// Registration requested
    pub registration_requested: bool,
    /// Acknowledgement requested
    pub acknowledgement_requested: bool,
    /// Include NITZ (Network Identity and Time Zone)
    pub nitz: bool,
    /// Include GUTI
    pub guti: bool,
    /// Include the service area restriction in use
    pub service_area: bool,
    /// Include the registration area
    pub tai_list: bool,
    /// The new Configured NSSAI
    pub configured_nssai: Option<nextgcore_nas::fiveg::ie::Nssai>,
    /// The subscribed slices changed: these are the ones of the UE now
    pub slices: Option<ChangedSlices>,
}

/// The slices of a UE whose subscription changed.
#[derive(Debug, Clone, Default)]
pub struct ChangedSlices {
    pub allowed: Vec<crate::context::SNssai>,
    pub rejected_in_plmn: Vec<crate::context::SNssai>,
    pub rejected_in_area: Vec<crate::context::SNssai>,
}

// ============================================================================
// NAS Message Builder
// ============================================================================

/// NAS message builder for 5G GMM messages
#[derive(Debug)]
pub struct NasMessageBuilder {
    buffer: BytesMut,
}

impl NasMessageBuilder {
    /// Create a new NAS message builder
    pub fn new() -> Self {
        Self {
            buffer: BytesMut::with_capacity(1024),
        }
    }

    /// Create a new NAS message builder with security header
    pub fn with_security_header(security_header_type: u8) -> Self {
        let mut builder = Self::new();
        builder
            .buffer
            .put_u8(NEXTGCORE_NAS_EXTENDED_PROTOCOL_DISCRIMINATOR_5GMM);
        builder.buffer.put_u8(security_header_type);
        builder
    }

    /// Write extended protocol discriminator
    pub fn write_epd(&mut self, epd: u8) -> &mut Self {
        self.buffer.put_u8(epd);
        self
    }

    /// Write message type
    pub fn write_message_type(&mut self, msg_type: u8) -> &mut Self {
        self.buffer.put_u8(msg_type);
        self
    }

    /// Write a single byte
    pub fn write_u8(&mut self, value: u8) -> &mut Self {
        self.buffer.put_u8(value);
        self
    }

    /// Write two bytes (big endian)
    pub fn write_u16(&mut self, value: u16) -> &mut Self {
        self.buffer.put_u16(value);
        self
    }

    /// Write four bytes (big endian)
    pub fn write_u32(&mut self, value: u32) -> &mut Self {
        self.buffer.put_u32(value);
        self
    }

    /// Write bytes
    pub fn write_bytes(&mut self, data: &[u8]) -> &mut Self {
        self.buffer.put_slice(data);
        self
    }

    /// Write length-value pair
    pub fn write_lv(&mut self, data: &[u8]) -> &mut Self {
        self.buffer.put_u8(data.len() as u8);
        self.buffer.put_slice(data);
        self
    }

    /// Write type-length-value triplet
    pub fn write_tlv(&mut self, iei: u8, data: &[u8]) -> &mut Self {
        self.buffer.put_u8(iei);
        self.buffer.put_u8(data.len() as u8);
        self.buffer.put_slice(data);
        self
    }

    /// Write type-length-value with 2-byte length
    pub fn write_tlv_e(&mut self, iei: u8, data: &[u8]) -> &mut Self {
        self.buffer.put_u8(iei);
        self.buffer.put_u16(data.len() as u16);
        self.buffer.put_slice(data);
        self
    }

    /// Build the message and return the buffer
    pub fn build(self) -> Vec<u8> {
        self.buffer.to_vec()
    }

    /// Get current buffer length
    pub fn len(&self) -> usize {
        self.buffer.len()
    }

    /// Check if buffer is empty
    pub fn is_empty(&self) -> bool {
        self.buffer.is_empty()
    }
}

impl Default for NasMessageBuilder {
    fn default() -> Self {
        Self::new()
    }
}

// ============================================================================
// GMM Message Building Functions
// ============================================================================

/// Build Registration Accept message (TS 24.501 Section 8.2.7)
///
/// Produces the PLAIN inner NAS message (EPD + plain security header).
/// Callers MUST wrap it with `nas_security::nas_5gs_security_encode`
/// (integrity protected + ciphered) before sending — there is no
/// unprotected Registration Accept path.
///
/// Includes: 5GS registration result (mandatory), 5G-GUTI (0x77),
/// TAI list (0x54), Allowed NSSAI (0x15) and T3512 (0x5E).
/// Encode a duration in seconds as a GPRS Timer 3 IE (TS 24.008 §10.5.7.4a,
/// Table 10.5.163b).
///
/// The IE carries a 3-bit unit and a 5-bit value (0..=31), so it can only
/// express `value × unit`. This picks the *coarsest* unit that represents the
/// requested duration exactly and fits in 5 bits, so a configured value is
/// either encoded faithfully or rejected — never silently rounded to something
/// the operator did not ask for.
///
/// Coarsest-first is deliberate. A duration is often expressible in several
/// units (540 s is both 18 × 30 s and 9 × 1 min), and the conventional
/// encoding — the one peers and packet captures expect, and the one this AMF has
/// always emitted — is the coarser 9 × 1 min (wire octet 0xA9). Choosing the
/// finest unit instead would silently change the bytes on the wire for the exact
/// same configured duration.
///
/// Units, coarsest first: 320 h, 10 h, 1 h, 10 min, 1 min, 30 s, 2 s.
///
/// Returns the deactivated encoding (unit 111) for 0, per the spec's
/// "timer is deactivated" row. Falls back to 9 minutes — the historical
/// hardcoded default — for a duration no unit can express exactly, logging a
/// warning rather than emitting a wrong timer.
fn encode_gprs_timer3_seconds(seconds: u64) -> nextgcore_types::GprsTimer3 {
    use nextgcore_types::GprsTimer3 as T3;

    if seconds == 0 {
        return T3::new(T3::UNIT_DEACTIVATED, 0);
    }

    // (unit code, seconds per tick), coarsest granularity first.
    const UNITS: [(u8, u64); 7] = [
        (T3::UNIT_320_HOURS, 1_152_000),
        (T3::UNIT_10_HOURS, 36_000),
        (T3::UNIT_1_HOUR, 3600),
        (T3::UNIT_10_MINUTES, 600),
        (T3::UNIT_1_MINUTE, 60),
        (T3::UNIT_30_SECONDS, 30),
        (T3::UNIT_2_SECONDS, 2),
    ];

    for (unit, tick) in UNITS {
        if seconds.is_multiple_of(tick) {
            let ticks = seconds / tick;
            if (1..=31).contains(&ticks) {
                return T3::new(unit, ticks as u8);
            }
        }
    }

    log::warn!(
        "T3512 value {seconds}s is not representable as a GPRS Timer 3 \
         (value x unit, value <= 31); falling back to 9 minutes"
    );
    T3::new(T3::UNIT_1_MINUTE, 9)
}

/// Encode a duration in seconds as a GPRS Timer 2 IE value octet
/// (TS 24.008 §10.5.7.4, carried by TS 24.501 §9.11.2.4 as the T3346 value).
///
/// The octet is 3 bits of unit (bits 8-6) and 5 bits of value (bits 5-1), so it can
/// only express `value × unit` with `value <= 31`. Same policy as
/// [`encode_gprs_timer3_seconds`]: pick the COARSEST unit that represents the requested
/// duration exactly, so a configured value is either encoded faithfully or refused --
/// never silently rounded to something the operator did not ask for.
///
/// Units, coarsest first: decihours (6 min), 1 min, 2 s. `None` for a duration no unit
/// can express exactly, so the caller omits the IE rather than emitting a wrong
/// back-off: a UE told to wait the wrong time is worse than one told nothing, because
/// it acts on the value with full confidence.
pub(crate) fn encode_gprs_timer2_seconds(seconds: u64) -> Option<nextgcore_types::GprsTimer2> {
    if seconds == 0 {
        // Unit 111 = "timer is deactivated" (TS 24.008 Table 10.5.163).
        return Some(nextgcore_types::GprsTimer2::new(0x07 << 5));
    }
    let timer = gprs_timer2(seconds);
    if timer.is_none() {
        log::warn!(
            "T3346 value {seconds}s is not representable as a GPRS Timer 2 \
             (value x unit, value <= 31); omitting the back-off IE"
        );
    }
    timer
}

/// `seconds` as a GPRS Timer 2 in the coarsest unit that has it exactly, if one has. Zero is
/// the value zero, not "deactivated": with T3502 they differ (TS 24.501 §5.3.8, §5.5.1.2.7).
pub(crate) fn gprs_timer2(seconds: u64) -> Option<nextgcore_types::GprsTimer2> {
    // (unit code in bits 8-6, seconds per tick), coarsest first.
    const UNITS: [(u8, u64); 3] = [(2, 360), (1, 60), (0, 2)];
    if seconds == 0 {
        return Some(nextgcore_types::GprsTimer2::new(0));
    }
    UNITS.into_iter().find_map(|(unit, tick)| {
        let ticks = seconds / tick;
        (seconds.is_multiple_of(tick) && (1..=31).contains(&ticks))
            .then(|| nextgcore_types::GprsTimer2::new((unit << 5) | ticks as u8))
    })
}

/// `amf.ims_voice_over_ps`, set at the start (#3866). Not in the context: it is asked for while
/// the store of the UEs is locked, and others lock the store while they hold the context.
static IMS_VOICE_OVER_PS: AtomicBool = AtomicBool::new(false);

pub(crate) fn set_ims_voice_over_ps(on: bool) {
    IMS_VOICE_OVER_PS.store(on, Ordering::Relaxed);
}

/// Whether IMS voice over a PS session is supported for `ue` over 3GPP access (TS 23.501
/// §5.16.3.2); `None` with `amf.ims_voice_over_ps` off.
///
/// The setting is for all tracking areas of this AMF. A roamer has no such voice: it needs a
/// roaming agreement for it with the home PLMN, and there is no setting for one.
pub(crate) fn ims_voice_over_ps(ue: &AmfUe) -> Option<bool> {
    let on = IMS_VOICE_OVER_PS.load(Ordering::Relaxed);
    on.then(|| !crate::operator_barring::is_roaming(ue))
}

pub fn build_registration_accept(amf_ue: &AmfUe) -> Option<Vec<u8>> {
    build_registration_accept_for_sessions(amf_ue, None, None, 0)
}

/// [`build_registration_accept`] with the session IEs of a mobility or periodic
/// registration update (TS 24.501 §5.5.1.3.4, #759):
/// - `pdu_session_status`: the AMF's view after the request's releases, included
///   when the UE sent its own PDU session status;
/// - `reactivation_result`: bit n set when re-establishing PSI n's user plane
///   failed, included when the UE sent an Uplink data status;
/// - `area_restricted`: the ones of these that failed because the UE is in a non-allowed
///   area, told with 5GMM cause #28.
pub fn build_registration_accept_for_sessions(
    amf_ue: &AmfUe,
    pdu_session_status: Option<u16>,
    reactivation_result: Option<u16>,
    area_restricted: u16,
) -> Option<Vec<u8>> {
    // nas-06 Phase 2 (Tier C, REGISTRATION-CRITICAL): encoded via nextgcore-nas. Byte-
    // identical to the prior hand-rolled output — 5GS registration result LV
    // [01, access&7]; 5G-GUTI (0x77 TLV-E) when a next-GUTI is assigned; single-TAI
    // partial list type-00 (0x54 TLV); Allowed NSSAI (0x15 TLV, omitted when empty);
    // T3512 = 9 minutes (GPRS timer 3: unit 101 = multiples of 1 minute,
    // value 9 → wire octet 0xA9, TS 24.008 Table 10.5.163b). Locked by
    // `drift_registration_accept_minimal_through_nextgcore_nas` (reg-result+TAI+T3512) and
    // `golden_registration_accept_full` (GUTI + multi-S-NSSAI branches, derived from
    // the still-present encode_guti/encode_tai_list/encode_nssai_value helpers).
    debug_assert!(
        matches!(amf_ue.access_type & 0x07, 1..=3),
        "5GS registration result access type must be 1/2/3"
    );
    // "Emergency registered" (octet 3 bit 6, TS 24.501 Table 9.11.3.6.1). Set for an
    // EMERGENCY registration, which is what tells the UE it must not request a
    // non-emergency PDU session over this access (§6.4.1.1, TS 23.501 §5.16.4.9a) -- the
    // UE-side half of the restriction the AMF enforces in `handle_5gsm_message`. Before
    // #361 the bit had no field in the codec, so an emergency-registered UE was told it
    // held an ordinary registration.
    //
    // Keyed on the registration TYPE, not on `unauthenticated_emergency`: an emergency
    // registration that authenticated successfully is still emergency registered and still
    // subject to the same DNN restriction. The authentication outcome changes the security
    // context and the UDM interaction, not what the UE may ask for.
    let emergency_registered = amf_ue.registration_type == registration_type::EMERGENCY;
    let registration_result = nextgcore_ftypes::RegistrationResult {
        // TS 24.501 §5.5.1.2.4: only when the SMSF has confirmed it.
        sms_allowed: amf_ue.sms.smsf.is_some(),
        emergency_registered,
        // The UE was admitted by the checks for any UE, so it has normal service.
        disaster_roaming_as_normal: amf_ue.disaster_roaming,
        value: match amf_ue.access_type & 0x07 {
            2 => nextgcore_ftypes::RegistrationResultValue::Non3gppAccess,
            3 => nextgcore_ftypes::RegistrationResultValue::ThreeGppAndNon3gppAccess,
            _ => nextgcore_ftypes::RegistrationResultValue::ThreeGppAccess,
        },
    };

    // 5G-GUTI (optional, IEI 0x77 TLV-E) — only when a next-GUTI has been assigned.
    let guti = if amf_ue.next_guti.tmsi != 0 {
        let g = &amf_ue.next_guti;
        Some(nextgcore_ftypes::MobileIdentity::FiveGGuti(
            nextgcore_ftypes::FiveGGuti {
                plmn_id: to_nextgcore_plmn(&g.plmn_id),
                amf_region_id: g.amf_region_id,
                amf_set_id: g.amf_set_id,
                amf_pointer: g.amf_pointer,
                tmsi: g.tmsi,
            },
        ))
    } else {
        None
    };

    // TAI list (single TAI, list type 00 = one PLMN). The nextgcore-nas encoder backfills
    // the length octet; one TAC -> num-elements field 0, matching encode_tai_list.
    let tai_list = Some(registration_area(amf_ue));

    let equivalent_plmns: Vec<_> = crate::context::equivalent_plmns(amf_ue, &amf_ue.nr_tai.plmn_id)
        .iter()
        .map(to_nextgcore_plmn)
        .collect();

    // Allowed NSSAI; omitted when empty. The Requested NSSAI is never sent in its place
    // (#2794): it is what the UE asks for, not what it is allowed.
    //
    // #361: for an UNAUTHENTICATED emergency registration the IE is omitted unconditionally.
    // TS 23.502 §4.12.2.3: "NSSAI shall not be included by the UE. The AMF shall not send the
    // Allowed NSSAI in the Registration Accept message." This holds
    // also when `allowed_nssai` was not cleared.
    let nssai_source: &[crate::context::SNssai] = if amf_ue.unauthenticated_emergency {
        &[]
    } else {
        &amf_ue.allowed_nssai
    };
    let allowed_nssai = allowed_nssai(amf_ue, nssai_source);

    // T3512 value (IEI 0x5E, GPRS timer 3 — TS 24.501 §9.11.3.44 / TS 24.008
    // §10.5.7.4a Table 10.5.163b).
    //
    // Derived from the AMF context's t3512_value (seconds) rather than
    // hardcoded. Previously this was a literal 9 minutes while
    // `context.rs` carried `t3512_value: 3240` — 54 minutes — with no reader,
    // and `docker/rust/configs/5gc/amf.yaml` declared `time.t3512.value: 540`
    // (9 min) that nothing read. Three values, two of them dead, and the live
    // one agreeing with the YAML only by coincidence. `lib.rs`'s `load_config`
    // now applies `amf.time.t3512.value` to the context field, so the YAML is
    // authoritative and this call site stays the single encoder.
    //
    // A poisoned context lock falls back to the historical 9 minutes rather
    // than dropping a mandatory-for-this-message IE.
    let t3512_of_all = || {
        crate::context::amf_self()
            .read()
            .map(|ctx| ctx.t3512_value)
            .unwrap_or(540)
    };
    let t3512 = match amf_ue.mico {
        Some(mico) => mico.t3512.ie(),
        None => encode_gprs_timer3_seconds(t3512_of_all()),
    };
    let t3512_value = Some(t3512);
    let t3502_value = crate::context::amf_self()
        .read()
        .ok()
        .and_then(|ctx| ctx.t3502_value);

    // 5GS network feature support (IEI 0x21, TS 24.501 §9.11.3.5), carrying IWK N26.
    //
    // IWK N26 is ONLY for a UE that claimed S1 mode, because that is what §5.5.1.2.4
    // says: "If the UE included S1 mode supported indication in the REGISTRATION
    // REQUEST message, the AMF supporting interworking with EPS shall set the IWK N26
    // bit". A UE that never asked has the bit 0, and without
    // `amf.ims_voice_over_ps` no IE. `gmm_capability.s1_mode` is populated by the live registration parser
    // (`ngap_path::parse_registration_request_pdu`), which is where #116's criterion 2
    // had to land: the `gmm_handler` parser its text cites has only test callers.
    let s1_mode = amf_ue.gmm_capability.s1_mode;
    let voice = ims_voice_over_ps(amf_ue);
    let network_feature_support = (s1_mode || voice.is_some()).then(|| {
        nextgcore_nas::interworking::FiveGsNetworkFeatureSupport {
            iwk_n26: match s1_mode {
                true => iwk_n26_posture(),
                // The one that is the bit 0.
                false => nextgcore_nas::interworking::Iwk26::N26Supported,
            },
            ims_vops_3gpp: voice == Some(true),
        }
    });

    let msg =
        nextgcore_msg::FiveGmmMessage::RegistrationAccept(nextgcore_msg::RegistrationAccept {
            registration_result,
            presencemask: 0,
            guti,
            equivalent_plmns: (!equivalent_plmns.is_empty()).then_some(equivalent_plmns),
            tai_list,
            allowed_nssai,
            // #1942, #2794: the S-NSSAIs that NSAC or the slice selection rejected.
            rejected_nssai: rejected_nssai(&amf_ue.rejected_nssai_in_plmn, &amf_ue.rejected_nssai),
            configured_nssai: amf_ue.configured_nssai.as_ref().map(|c| c.to_nas()),
            network_feature_support,
            pdu_session_status: pdu_session_status.map(|psi| PduSessionStatus { length: 2, psi }),
            pdu_session_reactivation_result: reactivation_result,
            pdu_session_reactivation_result_error_cause: (area_restricted != 0).then(|| {
                let restricted = (1..16u8).filter(|psi| area_restricted & (1 << psi) != 0);
                let cause = GmmCause::RestrictedServiceArea as u8;
                restricted.flat_map(|psi| [psi, cause]).collect()
            }),
            mico_indication: crate::power_saving::indication(amf_ue),
            network_slicing_indication: amf_ue
                .slicing_subscription_changed
                .then_some(NETWORK_SLICING_SUBSCRIPTION_CHANGED),
            service_area_list: crate::mobility_restrictions::service_area_list(amf_ue),
            t3512_value,
            t3502_value,
            // Behind IEs that are not made here ([`ConfiguredNssai::nssrg_ie`]).
            nssrg_information: None,
        });
    Some(nextgcore_msg::build_5gmm_message(&msg).to_vec())
}

/// `amf.ims_voice_over_ps` is on until this is dropped. For a test that holds `CONTEXT_GUARD`.
#[cfg(test)]
pub(crate) struct ImsVoiceOn(());

#[cfg(test)]
impl ImsVoiceOn {
    pub(crate) fn new() -> Self {
        set_ims_voice_over_ps(true);
        Self(())
    }
}

#[cfg(test)]
impl Drop for ImsVoiceOn {
    fn drop(&mut self) {
        set_ims_voice_over_ps(false);
    }
}

/// The interworking posture this AMF can honestly advertise (TS 24.501 §9.11.3.5).
///
/// # The bit is inverted from the obvious reading, and getting it backwards is silent
///
/// It does **not** mean "interworking supported". TS 24.501 Table 9.11.3.5.1
/// (`24501-j62.txt:75100`) names it *"Interworking without N26 interface indicator"*:
///
/// | bit | means | UE behaviour (§5.5.1.2.4) |
/// |---|---|---|
/// | `0` | interworking without N26 **not** supported → the AMF **HAS** N26 | must use single-registration mode |
/// | `1` | interworking without N26 supported → the AMF has **no** N26 | may use dual-registration mode |
///
/// So the switch being **on** yields `Iwk26::N26Supported`, which encodes **0**. Writing
/// `if enabled() { WithoutN26Supported }` reads more naturally in English and is exactly
/// backwards — which is why #116 modelled this as an enum rather than a `bool`: at a call
/// site `WithoutN26Supported` cannot be mistaken for "N26 supported" the way `true` can.
/// Getting it wrong round-trips clean through every encode/decode test and surfaces only
/// as a UE expecting session continuity this core cannot provide.
///
/// # Why this reads the runtime switch, not a `cfg!` and not a config knob
///
/// #347's criterion 6 asks that a UE be told `IWK N26 = 0` *"only when the N26 leg is
/// actually enabled — and never merely because the code exists"*. A `cfg!(feature = …)`
/// fails that by construction: with the code compiled in the bit would flip whether or not
/// a socket was ever bound. [`crate::n26_path::enabled`] is the same switch the socket is
/// gated on, and `n26_path::n26_open` forces it back **off** when the bind is skipped or
/// fails — so the bit cannot claim an interface that does not exist.
///
/// This supersedes #116's stated deviation ("there is no config knob; this function is a
/// constant"). The knob #116 rejected was rejected because its non-default value would
/// always have been a lie; now the non-default value is the truth exactly when the leg is
/// up.
fn iwk_n26_posture() -> nextgcore_nas::interworking::Iwk26 {
    if crate::n26_path::enabled() {
        // The AMF HAS N26 => bit CLEAR. Deliberately this way round; see above.
        nextgcore_nas::interworking::Iwk26::N26Supported
    } else {
        nextgcore_nas::interworking::Iwk26::WithoutN26Supported
    }
}

/// Convert amfd's nibble-encoded PLMN into the nextgcore-nas digit-array `PlmnId` so the
/// two encoders emit identical bytes. amfd marks a 2-digit MNC with `mnc3 == 0xf`;
/// nextgcore-nas derives the 0xF filler from `mnc_len == 2`, so the two agree byte-for-byte.
pub(crate) fn to_nextgcore_plmn(p: &crate::context::PlmnId) -> nextgcore_types::PlmnId {
    // A decoded PLMN has 0 for the digit that is not there, and the two are compared.
    let (mnc3, mnc_len) = if p.mnc3 == 0x0f { (0, 2) } else { (p.mnc3, 3) };
    nextgcore_types::PlmnId::new([p.mcc1, p.mcc2, p.mcc3], [p.mnc1, p.mnc2, mnc3], mnc_len)
}

/// Encode a single-TAI "TAI list" per TS 24.501 Section 9.11.3.9
/// (list type 00 = one PLMN, non-consecutive TAC values).
pub fn encode_tai_list(tai: &crate::context::Tai5gs) -> Vec<u8> {
    let mut data = Vec::with_capacity(7);
    // Type of list = 00, number of elements = 1 (encoded as 0)
    data.push(0x00);
    // PLMN
    data.extend(tai.plmn_id.to_nas_octets());
    // TAC (24 bits)
    data.push((tai.tac >> 16) as u8);
    data.push((tai.tac >> 8) as u8);
    data.push(tai.tac as u8);
    data
}

/// The Network slicing indication "Network slicing subscription changed" (TS 24.501
/// Table 9.11.3.36.1, NSSCI in bit 1).
const NETWORK_SLICING_SUBSCRIPTION_CHANGED: u8 = 1;

/// The Allowed NSSAI IE, `None` without a slice. For a UE of another PLMN it has the S-NSSAIs of
/// the home PLMN too (TS 24.501 §5.5.1.2.4).
fn allowed_nssai(
    ue: &AmfUe,
    slices: &[crate::context::SNssai],
) -> Option<nextgcore_nas::fiveg::ie::Nssai> {
    let one = |s: &crate::context::SNssai| {
        let slice = crate::configured_nssai::ConfiguredSlice {
            s_nssai: s.clone(),
            home: crate::slice_mapping::home_slice(ue, s),
        };
        slice.to_nas()
    };
    (!slices.is_empty()).then(|| nextgcore_nas::fiveg::ie::Nssai {
        length: 0,
        s_nssai_list: slices.iter().map(one).collect(),
    })
}

/// Rejected S-NSSAI cause "S-NSSAI not available in the current PLMN or SNPN" (TS 24.501
/// Table 9.11.3.46.1, bits 4-1 = 0000).
pub const REJECTED_NSSAI_CAUSE_NOT_IN_PLMN: u8 = 0;

/// The Rejected NSSAI IE value of the S-NSSAIs rejected for the PLMN and of those rejected
/// for the registration area, `None` for none. It has at most eight (TS 24.501 §9.11.3.46).
fn rejected_nssai(
    in_plmn: &[crate::context::SNssai],
    in_area: &[crate::context::SNssai],
) -> Option<Vec<u8>> {
    let in_plmn = &in_plmn[..in_plmn.len().min(8)];
    let in_area = &in_area[..in_area.len().min(8 - in_plmn.len())];
    let mut value = encode_rejected_nssai_value(in_plmn, REJECTED_NSSAI_CAUSE_NOT_IN_PLMN);
    value.extend(encode_rejected_nssai_value(
        in_area,
        REJECTED_NSSAI_CAUSE_NOT_IN_REGISTRATION_AREA,
    ));
    (!value.is_empty()).then_some(value)
}

/// Rejected S-NSSAI cause "S-NSSAI not available in the current registration area"
/// (TS 24.501 Table 9.11.3.46.1, bits 4-1 = 0001), the cause §5.5.1.2.4 gives a UE
/// that does not support extended rejected NSSAI for a slice whose maximum number of
/// UEs is reached (#1942).
pub const REJECTED_NSSAI_CAUSE_NOT_IN_REGISTRATION_AREA: u8 = 1;

/// Encode a Rejected NSSAI IE value (TS 24.501 §9.11.3.46): per rejected S-NSSAI,
/// one octet of (length of the S-NSSAI << 4 | cause), then SST and an optional SD.
pub fn encode_rejected_nssai_value(snssais: &[crate::context::SNssai], cause: u8) -> Vec<u8> {
    let mut data = Vec::new();
    for snssai in snssais {
        match snssai.sd {
            Some(sd) => {
                data.push((4 << 4) | (cause & 0x0F));
                data.push(snssai.sst);
                data.push((sd >> 16) as u8);
                data.push((sd >> 8) as u8);
                data.push(sd as u8);
            }
            None => {
                data.push((1 << 4) | (cause & 0x0F));
                data.push(snssai.sst);
            }
        }
    }
    data
}

/// Encode an NSSAI IE value (list of S-NSSAIs) per TS 24.501 Section 9.11.3.37
pub fn encode_nssai_value(snssais: &[crate::context::SNssai]) -> Vec<u8> {
    let mut data = Vec::new();
    for snssai in snssais {
        match snssai.sd {
            Some(sd) => {
                data.push(4); // length of S-NSSAI contents: SST + SD
                data.push(snssai.sst);
                data.push((sd >> 16) as u8);
                data.push((sd >> 8) as u8);
                data.push(sd as u8);
            }
            None => {
                data.push(1); // SST only
                data.push(snssai.sst);
            }
        }
    }
    data
}

/// Build Registration Reject message (TS 24.501 Section 8.2.8).
///
/// nas-06 Phase 1: encoded via the conformant `nextgcore-nas` library. Byte-identical
/// to the previous hand-rolled output (plain header + mandatory 5GMM cause; the
/// optional T3346/T3502/EAP IEs are not emitted by amfd). Locked by
/// `drift_registration_reject_through_nextgcore_nas` and `golden_registration_reject`.
pub fn build_registration_reject(gmm_cause: GmmCause) -> Vec<u8> {
    build_registration_reject_with_backoff(gmm_cause, None)
}

/// #1942: a Registration Reject carrying the Rejected NSSAI (IEI 0x69, TS 24.501
/// §8.2.9.6), each S-NSSAI with cause "not available in the current registration
/// area", as §5.5.1.2.5 requires with #62.
pub fn build_registration_reject_with_rejected_nssai(
    gmm_cause: GmmCause,
    in_plmn: &[crate::context::SNssai],
    in_area: &[crate::context::SNssai],
) -> Vec<u8> {
    let msg =
        nextgcore_msg::FiveGmmMessage::RegistrationReject(nextgcore_msg::RegistrationReject {
            gmm_cause: gmm_cause as u8,
            t3346_value: None,
            t3502_value: None,
            eap_message: None,
            rejected_nssai: rejected_nssai(in_plmn, in_area),
        });
    nextgcore_msg::build_5gmm_message(&msg).to_vec()
}

/// Build a Registration Reject carrying an optional T3346 back-off
/// (TS 24.501 §5.3.5 NAS-level congestion control, §8.2.8).
///
/// `t3346_secs` is the wait the AMF is imposing. The IE only makes sense alongside a
/// congestion cause -- TS 24.501 §5.3.5 pairs the back-off with 5GMM cause #22 -- so a
/// caller passing one with an unrelated cause is logged: a UE that receives a back-off
/// with, say, #3 "illegal UE" is being told both "never come back" and "come back in
/// 60 s".
pub fn build_registration_reject_with_backoff(
    gmm_cause: GmmCause,
    t3346_secs: Option<u64>,
) -> Vec<u8> {
    let t3346_value = t3346_secs.and_then(|secs| {
        if gmm_cause != GmmCause::Congestion {
            log::warn!(
                "T3346 back-off of {secs}s attached to Registration Reject cause #{} rather \
                 than #22 (Congestion); TS 24.501 §5.3.9 pairs the back-off with congestion",
                gmm_cause as u8
            );
        }
        encode_gprs_timer2_seconds(secs)
    });
    let msg =
        nextgcore_msg::FiveGmmMessage::RegistrationReject(nextgcore_msg::RegistrationReject {
            gmm_cause: gmm_cause as u8,
            t3346_value,
            ..Default::default()
        });
    nextgcore_msg::build_5gmm_message(&msg).to_vec()
}

/// Build Security Mode Reject message (TS 24.501 Section 8.2.27).
///
/// The UE sends it, and the AMF does not: the tests build the one of a UE with it.
pub fn build_security_mode_reject(gmm_cause: GmmCause) -> Vec<u8> {
    // nas-06 Phase 1: encoded via nextgcore-nas (plain header + mandatory 5GMM cause).
    // Byte-identical to the prior hand-rolled output; locked by
    // `drift_security_mode_reject_through_nextgcore_nas` + `golden_security_mode_reject`.
    let msg =
        nextgcore_msg::FiveGmmMessage::SecurityModeReject(nextgcore_msg::SecurityModeReject {
            gmm_cause: gmm_cause as u8,
        });
    nextgcore_msg::build_5gmm_message(&msg).to_vec()
}

/// SERVICE ACCEPT (plain inner; wrap with nas_5gs_security_encode) for a Service
/// Request from CM-IDLE (#518) or on the UE's NG connection (TS 24.501 §8.2.17):
/// `pdu_session_status` is the AMF's view after the request's local releases
/// (included when the UE sent its own), `reactivation_result` has bit n set for a
/// PSI whose user plane could not be re-activated (§9.11.3.42, included when the
/// UE sent an Uplink data status). The PDU session status is 0x50, LV: len 2 + the
/// PSI bitmap little-endian on the wire (§9.11.3.44). Locked by
/// `golden_service_accept`.
pub fn build_service_accept_for_sessions(
    pdu_session_status: Option<u16>,
    reactivation_result: Option<u16>,
) -> Vec<u8> {
    let msg = nextgcore_msg::FiveGmmMessage::ServiceAccept(nextgcore_msg::ServiceAccept {
        pdu_session_status: pdu_session_status.map(|psi| PduSessionStatus { length: 2, psi }),
        pdu_session_reactivation_result: reactivation_result,
        eap_message: None,
        t3448_value: None,
    });
    nextgcore_msg::build_5gmm_message(&msg).to_vec()
}

/// Build Service Reject message (TS 24.501 Section 8.2.18).
///
/// nas-06 Phase 2 (Tier C): encoded via nextgcore-nas. Byte-identical to the prior hand-
/// rolled output — mandatory 5GMM cause, then the optional PDU session status
/// (0x50). Locked by `golden_service_reject`.
///
/// `pdu_session_status` is the AMF's sessions, given when the SERVICE REQUEST
/// carried a PDU session status (TS 24.501 §5.6.1.5); `None` leaves the IE out.
/// It is the caller's to give, from the request it rejects: an AMF UE context
/// holds no copy of a request's IEs.
pub fn build_service_reject(gmm_cause: GmmCause, pdu_session_status: Option<u16>) -> Vec<u8> {
    build_service_reject_with_backoff(gmm_cause, pdu_session_status, None)
}

/// Build a Service Reject carrying an optional T3346 back-off
/// (TS 24.501 §5.3.5, §8.2.18). See [`build_registration_reject_with_backoff`].
pub fn build_service_reject_with_backoff(
    gmm_cause: GmmCause,
    pdu_session_status: Option<u16>,
    t3346_secs: Option<u64>,
) -> Vec<u8> {
    let t3346_value = t3346_secs.and_then(|secs| {
        if gmm_cause != GmmCause::Congestion {
            log::warn!(
                "T3346 back-off of {secs}s attached to Service Reject cause #{} rather than \
                 #22 (Congestion); TS 24.501 §5.3.5 pairs the back-off with congestion",
                gmm_cause as u8
            );
        }
        encode_gprs_timer2_seconds(secs)
    });
    let msg = nextgcore_msg::FiveGmmMessage::ServiceReject(nextgcore_msg::ServiceReject {
        gmm_cause: gmm_cause as u8,
        pdu_session_status: pdu_session_status.map(|psi| PduSessionStatus { length: 2, psi }),
        t3346_value,
        eap_message: None,
    });
    nextgcore_msg::build_5gmm_message(&msg).to_vec()
}

/// Build Deregistration Accept message (UE-initiated; plain inner).
///
/// nas-06 Phase 2 (Tier D): encoded via nextgcore-nas. The UE-initiated Deregistration
/// Accept has no body, so this is the bare plain header — byte-identical to the
/// prior hand-rolled output. Locked by `golden_deregistration_accept`.
pub fn build_deregistration_accept(_amf_ue: &AmfUe) -> Option<Vec<u8>> {
    let msg = nextgcore_msg::FiveGmmMessage::DeregistrationAcceptFromUe;
    Some(nextgcore_msg::build_5gmm_message(&msg).to_vec())
}

/// Build Deregistration Request message (network-initiated; plain inner,
/// TS 24.501 Section 8.2.11; wrap with nas_5gs_security_encode).
///
/// The De-registration type IE (TS 24.501 §9.11.3.20) is encoded conformantly:
/// bit 3 = Re-registration required, bits 2-1 = Access type (01 = 3GPP access).
/// In the network-to-UE direction bit 4 (Switch off) is spare and set to 0, so a
/// re-registration-required request encodes 0x05 and a plain one 0x01. Still
/// hand-rolled (not routed through nextgcore-nas, whose network-direction
/// De-registration type is not yet modelled); the byte layout is locked by
/// `golden_deregistration_request_type`.
pub fn build_deregistration_request(
    _amf_ue: &AmfUe,
    dereg_reason: DeregistrationReason,
    gmm_cause: Option<GmmCause>,
) -> Option<Vec<u8>> {
    let mut builder = NasMessageBuilder::new();

    // GMM header (plain inner message)
    builder.write_epd(NEXTGCORE_NAS_EXTENDED_PROTOCOL_DISCRIMINATOR_5GMM);
    builder.write_u8(security_header::PLAIN_NAS_MESSAGE);
    builder.write_message_type(message_type::DEREGISTRATION_REQUEST_TO_UE);

    // De-registration type (TS 24.501 §9.11.3.20): bit 3 = re-registration required,
    // bits 2-1 = access type (01 = 3GPP); bit 4 (switch off) is spare in the N->UE
    // direction and set to 0.
    let re_registration_required =
        matches!(dereg_reason, DeregistrationReason::ReregistrationRequired);
    const ACCESS_TYPE_3GPP: u8 = 0x01;
    let dereg_type = ((re_registration_required as u8) << 2) | ACCESS_TYPE_3GPP;
    builder.write_u8(dereg_type);

    // 5GMM cause (optional, IEI = 0x58)
    if let Some(cause) = gmm_cause {
        builder.write_u8(0x58); // IEI
        builder.write_u8(cause as u8);
    }

    Some(builder.build())
}

/// Build Identity Request message (TS 24.501 Section 8.2.21)
///
/// `identity_type` is one of `mobile_identity_type::*` (SUCI for the
/// subscription identity before authentication, IMEI/IMEISV for PEI).
pub fn build_identity_request(identity_type: u8) -> Vec<u8> {
    // nas-06 Phase 2 (Tier A): encoded via nextgcore-nas (plain header + mandatory
    // type-of-identity V field, low 3 bits). Byte-identical to the prior hand-
    // rolled output for every valid identity type; locked by
    // `drift_identity_request_through_nextgcore_nas` + `golden_identity_request`.
    // Identity type 0 ("no identity") is invalid in an Identity Request (callers
    // pass SUCI/IMEISV); nextgcore-nas floors it to SUCI, so guard it in debug builds.
    debug_assert!(
        identity_type & 0x07 != 0,
        "Identity Request with identity type 0 (no identity) is invalid"
    );
    let msg = nextgcore_msg::FiveGmmMessage::IdentityRequest(nextgcore_msg::IdentityRequest {
        identity_type: FiveGsIdentityType::from(identity_type),
    });
    nextgcore_msg::build_5gmm_message(&msg).to_vec()
}

/// Build Authentication Request message (TS 24.501 Section 8.2.1).
///
/// nas-06 Phase 2 (Tier B, LIVE 5G-AKA path): encoded via nextgcore-nas. Byte-identical
/// to the prior hand-rolled output — ngKSI half-octet (TS 24.501 9.11.3.32: bit 4
/// = TSC, bits 1-3 = key set id), mandatory ABBA (LV), RAND (type-3 TV, IEI 0x21,
/// no length octet), AUTN (TLV, IEI 0x20). AUTN is the fixed 128-bit field, always
/// 16 octets per TS 33.501 — nextgcore-nas hard-codes the length octet to 16, matching
/// amfd's `autn.len()` for every real input (guarded by debug_assert). Locked by
/// `drift_authentication_request_through_nextgcore_nas` + `golden_authentication_request`.
pub fn build_authentication_request(amf_ue: &AmfUe) -> Vec<u8> {
    debug_assert_eq!(
        amf_ue.autn.len(),
        NEXTGCORE_AUTN_LEN,
        "AUTN must be 16 octets (TS 33.501) for a conformant Authentication Request"
    );
    let mut autn = [0u8; NEXTGCORE_AUTN_LEN];
    let n = amf_ue.autn.len().min(NEXTGCORE_AUTN_LEN);
    autn[..n].copy_from_slice(&amf_ue.autn[..n]);

    let msg = nextgcore_msg::FiveGmmMessage::AuthenticationRequest(
        nextgcore_msg::AuthenticationRequest {
            ngksi: nextgcore_types::KeySetIdentifier::new(amf_ue.nas_tsc, amf_ue.nas_ksi),
            abba: nextgcore_types::Abba::new(amf_ue.abba[..amf_ue.abba_len as usize].to_vec()),
            rand: Some(amf_ue.rand),
            autn: Some(autn),
            eap_message: None,
        },
    );
    nextgcore_msg::build_5gmm_message(&msg).to_vec()
}

/// Build the AUTHENTICATION REQUEST with an EAP-Request of the AUSF, as it is, in the EAP
/// message IE, the ngKSI and the ABBA (TS 24.501 §5.4.1.2.4.2, §8.2.1). RAND and AUTN are
/// for 5G-AKA only.
pub fn build_eap_authentication_request(amf_ue: &AmfUe, eap_request: &[u8]) -> Vec<u8> {
    let msg = nextgcore_msg::FiveGmmMessage::AuthenticationRequest(
        nextgcore_msg::AuthenticationRequest {
            ngksi: nextgcore_types::KeySetIdentifier::new(amf_ue.nas_tsc, amf_ue.nas_ksi),
            abba: nextgcore_types::Abba::new(amf_ue.abba[..amf_ue.abba_len as usize].to_vec()),
            rand: None,
            autn: None,
            eap_message: Some(nextgcore_types::EapMessage::new(eap_request.to_vec())),
        },
    );
    nextgcore_msg::build_5gmm_message(&msg).to_vec()
}

/// Build the AUTHENTICATION REJECT with the EAP-Failure of the AUSF (TS 24.501
/// §5.4.1.2.2.10).
pub fn build_eap_authentication_reject(eap_failure: &[u8]) -> Vec<u8> {
    let msg =
        nextgcore_msg::FiveGmmMessage::AuthenticationReject(nextgcore_msg::AuthenticationReject {
            eap_message: Some(nextgcore_types::EapMessage::new(eap_failure.to_vec())),
        });
    nextgcore_msg::build_5gmm_message(&msg).to_vec()
}

/// Build the AUTHENTICATION RESULT with the EAP-Failure of the AUSF, after which the
/// procedure goes on (TS 24.501 §5.4.1.2.2.10, §8.2.3).
pub fn build_authentication_result(amf_ue: &AmfUe, eap_failure: &[u8]) -> Vec<u8> {
    let msg =
        nextgcore_msg::FiveGmmMessage::AuthenticationResult(nextgcore_msg::AuthenticationResult {
            ngksi: nextgcore_types::KeySetIdentifier::new(amf_ue.nas_tsc, amf_ue.nas_ksi),
            eap_message: nextgcore_types::EapMessage::new(eap_failure.to_vec()),
            abba: None,
        });
    nextgcore_msg::build_5gmm_message(&msg).to_vec()
}

/// Build Authentication Reject message (TS 24.501 Section 8.2.4).
///
/// nas-06 Phase 1: encoded via nextgcore-nas. Without the optional EAP
/// message IE the output is the bare plain header — byte-identical to the
/// prior hand-rolled output. Locked by `drift_authentication_reject_through_nextgcore_nas`
/// + `golden_authentication_reject`.
pub fn build_authentication_reject() -> Vec<u8> {
    let msg =
        nextgcore_msg::FiveGmmMessage::AuthenticationReject(nextgcore_msg::AuthenticationReject {
            eap_message: None,
        });
    nextgcore_msg::build_5gmm_message(&msg).to_vec()
}

/// Build Security Mode Command message (TS 24.501 Section 8.2.25)
///
/// Plain inner message; callers MUST wrap it with
/// `nas_5gs_security_encode(.., INTEGRITY_PROTECTED_WITH_NEW_5G_NAS_SECURITY_CONTEXT)`.
/// Replays the UE security capability exactly as received in the
/// Registration Request (anti-bidding-down, TS 33.501 Section 6.7.2).
pub fn build_security_mode_command(amf_ue: &AmfUe) -> Option<Vec<u8>> {
    build_security_mode_command_with(amf_ue, None, None)
}

/// The SECURITY MODE COMMAND for the 5G NAS security context in use that tells the UE its EPS NAS
/// algorithms, with the S1 capability it sent (TS 24.501 §5.4.2.4, §8.2.25.8). The AMF has the
/// IMEISV and the whole initial message already, so it asks for neither.
pub fn build_eps_algorithms_command(
    amf_ue: &AmfUe,
    eps: crate::context::EpsNasAlgorithms,
    s1_capability: Vec<u8>,
) -> Vec<u8> {
    let mut command = security_mode_command(amf_ue, None, Some((eps, s1_capability)));
    command.imeisv_request = None;
    command.additional_5g_security_information = None;
    let command = nextgcore_msg::FiveGmmMessage::SecurityModeCommand(command);
    nextgcore_msg::build_5gmm_message(&command).to_vec()
}

/// [`build_security_mode_command`] with what the UE gets besides: after an EAP authentication its
/// `eap_success` and the ABBA (TS 24.501 §5.4.2.2, §8.2.25), and the EPS NAS algorithms with the
/// S1 capability that the UE sent.
pub fn build_security_mode_command_with(
    amf_ue: &AmfUe,
    eap_success: Option<&[u8]>,
    eps: Option<(crate::context::EpsNasAlgorithms, Vec<u8>)>,
) -> Option<Vec<u8>> {
    let command = security_mode_command(amf_ue, eap_success, eps);
    let command = nextgcore_msg::FiveGmmMessage::SecurityModeCommand(command);
    Some(nextgcore_msg::build_5gmm_message(&command).to_vec())
}

fn security_mode_command(
    amf_ue: &AmfUe,
    eap_success: Option<&[u8]>,
    eps: Option<(crate::context::EpsNasAlgorithms, Vec<u8>)>,
) -> nextgcore_msg::SecurityModeCommand {
    // nas-06 Phase 2 (Tier B, LIVE registration/security-mode path): encoded via
    // nextgcore-nas. Byte-identical to the prior hand-rolled output:
    //   - Selected NAS security algorithms (9.11.3.34: bits 8-5 ciphering, 4-1 integrity)
    //   - ngKSI (bit 4 = TSC, bits 1-3 = key set id)
    //   - Replayed UE security capabilities (LV): 2 octets, OR 4 when EPS algorithms
    //     are present — replicating amfd's exact `eea != 0 || eia != 0` conditional.
    //   - IMEISV request (type-1 TV, IEI 0xE, value 1 -> 0xE1)
    //   - Additional 5G security information (TLV, IEI 0x36, "retransmission requested")
    // ABBA goes with an EAP-Success only. Locked by
    // `drift_security_mode_command_through_nextgcore_nas` + `golden_security_mode_command`
    // (the golden covers BOTH the 2- and 4-octet UE-sec-cap branches).
    let cap = &amf_ue.ue_security_capability;
    let replayed = if cap.eea != 0 || cap.eia != 0 {
        nextgcore_types::UeSecurityCapability::with_eps(cap.ea, cap.ia, cap.eea, cap.eia)
    } else {
        nextgcore_types::UeSecurityCapability::new(cap.ea, cap.ia)
    };

    let (eps, s1_capability) = eps.unzip();
    nextgcore_msg::SecurityModeCommand {
        selected_nas_security_algorithms: nextgcore_types::SecurityAlgorithms::new(
            amf_ue.selected_enc_algorithm,
            amf_ue.selected_int_algorithm,
        ),
        ngksi: nextgcore_types::KeySetIdentifier::new(amf_ue.nas_tsc, amf_ue.nas_ksi),
        replayed_ue_security_capabilities: replayed,
        imeisv_request: Some(1),
        selected_eps_nas_security_algorithms: eps
            .map(|eps| nextgcore_types::SecurityAlgorithms::new(eps.ciphering, eps.integrity)),
        // TS 24.501 §9.11.3.12 Table 9.11.3.12.1: bit 2 = RINMR (0x02),
        // bit 1 = HDP (0x01, kept clear: amfd never requests horizontal K'AMF derivation).
        additional_5g_security_information: Some(nextgcore_msg::ADDITIONAL_5G_SECURITY_RINMR),
        eap_message: eap_success.map(|e| nextgcore_types::EapMessage::new(e.to_vec())),
        abba: eap_success
            .map(|_| nextgcore_types::Abba::new(amf_ue.abba[..amf_ue.abba_len as usize].to_vec())),
        replayed_s1_ue_security_capabilities: s1_capability,
    }
}

/// The registration area of `amf_ue`: the tracking area it is in.
fn registration_area(amf_ue: &AmfUe) -> nextgcore_ftypes::TaiList {
    tai_list(std::slice::from_ref(&amf_ue.nr_tai))
}

/// `tais` as a 5GS tracking area identity list: for each PLMN one partial list.
pub(crate) fn tai_list(tais: &[crate::context::Tai5gs]) -> nextgcore_ftypes::TaiList {
    let mut elements: Vec<nextgcore_ftypes::TaiListElement> = Vec::new();
    for tai in tais {
        let plmn = to_nextgcore_plmn(&tai.plmn_id);
        let [_, a, b, c] = tai.tac.to_be_bytes();
        let of_plmn = elements.iter_mut().find_map(|e| match e {
            nextgcore_ftypes::TaiListElement::PartialTaiList0 { plmn_id, tacs }
                if *plmn_id == plmn =>
            {
                Some(tacs)
            }
            _ => None,
        });
        match of_plmn {
            Some(tacs) => tacs.push([a, b, c]),
            None => elements.push(nextgcore_ftypes::TaiListElement::PartialTaiList0 {
                plmn_id: plmn,
                tacs: vec![[a, b, c]],
            }),
        }
    }
    nextgcore_ftypes::TaiList {
        length: 0,
        elements,
    }
}

/// The SMS indication IE (TS 24.501 §9.11.3.50A): bit 1 is the SMS availability indication.
pub(crate) fn sms_indication_ie(is_available: bool) -> u8 {
    0xF0 | u8::from(is_available)
}

/// Build Configuration Update Command message
pub fn build_configuration_update_command(
    amf_ue: &AmfUe,
    param: &ConfigurationUpdateCommandParam,
) -> Option<Vec<u8>> {
    // nas-06 Phase 2 (Tier D): encoded via nextgcore-nas. Byte-identical to the prior
    // hand-rolled output — optional configuration update indication (type-1 TV,
    // IEI 0xD: bit 1 = ack, bit 2 = registration) and optional 5G-GUTI (0x77 TLV-E,
    // reusing to_nextgcore_plmn). amfd carries no other configuration IE (NITZ is a
    // future TODO and was never emitted). Locked by golden_configuration_update_command.
    let configuration_update_indication =
        if param.registration_requested || param.acknowledgement_requested {
            let mut ind = 0u8;
            if param.acknowledgement_requested {
                ind |= 0x01;
            }
            if param.registration_requested {
                ind |= 0x02;
            }
            Some(ind)
        } else {
            None
        };

    let guti = if param.guti && amf_ue.next_guti.tmsi != 0 {
        let g = &amf_ue.next_guti;
        Some(nextgcore_ftypes::MobileIdentity::FiveGGuti(
            nextgcore_ftypes::FiveGGuti {
                plmn_id: to_nextgcore_plmn(&g.plmn_id),
                amf_region_id: g.amf_region_id,
                amf_set_id: g.amf_set_id,
                amf_pointer: g.amf_pointer,
                tmsi: g.tmsi,
            },
        ))
    } else {
        None
    };

    let slices = param.slices.as_ref();
    let msg = nextgcore_msg::FiveGmmMessage::ConfigurationUpdateCommand(
        nextgcore_msg::ConfigurationUpdateCommand {
            configuration_update_indication,
            guti,
            tai_list: param.tai_list.then(|| registration_area(amf_ue)),
            allowed_nssai: slices.and_then(|s| allowed_nssai(amf_ue, &s.allowed)),
            network_slicing_indication: slices.map(|_| NETWORK_SLICING_SUBSCRIPTION_CHANGED),
            service_area_list: param.service_area.then(|| {
                use crate::mobility_restrictions::{all_areas_allowed, service_area_list};
                service_area_list(amf_ue).unwrap_or_else(|| all_areas_allowed(amf_ue))
            }),
            full_name_for_network: None,
            short_name_for_network: None,
            local_time_zone: None,
            universal_time_and_local_time_zone: None,
            network_daylight_saving_time: None,
            ladn_information: None,
            configured_nssai: param.configured_nssai.clone(),
            rejected_nssai: slices
                .and_then(|s| rejected_nssai(&s.rejected_in_plmn, &s.rejected_in_area)),
        },
    );
    Some(nextgcore_msg::build_5gmm_message(&msg).to_vec())
}

/// The longest Payload container value a DL NAS TRANSPORT can carry: TS 24.501
/// §9.11.3.39, a type 6 (TLV-E / LV-E) IE whose length field is two octets
/// (65 535 octets, #1636).
pub const MAX_PAYLOAD_CONTAINER_LEN: usize = u16::MAX as usize;

/// Build DL NAS Transport message. `None` for a payload container longer than
/// [`MAX_PAYLOAD_CONTAINER_LEN`] (#1636). Before, its length was truncated to 16
/// bits, so the message was framed with a wrong length.
pub fn build_dl_nas_transport(
    psi: Option<u8>,
    payload_container_type: u8,
    payload_container: &[u8],
    gmm_cause: Option<GmmCause>,
    back_off: Option<nextgcore_types::GprsTimer3>,
) -> Option<Vec<u8>> {
    let mut builder = NasMessageBuilder::new();

    // GMM header (plain inner message)
    builder.write_epd(NEXTGCORE_NAS_EXTENDED_PROTOCOL_DISCRIMINATOR_5GMM);
    builder.write_u8(security_header::PLAIN_NAS_MESSAGE);
    builder.write_message_type(message_type::DL_NAS_TRANSPORT);

    // Payload container type (mandatory)
    builder.write_u8(payload_container_type);

    // Payload container (mandatory, LV-E): refused, not truncated, past 65 535.
    let Ok(len) = u16::try_from(payload_container.len()) else {
        log::warn!(
            "DL NAS TRANSPORT not built: a {}-byte payload container exceeds the \
             {MAX_PAYLOAD_CONTAINER_LEN}-byte maximum (TS 24.501 §9.11.3.39)",
            payload_container.len()
        );
        return None;
    };
    builder.write_u16(len);
    builder.write_bytes(payload_container);

    // PDU session ID (optional, IEI = 0x12) — only for N1 SM payloads
    if let Some(psi) = psi {
        builder.write_u8(0x12); // IEI
        builder.write_u8(psi);
    }

    // 5GMM cause (optional, IEI = 0x58)
    if let Some(cause) = gmm_cause {
        builder.write_u8(0x58); // IEI
        builder.write_u8(cause as u8);
    }

    // Back-off timer value (optional, IEI = 0x37), a GPRS timer 3 (TS 24.501 §9.11.2.5)
    if let Some(timer) = back_off {
        builder.write_bytes(&[0x37, 1, (timer.unit << 5) | (timer.value & 0x1F)]);
    }

    Some(builder.build())
}

/// Build a DL NAS Transport (TS 24.501 §8.2.10) carrying a PCF-provided UPDP
/// message (e.g. MANAGE UE POLICY COMMAND, TS 24.501 Annex D) toward the UE
/// — Wave-6 E5. Thin wrapper over the generic 5GMM DL NAS Transport builder
/// with payload container type "UE policy container" (0x05, TS 24.501
/// Table 9.11.3.40.1); no PDU session ID and no 5GMM cause (the container is
/// being *forwarded*, not rejected). Mirrors
/// `positioning::build_lpp_dl_nas`. The returned NAS PDU still needs NAS
/// security protection by the caller before it goes on the wire.
pub fn build_ue_policy_dl_nas(updp_pdu: &[u8]) -> Option<Vec<u8>> {
    build_dl_nas_transport(
        None,
        crate::gmm_handler::payload_container_type::UE_POLICY_CONTAINER,
        updp_pdu,
        None,
        None,
    )
}

/// Build 5GMM Status message (plain inner; wrap with nas_5gs_security_encode).
///
/// nas-06 Phase 1: encoded via nextgcore-nas (plain header + mandatory 5GMM cause).
/// Byte-identical to the prior hand-rolled output; locked by
/// `drift_gmm_status_through_nextgcore_nas` + `golden_gmm_status`.
pub fn build_gmm_status(gmm_cause: GmmCause) -> Option<Vec<u8>> {
    let msg = nextgcore_msg::FiveGmmMessage::FiveGmmStatus(nextgcore_msg::FiveGmmStatus {
        gmm_cause: gmm_cause as u8,
    });
    Some(nextgcore_msg::build_5gmm_message(&msg).to_vec())
}

// ============================================================================
// Helper Functions
// ============================================================================

/// Encode GUTI to bytes
fn encode_guti(guti: &Guti5gs) -> Vec<u8> {
    let mut data = Vec::with_capacity(13);

    // Type of identity (GUTI = 2) in lower 3 bits
    data.push(0xf0 | mobile_identity_type::GUTI);

    // MCC/MNC (3 bytes)
    data.extend(guti.plmn_id.to_nas_octets());

    // AMF Region ID (1 byte)
    data.push(guti.amf_region_id);

    // AMF Set ID (10 bits) + AMF Pointer (6 bits) = 2 bytes
    data.push((guti.amf_set_id >> 2) as u8);
    data.push(((guti.amf_set_id & 0x03) << 6) as u8 | (guti.amf_pointer & 0x3f));

    // 5G-TMSI (4 bytes)
    data.push((guti.tmsi >> 24) as u8);
    data.push((guti.tmsi >> 16) as u8);
    data.push((guti.tmsi >> 8) as u8);
    data.push(guti.tmsi as u8);

    data
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::{PlmnId, NEXTGCORE_RAND_LEN};

    #[test]
    fn test_gprs_timer3_encodes_the_coarsest_exact_unit() {
        use nextgcore_types::GprsTimer3 as T3;

        // The value the AMF has always emitted: 9 min -> unit 101, value 9,
        // wire octet 0xA9. This is what the golden vectors pin.
        //
        // 540 s is ALSO exactly 18 x 30 s. Coarsest-exact is what keeps the
        // conventional 9 x 1 min encoding; a finest-first rule would emit
        // (unit 100, value 18) here and silently change the wire bytes for the
        // same configured duration.
        let t = encode_gprs_timer3_seconds(540);
        assert_eq!((t.unit, t.value), (T3::UNIT_1_MINUTE, 9));
        assert_eq!((t.unit << 5) | t.value, 0xA9);

        // Sub-minute durations still reach the finer units, because no coarser
        // one represents them exactly.
        assert_eq!(
            encode_gprs_timer3_seconds(30),
            T3::new(T3::UNIT_30_SECONDS, 1)
        );
        assert_eq!(
            encode_gprs_timer3_seconds(4),
            T3::new(T3::UNIT_2_SECONDS, 2)
        );

        // 3240 s = 54 min. Not a whole number of 10-minute ticks, and 54 > 31 so
        // 1-minute units cannot hold it either -- NOT representable. This was
        // the stale context default, which is why the field could not simply be
        // wired through as-is.
        assert_eq!(
            encode_gprs_timer3_seconds(3240),
            T3::new(T3::UNIT_1_MINUTE, 9),
            "an unrepresentable value must fall back, not encode something wrong"
        );

        // Coarser units for longer durations.
        assert_eq!(
            encode_gprs_timer3_seconds(3600),
            T3::new(T3::UNIT_1_HOUR, 1)
        );
        assert_eq!(
            encode_gprs_timer3_seconds(7200),
            T3::new(T3::UNIT_1_HOUR, 2)
        );
        // 1800 s = 30 min: exact in 10-minute units (3).
        assert_eq!(
            encode_gprs_timer3_seconds(1800),
            T3::new(T3::UNIT_10_MINUTES, 3)
        );

        // Zero means deactivated, not "fire immediately".
        assert_eq!(
            encode_gprs_timer3_seconds(0),
            T3::new(T3::UNIT_DEACTIVATED, 0)
        );
    }

    #[test]
    fn test_t3512_context_default_matches_the_emitted_timer() {
        // Regression: context.rs carried t3512_value: 3240 (54 min) with no
        // reader while gmm_build hardcoded 9 min, and amf.yaml declared 540.
        // Now that the field feeds the wire, its default must equal what the
        // AMF has always sent -- otherwise wiring it up silently changes the
        // timer every UE receives.
        let ctx_default = crate::context::AmfContext::new();
        assert_eq!(ctx_default.t3512_value, 540, "9 minutes, matching amf.yaml");
        assert_eq!(
            encode_gprs_timer3_seconds(ctx_default.t3512_value),
            nextgcore_types::GprsTimer3::new(nextgcore_types::GprsTimer3::UNIT_1_MINUTE, 9)
        );
    }

    fn create_test_amf_ue() -> AmfUe {
        // #115: `AmfUe` implements `Drop` (key zeroization), and the
        // `..Default::default()` functional-update form is not allowed on a `Drop`
        // type — it would move fields out of the default value. Built then mutated.
        let mut ue = AmfUe::default();
        ue.id = 1;
        ue.ran_ue_id = 1;
        ue.access_type = 1;
        ue.nas_tsc = 0;
        ue.nas_ksi = 1;
        ue.selected_enc_algorithm = 1;
        ue.selected_int_algorithm = 2;
        ue.abba = [0x00, 0x00];
        ue.abba_len = 2;
        ue.rand = [0u8; 16];
        ue.autn = vec![0u8; 16];
        ue.ue_security_capability = crate::context::UeSecurityCapability {
            ea: 0xf0,
            ia: 0xf0,
            eea: 0,
            eia: 0,
        };
        ue.next_guti = Guti5gs {
            plmn_id: PlmnId::new("001", "01"),
            amf_region_id: 1,
            amf_set_id: 1,
            amf_pointer: 1,
            tmsi: 0x12345678,
        };
        ue
    }

    #[test]
    fn test_nas_message_builder() {
        let mut builder = NasMessageBuilder::new();
        builder.write_u8(0x7e);
        builder.write_u8(0x00);
        builder.write_message_type(0x41);

        let msg = builder.build();
        assert_eq!(msg.len(), 3);
        assert_eq!(msg[0], 0x7e);
        assert_eq!(msg[1], 0x00);
        assert_eq!(msg[2], 0x41);
    }

    #[test]
    fn test_build_registration_reject() {
        let msg = build_registration_reject(GmmCause::IllegalUe);

        assert!(!msg.is_empty());
        assert_eq!(msg[0], NEXTGCORE_NAS_EXTENDED_PROTOCOL_DISCRIMINATOR_5GMM);
        assert_eq!(msg[1], 0x00); // Plain NAS
        assert_eq!(msg[2], message_type::REGISTRATION_REJECT);
        assert_eq!(msg[3], GmmCause::IllegalUe as u8);
    }

    #[test]
    fn test_build_identity_request() {
        let msg = build_identity_request(mobile_identity_type::SUCI);

        assert!(!msg.is_empty());
        assert_eq!(msg[0], NEXTGCORE_NAS_EXTENDED_PROTOCOL_DISCRIMINATOR_5GMM);
        assert_eq!(msg[1], 0x00); // Plain NAS
        assert_eq!(msg[2], message_type::IDENTITY_REQUEST);
        assert_eq!(msg[3], mobile_identity_type::SUCI);

        let pei_msg = build_identity_request(mobile_identity_type::IMEISV);
        assert_eq!(pei_msg[3], mobile_identity_type::IMEISV);
    }

    #[test]
    fn test_build_authentication_reject() {
        let msg = build_authentication_reject();

        assert!(!msg.is_empty());
        assert_eq!(msg[0], NEXTGCORE_NAS_EXTENDED_PROTOCOL_DISCRIMINATOR_5GMM);
        assert_eq!(msg[1], 0x00); // Plain NAS
        assert_eq!(msg[2], message_type::AUTHENTICATION_REJECT);
    }

    #[test]
    fn test_build_authentication_request() {
        let amf_ue = create_test_amf_ue();
        let msg = build_authentication_request(&amf_ue);

        assert!(!msg.is_empty());
        assert_eq!(msg[0], NEXTGCORE_NAS_EXTENDED_PROTOCOL_DISCRIMINATOR_5GMM);
        assert_eq!(msg[1], 0x00); // Plain NAS
        assert_eq!(msg[2], message_type::AUTHENTICATION_REQUEST);
    }

    #[test]
    fn test_build_security_mode_command() {
        let amf_ue = create_test_amf_ue();
        let msg = build_security_mode_command(&amf_ue);

        assert!(msg.is_some());
        let msg = msg.unwrap();
        assert!(!msg.is_empty());
        // First two bytes are security header
        assert_eq!(msg[0], NEXTGCORE_NAS_EXTENDED_PROTOCOL_DISCRIMINATOR_5GMM);
    }

    // ------------------------------------------------------------------
    // nas-06 Phase 0: cross-stack drift bridge (amfd <-> nextgcore-nas)
    //
    // amfd hand-rolls its 5GMM encoders; nextgcore-nas is the conformant library
    // but is not yet on the runtime path. These tests lock the two stacks
    // together until convergence completes: every byte-compatible amfd-built
    // message must (a) parse through nextgcore-nas and (b) re-encode byte-for-byte
    // identically. Any divergence fails CI — the intent of the "land first"
    // safety net. (DL NAS Transport and the non-3GPP bearer case diverge and
    // are tracked separately; they are NOT asserted green here.)
    // ------------------------------------------------------------------

    /// Assert amfd-built plain 5GMM bytes parse via nextgcore-nas and re-encode
    /// byte-identically.
    fn assert_drift_roundtrip(amfd_bytes: &[u8], label: &str) {
        use nextgcore_nas::fiveg::message::{build_5gmm_message, parse_5gmm_message};
        let parsed = parse_5gmm_message(&mut bytes::Bytes::copy_from_slice(amfd_bytes))
            .unwrap_or_else(|e| panic!("nextgcore-nas must parse amfd {label}: {e:?}"));
        let re = build_5gmm_message(&parsed);
        assert_eq!(
            &re[..],
            amfd_bytes,
            "amfd {label} must round-trip byte-equal through nextgcore-nas"
        );
    }

    #[test]
    fn drift_authentication_reject_through_nextgcore_nas() {
        use nextgcore_nas::fiveg::message::{parse_5gmm_message, FiveGmmMessage};
        let amfd = build_authentication_reject();
        let parsed = parse_5gmm_message(&mut bytes::Bytes::copy_from_slice(&amfd)).unwrap();
        assert!(matches!(parsed, FiveGmmMessage::AuthenticationReject(_)));
        assert_drift_roundtrip(&amfd, "AuthenticationReject");
    }

    #[test]
    fn drift_registration_reject_through_nextgcore_nas() {
        use nextgcore_nas::fiveg::message::{parse_5gmm_message, FiveGmmMessage};
        let amfd = build_registration_reject(GmmCause::PlmnNotAllowed);
        let parsed = parse_5gmm_message(&mut bytes::Bytes::copy_from_slice(&amfd)).unwrap();
        assert!(matches!(parsed, FiveGmmMessage::RegistrationReject(_)));
        assert_drift_roundtrip(&amfd, "RegistrationReject");
    }

    #[test]
    fn drift_security_mode_reject_through_nextgcore_nas() {
        use nextgcore_nas::fiveg::message::{parse_5gmm_message, FiveGmmMessage};
        let amfd = build_security_mode_reject(GmmCause::PlmnNotAllowed);
        let parsed = parse_5gmm_message(&mut bytes::Bytes::copy_from_slice(&amfd)).unwrap();
        assert!(matches!(parsed, FiveGmmMessage::SecurityModeReject(_)));
        assert_drift_roundtrip(&amfd, "SecurityModeReject");
    }

    #[test]
    fn drift_gmm_status_through_nextgcore_nas() {
        use nextgcore_nas::fiveg::message::{parse_5gmm_message, FiveGmmMessage};
        let amfd = build_gmm_status(GmmCause::PlmnNotAllowed).unwrap();
        let parsed = parse_5gmm_message(&mut bytes::Bytes::copy_from_slice(&amfd)).unwrap();
        assert!(matches!(parsed, FiveGmmMessage::FiveGmmStatus(_)));
        assert_drift_roundtrip(&amfd, "FiveGmmStatus");
    }

    #[test]
    fn drift_identity_request_through_nextgcore_nas() {
        use nextgcore_nas::fiveg::message::{parse_5gmm_message, FiveGmmMessage};
        let amfd = build_identity_request(mobile_identity_type::SUCI);
        let parsed = parse_5gmm_message(&mut bytes::Bytes::copy_from_slice(&amfd)).unwrap();
        assert!(matches!(parsed, FiveGmmMessage::IdentityRequest(_)));
        assert_drift_roundtrip(&amfd, "IdentityRequest");
    }

    #[test]
    fn drift_authentication_request_through_nextgcore_nas() {
        use nextgcore_nas::fiveg::message::{parse_5gmm_message, FiveGmmMessage};
        let amfd = build_authentication_request(&create_test_amf_ue());
        let parsed = parse_5gmm_message(&mut bytes::Bytes::copy_from_slice(&amfd)).unwrap();
        assert!(matches!(parsed, FiveGmmMessage::AuthenticationRequest(_)));
        assert_drift_roundtrip(&amfd, "AuthenticationRequest");
    }

    #[test]
    fn drift_security_mode_command_through_nextgcore_nas() {
        use nextgcore_nas::fiveg::message::{parse_5gmm_message, FiveGmmMessage};
        let amfd = build_security_mode_command(&create_test_amf_ue()).unwrap();
        let parsed = parse_5gmm_message(&mut bytes::Bytes::copy_from_slice(&amfd)).unwrap();
        assert!(matches!(parsed, FiveGmmMessage::SecurityModeCommand(_)));
        assert_drift_roundtrip(&amfd, "SecurityModeCommand");
    }

    /// DL NAS Transport round-trips byte-equal through nextgcore-nas. amfd writes the
    /// PDU session ID as type-3 TV (`12 <psi>`, TS 24.501 §8.2.11, §9.11.3.41); nas
    /// coded it as TLV (`12 01 <psi>`) until #629, and this was a divergence lock.
    #[test]
    fn drift_dl_nas_transport_through_nextgcore_nas() {
        use nextgcore_nas::fiveg::message::{parse_5gmm_message, FiveGmmMessage};
        let payload = [0x2eu8, 0x01, 0x01, 0xc1]; // minimal N1-SM-ish container
        let amfd = build_dl_nas_transport(Some(5), 1, &payload, None, None).unwrap();
        let parsed = parse_5gmm_message(&mut bytes::Bytes::copy_from_slice(&amfd)).unwrap();
        assert!(matches!(
            parsed,
            FiveGmmMessage::DlNasTransport(ref m) if m.pdu_session_id == Some(5)
        ));
        assert_drift_roundtrip(&amfd, "DlNasTransport");
    }

    /// **#361:** a Registration Accept for an EMERGENCY registration reports the UE
    /// "Emergency registered", and for an UNAUTHENTICATED one it carries no Allowed NSSAI.
    ///
    /// Two distinct spec obligations, asserted on the same emitted bytes because they land in
    /// the same message and their interaction is the point:
    ///
    /// * **The bit** (TS 24.501 §9.11.3.6 octet 3 bit 6) keys on the registration TYPE. It is
    ///   what obliges the UE not to request a non-emergency PDU session (§6.4.1.1,
    ///   TS 23.501 §5.16.4.9a), so it is owed to an AUTHENTICATED emergency registration too --
    ///   the authentication outcome changes the security context, not what the UE may ask for.
    /// * **The omitted Allowed NSSAI** (TS 23.502 §4.12.2.3: "The AMF shall not send the
    ///   Allowed NSSAI in the Registration Accept message") keys on the UNAUTHENTICATED case,
    ///   because that clause is about a UE whose subscription was never retrieved.
    ///
    /// Asserted on the WIRE IEI (0x15), not on `allowed_nssai.is_empty()`: clearing the field in
    /// `complete_registration` is not sufficient on its own, since the builder falls back to
    /// `requested_nssai` -- which is populated from the integrity-protected SMC replay and can
    /// be non-empty here. A struct-level assertion would pass while the UE's own ask was echoed
    /// back at it as an authorization no subscription supports.
    #[test]
    fn a_registration_accept_reports_emergency_registered_and_omits_the_nssai_when_unauthenticated()
    {
        /// Whether the Allowed NSSAI IE (IEI 0x15, TS 24.501 §8.2.7) appears in `accept`.
        ///
        /// Scans for the IEI rather than parsing, which is sufficient here because the two
        /// shapes under test differ only in this IE's presence and the comparison is between
        /// them.
        fn has_allowed_nssai(accept: &[u8]) -> bool {
            accept.contains(&0x15)
        }

        // A CONTROL first: an ordinary registration must have the bit CLEAR and keep its NSSAI.
        // Without this the assertions below would pass for a builder that set the bit and
        // dropped the NSSAI unconditionally, which would break every normal registration.
        let mut ordinary = create_test_amf_ue();
        ordinary.registration_type = registration_type::INITIAL;
        ordinary.allowed_nssai = vec![crate::context::SNssai { sst: 1, sd: None }];
        let bytes = build_registration_accept(&ordinary).expect("ordinary accept builds");
        assert_eq!(
            bytes[3], 1,
            "5GS registration result is the first mandatory IE, encoded LV"
        );
        assert_eq!(
            bytes[4] & 0x20,
            0,
            "an INITIAL registration must NOT be reported emergency registered, or every \
             ordinary UE would be barred from non-emergency PDU sessions"
        );
        assert!(
            has_allowed_nssai(&bytes),
            "control: an ordinary registration carries its Allowed NSSAI"
        );

        // An AUTHENTICATED emergency registration: bit SET, NSSAI still carried. Its UDM
        // subscription WAS retrieved, so §4.12.2.3's omission does not apply to it.
        let mut authenticated_emergency = create_test_amf_ue();
        authenticated_emergency.registration_type = registration_type::EMERGENCY;
        authenticated_emergency.unauthenticated_emergency = false;
        authenticated_emergency.allowed_nssai = vec![crate::context::SNssai { sst: 1, sd: None }];
        let bytes = build_registration_accept(&authenticated_emergency).expect("accept builds");
        assert_eq!(
            bytes[4] & 0x20,
            0x20,
            "an EMERGENCY registration must report 'Emergency registered' (TS 24.501 \
             Table 9.11.3.6.1); before #361 the codec had no field for the bit at all, so \
             every emergency UE was told it held an ordinary registration"
        );
        assert!(
            has_allowed_nssai(&bytes),
            "an AUTHENTICATED emergency registration keeps its Allowed NSSAI: §4.12.2.3's \
             omission is conditioned on the UE not having been authenticated"
        );

        // An UNAUTHENTICATED emergency registration: bit SET, NSSAI OMITTED -- even though a
        // Requested NSSAI is present, which is the fallback that made the struct-level fix
        // insufficient.
        let mut unauthenticated_emergency = create_test_amf_ue();
        unauthenticated_emergency.registration_type = registration_type::EMERGENCY;
        unauthenticated_emergency.unauthenticated_emergency = true;
        unauthenticated_emergency.allowed_nssai.clear();
        unauthenticated_emergency.requested_nssai =
            vec![crate::context::SNssai { sst: 1, sd: None }];
        let bytes = build_registration_accept(&unauthenticated_emergency).expect("accept builds");
        assert_eq!(
            bytes[4] & 0x20,
            0x20,
            "still emergency registered -- the restriction on what the UE may ask for does \
             not depend on whether it was authenticated"
        );
        assert!(
            !has_allowed_nssai(&bytes),
            "TS 23.502 §4.12.2.3: 'The AMF shall not send the Allowed NSSAI in the \
             Registration Accept message'. A non-empty `requested_nssai` is set here on \
             purpose: the UE's own ask is no authorization"
        );
    }

    #[test]
    fn drift_registration_accept_minimal_through_nextgcore_nas() {
        use nextgcore_nas::fiveg::message::{parse_5gmm_message, FiveGmmMessage};
        // Minimal happy-path Registration Accept: tmsi=0 skips the GUTI IE and
        // the default (empty) NSSAI skips the 0x15 IE, leaving reg-result +
        // TAI list (0x54) + T3512 (0x5E) — the registration-critical core.
        let mut ue = create_test_amf_ue();
        ue.next_guti.tmsi = 0;
        let amfd = build_registration_accept(&ue).unwrap();
        let parsed = parse_5gmm_message(&mut bytes::Bytes::copy_from_slice(&amfd)).unwrap();
        assert!(matches!(parsed, FiveGmmMessage::RegistrationAccept(_)));
        assert_drift_roundtrip(&amfd, "RegistrationAccept(minimal)");
    }

    // ------------------------------------------------------------------
    // nas-06 Phase 1: golden wire vectors for the migrated cause-only builders.
    //
    // These pin the EXACT bytes the (now nextgcore-nas-backed) builders emit. They are
    // the pre-migration ground truth — hand-rolled output for these four messages
    // was a plain 3-byte 5GMM header (EPD 0x7E, SHT 0x00, msg-type) followed by the
    // single mandatory 5GMM-cause octet (none for Authentication Reject). The drift
    // tests above already prove nextgcore-nas round-trips amfd's bytes; these guard the
    // absolute wire image so a future nextgcore-nas encoding change cannot silently shift
    // amfd's output without tripping CI.
    // ------------------------------------------------------------------

    #[test]
    fn golden_authentication_reject() {
        // EPD | SHT(plain) | AUTHENTICATION REJECT (0x58); no EAP IE.
        assert_eq!(build_authentication_reject(), vec![0x7e, 0x00, 0x58]);
    }

    #[test]
    fn golden_registration_reject() {
        // EPD | SHT(plain) | REGISTRATION REJECT (0x44) | 5GMM cause.
        assert_eq!(
            build_registration_reject(GmmCause::PlmnNotAllowed),
            vec![0x7e, 0x00, 0x44, 11]
        );
    }

    #[test]
    fn golden_security_mode_reject() {
        // EPD | SHT(plain) | SECURITY MODE REJECT (0x5f) | 5GMM cause.
        assert_eq!(
            build_security_mode_reject(GmmCause::UeSecurityCapabilitiesMismatch),
            vec![0x7e, 0x00, 0x5f, 23]
        );
    }

    #[test]
    fn golden_gmm_status() {
        // EPD | SHT(plain) | 5GMM STATUS (0x64) | 5GMM cause.
        // ProtocolErrorUnspecified is 3GPP cause #111 (0x6f) — distinct from the
        // From<u8> fallback (which maps *unknown* octets like 255 onto this enum).
        assert_eq!(
            build_gmm_status(GmmCause::ProtocolErrorUnspecified),
            Some(vec![0x7e, 0x00, 0x64, 111])
        );
    }

    #[test]
    fn golden_identity_request() {
        // EPD | SHT(plain) | IDENTITY REQUEST (0x5b) | type-of-identity (V, low 3 bits).
        // The two identity types amfd ever requests: SUCI (1) and IMEISV (5).
        assert_eq!(
            build_identity_request(mobile_identity_type::SUCI),
            vec![0x7e, 0x00, 0x5b, 0x01]
        );
        assert_eq!(
            build_identity_request(mobile_identity_type::IMEISV),
            vec![0x7e, 0x00, 0x5b, 0x05]
        );
    }

    #[test]
    fn golden_authentication_request() {
        // Discriminating fixture so a field/IEI/order regression is caught:
        // tsc=1, ksi=3 -> ngksi 0x0b; abba [ab cd]; rand 0xAA*16; autn 0xBB*16.
        let mut ue = create_test_amf_ue();
        ue.nas_tsc = 1;
        ue.nas_ksi = 3;
        ue.abba = [0xab, 0xcd];
        ue.abba_len = 2;
        ue.rand = [0xaa; NEXTGCORE_RAND_LEN];
        ue.autn = vec![0xbb; NEXTGCORE_AUTN_LEN];

        // EPD|SHT|AUTH REQ(0x56) | ngksi | ABBA LV(02 ab cd) | RAND TV(21 + 16) | AUTN TLV(20 10 + 16)
        let mut expected = vec![0x7e, 0x00, 0x56, 0x0b, 0x02, 0xab, 0xcd, 0x21];
        expected.extend_from_slice(&[0xaa; 16]);
        expected.extend_from_slice(&[0x20, 0x10]);
        expected.extend_from_slice(&[0xbb; 16]);
        assert_eq!(build_authentication_request(&ue), expected);
    }

    #[test]
    fn golden_security_mode_command() {
        // 2-octet UE-sec-cap branch (no EPS algorithms): fixture enc=1/int=2 -> 0x12,
        // tsc=0/ksi=1 -> 0x01, ea=ia=0xf0, eea=eia=0.
        let mut ue = create_test_amf_ue();
        ue.ue_security_capability = crate::context::UeSecurityCapability {
            ea: 0xf0,
            ia: 0xf0,
            eea: 0,
            eia: 0,
        };
        // EPD|SHT|SEC MODE CMD(0x5d) | sel-algs | ngksi | UE-cap LV(02 f0 f0) | IMEISV(0xE1) | add-5g(36 01 02 = RINMR, HDP clear)
        assert_eq!(
            build_security_mode_command(&ue),
            Some(vec![
                0x7e, 0x00, 0x5d, 0x12, 0x01, 0x02, 0xf0, 0xf0, 0xe1, 0x36, 0x01, 0x02
            ])
        );

        // 4-octet branch (EPS algorithms present): eea/eia != 0 -> LV grows to 04 f0 f0 0c 0c.
        ue.ue_security_capability.eea = 0x0c;
        ue.ue_security_capability.eia = 0x0c;
        assert_eq!(
            build_security_mode_command(&ue),
            Some(vec![
                0x7e, 0x00, 0x5d, 0x12, 0x01, 0x04, 0xf0, 0xf0, 0x0c, 0x0c, 0xe1, 0x36, 0x01, 0x02
            ])
        );
    }

    #[test]
    fn security_mode_command_requests_rinmr_with_hdp_clear_2404() {
        use nextgcore_nas::fiveg::message::{
            parse_5gmm_message, FiveGmmMessage, ADDITIONAL_5G_SECURITY_HDP,
            ADDITIONAL_5G_SECURITY_RINMR,
        };
        let ue = create_test_amf_ue();
        let bytes = build_security_mode_command(&ue).expect("SMC");
        let parsed = parse_5gmm_message(&mut bytes::Bytes::copy_from_slice(&bytes)).unwrap();
        let FiveGmmMessage::SecurityModeCommand(smc) = parsed else {
            panic!("expected SecurityModeCommand, got {parsed:?}");
        };
        let info = smc
            .additional_5g_security_information
            .expect("Additional 5G security information IE must be present");
        assert_eq!(
            info & ADDITIONAL_5G_SECURITY_HDP,
            0,
            "HDP (bit 1, 0x01) must be clear (#2404); got {info:#04x}"
        );
        assert_ne!(
            info & ADDITIONAL_5G_SECURITY_RINMR,
            0,
            "RINMR (bit 2, 0x02) must be set (#2404); got {info:#04x}"
        );
    }

    #[test]
    fn golden_registration_accept_full() {
        let _guard = crate::test_support::CONTEXT_GUARD.blocking_lock();
        // Exercises the GUTI (0x77 TLV-E) and Allowed-NSSAI (0x15, SD + SST-only)
        // branches that the minimal drift test does NOT cover. The expected wire
        // image is reconstructed from the OLD, still-present byte helpers
        // (encode_guti/encode_tai_list/encode_nssai_value) + the documented IE
        // framing, so this asserts new(nextgcore-nas) == old(hand-rolled) directly.
        let mut ue = create_test_amf_ue();
        ue.access_type = 1; // 3GPP access
        ue.nr_tai = crate::context::Tai5gs {
            plmn_id: crate::context::PlmnId::new("001", "01"),
            tac: 0x010203,
        };
        // next_guti already has tmsi 0x12345678 (!= 0) -> GUTI emitted.
        ue.allowed_nssai = vec![
            crate::context::SNssai {
                sst: 1,
                sd: Some(0x010203),
            },
            crate::context::SNssai { sst: 2, sd: None },
        ];

        let mut expected = vec![0x7e, 0x00, 0x42, 0x01, ue.access_type & 0x07];
        let g = encode_guti(&ue.next_guti); // 0x77 is TLV-E (2-octet length)
        expected.extend_from_slice(&[0x77, (g.len() >> 8) as u8, g.len() as u8]);
        expected.extend_from_slice(&g);
        let t = encode_tai_list(&ue.nr_tai); // 0x54 TLV (1-octet length)
        expected.extend_from_slice(&[0x54, t.len() as u8]);
        expected.extend_from_slice(&t);
        let n = encode_nssai_value(&ue.allowed_nssai); // 0x15 TLV
        expected.extend_from_slice(&[0x15, n.len() as u8]);
        expected.extend_from_slice(&n);
        // T3512: unit 101 (1-minute multiples), value 9 → 0xA9 = 9 min
        // (TS 24.501 §9.11.3.44 / TS 24.008 Table 10.5.163b)
        expected.extend_from_slice(&[0x5e, 0x01, 0xA9]);

        assert_eq!(build_registration_accept(&ue), Some(expected));
    }

    /// #1942: an S-NSSAI NSAC rejected goes in the Registration Accept's Rejected
    /// NSSAI (IEI 0x11, TS 24.501 §8.2.7.6 / §9.11.3.46) with cause 1 "not available
    /// in the current registration area", after the Allowed NSSAI.
    ///
    /// REVERT-VERIFIED: with `rejected_nssai: None` in the accept again, this fails:
    /// the IE is missing.
    #[test]
    fn golden_registration_accept_carries_the_rejected_nssai_1942() {
        let mut ue = create_test_amf_ue();
        ue.access_type = 1;
        ue.nr_tai = crate::context::Tai5gs {
            plmn_id: crate::context::PlmnId::new("001", "01"),
            tac: 0x010203,
        };
        ue.allowed_nssai = vec![crate::context::SNssai { sst: 1, sd: None }];
        ue.rejected_nssai = vec![crate::context::SNssai {
            sst: 2,
            sd: Some(0x0a0b0c),
        }];
        let accept = build_registration_accept(&ue).expect("accept");
        // Rejected S-NSSAI: (length 4 << 4 | cause 1), SST 2, SD 0a0b0c.
        let ie = [0x11, 0x05, 0x41, 0x02, 0x0a, 0x0b, 0x0c];
        let at = accept.windows(ie.len()).position(|w| w == ie);
        assert!(at.is_some(), "the Rejected NSSAI IE: {accept:02x?}");
        let allowed = accept
            .windows(2)
            .position(|w| w == [0x15, 0x02])
            .expect("allowed");
        assert!(
            allowed < at.unwrap(),
            "after the Allowed NSSAI (§8.2.7 order)"
        );
        assert_eq!(
            encode_rejected_nssai_value(&[crate::context::SNssai { sst: 3, sd: None }], 1),
            vec![0x11, 0x03],
            "SST only: length 1"
        );
    }

    /// #1942: a #62 Registration Reject carries the Rejected NSSAI (IEI 0x69).
    #[test]
    fn golden_registration_reject_with_rejected_nssai_1942() {
        assert_eq!(
            build_registration_reject_with_rejected_nssai(
                GmmCause::NoNetworkSlicesAvailable,
                &[crate::context::SNssai { sst: 2, sd: None }],
                &[crate::context::SNssai { sst: 1, sd: None }],
            ),
            vec![0x7e, 0x00, 0x44, 62, 0x69, 0x04, 0x10, 0x02, 0x11, 0x01]
        );
    }

    #[test]
    fn golden_registration_accept_no_guti_no_nssai() {
        let _guard = crate::test_support::CONTEXT_GUARD.blocking_lock();
        // Omission path: tmsi == 0 -> no 0x77; empty NSSAI -> no 0x15.
        let mut ue = create_test_amf_ue();
        ue.next_guti.tmsi = 0;
        ue.allowed_nssai.clear();
        ue.requested_nssai.clear();
        ue.nr_tai = crate::context::Tai5gs {
            plmn_id: crate::context::PlmnId::new("001", "01"),
            tac: 0x000001,
        };

        let mut expected = vec![0x7e, 0x00, 0x42, 0x01, ue.access_type & 0x07];
        let t = encode_tai_list(&ue.nr_tai);
        expected.extend_from_slice(&[0x54, t.len() as u8]);
        expected.extend_from_slice(&t);
        // T3512 = 0xA9: 9 min (TS 24.008 Table 10.5.163b, unit 101/value 9)
        expected.extend_from_slice(&[0x5e, 0x01, 0xA9]);

        let out = build_registration_accept(&ue).unwrap();
        assert_eq!(out, expected);
        assert!(
            !out.contains(&0x77) || out[5] != 0x77,
            "GUTI must be omitted"
        );
    }

    #[test]
    fn golden_registration_accept_3digit_mnc() {
        let _guard = crate::test_support::CONTEXT_GUARD.blocking_lock();
        // 3-digit MNC (310/260): to_nextgcore_plmn must use mnc_len=3 and the real 3rd
        // digit, NOT the 0xf filler used for 2-digit MNCs. Exercises the GUTI and
        // TAI PLMN bytes on the 3-digit path (analytically proven, now golden-locked
        // via the self-verifying reconstruction from the old nibble helpers).
        let mut ue = create_test_amf_ue();
        ue.access_type = 1;
        ue.nr_tai = crate::context::Tai5gs {
            plmn_id: crate::context::PlmnId::new("310", "260"),
            tac: 0x00abcd,
        };
        ue.next_guti.plmn_id = crate::context::PlmnId::new("310", "260");
        ue.allowed_nssai.clear();
        ue.requested_nssai.clear();

        let mut expected = vec![0x7e, 0x00, 0x42, 0x01, ue.access_type & 0x07];
        let g = encode_guti(&ue.next_guti);
        expected.extend_from_slice(&[0x77, (g.len() >> 8) as u8, g.len() as u8]);
        expected.extend_from_slice(&g);
        let t = encode_tai_list(&ue.nr_tai);
        expected.extend_from_slice(&[0x54, t.len() as u8]);
        expected.extend_from_slice(&t);
        // T3512 = 0xA9: 9 min (TS 24.008 Table 10.5.163b, unit 101/value 9)
        expected.extend_from_slice(&[0x5e, 0x01, 0xA9]);

        let out = build_registration_accept(&ue).unwrap();
        assert_eq!(out, expected);
        // Explicitly lock the 3-digit MNC nibble: PLMN byte 1 = (mnc3<<4)|mcc3 with
        // mnc3 = 0 (real digit), mcc3 = 0 -> 0x00, NOT 0xf0. PLMN bytes are 13 00 62
        // (MCC 310, MNC 260) and appear in the TAI element.
        assert!(
            out.windows(3).any(|w| w == [0x13, 0x00, 0x62]),
            "3-digit MNC PLMN must encode 13 00 62 (mnc3 nibble is the real 0, not 0xf)"
        );
    }

    #[test]
    fn golden_t3512_nine_minutes_unit_and_decode() {
        let _guard = crate::test_support::CONTEXT_GUARD.blocking_lock();
        // WSB-3 (Wave 6): the intended 9-minute T3512 default must encode as
        // GPRS timer 3 unit 101 (multiples of 1 minute) + value 9 → 0xA9, per
        // TS 24.501 §9.11.3.44 / TS 24.008 §10.5.7.4a Table 10.5.163b. The
        // old encoding passed unit octet 2 (unit bits 010 = multiples of
        // 10 hours) × 9 = 90 hours — spec-legal but not the intended default.
        use bytes::{Buf, BytesMut};
        let t3512 = nextgcore_types::GprsTimer3::new(nextgcore_types::GprsTimer3::UNIT_1_MINUTE, 9);
        let mut buf = BytesMut::new();
        t3512.encode(&mut buf);
        assert_eq!(
            buf.as_ref(),
            &[0x01, 0xA9],
            "L=1, unit 101 | value 9 = 0xA9"
        );

        // Decode side (mirrors the nextgsim UE decode_gprs_timer3 semantics):
        // 0xA9 → unit 5 (1 minute), value 9 → the UE re-arms T3512 at 540 s.
        let mut wire = buf.freeze();
        let decoded =
            nextgcore_types::GprsTimer3::decode(&mut wire).expect("GprsTimer3 decode 0xA9");
        assert_eq!(decoded.unit, nextgcore_types::GprsTimer3::UNIT_1_MINUTE);
        assert_eq!(decoded.unit, 5);
        assert_eq!(decoded.value, 9);
        assert_eq!(
            u32::from(decoded.value) * 60,
            540,
            "T3512 = 540 s, not 90 h"
        );
        assert!(!wire.has_remaining());

        // The full Registration Accept must carry the 0xA9 octet (and never
        // the old 90-hour encoding) in its trailing T3512 IE.
        let mut ue = create_test_amf_ue();
        ue.next_guti.tmsi = 0;
        let out = build_registration_accept(&ue).unwrap();
        assert_eq!(&out[out.len() - 3..], &[0x5e, 0x01, 0xA9], "T3512 IE tail");
    }

    /// #3849, TS 24.501 §8.2.7.18: T3502 (IEI 0x16) comes after T3512, and only when it is set.
    #[test]
    fn t3502_is_in_the_registration_accept_when_it_is_set() {
        let _guard = crate::test_support::CONTEXT_GUARD.blocking_lock();
        let ue = create_test_amf_ue();
        let set = |timer| {
            let ctx = crate::context::amf_self();
            ctx.write().unwrap_or_else(|e| e.into_inner()).t3502_value = timer;
        };
        let without = build_registration_accept(&ue).expect("accept");
        assert!(without.ends_with(&[0x5e, 0x01, 0xA9]), "{without:02x?}");
        set(gprs_timer2(720));
        let with = build_registration_accept(&ue);
        set(None);
        // Twice 6 minutes.
        assert_eq!(with, Some([&without[..], &[0x16, 0x01, 0x42]].concat()));
    }

    #[test]
    fn golden_service_accept() {
        // PSS absent -> bare header.
        assert_eq!(
            build_service_accept_for_sessions(None, None),
            vec![0x7e, 0x00, 0x4e]
        );
        // PSS present, one session PSI=1 -> bitmap 0x0002, little-endian on the
        // wire (TS 24.501 §9.11.3.44: octet 3 = PSI 0-7) -> 0x02 0x00. Hard-coded
        // expected independently locks the 0x50 / length-2 / LE framing.
        assert_eq!(
            build_service_accept_for_sessions(Some(1 << 1), None),
            vec![0x7e, 0x00, 0x4e, 0x50, 0x02, 0x02, 0x00]
        );
    }

    #[test]
    fn golden_service_reject() {
        // PSS absent -> header + mandatory 5GMM cause.
        assert_eq!(
            build_service_reject(GmmCause::Congestion, None),
            vec![0x7e, 0x00, 0x4d, 22]
        );
        // PSS present, one session PSI=1 -> cause + 0x50 LV, PSI bitmap 0x0002
        // little-endian on the wire -> 0x02 0x00 (TS 24.501 §9.11.3.44).
        assert_eq!(
            build_service_reject(GmmCause::Congestion, Some(1 << 1)),
            vec![0x7e, 0x00, 0x4d, 22, 0x50, 0x02, 0x02, 0x00]
        );
    }

    #[test]
    fn golden_deregistration_accept() {
        // EPD | SHT(plain) | DEREGISTRATION ACCEPT (from UE) 0x46; no body.
        assert_eq!(
            build_deregistration_accept(&create_test_amf_ue()),
            Some(vec![0x7e, 0x00, 0x46])
        );
    }

    #[test]
    fn golden_configuration_update_command() {
        let ue = create_test_amf_ue(); // next_guti.tmsi != 0

        // No indication, no GUTI -> bare header.
        let none = ConfigurationUpdateCommandParam::default();
        assert_eq!(
            build_configuration_update_command(&ue, &none),
            Some(vec![0x7e, 0x00, 0x54])
        );

        // Registration + ack requested + GUTI -> indication 0xD3 then 0x77 TLV-E.
        // Self-verifies against the still-present encode_guti helper.
        let param = ConfigurationUpdateCommandParam {
            registration_requested: true,
            acknowledgement_requested: true,
            nitz: false,
            guti: true,
            service_area: false,
            tai_list: false,
            configured_nssai: None,
            slices: None,
        };
        let mut expected = vec![0x7e, 0x00, 0x54, 0xd3];
        let g = encode_guti(&ue.next_guti);
        expected.extend_from_slice(&[0x77, (g.len() >> 8) as u8, g.len() as u8]);
        expected.extend_from_slice(&g);
        assert_eq!(
            build_configuration_update_command(&ue, &param),
            Some(expected)
        );
    }

    /// TS 24.501 §9.11.3.20: the network-initiated Deregistration Request encodes the
    /// De-registration type as bit 3 = re-registration required, bits 2-1 = access type
    /// (01 = 3GPP), bit 4 (switch off) spare in the N->UE direction. So a plain request
    /// emits 0x01 and a re-registration-required one 0x05. The de-reg-type byte is the
    /// 4th octet (after EPD, security-header, message-type). The matched sim UE decodes
    /// this per spec (nextgsim-nas IeDeRegistrationType: re-reg = bit 2, access = bits
    /// 1-0), so the conformant layout is required for it to read re-registration.
    #[test]
    fn golden_deregistration_request_type() {
        let amf_ue = create_test_amf_ue();

        let plain =
            build_deregistration_request(&amf_ue, DeregistrationReason::UeNotSwitchOff, None)
                .unwrap();
        assert_eq!(
            plain[3], 0x01,
            "plain de-reg-type must be access-type 3GPP (bits 2-1 = 01)"
        );

        let rereg = build_deregistration_request(
            &amf_ue,
            DeregistrationReason::ReregistrationRequired,
            None,
        )
        .unwrap();
        assert_eq!(
            rereg[3], 0x05,
            "re-registration-required must set bit 3 (0x04) plus access-type 3GPP (0x01)"
        );
    }

    #[test]
    fn test_build_registration_accept() {
        let amf_ue = create_test_amf_ue();
        let msg = build_registration_accept(&amf_ue);

        assert!(msg.is_some());
        let msg = msg.unwrap();
        assert!(!msg.is_empty());
    }

    #[test]
    fn test_build_service_reject() {
        let msg = build_service_reject(GmmCause::Congestion, None);

        assert!(!msg.is_empty());
        assert_eq!(msg[0], NEXTGCORE_NAS_EXTENDED_PROTOCOL_DISCRIMINATOR_5GMM);
        assert_eq!(msg[2], message_type::SERVICE_REJECT);
        assert_eq!(msg[3], GmmCause::Congestion as u8);
    }

    /// #518: TS 24.501 §8.2.17 SERVICE ACCEPT with PDU session status (IEI 0x50,
    /// §9.11.3.44) and PDU session reactivation result (IEI 0x26, §9.11.3.42),
    /// derived by hand: header 7E 00 4E (Service accept, Table 9.7.1); PSI 5 active = bit 5 of octet 3 -> 20 00;
    /// PSI 9 failed = bit 1 of octet 4 -> 00 02.
    #[test]
    fn a_service_accept_reports_session_status_and_reactivation_result() {
        assert_eq!(
            build_service_accept_for_sessions(Some(1 << 5), Some(1 << 9)),
            vec![0x7E, 0x00, 0x4E, 0x50, 0x02, 0x20, 0x00, 0x26, 0x02, 0x00, 0x02]
        );
        assert_eq!(
            build_service_accept_for_sessions(None, None),
            vec![0x7E, 0x00, 0x4E]
        );
    }

    /// #1636, TS 24.501 §9.11.3.39: the Payload container's two-octet length caps
    /// it at 65 535 octets. A longer one is refused, not framed with its length
    /// truncated to 16 bits. 65 535 itself is framed exactly.
    ///
    /// REVERT-VERIFIED: with the `as u16` cast back, 65 536 octets build a message
    /// whose length field reads 0.
    #[test]
    fn a_payload_container_over_65535_octets_is_refused() {
        let max = vec![0x2E; MAX_PAYLOAD_CONTAINER_LEN];
        let msg = build_dl_nas_transport(Some(5), 0x01, &max, None, None).expect("65 535 fits");
        assert_eq!(&msg[4..6], &[0xFF, 0xFF], "the length field is exact");
        assert_eq!(msg.len(), 6 + MAX_PAYLOAD_CONTAINER_LEN + 2);
        let over = vec![0x2E; MAX_PAYLOAD_CONTAINER_LEN + 1];
        assert!(build_dl_nas_transport(Some(5), 0x01, &over, None, None).is_none());
    }

    #[test]
    fn test_build_dl_nas_transport() {
        let payload = vec![0x01, 0x02, 0x03];
        let msg = build_dl_nas_transport(Some(5), 0x01, &payload, None, None);

        assert!(msg.is_some());
        let msg = msg.unwrap();
        assert_eq!(msg[0], NEXTGCORE_NAS_EXTENDED_PROTOCOL_DISCRIMINATOR_5GMM);
        assert_eq!(msg[1], 0x00); // plain inner
        assert_eq!(msg[2], message_type::DL_NAS_TRANSPORT);
        assert_eq!(msg[3], 0x01); // container type
        assert_eq!(msg[4], 0x00); // container len high
        assert_eq!(msg[5], 0x03); // container len low

        // Without PSI (e.g. cause-90 reflection of an SMS container)
        let msg2 = build_dl_nas_transport(
            None,
            0x02,
            &payload,
            Some(GmmCause::PayloadWasNotForwarded),
            None,
        )
        .unwrap();
        // 0x58 cause IEI must be present, no 0x12 PSI IEI
        assert!(msg2.windows(2).any(|w| w == [0x58, 90]));
        assert!(!msg2[6..].starts_with(&[0x12]));
    }

    /// Wave-6 E5 golden byte-vector (hand-derived from TS 24.501 §8.2.10
    /// Table 8.2.10.1.1 + Table 9.11.3.40.1, mirroring
    /// `positioning.rs::lpp_dl_nas_frames_lpp_container`): a DL NAS TRANSPORT
    /// carrying a UPDP payload frames it under payload container type
    /// "UE policy container" (0b0101 = 0x05) with an LV-E length and the
    /// verbatim payload; no PSI, no 5GMM cause, no back-off IEs follow.
    #[test]
    fn golden_ue_policy_dl_nas_transport() {
        // Opaque UPDP body (envelope bytes are irrelevant to the framing):
        // PTI 0x80 (TS 24.501 D.1.2 PCF range) + msg type 0x01 + one byte.
        let updp = [0x80u8, 0x01, 0x00];
        let nas = build_ue_policy_dl_nas(&updp).expect("build UE policy DL NAS Transport");
        // Hand-derived expected bytes:
        //   0x7E  extended protocol discriminator = 5GMM   (TS 24.501 §9.2)
        //   0x00  security header type = plain             (§9.3)
        //   0x68  message type = DL NAS TRANSPORT          (Table 8.2.10.1.1)
        //   0x05  payload container type = UE policy       (Table 9.11.3.40.1)
        //   0x00 0x03  payload container length (LV-E, big-endian)
        //   0x80 0x01 0x00  verbatim UPDP payload
        assert_eq!(
            nas,
            vec![0x7E, 0x00, 0x68, 0x05, 0x00, 0x03, 0x80, 0x01, 0x00]
        );
        // And no optional IE (PSI 0x12 / cause 0x58 / back-off 0x37) trails.
        assert_eq!(nas.len(), 6 + updp.len());
    }

    #[test]
    fn test_build_gmm_status() {
        let msg = build_gmm_status(GmmCause::ProtocolErrorUnspecified);

        assert!(msg.is_some());
        let msg = msg.unwrap();
        assert!(!msg.is_empty());
    }

    /// The digits of 310/410 in the order of TS 24.501 Figure 9.11.3.4.1.
    #[test]
    fn a_guti_has_the_digit_order_of_nas_3738() {
        let guti = Guti5gs {
            plmn_id: PlmnId::new("310", "410"),
            ..Default::default()
        };
        assert_eq!(encode_guti(&guti)[1..4], [0x13, 0x00, 0x14]);
    }

    #[test]
    fn test_encode_guti() {
        let guti = Guti5gs {
            plmn_id: PlmnId::new("001", "01"),
            amf_region_id: 1,
            amf_set_id: 1,
            amf_pointer: 1,
            tmsi: 0x12345678,
        };

        let encoded = encode_guti(&guti);
        assert_eq!(encoded.len(), 11);
        assert_eq!(encoded[0] & 0x07, mobile_identity_type::GUTI);
    }

    #[test]
    fn test_gmm_cause_conversion() {
        assert_eq!(GmmCause::from(3), GmmCause::IllegalUe);
        assert_eq!(GmmCause::from(11), GmmCause::PlmnNotAllowed);
        assert_eq!(GmmCause::from(0), GmmCause::RequestAccepted);
        assert_eq!(GmmCause::from(255), GmmCause::ProtocolErrorUnspecified);
    }
    /// #116 criterion 1: the Registration Accept carries the 5GS network feature
    /// support IE with `IWK N26`, and carries it ONLY to a UE that claimed S1 mode.
    ///
    /// Asserted as exact bytes in position, not by searching for the pattern: a
    /// `windows(3)` search for `21 01 40` would also match those three octets
    /// occurring inside a neighbouring IE's value, which is how a
    /// wrongly-positioned IE passes a sloppy test.
    #[test]
    fn registration_accept_carries_iwk_n26_only_for_an_s1_mode_ue() {
        // The IWK N26 bit follows the process-global N26 switch, which
        // `iwk_n26_posture_follows_the_runtime_switch` and the N26 tests flip under
        // CONTEXT_GUARD. Reading it unlocked let this test see a sibling's value
        // (0x00 instead of 0x40) under parallel load. Take the same guard and pin the
        // switch off -- the posture this test asserts -- rather than add a second lock
        // over the same global, which #276 showed hangs the suite.
        let _guard = crate::test_support::CONTEXT_GUARD.blocking_lock();
        crate::n26_path::set_for_test(false);
        let mut ue = create_test_amf_ue();
        ue.access_type = 1;
        ue.next_guti.tmsi = 0; // omit the GUTI IE, to keep the expected image short
        ue.allowed_nssai.clear();
        ue.requested_nssai.clear();
        ue.nr_tai = crate::context::Tai5gs {
            plmn_id: crate::context::PlmnId::new("001", "01"),
            tac: 0x010203,
        };

        // A UE that did NOT claim S1 mode: no IE at all. TS 24.501 §5.5.1.2.4 makes
        // the indication conditional on the UE's S1-mode indication, and a UE that
        // never asked has no use for an interworking posture.
        ue.gmm_capability.s1_mode = false;
        let mut expected = vec![0x7e, 0x00, 0x42, 0x01, ue.access_type & 0x07];
        let tl = encode_tai_list(&ue.nr_tai);
        expected.extend_from_slice(&[0x54, tl.len() as u8]);
        expected.extend_from_slice(&tl);
        expected.extend_from_slice(&[0x5e, 0x01, 0xA9]);
        assert_eq!(
            build_registration_accept(&ue),
            Some(expected.clone()),
            "a UE that did not claim S1 mode must get NO 5GS network feature support IE"
        );

        // A UE that DID: the IE appears between the TAI list (0x54) and T3512 (0x5E),
        // per the §8.2.7 table order, with contents length 1 and IWK N26 SET.
        ue.gmm_capability.s1_mode = true;
        let mut expected_s1 = vec![0x7e, 0x00, 0x42, 0x01, ue.access_type & 0x07];
        expected_s1.extend_from_slice(&[0x54, tl.len() as u8]);
        expected_s1.extend_from_slice(&tl);
        expected_s1.extend_from_slice(&[0x21, 0x01, 0x40]);
        expected_s1.extend_from_slice(&[0x5e, 0x01, 0xA9]);
        assert_eq!(
            build_registration_accept(&ue),
            Some(expected_s1),
            "IEI 0x21, length 1, octet 3 = 0x40: IWK N26 SET, meaning 'interworking \
             WITHOUT N26 interface supported' -- which is the truthful value because this \
             AMF has no N26 leg. A 0x00 here would tell the UE the opposite (that N26 \
             exists and it must use single-registration mode)"
        );
    }

    /// #3866, TS 24.501 Table 9.11.3.5.1: bit 1 of octet 3 is the voice over IMS, and bit 7 is
    /// only for a UE with S1 mode. Without the setting the message is the one from before.
    #[test]
    fn the_registration_accept_says_whether_there_is_ims_voice_3866() {
        let _guard = crate::test_support::CONTEXT_GUARD.blocking_lock();
        let (ours, other) = (
            crate::context::PlmnId::new("001", "01"),
            crate::context::PlmnId::new("999", "70"),
        );
        let mut ue = create_test_amf_ue();
        ue.next_guti.tmsi = 0;
        ue.nr_tai = crate::context::Tai5gs {
            plmn_id: ours.clone(),
            tac: 0x010203,
        };
        let with = |ie: &[u8]| {
            let head = [0x7e, 0x00, 0x42, 0x01, 0x01, 0x54, 0x07];
            let tai = [0x00, 0x00, 0xf1, 0x10, 0x01, 0x02, 0x03];
            Some([&head[..], &tai, ie, &[0x5e, 0x01, 0xa9]].concat())
        };
        let mut told = |home: &crate::context::PlmnId, s1_mode, n26| {
            ue.home_plmn_id = home.clone();
            ue.gmm_capability.s1_mode = s1_mode;
            crate::n26_path::set_for_test(n26);
            let accept = build_registration_accept(&ue);
            crate::n26_path::set_for_test(false);
            accept
        };
        // Whether the UE has S1 mode, and whether this AMF has N26.
        for home in [&ours, &other] {
            assert_eq!(told(home, false, false), with(&[]));
            assert_eq!(told(home, false, true), with(&[]));
            assert_eq!(told(home, true, false), with(&[0x21, 0x01, 0x40]));
            assert_eq!(told(home, true, true), with(&[0x21, 0x01, 0x00]));
        }
        let _on = ImsVoiceOn::new();
        assert_eq!(told(&ours, false, false), with(&[0x21, 0x01, 0x01]));
        assert_eq!(told(&ours, false, true), with(&[0x21, 0x01, 0x01]));
        assert_eq!(told(&ours, true, false), with(&[0x21, 0x01, 0x41]));
        assert_eq!(told(&ours, true, true), with(&[0x21, 0x01, 0x01]));
        // A roamer: no agreement with its home PLMN is known.
        assert_eq!(told(&other, false, false), with(&[0x21, 0x01, 0x00]));
        assert_eq!(told(&other, true, false), with(&[0x21, 0x01, 0x40]));
    }

    /// The posture follows the runtime switch, in BOTH directions, with the right polarity
    /// (#347 criterion 6).
    ///
    /// Replaces #116's `iwk_n26_posture_says_this_amf_has_no_n26_leg`, which pinned the
    /// constant. Both states are asserted here and both *encoded bit values*, because the
    /// mapping is inverted and the only way to catch a flipped implementation is to name
    /// the byte: `if enabled() { WithoutN26Supported }` is the natural-English reading and
    /// would pass any test that checked only "the value changes with the switch".
    ///
    /// Takes `CONTEXT_GUARD` because the switch is process-global and a sibling test
    /// reading `iwk_n26_posture` through `build_registration_accept` would otherwise see
    /// whichever value this test left behind.
    #[test]
    fn iwk_n26_posture_follows_the_runtime_switch() {
        let _guard = crate::test_support::CONTEXT_GUARD.blocking_lock();

        // Leg UP => the AMF HAS N26 => "interworking without N26 NOT supported" => bit 0.
        crate::n26_path::set_for_test(true);
        assert_eq!(
            iwk_n26_posture(),
            nextgcore_nas::interworking::Iwk26::N26Supported,
            "with the N26 leg enabled the AMF HAS N26, so the posture is N26Supported -- \
             note this is the case that encodes the bit CLEAR, which is the opposite of the \
             natural-English reading"
        );
        assert_eq!(
            iwk_n26_posture().bit(),
            0x00,
            "and it encodes as octet 3 bit 7 CLEAR (TS 24.501 Table 9.11.3.5.1: '0' = \
             'interworking without N26 interface not supported', i.e. N26 is present)"
        );

        // Leg DOWN => no N26 => "interworking without N26 supported" => bit 1.
        crate::n26_path::set_for_test(false);
        assert_eq!(
            iwk_n26_posture(),
            nextgcore_nas::interworking::Iwk26::WithoutN26Supported,
            "with the leg off the only honest posture is 'interworking without N26 \
             supported' -- and the code being COMPILED IN must not change that (#347 \
             criterion 6: 'never merely because the code exists')"
        );
        assert_eq!(
            iwk_n26_posture().bit(),
            0x40,
            "and it encodes as octet 3 bit 7 SET"
        );

        // Left off, which is the default posture every other test in this module expects.
        crate::n26_path::set_for_test(false);
    }

    // ------------------------------------------------------------------
    // #72 criterion 11: the T3346 congestion back-off (TS 24.501 §5.3.5)
    // ------------------------------------------------------------------

    /// The back-off must reach the WIRE, with the IEI TS 24.501 §8.2.8 assigns it.
    #[test]
    fn a_congestion_registration_reject_carries_the_t3346_ie() {
        let plain = build_registration_reject(GmmCause::Congestion);
        assert!(
            !plain.contains(&0x5F),
            "precondition: without a back-off the T3346 IEI must be absent"
        );

        let with_backoff = build_registration_reject_with_backoff(GmmCause::Congestion, Some(60));
        assert_eq!(with_backoff[2], message_type::REGISTRATION_REJECT);
        assert_eq!(
            with_backoff[3],
            GmmCause::Congestion as u8,
            "5GMM cause #22 is what the back-off accompanies"
        );
        // T3346 IE: IEI 0x5F, length 1, then the value octet. 60 s is 1 x 1 minute, so
        // unit 001 in bits 8-6 and value 1 -> 0x21.
        let iei = with_backoff
            .windows(3)
            .position(|w| w[0] == 0x5F && w[1] == 0x01)
            .expect("the T3346 IE must be present");
        assert_eq!(
            with_backoff[iei + 2],
            0x21,
            "60s must encode as 1 x 1 minute (unit 001, value 1), not 30 x 2s"
        );
    }

    #[test]
    fn a_congestion_service_reject_carries_the_t3346_ie() {
        let plain = build_service_reject(GmmCause::Congestion, None);
        assert!(!plain.contains(&0x5F), "precondition: no back-off, no IE");

        let with_backoff = build_service_reject_with_backoff(GmmCause::Congestion, None, Some(360));
        // 360 s is 1 x decihour: unit 010, value 1 -> 0x41. Coarsest-first, so NOT
        // 6 x 1 minute (0x26).
        let iei = with_backoff
            .windows(3)
            .position(|w| w[0] == 0x5F && w[1] == 0x01)
            .expect("the T3346 IE must be present");
        assert_eq!(with_backoff[iei + 2], 0x41);
    }

    /// The encoder refuses a duration it cannot express exactly, rather than rounding to
    /// a wait the operator did not ask for.
    #[test]
    fn an_unrepresentable_backoff_is_omitted_not_rounded() {
        // 3 s: not a multiple of 2 s... it is, 1.5 ticks -- no. 3 is odd, so no unit
        // divides it. 63 s likewise (not a multiple of 60, 360, or 2).
        assert_eq!(encode_gprs_timer2_seconds(63), None);
        // And the representable neighbours are exact.
        assert_eq!(encode_gprs_timer2_seconds(62).map(|t| t.value), Some(0x1F));
        assert_eq!(encode_gprs_timer2_seconds(60).map(|t| t.value), Some(0x21));
        // 0 is the spec's "deactivated" row (unit 111), not an omission.
        assert_eq!(
            encode_gprs_timer2_seconds(0).map(|t| t.value),
            Some(0xE0),
            "0 means the timer is deactivated (TS 24.008 Table 10.5.163)"
        );
    }
}
