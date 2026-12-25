//! GMM Message Handling
//!
//! Port of src/amf/gmm-handler.c - GMM message handling functions for 5G NAS

use crate::context::{
    AmfUe, Guti5gs, PlmnId, RanUe, UeSecurityCapability, NEXTGCORE_NAS_KSI_NO_KEY_IS_AVAILABLE,
};
use crate::gmm_build::{mobile_identity_type, GmmCause};

// ============================================================================
// Constants
// ============================================================================

/// Minimum SUCI length
pub const NEXTGCORE_NAS_5GS_MOBILE_IDENTITY_SUCI_MIN_SIZE: usize = 8;

/// Protection scheme IDs
pub mod protection_scheme {
    pub const NULL: u8 = 0;
    pub const PROFILE_A: u8 = 1;
    pub const PROFILE_B: u8 = 2;
}

/// SUPI format
pub mod supi_format {
    pub const IMSI: u8 = 0;
    pub const NETWORK_SPECIFIC: u8 = 1;
}

/// Service type
pub mod service_type {
    pub const SIGNALLING: u8 = 0;
    pub const DATA: u8 = 1;
    pub const MOBILE_TERMINATED_SERVICES: u8 = 2;
    pub const EMERGENCY_SERVICES: u8 = 3;
    pub const EMERGENCY_SERVICES_FALLBACK: u8 = 4;
    pub const HIGH_PRIORITY_ACCESS: u8 = 5;
}

// ============================================================================
// Registration Request Handling
// ============================================================================

/// Registration request cleartext presence mask
const REGISTRATION_CLEARTEXT_PRESENT: u64 = (1 << 0) |  // UE_SECURITY_CAPABILITY
    (1 << 1) |  // UE_STATUS
    (1 << 2) |  // EPS_NAS_MESSAGE_CONTAINER
    (1 << 3) |  // NAS_MESSAGE_CONTAINER
    (1 << 4); // ADDITIONAL_GUTI

/// Parsed registration request
#[derive(Debug, Clone, Default)]
pub struct RegistrationRequest {
    /// Registration type
    pub registration_type: u8,
    /// ngKSI TSC
    pub tsc: u8,
    /// ngKSI value
    pub ksi: u8,
    /// Mobile identity type
    pub mobile_identity_type: u8,
    /// SUCI (if present)
    pub suci: Option<String>,
    /// Old GUTI (if present)
    pub old_guti: Option<Guti5gs>,
    /// Home PLMN ID
    pub home_plmn_id: Option<PlmnId>,
    /// UE security capability
    pub ue_security_capability: Option<UeSecurityCapability>,
    /// Presence mask
    pub presencemask: u64,
    /// NAS message container present
    pub nas_message_container_present: bool,
    /// RedCap indication (Rel-17, TS 38.101)
    pub redcap_indication: bool,
    /// SNPN NID (Rel-17, standalone non-public network)
    pub snpn_nid: Option<String>,
    /// CAG ID for SNPN access (Rel-17)
    pub cag_id: Option<u32>,
    /// ProSe capability
    pub prose_capable: bool,
}

/// Handle registration request
pub fn handle_registration_request(
    amf_ue: &mut AmfUe,
    ran_ue: &RanUe,
    request: &RegistrationRequest,
    is_initial_ue_message: bool,
    integrity_protected: bool,
) -> GmmCause {
    // Check for non-cleartext IEs in initial UE message
    if is_initial_ue_message && (request.presencemask & !REGISTRATION_CLEARTEXT_PRESENT) != 0 {
        log::error!("Non cleartext IEs included in initial UE message");
        return GmmCause::SemanticallyIncorrectMessage;
    }

    // Check NAS container without integrity protection
    if !integrity_protected && request.nas_message_container_present {
        log::error!("NAS container present without integrity protection");
        return GmmCause::SemanticallyIncorrectMessage;
    }

    // Process mobile identity
    match request.mobile_identity_type {
        mobile_identity_type::SUCI => {
            if let Some(ref suci) = request.suci {
                amf_ue.suci = Some(suci.clone());
                log::info!("[{suci}] SUCI received");
            }
            if let Some(ref plmn_id) = request.home_plmn_id {
                amf_ue.home_plmn_id = plmn_id.clone();
            }
        }
        mobile_identity_type::GUTI => {
            if let Some(ref guti) = request.old_guti {
                amf_ue.old_guti = guti.clone();
                log::info!(
                    "5G-S_GUTI[AMF_ID:0x{:x},M_TMSI:0x{:x}]",
                    (guti.amf_region_id as u32) << 16
                        | (guti.amf_set_id as u32) << 6
                        | guti.amf_pointer as u32,
                    guti.tmsi
                );
            }
        }
        _ => {
            log::error!(
                "Unknown mobile identity type: {}",
                request.mobile_identity_type
            );
        }
    }

    // Set registration type
    amf_ue.registration_type = request.registration_type;
    amf_ue.nas_message_type = crate::gmm_build::message_type::REGISTRATION_REQUEST;

    // Handle ngKSI
    amf_ue.nas_ue_tsc = request.tsc;
    amf_ue.nas_ue_ksi = request.ksi;

    if amf_ue.nas_ue_ksi < NEXTGCORE_NAS_KSI_NO_KEY_IS_AVAILABLE {
        amf_ue.nas_tsc = amf_ue.nas_ue_tsc;
        amf_ue.nas_ksi = amf_ue.nas_ue_ksi;
    }

    // Clear timers and messages for new registration
    amf_ue.clear_paging_info();
    amf_ue.clear_timers();

    // Copy TAI/CGI from RAN UE
    amf_ue.nr_tai = ran_ue.saved_nr_tai.clone();
    amf_ue.nr_cgi = ran_ue.saved_nr_cgi.clone();
    amf_ue.gnb_ostream_id = ran_ue.gnb_ostream_id;

    // NO Namf_EventExposure emitter is in this module (#397).
    //
    // `REGISTRATION_STATE_REPORT` and `LOCATION_REPORT` used to fire from right here,
    // and `REACHABILITY_REPORT` from `handle_service_request` -- and #74 counted all
    // three as the AMF's working event types. They were not: every function in this
    // module that held a `fire_*` call has only `mod tests` callers, so a conformant
    // NWDAF subscribing to LOCATION_REPORT received nothing and ZERO of the twelve
    // declared types fired in production. `ngap_path`'s
    // `the_live_parser_captures_ue_s1_mode_capability` already recorded the shape of
    // this for the same module: "implementing this there would have been a correct fix
    // in an unreachable place."
    //
    // They now fire from the live NGAP path, at the moment each event actually occurs:
    // `ngap_path::send_registration_accept` (REGISTERED + location, once the Accept has
    // egressed), `handle_service_request_nas` (REACHABLE + location, once the Service
    // Accept has) and `finish_deregistration` (DEREGISTERED). Adding a production caller
    // to this module instead would have made the grep look live while leaving the events
    // attached to a parser no NGAP message reaches.

    // Set UE security capability
    if let Some(ref sec_cap) = request.ue_security_capability {
        amf_ue.ue_security_capability = sec_cap.clone();
    }

    // Generate new GUTI
    amf_ue.generate_new_guti();

    // --- Rel-17 Feature Processing ---

    // RedCap indication (TS 38.101 Rel-17)
    if request.redcap_indication {
        amf_ue.redcap_indication = true;
        log::info!("UE indicates RedCap (Reduced Capability) device");
        // Apply reduced AMBR for RedCap UEs
        amf_ue.cap_ue_ambr_for_redcap();
    }

    // SNPN access authorization (TS 23.501 Rel-17)
    if let Some(ref nid) = request.snpn_nid {
        amf_ue.snpn_nid = Some(nid.clone());
        amf_ue.cag_id = request.cag_id;
        log::info!("SNPN registration: NID={}, CAG={:?}", nid, request.cag_id);
        // In production: verify NID against configured SNPN list
        // and check CAG authorization via UDM
    }

    // ProSe capability
    if request.prose_capable {
        amf_ue.prose_capable = true;
        log::info!("UE indicates ProSe/Sidelink capability");
    }

    // Network slice admission control (NSACF, TS 29.536 / TS 23.501 §5.15.11).
    //
    // The authoritative admission decision is taken on the live registration
    // path (`ngap_path::complete_registration`), which performs the asynchronous
    // Nnsacf_NSAC UE-admission query per Allowed S-NSSAI and gates Registration
    // Accept on `admittedFlag`. This synchronous handler runs before the SBI
    // calls and cannot issue the network query itself, so it leaves
    // `slice_admission_granted` unset (false) here; the live path sets it from
    // the NSACF response. No admission is fabricated.
    amf_ue.slice_admission_granted = false;
    for snssai in &amf_ue.requested_nssai {
        log::debug!(
            "Slice pending NSACF admission: SST={}, SD={:?}",
            snssai.sst,
            snssai.sd
        );
    }

    GmmCause::RequestAccepted
}

// ============================================================================
// Service Request Handling
// ============================================================================

/// Parsed service request
#[derive(Debug, Clone, Default)]
pub struct ServiceRequest {
    /// ngKSI TSC
    pub tsc: u8,
    /// ngKSI value
    pub ksi: u8,
    /// Service type
    pub service_type: u8,
    /// 5G-S-TMSI
    pub tmsi: Option<u32>,
    /// Uplink data status
    pub uplink_data_status: Option<u16>,
    /// PDU session status
    pub pdu_session_status: Option<u16>,
    /// Allowed PDU session status
    pub allowed_pdu_session_status: Option<u16>,
    /// Presence mask
    pub presencemask: u64,
    /// NAS message container present
    pub nas_message_container_present: bool,
}

/// Service request cleartext presence mask
const SERVICE_CLEARTEXT_PRESENT: u64 = 1 << 0; // NAS_MESSAGE_CONTAINER

/// Handle service request
pub fn handle_service_request(
    amf_ue: &mut AmfUe,
    ran_ue: &RanUe,
    request: &ServiceRequest,
    is_initial_ue_message: bool,
    integrity_protected: bool,
) -> GmmCause {
    // Check for non-cleartext IEs in initial UE message
    if is_initial_ue_message && (request.presencemask & !SERVICE_CLEARTEXT_PRESENT) != 0 {
        log::error!("Non cleartext IEs included in initial UE message");
        return GmmCause::SemanticallyIncorrectMessage;
    }

    // Check NAS container without integrity protection
    if !integrity_protected && request.nas_message_container_present {
        log::error!("NAS container present without integrity protection");
        return GmmCause::SemanticallyIncorrectMessage;
    }

    // Set message type
    amf_ue.nas_message_type = crate::gmm_build::message_type::SERVICE_REQUEST;

    // Handle ngKSI
    amf_ue.nas_ue_tsc = request.tsc;
    amf_ue.nas_ue_ksi = request.ksi;

    if amf_ue.nas_ue_ksi < NEXTGCORE_NAS_KSI_NO_KEY_IS_AVAILABLE {
        amf_ue.nas_tsc = amf_ue.nas_ue_tsc;
        amf_ue.nas_ksi = amf_ue.nas_ue_ksi;
    }

    // Clear timers
    amf_ue.clear_timers();

    // Copy TAI/CGI from RAN UE
    amf_ue.nr_tai = ran_ue.saved_nr_tai.clone();
    amf_ue.nr_cgi = ran_ue.saved_nr_cgi.clone();
    amf_ue.gnb_ostream_id = ran_ue.gnb_ostream_id;

    // No Namf_EventExposure emitter here either (#397): this function's only caller is
    // in `mod tests`. `REACHABILITY_REPORT` and `LOCATION_REPORT` now fire from
    // `ngap_path::handle_service_request_nas`, once the Service Accept has egressed --
    // see the note in `handle_registration_request`.

    // The PDU session status and Uplink data status are not copied into the UE
    // context: they belong to this request, and the live path
    // (`ngap_path::handle_service_request_nas`) parses them from it and answers
    // them in the same procedure (TS 24.501 §5.6.1.4.1). A per-UE copy outlived
    // its request and was read by a later SERVICE REJECT.

    GmmCause::RequestAccepted
}

// ============================================================================
// Deregistration Request Handling
// ============================================================================

/// Parsed deregistration request
#[derive(Debug, Clone, Default)]
pub struct DeregistrationRequest {
    /// Switch off flag
    pub switch_off: bool,
    /// Re-registration required
    pub re_registration_required: bool,
    /// Access type
    pub access_type: u8,
    /// ngKSI TSC
    pub tsc: u8,
    /// ngKSI value
    pub ksi: u8,
}

/// Handle deregistration request
pub fn handle_deregistration_request(
    amf_ue: &mut AmfUe,
    request: &DeregistrationRequest,
) -> Result<(), GmmCause> {
    // Set message type
    amf_ue.nas_message_type = crate::gmm_build::message_type::DEREGISTRATION_REQUEST_FROM_UE;

    // Handle ngKSI
    amf_ue.nas_ue_tsc = request.tsc;
    amf_ue.nas_ue_ksi = request.ksi;

    if amf_ue.nas_ue_ksi < NEXTGCORE_NAS_KSI_NO_KEY_IS_AVAILABLE {
        amf_ue.nas_tsc = amf_ue.nas_ue_tsc;
        amf_ue.nas_ksi = amf_ue.nas_ue_ksi;
    }

    // Store switch-off flag
    amf_ue.switch_off = request.switch_off;

    if request.switch_off {
        log::debug!("UE switch-off deregistration");
    }

    // No Namf_EventExposure emitter here either (#397). The `DEREGISTERED`
    // `REGISTRATION_STATE_REPORT` that used to fire from this line now fires from
    // `ngap_path::finish_deregistration`, the common tail of both deregistration
    // directions -- see the note in `handle_registration_request`.

    log::info!(
        "[{}] Deregistration request",
        amf_ue.supi.as_deref().unwrap_or("Unknown")
    );

    Ok(())
}

// ============================================================================
// Authentication Response Handling
// ============================================================================

/// Parsed authentication response
#[derive(Clone, Default)]
pub struct AuthenticationResponse {
    /// Authentication response parameter (RES*)
    pub res_star: Vec<u8>,
}

/// Manual `Debug` (no-auth-material-in-logs): the authentication material in
/// this type (res_star) prints as `<redacted>`, so a future
/// `{:?}` in a log line cannot leak it.
impl std::fmt::Debug for AuthenticationResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut d = f.debug_struct("AuthenticationResponse");
        d.field("res_star", &"<redacted>");
        d.finish()
    }
}

/// Handle authentication response
pub fn handle_authentication_response(
    amf_ue: &mut AmfUe,
    response: &AuthenticationResponse,
) -> Result<(), GmmCause> {
    // INFO, not DEBUG: receiving the Authentication Response is a milestone in
    // the registration procedure, and the default deployment log level is info,
    // so at debug this step was invisible in an otherwise complete auth trace.
    log::info!(
        "[{}] Received Authentication Response",
        amf_ue.suci.as_deref().unwrap_or("Unknown")
    );

    // Clear T3560 timer
    amf_ue.t3560_running = false;

    // Validate response length
    if response.res_star.len() != 16 {
        log::error!("Invalid RES* length: {}", response.res_star.len());
        return Err(GmmCause::MacFailure);
    }

    // Compute HXRES* and compare
    let hxres_star = compute_hxres_star(&amf_ue.rand, &response.res_star);

    if hxres_star != amf_ue.hxres_star {
        log::error!("HXRES* mismatch - MAC failure");
        return Err(GmmCause::MacFailure);
    }
    // Log the success case too, not just the mismatch. HXRES* comparison is the
    // point where the AMF decides the UE proved knowledge of K (TS 33.501
    // §6.1.3.2), so "it passed" is exactly as diagnostic as "it failed" -- and
    // previously only the failure branch was observable.
    log::info!(
        "[{}] HXRES* verification passed",
        amf_ue.suci.as_deref().unwrap_or("Unknown")
    );

    // Store XRES*
    amf_ue.xres_star.copy_from_slice(&response.res_star);

    Ok(())
}

/// Compute HXRES* from RAND and RES*
fn compute_hxres_star(rand: &[u8; 16], res_star: &[u8]) -> [u8; 16] {
    use sha2::{Digest, Sha256};

    let mut hasher = Sha256::new();
    hasher.update(rand);
    hasher.update(res_star);
    let result = hasher.finalize();

    let mut hxres_star = [0u8; 16];
    hxres_star.copy_from_slice(&result[16..32]);
    hxres_star
}

// ============================================================================
// Identity Response Handling
// ============================================================================

/// Parsed identity response
#[derive(Debug, Clone, Default)]
pub struct IdentityResponse {
    /// Mobile identity type
    pub mobile_identity_type: u8,
    /// SUCI (if present)
    pub suci: Option<String>,
    /// Home PLMN ID
    pub home_plmn_id: Option<PlmnId>,
}

/// Handle identity response
pub fn handle_identity_response(amf_ue: &mut AmfUe, response: &IdentityResponse) -> GmmCause {
    match response.mobile_identity_type {
        mobile_identity_type::SUCI => {
            if let Some(ref suci) = response.suci {
                amf_ue.suci = Some(suci.clone());
                log::info!("[{suci}] SUCI from identity response");
            }
            if let Some(ref plmn_id) = response.home_plmn_id {
                amf_ue.home_plmn_id = plmn_id.clone();
            }
        }
        _ => {
            log::error!(
                "Unsupported identity type: {}",
                response.mobile_identity_type
            );
            return GmmCause::SemanticallyIncorrectMessage;
        }
    }

    GmmCause::RequestAccepted
}

// ============================================================================
// Security Mode Complete Handling
// ============================================================================

/// Parsed security mode complete
#[derive(Debug, Clone, Default)]
pub struct SecurityModeComplete {
    /// IMEISV (if present)
    pub imeisv: Option<String>,
    /// NAS message container present
    pub nas_message_container_present: bool,
    /// NAS message container
    pub nas_message_container: Vec<u8>,
}

/// Handle security mode complete
pub fn handle_security_mode_complete(
    amf_ue: &mut AmfUe,
    complete: &SecurityModeComplete,
) -> GmmCause {
    // NAS message container is required
    if !complete.nas_message_container_present {
        log::error!("No NAS message container in security mode complete");
        return GmmCause::MessageNotCompatibleWithTheProtocolState;
    }

    // Store IMEISV if present
    if let Some(ref imeisv) = complete.imeisv {
        amf_ue.imeisv = Some(imeisv.clone());
        amf_ue.pei = Some(format!("imeisv-{imeisv}"));
    }

    GmmCause::RequestAccepted
}

// ============================================================================
// UL NAS Transport Handling
// ============================================================================

/// Payload container types
pub mod payload_container_type {
    pub const N1_SM_INFORMATION: u8 = 0x01;
    pub const SMS: u8 = 0x02;
    pub const LPP: u8 = 0x03;
    pub const SOR_TRANSPARENT_CONTAINER: u8 = 0x04;
    pub const UE_POLICY_CONTAINER: u8 = 0x05;
    pub const UE_PARAMETERS_UPDATE: u8 = 0x06;
    /// "Location services message container" (TS 23.273 §6.3.1).
    pub const LOCATION_SERVICES: u8 = 0x07;
    /// "SLPP message container" (TS 24.501 k00 §9.11.3.40, #557).
    pub const SLPP: u8 = 0x0c;
    pub const MULTIPLE_PAYLOADS: u8 = 0x0f;
}

/// Parsed UL NAS transport
#[derive(Debug, Clone, Default)]
pub struct UlNasTransport {
    /// Payload container type
    pub payload_container_type: u8,
    /// Payload container
    pub payload_container: Vec<u8>,
    /// PDU session ID
    pub pdu_session_id: Option<u8>,
    /// Request type
    pub request_type: Option<u8>,
    /// S-NSSAI
    pub s_nssai: Option<crate::context::SNssai>,
    /// DNN
    pub dnn: Option<String>,
}

/// Action the caller must take after parsing an UL NAS Transport
/// (TS 24.501 Section 5.4.5.2.3 receiver behaviour per container type)
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UlTransportAction {
    /// Route the N1 SM container to the SMF (PSI included)
    RouteToSmf { psi: u8 },
    /// Container accepted, no routing target available in this deployment:
    /// reply with DL NAS Transport echoing the container with
    /// 5GMM cause #90 "payload was not forwarded" (Section 5.4.5.3.1)
    PayloadNotForwarded,
    /// LPP positioning container (TS 23.273): forward the uplink LPP message to
    /// the serving LMF over Nlmf. Until an LMF association exists (lmfd-07) the
    /// caller falls back to the #90 abnormal action, so the wire is unchanged.
    ForwardLppToLmf { lpp: Vec<u8> },
    /// SLPP message container (TS 24.501 k00 §5.4.5.2.5 c1, #557): send the
    /// container type and content to the LMF. On the SBI that is an
    /// N1MessageNotify with `n1MessageClass` "SLPP".
    ForwardSlppToLmf { slpp: Vec<u8> },
    /// Location services message container (TS 24.501 §5.4.5.2.3 g, #3328): with routing
    /// information it goes to that LMF, as an N1MessageNotify of the class "LCS". Without,
    /// it is for the AMF's own location services application, which this AMF has not.
    ForwardLcsToLmf { message: Vec<u8> },
    /// UE policy container (TS 24.501 Annex D, e.g. MANAGE UE POLICY COMPLETE /
    /// COMMAND REJECT): forward the uplink UE-policy message to the PCF over
    /// Namf `N1MessageNotify` (Wave-6 E6, TS 29.525 §4.2.2.2 delivery-result
    /// loop). The payload is opaque to the AMF and forwarded verbatim. Exactly
    /// mirrors `ForwardLppToLmf`: unless a PCF registered an `n1MessageClass ==
    /// "UPDP"` notify callback for this UE (Wave-6 A3 `N1N2MessageSubscribe`),
    /// the caller falls back to the #90 abnormal action, so the default wire
    /// (no subscription) is byte-identical to today.
    ForwardUpdpToPcf { container: Vec<u8> },
}

/// Handle UL NAS transport (TS 24.501 Section 8.2.10)
///
/// All payload container types are accepted. The PDU session ID is only
/// mandatory for N1 SM information containers; SMS / LPP / SOR /
/// UE policy / UE parameters update / multiple payloads have no SMSF /
/// LMF / PCF forwarding paths in this deployment, so the spec-mandated
/// abnormal action (DL NAS Transport with cause #90) is requested.
pub fn handle_ul_nas_transport(
    amf_ue: &mut AmfUe,
    _ran_ue: &RanUe,
    transport: &UlNasTransport,
) -> Result<UlTransportAction, GmmCause> {
    // Validate payload container type (mandatory, non-zero)
    if transport.payload_container_type == 0 {
        log::error!("No payload container type");
        return Err(GmmCause::InvalidMandatoryInformation);
    }

    // Validate payload container (mandatory, non-empty)
    if transport.payload_container.is_empty() {
        log::error!("Empty payload container");
        return Err(GmmCause::InvalidMandatoryInformation);
    }

    match transport.payload_container_type {
        payload_container_type::N1_SM_INFORMATION => {
            // PDU session ID is mandatory for N1 SM (Section 5.4.5.2.4)
            let psi = transport.pdu_session_id.ok_or_else(|| {
                log::error!("No PDU session ID with N1 SM container");
                GmmCause::InvalidMandatoryInformation
            })?;
            if psi == 0 {
                log::error!("PDU session identity is unassigned");
                return Err(GmmCause::InvalidMandatoryInformation);
            }

            log::debug!(
                "[{}] UL NAS Transport - N1 SM Information, PSI={}",
                amf_ue.supi.as_deref().unwrap_or("Unknown"),
                psi
            );

            // Store payload for session handling
            amf_ue.pending_n1_sm_msg = Some(transport.payload_container.clone());
            amf_ue.pending_psi = Some(psi);
            Ok(UlTransportAction::RouteToSmf { psi })
        }
        payload_container_type::LPP => {
            // LPP positioning (TS 23.273): the uplink LPP message is destined
            // for the serving LMF. Recognised distinctly from the unsupported
            // containers below; the caller forwards it (or, with no LMF
            // association yet, falls back to the #90 abnormal action).
            log::info!(
                "[{}] UL NAS Transport - LPP positioning container ({} bytes) for the LMF",
                amf_ue.supi.as_deref().unwrap_or("Unknown"),
                transport.payload_container.len()
            );
            Ok(UlTransportAction::ForwardLppToLmf {
                lpp: transport.payload_container.clone(),
            })
        }
        payload_container_type::SLPP => {
            log::info!(
                "[{}] UL NAS Transport - SLPP container ({} bytes) for the LMF",
                amf_ue.supi.as_deref().unwrap_or("Unknown"),
                transport.payload_container.len()
            );
            Ok(UlTransportAction::ForwardSlppToLmf {
                slpp: transport.payload_container.clone(),
            })
        }
        payload_container_type::LOCATION_SERVICES => Ok(UlTransportAction::ForwardLcsToLmf {
            message: transport.payload_container.clone(),
        }),
        payload_container_type::UE_POLICY_CONTAINER => {
            // UE policy container (TS 24.501 Annex D): the uplink UE-policy
            // message (MANAGE UE POLICY COMPLETE / COMMAND REJECT / UE STATE
            // INDICATION) is destined for the PCF (Wave-6 E6). Recognised
            // distinctly from the unsupported containers below; the caller
            // forwards it to the PCF's registered notify callback (or, with no
            // "UPDP" subscription, falls back to the #90 abnormal action —
            // byte-identical to the pre-E6 default).
            log::info!(
                "[{}] UL NAS Transport - UE policy container ({} bytes) for the PCF",
                amf_ue.supi.as_deref().unwrap_or("Unknown"),
                transport.payload_container.len()
            );
            Ok(UlTransportAction::ForwardUpdpToPcf {
                container: transport.payload_container.clone(),
            })
        }
        payload_container_type::SMS
        | payload_container_type::SOR_TRANSPARENT_CONTAINER
        | payload_container_type::UE_PARAMETERS_UPDATE
        | payload_container_type::MULTIPLE_PAYLOADS => {
            log::info!(
                "[{}] UL NAS Transport container type {} has no forwarding target; \
                 responding with 5GMM cause #90 (payload was not forwarded)",
                amf_ue.supi.as_deref().unwrap_or("Unknown"),
                transport.payload_container_type
            );
            Ok(UlTransportAction::PayloadNotForwarded)
        }
        _ => {
            log::error!(
                "Unknown payload container type: {}",
                transport.payload_container_type
            );
            Err(GmmCause::MessageTypeNonExistentOrNotImplemented)
        }
    }
}

// ============================================================================
// Helper Functions
// ============================================================================

/// Check if registration request is from old AMF (for context transfer)
pub fn registration_request_from_old_amf(
    amf_ue: &AmfUe,
    served_guami: &[crate::context::Guami],
) -> bool {
    // Check if we have an old GUTI
    if amf_ue.old_guti.tmsi == 0 {
        return false;
    }

    // Check for all-zero GUTI (invalid)
    if amf_ue.old_guti.amf_region_id == 0
        && amf_ue.old_guti.amf_set_id == 0
        && amf_ue.old_guti.plmn_id.mcc1 == 0
        && amf_ue.old_guti.plmn_id.mcc2 == 0
        && amf_ue.old_guti.plmn_id.mcc3 == 0
    {
        return false;
    }

    // Check if GUTI matches any served GUAMI
    for guami in served_guami {
        if guami.plmn_id == amf_ue.old_guti.plmn_id
            && guami.amf_id.region == amf_ue.old_guti.amf_region_id
            && guami.amf_id.set == amf_ue.old_guti.amf_set_id
            && guami.amf_id.pointer == amf_ue.old_guti.amf_pointer
        {
            return false; // GUTI is from this AMF
        }
    }

    log::info!("Serving AMF changed - context transfer needed");
    true
}

/// Parse SUCI from mobile identity buffer
pub fn parse_suci(buffer: &[u8]) -> Option<(String, PlmnId)> {
    if buffer.len() < NEXTGCORE_NAS_5GS_MOBILE_IDENTITY_SUCI_MIN_SIZE {
        return None;
    }

    // Extract PLMN ID (bytes 1-3)
    let plmn_id = PlmnId {
        mcc1: buffer[1] & 0x0f,
        mcc2: (buffer[1] >> 4) & 0x0f,
        mcc3: buffer[2] & 0x0f,
        mnc3: (buffer[2] >> 4) & 0x0f,
        mnc1: buffer[3] & 0x0f,
        mnc2: (buffer[3] >> 4) & 0x0f,
    };

    // Build SUCI string (simplified)
    let suci = format!(
        "suci-0-{}{}{}-{}{}{}-0-0-0",
        plmn_id.mcc1,
        plmn_id.mcc2,
        plmn_id.mcc3,
        plmn_id.mnc1,
        plmn_id.mnc2,
        if plmn_id.mnc3 != 0xf {
            format!("{}", plmn_id.mnc3)
        } else {
            String::new()
        }
    );

    Some((suci, plmn_id))
}

/// Parse GUTI from mobile identity buffer
pub fn parse_guti(buffer: &[u8]) -> Option<Guti5gs> {
    if buffer.len() < 11 {
        return None;
    }

    let plmn_id = PlmnId {
        mcc1: buffer[1] & 0x0f,
        mcc2: (buffer[1] >> 4) & 0x0f,
        mcc3: buffer[2] & 0x0f,
        mnc3: (buffer[2] >> 4) & 0x0f,
        mnc1: buffer[3] & 0x0f,
        mnc2: (buffer[3] >> 4) & 0x0f,
    };

    let amf_region_id = buffer[4];
    let amf_set_id = ((buffer[5] as u16) << 2) | ((buffer[6] >> 6) as u16);
    let amf_pointer = buffer[6] & 0x3f;
    let tmsi = ((buffer[7] as u32) << 24)
        | ((buffer[8] as u32) << 16)
        | ((buffer[9] as u32) << 8)
        | (buffer[10] as u32);

    Some(Guti5gs {
        plmn_id,
        amf_region_id,
        amf_set_id,
        amf_pointer,
        tmsi,
    })
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::{NrCgi, Tai5gs};
    use crate::gmm_build::registration_type;

    fn create_test_amf_ue() -> AmfUe {
        // #115: AmfUe implements Drop (key zeroization), which forbids the
        // `..Default::default()` functional-update form.
        let mut ue = AmfUe::default();
        ue.id = 1;
        ue.ran_ue_id = 1;
        ue
    }

    fn create_test_ran_ue() -> RanUe {
        RanUe {
            id: 1,
            gnb_id: 1,
            ran_ue_ngap_id: 1,
            amf_ue_ngap_id: 1,
            saved_nr_tai: Tai5gs {
                plmn_id: PlmnId::new("001", "01"),
                tac: 1,
            },
            saved_nr_cgi: NrCgi {
                plmn_id: PlmnId::new("001", "01"),
                cell_id: 1,
            },
            gnb_ostream_id: 0,
            ..Default::default()
        }
    }

    #[test]
    fn test_handle_registration_request_initial() {
        let mut amf_ue = create_test_amf_ue();
        let ran_ue = create_test_ran_ue();

        let request = RegistrationRequest {
            registration_type: registration_type::INITIAL,
            tsc: 0,
            ksi: 1,
            mobile_identity_type: mobile_identity_type::SUCI,
            suci: Some("suci-0-001-01-0-0-0-0000000001".to_string()),
            home_plmn_id: Some(PlmnId::new("001", "01")),
            presencemask: 0,
            ..Default::default()
        };

        let result = handle_registration_request(&mut amf_ue, &ran_ue, &request, true, false);

        assert_eq!(result, GmmCause::RequestAccepted);
        assert!(amf_ue.suci.is_some());
        assert_eq!(amf_ue.registration_type, registration_type::INITIAL);
    }

    #[test]
    fn test_handle_registration_request_with_guti() {
        let mut amf_ue = create_test_amf_ue();
        let ran_ue = create_test_ran_ue();

        let request = RegistrationRequest {
            registration_type: registration_type::MOBILITY_UPDATING,
            tsc: 0,
            ksi: 2,
            mobile_identity_type: mobile_identity_type::GUTI,
            old_guti: Some(Guti5gs {
                plmn_id: PlmnId::new("001", "01"),
                amf_region_id: 1,
                amf_set_id: 1,
                amf_pointer: 1,
                tmsi: 0x12345678,
            }),
            presencemask: 0,
            ..Default::default()
        };

        let result = handle_registration_request(&mut amf_ue, &ran_ue, &request, true, false);

        assert_eq!(result, GmmCause::RequestAccepted);
        assert_eq!(amf_ue.old_guti.tmsi, 0x12345678);
    }

    #[test]
    fn test_handle_registration_request_non_cleartext_rejected() {
        let mut amf_ue = create_test_amf_ue();
        let ran_ue = create_test_ran_ue();

        let request = RegistrationRequest {
            registration_type: registration_type::INITIAL,
            presencemask: 0xFFFF, // Non-cleartext IEs
            ..Default::default()
        };

        let result = handle_registration_request(&mut amf_ue, &ran_ue, &request, true, false);

        assert_eq!(result, GmmCause::SemanticallyIncorrectMessage);
    }

    #[test]
    fn test_handle_service_request() {
        let mut amf_ue = create_test_amf_ue();
        let ran_ue = create_test_ran_ue();

        let request = ServiceRequest {
            tsc: 0,
            ksi: 1,
            service_type: service_type::DATA,
            pdu_session_status: Some(0x0020), // PSI 5
            presencemask: 0,
            ..Default::default()
        };

        let result = handle_service_request(&mut amf_ue, &ran_ue, &request, true, false);

        assert_eq!(result, GmmCause::RequestAccepted);
        assert_eq!(amf_ue.nas_ue_ksi, 1);
    }

    #[test]
    fn test_handle_deregistration_request() {
        let mut amf_ue = create_test_amf_ue();
        amf_ue.supi = Some("imsi-001010000000001".to_string());

        let request = DeregistrationRequest {
            switch_off: true,
            re_registration_required: false,
            access_type: 1,
            tsc: 0,
            ksi: 1,
        };

        let result = handle_deregistration_request(&mut amf_ue, &request);

        assert!(result.is_ok());
        assert!(amf_ue.switch_off);
    }

    #[test]
    fn test_handle_identity_response() {
        let mut amf_ue = create_test_amf_ue();

        let response = IdentityResponse {
            mobile_identity_type: mobile_identity_type::SUCI,
            suci: Some("suci-0-001-01-0-0-0-0000000001".to_string()),
            home_plmn_id: Some(PlmnId::new("001", "01")),
        };

        let result = handle_identity_response(&mut amf_ue, &response);

        assert_eq!(result, GmmCause::RequestAccepted);
        assert!(amf_ue.suci.is_some());
    }

    #[test]
    fn test_handle_security_mode_complete() {
        let mut amf_ue = create_test_amf_ue();

        let complete = SecurityModeComplete {
            imeisv: Some("3512340052143210".to_string()),
            nas_message_container_present: true,
            nas_message_container: vec![0x7e, 0x00, 0x41],
        };

        let result = handle_security_mode_complete(&mut amf_ue, &complete);

        assert_eq!(result, GmmCause::RequestAccepted);
        assert!(amf_ue.imeisv.is_some());
        assert!(amf_ue.pei.is_some());
    }

    #[test]
    fn test_handle_security_mode_complete_no_container() {
        let mut amf_ue = create_test_amf_ue();

        let complete = SecurityModeComplete {
            nas_message_container_present: false,
            ..Default::default()
        };

        let result = handle_security_mode_complete(&mut amf_ue, &complete);

        assert_eq!(result, GmmCause::MessageNotCompatibleWithTheProtocolState);
    }

    #[test]
    fn test_handle_ul_nas_transport() {
        let mut amf_ue = create_test_amf_ue();
        let ran_ue = create_test_ran_ue();

        let transport = UlNasTransport {
            payload_container_type: payload_container_type::N1_SM_INFORMATION,
            payload_container: vec![0x2e, 0x01, 0xc1],
            pdu_session_id: Some(5),
            ..Default::default()
        };

        let result = handle_ul_nas_transport(&mut amf_ue, &ran_ue, &transport);

        assert!(result.is_ok());
        assert!(amf_ue.pending_n1_sm_msg.is_some());
        assert_eq!(amf_ue.pending_psi, Some(5));
    }

    #[test]
    fn test_handle_ul_nas_transport_n1_sm_routes_to_smf() {
        let mut amf_ue = create_test_amf_ue();
        let ran_ue = create_test_ran_ue();

        let transport = UlNasTransport {
            payload_container_type: payload_container_type::N1_SM_INFORMATION,
            payload_container: vec![0x2e, 0x05, 0x01, 0xc1],
            pdu_session_id: Some(5),
            ..Default::default()
        };

        let result = handle_ul_nas_transport(&mut amf_ue, &ran_ue, &transport);
        assert_eq!(result, Ok(UlTransportAction::RouteToSmf { psi: 5 }));
    }

    #[test]
    fn test_handle_ul_nas_transport_sms_payload_not_forwarded() {
        let mut amf_ue = create_test_amf_ue();
        let ran_ue = create_test_ran_ue();

        // SMS container: no PSI required, no SMSF in this deployment ->
        // spec abnormal action is DL NAS Transport with cause #90
        let transport = UlNasTransport {
            payload_container_type: payload_container_type::SMS,
            payload_container: vec![0x01, 0x02],
            pdu_session_id: None,
            ..Default::default()
        };

        let result = handle_ul_nas_transport(&mut amf_ue, &ran_ue, &transport);
        assert_eq!(result, Ok(UlTransportAction::PayloadNotForwarded));
    }

    #[test]
    fn test_handle_ul_nas_transport_lpp_forwards_to_lmf() {
        let mut amf_ue = create_test_amf_ue();
        let ran_ue = create_test_ran_ue();

        // LPP positioning container (TS 23.273): recognised distinctly from the
        // unsupported containers and routed toward the LMF, not lumped into #90.
        let lpp = vec![0x90u8, 0x01, 0x20, 0x09, 0x30];
        let transport = UlNasTransport {
            payload_container_type: payload_container_type::LPP,
            payload_container: lpp.clone(),
            pdu_session_id: None,
            ..Default::default()
        };

        let result = handle_ul_nas_transport(&mut amf_ue, &ran_ue, &transport);
        assert_eq!(result, Ok(UlTransportAction::ForwardLppToLmf { lpp }));
    }

    #[test]
    fn test_handle_ul_nas_transport_slpp_forwards_to_lmf() {
        let mut amf_ue = create_test_amf_ue();
        let ran_ue = create_test_ran_ue();
        // TS 24.501 k00 §9.11.3.40: 1100 is "SLPP message container".
        assert_eq!(payload_container_type::SLPP, 12);
        let slpp = vec![0xC4u8, 0x07, 0x4B, 0x4B, 0x4A];
        let transport = UlNasTransport {
            payload_container_type: payload_container_type::SLPP,
            payload_container: slpp.clone(),
            pdu_session_id: None,
            ..Default::default()
        };
        let result = handle_ul_nas_transport(&mut amf_ue, &ran_ue, &transport);
        assert_eq!(result, Ok(UlTransportAction::ForwardSlppToLmf { slpp }));
    }

    #[test]
    fn test_handle_ul_nas_transport_ue_policy_forwards_to_pcf() {
        let mut amf_ue = create_test_amf_ue();
        let ran_ue = create_test_ran_ue();

        // UE policy container (TS 24.501 Annex D, e.g. MANAGE UE POLICY COMPLETE
        // = [PTI, 0x02]): recognised distinctly from the unsupported containers
        // and routed toward the PCF (Wave-6 E6), NOT lumped into #90. The caller
        // still falls back to #90 when no "UPDP" subscription exists.
        let container = vec![0x80u8, 0x02];
        let transport = UlNasTransport {
            payload_container_type: payload_container_type::UE_POLICY_CONTAINER,
            payload_container: container.clone(),
            pdu_session_id: None,
            ..Default::default()
        };

        let result = handle_ul_nas_transport(&mut amf_ue, &ran_ue, &transport);
        assert_eq!(
            result,
            Ok(UlTransportAction::ForwardUpdpToPcf { container })
        );
    }

    #[test]
    fn test_handle_ul_nas_transport_unknown_container_rejected() {
        let mut amf_ue = create_test_amf_ue();
        let ran_ue = create_test_ran_ue();

        let transport = UlNasTransport {
            payload_container_type: 0x0B, // not assigned
            payload_container: vec![0x01],
            pdu_session_id: None,
            ..Default::default()
        };

        let result = handle_ul_nas_transport(&mut amf_ue, &ran_ue, &transport);
        assert_eq!(
            result,
            Err(GmmCause::MessageTypeNonExistentOrNotImplemented)
        );
    }

    #[test]
    fn test_handle_ul_nas_transport_no_psi() {
        let mut amf_ue = create_test_amf_ue();
        let ran_ue = create_test_ran_ue();

        let transport = UlNasTransport {
            payload_container_type: payload_container_type::N1_SM_INFORMATION,
            payload_container: vec![0x2e, 0x01, 0xc1],
            pdu_session_id: None,
            ..Default::default()
        };

        let result = handle_ul_nas_transport(&mut amf_ue, &ran_ue, &transport);

        assert!(result.is_err());
    }

    #[test]
    fn test_parse_guti() {
        let buffer = vec![
            0xf2, // Type (GUTI)
            0x10, 0xf0, 0x10, // MCC=001, MNC=01
            0x01, // AMF Region ID
            0x00, 0x41, // AMF Set ID + Pointer
            0x12, 0x34, 0x56, 0x78, // 5G-TMSI
        ];

        let guti = parse_guti(&buffer);
        assert!(guti.is_some());

        let guti = guti.unwrap();
        assert_eq!(guti.amf_region_id, 0x01);
        assert_eq!(guti.tmsi, 0x12345678);
    }

    #[test]
    fn test_registration_request_from_old_amf() {
        let mut amf_ue = create_test_amf_ue();
        amf_ue.old_guti = Guti5gs {
            plmn_id: PlmnId::new("002", "02"),
            amf_region_id: 2,
            amf_set_id: 2,
            amf_pointer: 2,
            tmsi: 0x12345678,
        };

        let served_guami = vec![crate::context::Guami {
            plmn_id: PlmnId::new("001", "01"),
            amf_id: crate::context::AmfId {
                region: 1,
                set: 1,
                pointer: 1,
            },
        }];

        // GUTI doesn't match served GUAMI, so it's from old AMF
        assert!(registration_request_from_old_amf(&amf_ue, &served_guami));
    }

    #[test]
    fn test_registration_request_from_same_amf() {
        let mut amf_ue = create_test_amf_ue();
        amf_ue.old_guti = Guti5gs {
            plmn_id: PlmnId::new("001", "01"),
            amf_region_id: 1,
            amf_set_id: 1,
            amf_pointer: 1,
            tmsi: 0x12345678,
        };

        let served_guami = vec![crate::context::Guami {
            plmn_id: PlmnId::new("001", "01"),
            amf_id: crate::context::AmfId {
                region: 1,
                set: 1,
                pointer: 1,
            },
        }];

        // GUTI matches served GUAMI, so it's from same AMF
        assert!(!registration_request_from_old_amf(&amf_ue, &served_guami));
    }

    #[test]
    fn test_compute_hxres_star() {
        let rand = [0u8; 16];
        let res_star = [1u8; 16];

        let hxres_star = compute_hxres_star(&rand, &res_star);

        // Just verify it produces a 16-byte result
        assert_eq!(hxres_star.len(), 16);
    }
}
