//! GTP-C Message Handling
//!
//! Port of src/smf/s5c-handler.c - GTP-C message handling for SMF
//! Handles GTPv2-C (S5/S8) request and response processing — the **PGW-C role**. Gn/Gp
//! GTPv1-C is `gn_handler.rs`, which has no transport.
//!
//! # Which session model this is written against (#223)
//!
//! `SmfSess`/`SmfUe`/`SmfBearer`, and that is the SMF's session model on **both** accesses,
//! not an EPC-only parallel one. The recorded decision is in
//! `specs/decide-smf-session-model-and-wire-the-eps-procedures.md`; in short:
//!
//! * `SmfSess` is the indexed session store — by id, N4 SEID, TEID, UE address, APN and PSI.
//!   A GTPv2-C message carries a TEID and nothing else, so this is the only model a wire
//!   message can resolve. Produced by `pdn_connection_add` here (EPS, #52) and by
//!   `sm_context_add` via `main.rs`'s `register_sm_context` (5GC, #78).
//! * `context::PolicyBinding` is the 5GC **policy-association** model, keyed by
//!   `smContextRef`: the PCF `smPolicyId`, the EASDF DNS context, the UDM subscription, the
//!   `GsmFsm`. None of those legs exists on S5/S8, so nothing here touches it.
//!
//! #223 was filed believing this module was dead and `SmfSess` had no producer. That was true
//! when it was written and is not now: `dispatch_s5s8_request` is called from
//! `gtp_path::S5S8Server::handle_datagram`, which the receive loop drives.

use crate::address_pools::NoAddress;
use crate::context::{SmfBearer, SmfSess, SmfUe};
use crate::eps_to_5gs::ended_flows;
use crate::gtp_build::{gtp2_rat_type, BearerQos, FTeid, Gtp2Cause, Paa};
use crate::pdn_type::Asked;
use crate::session_types::{self, Shortage};

// ============================================================================
// GTPv2-C Request Parsing Structures
// ============================================================================

/// Parsed Create Session Request
#[derive(Debug, Clone, Default)]
pub struct CreateSessionRequest {
    /// IMSI
    pub imsi: Vec<u8>,
    /// MSISDN
    pub msisdn: Option<Vec<u8>>,
    /// MEI (Mobile Equipment Identity)
    pub mei: Option<Vec<u8>>,
    /// Serving Network PLMN
    pub serving_network: Option<[u8; 3]>,
    /// RAT Type
    pub rat_type: u8,
    /// Sender F-TEID (SGW S5C)
    pub sender_f_teid: Option<FTeid>,
    /// APN
    pub apn: Option<String>,
    /// Selection Mode
    pub selection_mode: Option<u8>,
    /// PDN Type
    pub pdn_type: u8,
    /// #3542: the Dual Address Bearer Flag of the Indication IE.
    pub dual_address_bearer: bool,
    /// #3775: its Extended PCO Support Indication: the UE, the MME and the SGW support it.
    pub extended_options: bool,
    /// #3707: its Handover Indication: the UE takes a PDU session from 5GS with it.
    pub handover: bool,
    /// Its Unauthenticated IMSI flag.
    pub unauthenticated: bool,
    /// PAA (PDN Address Allocation)
    pub paa: Option<Paa>,
    /// AMBR
    pub ambr: Option<(u32, u32)>, // (uplink, downlink) in kbps
    /// Bearer contexts to be created
    pub bearer_contexts: Vec<BearerContextToCreate>,
    /// PCO
    pub pco: Option<Vec<u8>>,
    /// APCO
    pub apco: Option<Vec<u8>>,
    /// ePCO
    pub epco: Option<Vec<u8>>,
    /// User Location Information
    pub uli: Option<Vec<u8>>,
    /// UE Time Zone
    pub ue_timezone: Option<Vec<u8>>,
    /// Charging Characteristics
    pub charging_characteristics: Option<Vec<u8>>,
    /// #1194: the sender's Restart counter (Recovery IE, TS 29.274 Table 7.2.1-1),
    /// included when it contacts this PGW for the first time.
    pub recovery: Option<u8>,
}

/// Bearer context to be created
#[derive(Debug, Clone, Default)]
pub struct BearerContextToCreate {
    /// EPS Bearer ID
    pub ebi: u8,
    /// Bearer QoS
    pub bearer_qos: Option<BearerQos>,
    /// S5/S8 U SGW F-TEID
    pub s5u_sgw_f_teid: Option<FTeid>,
    /// S2b U ePDG F-TEID
    pub s2b_u_epdg_f_teid: Option<FTeid>,
}

/// Parsed Delete Session Request
#[derive(Debug, Clone, Default)]
pub struct DeleteSessionRequest {
    /// Linked EPS Bearer ID
    pub linked_ebi: Option<u8>,
    /// PCO
    pub pco: Option<Vec<u8>>,
    /// ePCO
    pub epco: Option<Vec<u8>>,
    /// Indication flags
    pub indication: Option<Vec<u8>>,
}

/// Parsed Modify Bearer Request
#[derive(Debug, Clone, Default)]
pub struct ModifyBearerRequest {
    /// Sender F-TEID (SGW S5C)
    pub sender_f_teid: Option<FTeid>,
    /// Bearer contexts to be modified
    pub bearer_contexts: Vec<BearerContextToModify>,
    /// Indication flags
    pub indication: Option<Vec<u8>>,
    /// #3707: the Handover Indication among them.
    pub handover: bool,
    /// #3811: the Extended PCO Support Indication.
    pub extended_options: bool,
    /// User Location Information
    pub uli: Option<Vec<u8>>,
}

/// Bearer context to be modified
#[derive(Debug, Clone, Default)]
pub struct BearerContextToModify {
    /// EPS Bearer ID
    pub ebi: u8,
    /// S4 U SGSN F-TEID (SGW S5U)
    pub s4u_sgsn_f_teid: Option<FTeid>,
}

/// Parsed Create Bearer Response
#[derive(Debug, Clone, Default)]
pub struct CreateBearerResponse {
    /// Cause
    pub cause: Gtp2Cause,
    /// Bearer context
    pub bearer_context: Option<BearerContextCreated>,
}

/// Bearer context created
#[derive(Debug, Clone, Default)]
pub struct BearerContextCreated {
    /// EPS Bearer ID
    pub ebi: u8,
    /// Cause
    pub cause: Gtp2Cause,
    /// S5/S8 U PGW F-TEID
    pub s5u_pgw_f_teid: Option<FTeid>,
    /// S5/S8 U SGW F-TEID
    pub s5u_sgw_f_teid: Option<FTeid>,
    /// S2b U PGW F-TEID
    pub s2b_u_pgw_f_teid: Option<FTeid>,
    /// S2b U ePDG F-TEID
    pub s2b_u_epdg_f_teid: Option<FTeid>,
}

/// Parsed Update Bearer Response
#[derive(Debug, Clone, Default)]
pub struct UpdateBearerResponse {
    /// Cause
    pub cause: Gtp2Cause,
    /// Bearer context
    pub bearer_context: Option<BearerContextUpdated>,
}

/// Bearer context updated
#[derive(Debug, Clone, Default)]
pub struct BearerContextUpdated {
    /// EPS Bearer ID
    pub ebi: u8,
    /// Cause
    pub cause: Gtp2Cause,
}

/// Parsed Delete Bearer Response
#[derive(Debug, Clone, Default)]
pub struct DeleteBearerResponse {
    /// Cause
    pub cause: Gtp2Cause,
    /// Linked EPS Bearer ID (for default bearer)
    pub linked_ebi: Option<u8>,
    /// Bearer context (for dedicated bearer)
    pub bearer_context: Option<BearerContextDeleted>,
}

/// Bearer context deleted
#[derive(Debug, Clone, Default)]
pub struct BearerContextDeleted {
    /// EPS Bearer ID
    pub ebi: u8,
    /// Cause
    pub cause: Gtp2Cause,
}

/// Parsed Bearer Resource Command
#[derive(Debug, Clone, Default)]
pub struct BearerResourceCommand {
    /// Linked EPS Bearer ID
    pub linked_ebi: u8,
    /// EPS Bearer ID (optional, for dedicated bearer)
    pub ebi: Option<u8>,
    /// PTI (Procedure Transaction ID)
    pub pti: u8,
    /// TAD (Traffic Aggregate Description)
    pub tad: Option<Vec<u8>>,
    /// Flow QoS
    pub flow_qos: Option<FlowQos>,
}

/// Flow QoS parameters
#[derive(Debug, Clone, Default)]
pub struct FlowQos {
    /// QCI
    pub qci: u8,
    /// Maximum Bit Rate Uplink (kbit/s: TS 29.274 §8.16)
    pub ul_mbr: u64,
    /// Maximum Bit Rate Downlink (kbit/s)
    pub dl_mbr: u64,
    /// Guaranteed Bit Rate Uplink (kbit/s)
    pub ul_gbr: u64,
    /// Guaranteed Bit Rate Downlink (kbit/s)
    pub dl_gbr: u64,
}

// ============================================================================
// Handler Result Types
// ============================================================================

/// Result of handling a Create Session Request
#[derive(Debug)]
pub enum CreateSessionResult {
    /// Request accepted, proceed with PFCP session establishment
    Accepted,
    /// Request rejected with cause
    Rejected(Gtp2Cause),
}

/// Result of handling a Delete Session Request
#[derive(Debug)]
pub enum DeleteSessionResult {
    /// Request accepted, proceed with PFCP session deletion
    Accepted,
    /// Request rejected with cause
    Rejected(Gtp2Cause),
}

/// Result of handling a Modify Bearer Request
#[derive(Debug)]
pub enum ModifyBearerResult {
    /// No modification needed, send response immediately
    NoModification { sgw_relocation: bool },
    /// Modification needed, proceed with PFCP modification
    ModificationNeeded {
        bearers_to_modify: Vec<u64>,
        end_marker: bool,
        sgw_relocation: bool,
    },
    /// Request rejected with cause
    Rejected(Gtp2Cause),
}

/// Result of handling a Create Bearer Response
#[derive(Debug)]
pub enum CreateBearerResponseResult {
    /// Response accepted, proceed with PFCP modification
    Accepted { bearer_id: u64 },
    /// Response rejected, remove bearer
    Rejected { bearer_id: u64 },
}

/// Result of handling an Update Bearer Response
#[derive(Debug)]
pub enum UpdateBearerResponseResult {
    /// Response accepted
    Accepted {
        bearer_id: u64,
        tft_update: bool,
        qos_update: bool,
    },
    /// Response rejected
    Rejected { bearer_id: u64 },
}

/// Result of handling a Delete Bearer Response
#[derive(Debug)]
pub enum DeleteBearerResponseResult {
    /// Default bearer deleted, release entire session
    DefaultBearerDeleted,
    /// Dedicated bearer deleted
    DedicatedBearerDeleted { bearer_id: u64 },
    /// Response rejected
    Rejected,
}

// ============================================================================
// Echo Handlers
// ============================================================================

/// Handle Echo Request
/// Port of smf_s5c_handle_echo_request
pub fn handle_echo_request(recovery: u8) -> u8 {
    log::debug!("[PGW] Receiving Echo Request");
    // Return the recovery value to be used in Echo Response
    recovery
}

/// Handle Echo Response
/// Port of smf_s5c_handle_echo_response
pub fn handle_echo_response(_recovery: u8) {
    // Not implemented - just log
    log::debug!("[PGW] Receiving Echo Response");
}

// ============================================================================
// Create Session Request Handler
// ============================================================================

/// Handle Create Session Request
/// Port of smf_s5c_handle_create_session_request
pub fn handle_create_session_request(
    sess: &mut SmfSess,
    smf_ue: &mut SmfUe,
    req: &CreateSessionRequest,
    has_gx_peer: bool,
    has_s6b_peer: bool,
) -> CreateSessionResult {
    log::debug!("Create Session Request");

    // Validate mandatory IEs
    if req.imsi.is_empty() {
        log::error!("No IMSI");
        return CreateSessionResult::Rejected(Gtp2Cause::ConditionalIeMissing);
    }

    if req.sender_f_teid.is_none() {
        log::error!("No TEID");
        return CreateSessionResult::Rejected(Gtp2Cause::MandatoryIeMissing);
    }

    if req.bearer_contexts.is_empty() {
        log::error!("No Bearer");
        return CreateSessionResult::Rejected(Gtp2Cause::MandatoryIeMissing);
    }

    if req.bearer_contexts[0].bearer_qos.is_none() {
        log::error!("No EPS Bearer QoS");
        return CreateSessionResult::Rejected(Gtp2Cause::MandatoryIeMissing);
    }

    if req.paa.is_none() {
        log::error!("No PAA");
        return CreateSessionResult::Rejected(Gtp2Cause::ConditionalIeMissing);
    }

    if req.serving_network.is_none() {
        log::error!("No Serving Network");
        return CreateSessionResult::Rejected(Gtp2Cause::ConditionalIeMissing);
    }

    // Check Gx Diameter peer
    if !has_gx_peer {
        log::error!("No Gx Diameter Peer");
        return CreateSessionResult::Rejected(Gtp2Cause::RemotePeerNotResponding);
    }

    // RAT type specific validation
    match sess.gtp_rat_type {
        gtp2_rat_type::EUTRAN => {
            if req.bearer_contexts[0].s5u_sgw_f_teid.is_none() {
                log::error!("No S5/S8 SGW GTP-U TEID");
                return CreateSessionResult::Rejected(Gtp2Cause::MandatoryIeMissing);
            }
            if req.uli.is_none() {
                log::error!("No UE Location Information");
                return CreateSessionResult::Rejected(Gtp2Cause::MandatoryIeMissing);
            }
        }
        gtp2_rat_type::WLAN => {
            if !has_s6b_peer {
                log::error!("No S6b Diameter Peer");
                return CreateSessionResult::Rejected(Gtp2Cause::RemotePeerNotResponding);
            }
            if req.bearer_contexts[0].s2b_u_epdg_f_teid.is_none() {
                log::error!("No S2b ePDG GTP-U TEID");
                return CreateSessionResult::Rejected(Gtp2Cause::MandatoryIeMissing);
            }
        }
        _ => {
            log::error!("Unknown RAT Type [{}]", req.rat_type);
            return CreateSessionResult::Rejected(Gtp2Cause::MandatoryIeMissing);
        }
    }

    // Set MSISDN
    if let Some(ref msisdn) = req.msisdn {
        smf_ue.msisdn = msisdn.clone();
        smf_ue.msisdn_bcd = buffer_to_bcd(msisdn);
    }

    // Set Selection Mode
    if let Some(selection_mode) = req.selection_mode {
        // Store in session if needed
        let _ = selection_mode;
    }

    sess.ue_session_type = req.pdn_type;

    // Set SGW S5C TEID and IP
    if let Some(ref f_teid) = req.sender_f_teid {
        sess.sgw_s5c_teid = f_teid.teid;
        // #1194: with the IMSI and EBI, what identifies a PDN connection at the PGW
        // (TS 29.274 §7.2.1).
        sess.sgw_s5c_interface_type = f_teid.interface_type;
        if let Some(addr) = f_teid.ipv4_addr {
            sess.sgw_s5c_ip.ipv4 = Some(addr);
        }
        if let Some(addr) = f_teid.ipv6_addr {
            sess.sgw_s5c_ip.ipv6 = Some(addr);
        }
    }
    // #1198 review B1: which SGW-C incarnation this PDN connection belongs to.
    sess.sgw_restart_counter = req.recovery;
    sess.sgw_attached_at = Some(std::time::Instant::now());

    log::debug!(
        "    SGW_S5C_TEID[0x{:x}] SMF_N4_TEID[0x{:x}]",
        sess.sgw_s5c_teid,
        sess.smf_n4_teid
    );

    // Set AMBR
    if let Some((uplink, downlink)) = req.ambr {
        sess.session_ambr.uplink = (uplink as u64) * 1000;
        sess.session_ambr.downlink = (downlink as u64) * 1000;
    }

    // Set session QoS from first bearer
    if let Some(ref bearer_qos) = req.bearer_contexts[0].bearer_qos {
        sess.session_qos.index = bearer_qos.qci;
        sess.session_qos.arp_priority_level = bearer_qos.priority_level;
        sess.session_qos.arp_preempt_cap = bearer_qos.pre_emption_capability;
        sess.session_qos.arp_preempt_vuln = bearer_qos.pre_emption_vulnerability;
    }

    log::info!(
        "UE {} APN[{}]",
        crate::context::log_ue(&smf_ue.imsi_bcd),
        sess.session_name.as_deref().unwrap_or("")
    );

    CreateSessionResult::Accepted
}

/// Convert binary buffer to BCD string
pub(crate) fn buffer_to_bcd(buf: &[u8]) -> String {
    let mut result = String::new();
    for byte in buf {
        let low = byte & 0x0f;
        let high = (byte >> 4) & 0x0f;
        if low < 10 {
            result.push((b'0' + low) as char);
        }
        if high < 10 {
            result.push((b'0' + high) as char);
        }
    }
    result
}

// ============================================================================
// Delete Session Request Handler
// ============================================================================

/// Handle Delete Session Request
/// Port of smf_s5c_handle_delete_session_request
pub fn handle_delete_session_request(
    sess: &SmfSess,
    _req: &DeleteSessionRequest,
    has_gx_peer: bool,
    has_s6b_peer: bool,
) -> DeleteSessionResult {
    log::debug!("Delete Session Request");

    // Check Gx Diameter peer
    if !has_gx_peer {
        log::error!("No Gx Diameter Peer");
        return DeleteSessionResult::Rejected(Gtp2Cause::RemotePeerNotResponding);
    }

    // Check S6b for WLAN
    if sess.gtp_rat_type == gtp2_rat_type::WLAN && !has_s6b_peer {
        log::error!("No S6b Diameter Peer");
        return DeleteSessionResult::Rejected(Gtp2Cause::RemotePeerNotResponding);
    }

    log::debug!(
        "    SGW_S5C_TEID[0x{:x}] SMF_N4_TEID[0x{:x}]",
        sess.sgw_s5c_teid,
        sess.smf_n4_teid
    );

    DeleteSessionResult::Accepted
}

// ============================================================================
// Modify Bearer Request Handler
// ============================================================================

/// Handle Modify Bearer Request
/// Port of smf_s5c_handle_modify_bearer_request
pub fn handle_modify_bearer_request(
    sess: &mut SmfSess,
    bearers: &mut [SmfBearer],
    req: &ModifyBearerRequest,
) -> ModifyBearerResult {
    log::debug!("Modify Bearer Request");

    // TS 29.274 Table 7.2.7-1 NOTE 18: without the flag, it is not supported any more.
    sess.extended_options = req.extended_options;

    // Update SGW S5C TEID if present
    let sgw_relocation = if let Some(ref f_teid) = req.sender_f_teid {
        sess.sgw_s5c_teid = f_teid.teid;
        sess.sgw_s5c_interface_type = f_teid.interface_type;
        let before = (sess.sgw_s5c_ip.ipv4, sess.sgw_s5c_ip.ipv6);
        if let Some(addr) = f_teid.ipv4_addr {
            sess.sgw_s5c_ip.ipv4 = Some(addr);
        }
        if let Some(addr) = f_teid.ipv6_addr {
            sess.sgw_s5c_ip.ipv6 = Some(addr);
        }
        if before != (sess.sgw_s5c_ip.ipv4, sess.sgw_s5c_ip.ipv6) {
            // #1198 review B1: moved to another SGW-C, of an incarnation not known yet.
            sess.sgw_restart_counter = None;
            sess.sgw_attached_at = Some(std::time::Instant::now());
        }
        log::debug!(
            "    SGW_S5C_TEID[0x{:x}] SMF_N4_TEID[0x{:x}]",
            sess.sgw_s5c_teid,
            sess.smf_n4_teid
        );
        true
    } else {
        false
    };

    // Check bearer contexts to modify
    let mut bearers_to_modify = Vec::new();
    let mut end_marker = false;

    for bc in &req.bearer_contexts {
        // Find bearer by EBI
        if let Some(bearer) = bearers.iter_mut().find(|b| b.ebi == bc.ebi) {
            if let Some(ref f_teid) = bc.s4u_sgsn_f_teid {
                // Check if SGW S5U IP changed (handover)
                let old_ip = bearer.sgw_s5u_ip.clone();
                let new_teid = f_teid.teid;

                bearer.sgw_s5u_teid = new_teid;
                if let Some(addr) = f_teid.ipv4_addr {
                    // Check if IP changed
                    if old_ip.ipv4.is_some() && old_ip.ipv4 != Some(addr) {
                        end_marker = true;
                    }
                    bearer.sgw_s5u_ip.ipv4 = Some(addr);
                }
                if let Some(addr) = f_teid.ipv6_addr {
                    if old_ip.ipv6.is_some() && old_ip.ipv6 != Some(addr) {
                        end_marker = true;
                    }
                    bearer.sgw_s5u_ip.ipv6 = Some(addr);
                }

                bearers_to_modify.push(bearer.id);

                log::debug!(
                    "    SGW_S5U_TEID[0x{:x}] PGW_S5U_TEID[0x{:x}]",
                    bearer.sgw_s5u_teid,
                    bearer.pgw_s5u_teid
                );
            }
        } else {
            log::error!("No Bearer Context for EBI[{}]", bc.ebi);
        }
    }

    if bearers_to_modify.is_empty() {
        // No modification needed
        ModifyBearerResult::NoModification { sgw_relocation }
    } else {
        ModifyBearerResult::ModificationNeeded {
            bearers_to_modify,
            end_marker,
            sgw_relocation,
        }
    }
}

// ============================================================================
// Create Bearer Response Handler
// ============================================================================

/// Handle Create Bearer Response
/// Port of smf_s5c_handle_create_bearer_response
pub fn handle_create_bearer_response(
    sess: &SmfSess,
    bearer: &mut SmfBearer,
    rsp: &CreateBearerResponse,
) -> CreateBearerResponseResult {
    log::debug!("Create Bearer Response");

    // Check cause
    if rsp.cause != Gtp2Cause::RequestAccepted {
        log::error!("GTP Cause [Value:{:?}]", rsp.cause);
        return CreateBearerResponseResult::Rejected {
            bearer_id: bearer.id,
        };
    }

    // Check bearer context
    let bc = match &rsp.bearer_context {
        Some(bc) => bc,
        None => {
            log::error!("No Bearer Context");
            return CreateBearerResponseResult::Rejected {
                bearer_id: bearer.id,
            };
        }
    };

    // Check bearer cause
    if bc.cause != Gtp2Cause::RequestAccepted {
        log::error!("GTP Bearer Cause [Value:{:?}]", bc.cause);
        return CreateBearerResponseResult::Rejected {
            bearer_id: bearer.id,
        };
    }

    // Get SGW S5U F-TEID
    let sgw_f_teid = match sess.gtp_rat_type {
        gtp2_rat_type::EUTRAN => bc.s5u_sgw_f_teid.as_ref(),
        gtp2_rat_type::WLAN => bc.s2b_u_epdg_f_teid.as_ref(),
        _ => bc.s5u_sgw_f_teid.as_ref(),
    };

    if let Some(f_teid) = sgw_f_teid {
        bearer.ebi = bc.ebi;
        bearer.sgw_s5u_teid = f_teid.teid;
        if let Some(addr) = f_teid.ipv4_addr {
            bearer.sgw_s5u_ip.ipv4 = Some(addr);
        }
        if let Some(addr) = f_teid.ipv6_addr {
            bearer.sgw_s5u_ip.ipv6 = Some(addr);
        }
    } else {
        log::error!("No SGW TEID");
        return CreateBearerResponseResult::Rejected {
            bearer_id: bearer.id,
        };
    }

    log::debug!(
        "Create Bearer Response : SGW[0x{:x}] --> SMF[0x{:x}]",
        sess.sgw_s5c_teid,
        sess.smf_n4_teid
    );

    CreateBearerResponseResult::Accepted {
        bearer_id: bearer.id,
    }
}

// ============================================================================
// Update Bearer Response Handler
// ============================================================================

/// Handle Update Bearer Response
/// Port of smf_s5c_handle_update_bearer_response
pub fn handle_update_bearer_response(
    sess: &SmfSess,
    bearer_id: u64,
    rsp: &UpdateBearerResponse,
    tft_update: bool,
    qos_update: bool,
) -> UpdateBearerResponseResult {
    log::debug!("Update Bearer Response");

    // Check cause
    if rsp.cause != Gtp2Cause::RequestAccepted {
        log::error!("GTP Cause [Value:{:?}]", rsp.cause);
        return UpdateBearerResponseResult::Rejected { bearer_id };
    }

    // Check bearer context
    if let Some(ref bc) = rsp.bearer_context {
        if bc.cause != Gtp2Cause::RequestAccepted {
            log::error!("GTP Bearer Cause [Value:{:?}]", bc.cause);
            return UpdateBearerResponseResult::Rejected { bearer_id };
        }
    } else {
        log::error!("No Bearer Context");
        return UpdateBearerResponseResult::Rejected { bearer_id };
    }

    log::debug!(
        "    SGW_S5C_TEID[0x{:x}] SMF_N4_TEID[0x{:x}]",
        sess.sgw_s5c_teid,
        sess.smf_n4_teid
    );

    log::debug!(
        "Update Bearer Response : SGW[0x{:x}] --> SMF[0x{:x}]",
        sess.sgw_s5c_teid,
        sess.smf_n4_teid
    );

    UpdateBearerResponseResult::Accepted {
        bearer_id,
        tft_update,
        qos_update,
    }
}

// ============================================================================
// Delete Bearer Response Handler
// ============================================================================

/// Handle Delete Bearer Response
/// Port of smf_s5c_handle_delete_bearer_response
pub fn handle_delete_bearer_response(
    sess: &SmfSess,
    bearer_id: u64,
    rsp: &DeleteBearerResponse,
) -> DeleteBearerResponseResult {
    log::debug!("Delete Bearer Response");

    // Check if this is for default bearer (linked EBI present)
    if rsp.linked_ebi.is_some() {
        // Default bearer deleted - release entire session
        if rsp.cause != Gtp2Cause::RequestAccepted {
            log::error!("GTP Cause [Value:{:?}]", rsp.cause);
        }
        return DeleteBearerResponseResult::DefaultBearerDeleted;
    }

    // Dedicated bearer
    if let Some(ref bc) = rsp.bearer_context {
        if rsp.cause != Gtp2Cause::RequestAccepted {
            log::error!("GTP Cause [Value:{:?}]", rsp.cause);
        }
        if bc.cause != Gtp2Cause::RequestAccepted {
            log::error!("GTP Bearer Cause [Value:{:?}]", bc.cause);
        }
    } else {
        log::error!("No Bearer Context");
    }

    log::debug!(
        "    SGW_S5C_TEID[0x{:x}] SMF_N4_TEID[0x{:x}]",
        sess.sgw_s5c_teid,
        sess.smf_n4_teid
    );

    log::debug!(
        "Delete Bearer Response : SGW[0x{:x}] --> SMF[0x{:x}]",
        sess.sgw_s5c_teid,
        sess.smf_n4_teid
    );

    DeleteBearerResponseResult::DedicatedBearerDeleted { bearer_id }
}

// ============================================================================
// Bearer Resource Command Handler
// ============================================================================

/// TFT Operation codes
pub mod tft_code {
    pub const NO_TFT_OPERATION: u8 = 0;
    pub const CREATE_NEW_TFT: u8 = 1;
    pub const DELETE_EXISTING_TFT: u8 = 2;
    pub const ADD_PACKET_FILTERS_TO_EXISTING_TFT: u8 = 3;
    pub const REPLACE_PACKET_FILTERS_IN_EXISTING: u8 = 4;
    pub const DELETE_PACKET_FILTERS_FROM_EXISTING: u8 = 5;
}

// ============================================================================
// S5/S8 wire dispatch (#52)
// ============================================================================

use crate::gtp_build::gtp2_message_type;
use nextgcore_gtp::v2::{
    Gtp2AmbrIe, Gtp2ApnIe, Gtp2BearerContextIe, Gtp2FTeidIe, Gtp2IeType, Gtp2IndicationIe,
    Gtp2Message, Gtp2PaaIe,
};

/// Decode a Create Session Request off the wire into this module's own struct.
///
/// The IEs are decoded by the shared, round-trip-tested library and mapped onto
/// [`CreateSessionRequest`], which had no parser at all before #52 — it was
/// constructed only by tests, which is why `handle_create_session_request` had no
/// production caller.
///
/// Mandatory-IE absence is reported as the cause TS 29.274 §7.7 gives for it rather
/// than defaulted, because a request missing the Sender F-TEID or the Bearer Context
/// is one the PGW cannot answer usefully.
fn parse_create_session_request(msg: &Gtp2Message) -> Result<CreateSessionRequest, Gtp2Cause> {
    let mut req = CreateSessionRequest::default();

    let imsi = msg
        .get_ie(Gtp2IeType::Imsi as u8, 0)
        .ok_or(Gtp2Cause::MandatoryIeMissing)?;
    req.imsi = imsi.value.to_vec();

    req.msisdn = msg
        .get_ie(Gtp2IeType::Msisdn as u8, 0)
        .map(|ie| ie.value.to_vec());
    req.mei = msg
        .get_ie(Gtp2IeType::Mei as u8, 0)
        .map(|ie| ie.value.to_vec());
    req.serving_network = msg
        .get_ie(Gtp2IeType::ServingNetwork as u8, 0)
        .and_then(|ie| ie.value.get(..3).map(|v| [v[0], v[1], v[2]]));

    req.rat_type = msg
        .get_ie(Gtp2IeType::RatType as u8, 0)
        .and_then(|ie| ie.value.first().copied())
        .ok_or(Gtp2Cause::MandatoryIeMissing)?;

    let fteid_ie = msg
        .get_ie(Gtp2IeType::FTeid as u8, 0)
        .ok_or(Gtp2Cause::MandatoryIeMissing)?;
    let fteid =
        Gtp2FTeidIe::decode(&fteid_ie.value).map_err(|_| Gtp2Cause::MandatoryIeIncorrect)?;
    req.sender_f_teid = Some(FTeid::new_ipv4(
        fteid.interface_type,
        fteid.teid,
        std::net::Ipv4Addr::from(fteid.ipv4_addr.unwrap_or([0, 0, 0, 0])),
    ));

    let apn_ie = msg
        .get_ie(Gtp2IeType::Apn as u8, 0)
        .ok_or(Gtp2Cause::MandatoryIeMissing)?;
    let apn = Gtp2ApnIe::decode(&apn_ie.value)
        .map_err(|_| Gtp2Cause::MandatoryIeIncorrect)?
        .to_string();
    if apn.is_empty() {
        return Err(Gtp2Cause::MandatoryIeIncorrect);
    }
    req.apn = Some(apn);

    req.selection_mode = msg
        .get_ie(Gtp2IeType::SelectionMode as u8, 0)
        .and_then(|ie| ie.value.first().copied());
    req.pdn_type = msg
        .get_ie(Gtp2IeType::PdnType as u8, 0)
        .and_then(|ie| ie.value.first().copied())
        .map(|v| v & 0x07)
        .unwrap_or(1);
    let flags = msg
        .get_ie(Gtp2IeType::Indication as u8, 0)
        .and_then(|ie| Gtp2IndicationIe::decode(&ie.value).ok())
        .unwrap_or_default();
    req.dual_address_bearer = flags.daf;
    req.extended_options = flags.epcosi;
    (req.handover, req.unauthenticated) = (flags.hi, flags.uimsi);

    // The PAA the SGW-C sends is a REQUEST, not an assignment: TS 23.401 §5.3.2.1
    // makes address allocation a PGW function. It is parsed so the handler's
    // conditional-IE check passes and then deliberately replaced by the address this
    // node allocates — see `dispatch_s5s8_request`.
    req.paa = msg
        .get_ie(Gtp2IeType::Paa as u8, 0)
        .and_then(|ie| Gtp2PaaIe::decode(&ie.value).ok())
        .map(|paa| {
            Paa::ipv4(std::net::Ipv4Addr::from(
                paa.ipv4_addr.unwrap_or([0, 0, 0, 0]),
            ))
        });

    req.ambr = msg
        .get_ie(Gtp2IeType::Ambr as u8, 0)
        .and_then(|ie| Gtp2AmbrIe::decode(&ie.value).ok())
        .map(|ambr| (ambr.uplink, ambr.downlink));

    let bc_ie = msg
        .get_ie(Gtp2IeType::BearerContext as u8, 0)
        .ok_or(Gtp2Cause::MandatoryIeMissing)?;
    let bc =
        Gtp2BearerContextIe::decode(&bc_ie.value).map_err(|_| Gtp2Cause::MandatoryIeIncorrect)?;
    let ebi = bc.ebi().map_err(|_| Gtp2Cause::MandatoryIeMissing)?;
    let qos = bc
        .bearer_qos()
        .map_err(|_| Gtp2Cause::MandatoryIeIncorrect)?
        .ok_or(Gtp2Cause::MandatoryIeMissing)?;
    // The access-side user-plane endpoint the PGW-U forwards downlink to, at its
    // TS 29.274 Table 7.2.1-2 instance: the SGW's S5/S8-U F-TEID at 2 and, over S2b,
    // the ePDG's S2b-U F-TEID at 5. The ePDG's was never read (#1113 audit), so an S2b
    // establishment off the wire was always refused for want of it.
    let to_fteid = |ft: Gtp2FTeidIe| {
        FTeid::new_ipv4(
            ft.interface_type,
            ft.teid,
            std::net::Ipv4Addr::from(ft.ipv4_addr.unwrap_or([0, 0, 0, 0])),
        )
    };
    let s5u = bc.fteid(2).ok().flatten().map(to_fteid);
    let s2b_u = bc.fteid(5).ok().flatten().map(to_fteid);
    req.bearer_contexts.push(BearerContextToCreate {
        ebi,
        bearer_qos: Some(BearerQos {
            qci: qos.qci,
            priority_level: qos.pl,
            pre_emption_capability: qos.pci,
            pre_emption_vulnerability: qos.pvi,
            ul_mbr: qos.mbr_ul,
            dl_mbr: qos.mbr_dl,
            ul_gbr: qos.gbr_ul,
            dl_gbr: qos.gbr_dl,
        }),
        s5u_sgw_f_teid: s5u,
        s2b_u_epdg_f_teid: s2b_u,
    });

    req.pco = msg
        .get_ie(Gtp2IeType::Pco as u8, 0)
        .map(|ie| ie.value.to_vec());
    req.epco = msg
        .get_ie(Gtp2IeType::Epco as u8, 0)
        .map(|ie| ie.value.to_vec());
    req.uli = msg
        .get_ie(Gtp2IeType::Uli as u8, 0)
        .map(|ie| ie.value.to_vec());
    req.recovery = msg
        .get_ie(Gtp2IeType::Recovery as u8, 0)
        .and_then(|ie| ie.value.first().copied());

    Ok(req)
}

/// Decode a Delete Session Request (TS 29.274 §7.2.3).
///
/// Every IE in this message is optional or conditional — the request is addressed by the
/// TEID in the header, which is what identifies the session — so this cannot fail on a
/// missing IE the way the Create Session parser does.
fn parse_delete_session_request(msg: &Gtp2Message) -> DeleteSessionRequest {
    DeleteSessionRequest {
        // The Linked EPS Bearer ID names the default bearer whose removal takes the whole
        // PDN connection with it (TS 23.401 §5.4.4.1). Carried in the EBI IE, low nibble.
        //
        // **Not independently guarded, and recorded as such rather than claimed.** A revert
        // pass showed that replacing this with `None` breaks no test: every session this
        // PGW-C establishes has exactly one bearer, so `record_eps_release`'s fallback to the
        // stored default bearer arrives at the same identity. The two are distinguishable
        // only for a multi-bearer PDN connection, which nothing in this tree can create yet —
        // no dedicated-bearer procedure is originated (see `bearer_resource`). Reading the IE
        // is still the right behaviour: it is what the SGW-C actually asserts, and the
        // fallback is a fallback.
        linked_ebi: msg
            .get_ie(Gtp2IeType::Ebi as u8, 0)
            .and_then(|ie| ie.value.first().copied())
            .map(|v| v & 0x0f),
        pco: msg
            .get_ie(Gtp2IeType::Pco as u8, 0)
            .map(|ie| ie.value.to_vec()),
        epco: msg
            .get_ie(Gtp2IeType::Epco as u8, 0)
            .map(|ie| ie.value.to_vec()),
        indication: msg
            .get_ie(Gtp2IeType::Indication as u8, 0)
            .map(|ie| ie.value.to_vec()),
    }
}

/// Decode a Modify Bearer Request (TS 29.274 §7.2.7).
///
/// The Sender F-TEID is absent on a plain Modify Bearer and present when the SGW has
/// relocated, which is precisely how [`handle_modify_bearer_request`] distinguishes the two —
/// so its absence is normal and not an error.
fn parse_modify_bearer_request(msg: &Gtp2Message) -> ModifyBearerRequest {
    let flags = msg
        .get_ie(Gtp2IeType::Indication as u8, 0)
        .and_then(|ie| Gtp2IndicationIe::decode(&ie.value).ok())
        .unwrap_or_default();
    let mut req = ModifyBearerRequest {
        sender_f_teid: msg
            .get_ie(Gtp2IeType::FTeid as u8, 0)
            .and_then(|ie| Gtp2FTeidIe::decode(&ie.value).ok())
            .map(|ft| {
                FTeid::new_ipv4(
                    ft.interface_type,
                    ft.teid,
                    std::net::Ipv4Addr::from(ft.ipv4_addr.unwrap_or([0, 0, 0, 0])),
                )
            }),
        indication: msg
            .get_ie(Gtp2IeType::Indication as u8, 0)
            .map(|ie| ie.value.to_vec()),
        handover: flags.hi,
        extended_options: flags.epcosi,
        uli: msg
            .get_ie(Gtp2IeType::Uli as u8, 0)
            .map(|ie| ie.value.to_vec()),
        bearer_contexts: Vec::new(),
    };

    // Bearer Contexts to be modified. The S5/S8-U SGW F-TEID sits at instance 1 in this
    // message (TS 29.274 Table 7.2.7-2), unlike the Create Session Request's instance 2 — the
    // field name `s4u_sgsn_f_teid` is the pre-existing struct's, and it is the downlink
    // endpoint the PGW-U forwards to. Instance 0 is the S1-U eNodeB F-TEID, an S11 IE: it
    // used to be read as a fallback, which would have pointed the PGW-U's downlink at an
    // eNodeB past the SGW (#1113 audit).
    // All of them: a UE that comes from 5GS moves with its dedicated bearers (#3703).
    let contexts = msg.get_ies(Gtp2IeType::BearerContext as u8).into_iter();
    for bc_ie in contexts.filter(|ie| ie.instance == 0) {
        if let Ok(bc) = Gtp2BearerContextIe::decode(&bc_ie.value) {
            if let Ok(ebi) = bc.ebi() {
                req.bearer_contexts.push(BearerContextToModify {
                    ebi,
                    // An SGW-C from before #1113 sent it at instance 2; its interface
                    // type (S5/S8 SGW GTP-U) still names it, so a rolling upgrade keeps
                    // working. Instance 0 is never read.
                    s4u_sgsn_f_teid: bc
                        .fteid(1)
                        .ok()
                        .flatten()
                        .or_else(|| {
                            bc.fteid(2).ok().flatten().filter(|ft| {
                                ft.interface_type
                                    == crate::gtp_build::gtp2_f_teid_interface::S5_S8_SGW_GTP_U
                            })
                        })
                        .map(|ft| {
                            FTeid::new_ipv4(
                                ft.interface_type,
                                ft.teid,
                                std::net::Ipv4Addr::from(ft.ipv4_addr.unwrap_or([0, 0, 0, 0])),
                            )
                        }),
                });
            }
        }
    }
    req
}

/// Decode a Bearer Resource Command (TS 29.274 §7.2.5).
///
/// The Linked EPS Bearer ID and the PTI are mandatory: the LBI names the PDN connection and
/// the PTI correlates the answer with the UE's own NAS transaction (TS 23.401 §5.4.5), so a
/// command missing either cannot be answered usefully and is reported as
/// `MandatoryIeMissing` rather than defaulted.
fn parse_bearer_resource_command(msg: &Gtp2Message) -> Result<BearerResourceCommand, Gtp2Cause> {
    let linked_ebi = msg
        .get_ie(Gtp2IeType::Ebi as u8, 0)
        .and_then(|ie| ie.value.first().copied())
        .map(|v| v & 0x0f)
        .ok_or(Gtp2Cause::MandatoryIeMissing)?;
    let pti = msg
        .get_ie(Gtp2IeType::Pti as u8, 0)
        .and_then(|ie| ie.value.first().copied())
        .ok_or(Gtp2Cause::MandatoryIeMissing)?;

    Ok(BearerResourceCommand {
        linked_ebi,
        // A second EBI at instance 1 names an existing dedicated bearer to modify; its
        // absence means the UE is asking for a new one.
        ebi: msg
            .get_ie(Gtp2IeType::Ebi as u8, 1)
            .and_then(|ie| ie.value.first().copied())
            .map(|v| v & 0x0f),
        pti,
        // The Traffic Aggregate Description is carried, NOT decoded. The handler's own
        // comment says a proper TFT-operation decision "would need to parse TAD", and this
        // change deliberately does not add that decoder — see the spec's ceilings.
        tad: msg
            .get_ie(Gtp2IeType::Tad as u8, 0)
            .map(|ie| ie.value.to_vec()),
        flow_qos: msg
            .get_ie(Gtp2IeType::FlowQos as u8, 0)
            .and_then(|ie| decode_flow_qos(&ie.value)),
    })
}

/// Decode a Flow QoS IE (TS 29.274 §8.16).
///
/// Written here rather than reusing `Gtp2BearerQosIe::decode` because **Flow QoS is not
/// Bearer QoS**: §8.16 is 21 octets — QCI then four 5-octet rates — while §8.15 prefixes an
/// ARP octet and is 22. Decoding one as the other reads the QCI out of the ARP byte and
/// shifts every rate by one octet, which yields plausible-looking garbage rather than an
/// error. The first version of this function did exactly that.
fn decode_flow_qos(value: &[u8]) -> Option<FlowQos> {
    if value.len() < 21 {
        return None;
    }
    // A 5-octet big-endian rate in kbps, at `off`.
    let rate = |off: usize| -> u64 {
        u64::from_be_bytes([
            0,
            0,
            0,
            value[off],
            value[off + 1],
            value[off + 2],
            value[off + 3],
            value[off + 4],
        ])
    };
    Some(FlowQos {
        qci: value[0],
        ul_mbr: rate(1),
        dl_mbr: rate(6),
        ul_gbr: rate(11),
        dl_gbr: rate(16),
    })
}

/// Route an initial S5/S8 message from the SGW-C.
pub async fn dispatch_s5s8_request(
    server: &crate::gtp_path::S5S8Server,
    msg_type: u8,
    sequence_number: u32,
    raw: &[u8],
    peer: std::net::SocketAddr,
) {
    match msg_type {
        gtp2_message_type::CREATE_SESSION_REQUEST => {
            // #1194, TS 29.274 §7.6: a retransmitted request is answered with the
            // response already sent, not served again. Served again, it would now
            // collide with the PDN connection its first copy created and delete it.
            let Some(_serving) = server.begin_command_guard(peer, sequence_number) else {
                match server.cached_response(peer, sequence_number) {
                    Some(response) => {
                        log::debug!(
                            "S5/S8 Create Session Request seq={sequence_number} from {peer} \
                             retransmitted: answered with the response already sent"
                        );
                        server.send_response_public(peer, &response).await;
                    }
                    None => log::debug!(
                        "S5/S8 Create Session Request seq={sequence_number} from {peer} \
                         retransmitted while being served: dropped"
                    ),
                }
                return;
            };
            // #1198 review m3: `_serving` ends the request, even if this panics.
            create_session(server, sequence_number, raw, peer).await;
        }
        // #223: the EPS procedures that make the session model's own handlers reachable.
        // Before this, every one of these fell into the `other` arm below and was answered
        // `ServiceNotSupported` — so a session this PGW-C had established could never be
        // torn down or modified by the SGW-C that established it.
        gtp2_message_type::DELETE_SESSION_REQUEST => {
            delete_session(server, sequence_number, raw, peer).await
        }
        gtp2_message_type::MODIFY_BEARER_REQUEST => {
            modify_bearer(server, sequence_number, raw, peer).await
        }
        gtp2_message_type::BEARER_RESOURCE_COMMAND => {
            bearer_resource(server, sequence_number, raw, peer).await
        }
        // #1182 review: the MME's request to deactivate dedicated bearers (TS 23.401
        // §5.4.4.2), which mmed sends for bearers the UE reports inactive (#1166) and
        // for E-RABs a handover lost.
        gtp2_message_type::DELETE_BEARER_COMMAND => {
            delete_bearer_command(server, sequence_number, raw, peer).await
        }
        other => {
            // TS 29.274 §7.7: answer with a cause rather than dropping the request, so
            // the SGW-C's transaction completes instead of expiring on T3.
            log::warn!(
                "S5/S8 message type {other} from {peer} is not implemented by this PGW-C; \
                 answering Service not supported"
            );
            let response = crate::gtp_build::build_error_message(
                other.wrapping_add(1),
                0,
                Gtp2Cause::ServiceNotSupported,
            );
            server.send_response_public(peer, &response).await;
        }
    }
}

/// A Delete Bearer Command from the SGW-C (TS 29.274 §7.2.17.1): the EBIs of its Bearer
/// Contexts go to [`crate::eps_bearer::deactivate_on_command`].
async fn delete_bearer_command(
    server: &crate::gtp_path::S5S8Server,
    sequence_number: u32,
    raw: &[u8],
    peer: std::net::SocketAddr,
) {
    let mut bytes = bytes::Bytes::copy_from_slice(raw);
    let Ok(msg) = Gtp2Message::decode(&mut bytes) else {
        log::error!("S5/S8 Delete Bearer Command from {peer} undecodable");
        return;
    };
    let Some(sess) = session_for_teid(msg.header.teid) else {
        reject(
            server,
            gtp2_message_type::DELETE_BEARER_FAILURE_INDICATION,
            0,
            sequence_number,
            peer,
            Gtp2Cause::ContextNotFound,
        )
        .await;
        return;
    };
    let ebis: Vec<u8> = msg
        .get_ies(Gtp2IeType::BearerContext as u8)
        .into_iter()
        .filter(|ie| ie.instance == 0)
        .filter_map(|ie| {
            nextgcore_gtp::v2::Gtp2BearerContextIe::decode(&ie.value)
                .ok()?
                .ebi()
                .ok()
        })
        .collect();
    if ebis.is_empty() {
        reject(
            server,
            gtp2_message_type::DELETE_BEARER_FAILURE_INDICATION,
            sess.sgw_s5c_teid,
            sequence_number,
            peer,
            Gtp2Cause::MandatoryIeMissing,
        )
        .await;
        return;
    }
    crate::eps_bearer::deactivate_on_command(server, sess.id, &ebis, peer, sequence_number).await;
}

/// The GTP-C entity a Create Session Request's Recovery IE belongs to (TS 23.007 §18):
/// the sender F-TEID's address, else the message's source.
fn sgw_entity(req: &CreateSessionRequest, peer: std::net::SocketAddr) -> std::net::IpAddr {
    req.sender_f_teid
        .as_ref()
        .and_then(|f| {
            f.ipv4_addr
                .filter(|a| !a.is_unspecified())
                .map(std::net::IpAddr::V4)
                .or(f.ipv6_addr.map(std::net::IpAddr::V6))
        })
        .unwrap_or(peer.ip())
}

/// The PDN connections being deleted, by session id (#1198 review round 2).
static PDN_DELETIONS: std::sync::Mutex<std::collections::BTreeSet<u64>> =
    std::sync::Mutex::new(std::collections::BTreeSet::new());

/// One procedure's claim on deleting a PDN connection; released on drop.
struct PdnDeletionClaim(u64);

impl PdnDeletionClaim {
    fn take(id: u64) -> Option<Self> {
        let mut deleting = PDN_DELETIONS.lock().unwrap_or_else(|e| e.into_inner());
        // Not `then_some(Self(id))`: a claim built and dropped for a refused id would
        // release the holder's.
        if deleting.insert(id) {
            Some(Self(id))
        } else {
            None
        }
    }
}

impl Drop for PdnDeletionClaim {
    fn drop(&mut self) {
        PDN_DELETIONS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.0);
    }
}

/// Delete an EPC PDN connection here and at the PGW-U, sending nothing over S5/S8: the
/// SGW-C has none (it collided, or the SGW-C restarted). `sess_remove` frees the PDN
/// address and drops the bearers. #1194.
///
/// #1198 review round 2: the restart cleanup and the §7.2.1 collision can both pick the
/// same connection. The first to claim it owns its deletion; the other, and one that
/// comes after the connection is gone, sends nothing. Two PFCP Session Deletions for
/// one session could otherwise reach a PGW-U that already reused the F-SEID for the
/// replacement session.
pub(crate) async fn delete_pdn_connection_locally(sess: &crate::context::SmfSess, reason: &str) {
    let Some(_claim) = PdnDeletionClaim::take(sess.id) else {
        log::debug!(
            "PDN connection {} ({reason}): already being deleted by another procedure",
            sess.id
        );
        return;
    };
    let now = (crate::context::smf_self().read().ok()).and_then(|ctx| ctx.sess_find_by_id(sess.id));
    // One that was found in EPS can be in 5GS by its turn.
    let Some(sess) = now.as_ref().filter(|s| s.in_eps()) else {
        log::debug!("PDN connection {} ({reason}): already gone", sess.id);
        return;
    };
    // #3777: the UE has asked for it in 5GS.
    if let Some(reference) = crate::back_from_eps::left_eps(sess) {
        crate::back_from_eps::buffer(&reference).await;
        return;
    }
    // #3701: with an SM context, as after a move from 5GS, that goes too.
    if let Some(reference) = sm_context_of(sess) {
        log::info!(
            "PDN connection {} ends with its SM context: {reason}",
            sess.id
        );
        crate::release_context(&reference, crate::Release::BySgw).await;
        return;
    }
    if sess.upf_n4_seid != 0 {
        if let Err(e) =
            crate::pfcp_session_delete(sess.smf_n4_seid, sess.upf_n4_seid, sess.address()).await
        {
            log::warn!(
                "PDN connection {} ({reason}): the PGW-U session was not deleted ({e})",
                sess.id
            );
        }
    }
    if let Ok(ctx) = crate::context::smf_self().read() {
        ctx.sess_remove(sess.id);
    }
    log::info!(
        "PDN connection {} (APN {:?}) deleted: {reason}",
        sess.id,
        sess.session_name
    );
}

/// The SM context of a PDN connection that has one.
fn sm_context_of(sess: &SmfSess) -> Option<String> {
    (sess.sm_context_ref.clone())
        .filter(|reference| crate::lookup_policy_binding(reference).is_some())
}

/// Delete a PDN connection that a Create Session Request collides with. It is gone here when this
/// returns. With an SM context (#3701) the UPF and the other NFs are not waited for.
async fn delete_collided(sess: SmfSess, reason: &'static str) {
    if sm_context_of(&sess).is_none() {
        delete_pdn_connection_locally(&sess, reason).await;
        return;
    }
    let running = crate::SideEffectsRunning::begin();
    let mut deletion = Box::pin(async move {
        let _running = running;
        delete_pdn_connection_locally(&sess, reason).await;
    });
    // The context is taken before the first wait.
    tokio::select! {
        biased;
        () = &mut deletion => return,
        () = std::future::ready(()) => {}
    }
    tokio::spawn(deletion);
}

/// PDN connection deletions of restarted SGW-Cs still running (#1198 review MAJOR).
pub(crate) static SGW_RESTART_DELETIONS_RUNNING: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// Counts a task in [`SGW_RESTART_DELETIONS_RUNNING`] for as long as the task has it, however
/// the task ends: finished, panicked, or dropped with its runtime.
struct SgwRestartDeletionRunning;

impl SgwRestartDeletionRunning {
    fn begin() -> Self {
        SGW_RESTART_DELETIONS_RUNNING.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Self
    }
}

impl Drop for SgwRestartDeletionRunning {
    fn drop(&mut self) {
        SGW_RESTART_DELETIONS_RUNNING.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}
/// PDN connections deleted because their SGW-C restarted (#1198 review MAJOR).
pub(crate) static SGW_RESTART_PDN_CONNECTIONS_DELETED: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);
/// How many of one restart's PGW-U Session Deletions run at once (#1198 review MAJOR).
const SGW_RESTART_DELETE_CONCURRENCY: usize = 16;

/// The EPC PDN connections of the SGW-C at `sgw` that belong to the incarnation before
/// `restart` (#1194, #1198 review B1).
///
/// TS 23.007 §16.1.1/§17.1A.1 have the PGW delete the PDN connections "associated with
/// the peer node that fails", i.e. the old incarnation's. The new incarnation's must
/// survive, and they exist before its first Echo whenever its Create Session Requests
/// carry no Recovery IE (conditional, TS 29.274 Table 7.2.1-1). So a connection is
/// stale when:
/// - it was set up under a Restart counter other than the new one, or
/// - it was set up with no counter known no later than the last message that showed
///   the OLD counter. One set up after that proof of life is of unknown incarnation
///   and kept: the old SGW-C's last message precedes its restart, so no connection the
///   new incarnation set up can be dated before it (short of a pre-restart datagram
///   delayed past a post-restart one). A kept connection that was in fact the old
///   one's is cleaned up when its UE re-attaches, by the §7.2.1 collision rule.
pub(crate) fn stale_pdn_connections_of_sgw(
    sgw: std::net::IpAddr,
    restart: &crate::gtp_path::SgwRestart,
) -> Vec<crate::context::SmfSess> {
    let handle = crate::context::smf_self();
    let Ok(ctx) = handle.read() else {
        return Vec::new();
    };
    ctx.sess_find_all_by(|s| {
        s.in_eps()
            && match sgw {
                std::net::IpAddr::V4(a) => s.sgw_s5c_ip.ipv4 == Some(a),
                std::net::IpAddr::V6(a) => s.sgw_s5c_ip.ipv6 == Some(a),
            }
            && match s.sgw_restart_counter {
                Some(counter) => counter != restart.current,
                None => s.sgw_attached_at.is_some_and(|t| t <= restart.old_seen_at),
            }
    })
}

/// Delete the old incarnation's PDN connections of the restarted SGW-C at `sgw` (TS
/// 23.007 §17.1A.1: "delete all PDN connection table data/MM bearer contexts associated
/// with the peer node that fails as well as freeing any internal PGW resources"). #1194.
///
/// #1198 review MAJOR: the stale set is taken now, so a connection set up afterwards is
/// not in it; the PGW-U Session Deletions run in a background task, at most
/// [`SGW_RESTART_DELETE_CONCURRENCY`] at once, so the Create Session Request or Echo
/// that showed the restart is answered without waiting for thousands of them.
pub(crate) fn delete_pdn_connections_of_sgw(
    sgw: std::net::IpAddr,
    restart: crate::gtp_path::SgwRestart,
    reason: &'static str,
) -> tokio::task::JoinHandle<usize> {
    use std::sync::atomic::Ordering;
    let stale = stale_pdn_connections_of_sgw(sgw, &restart);
    let running = SgwRestartDeletionRunning::begin();
    tokio::spawn(async move {
        let _running = running;
        let n = stale.len();
        if n > 0 {
            log::warn!(
                "S5/S8: deleting {n} PDN connection(s) of SGW-C {sgw} (Restart counter {} -> \
                 {}): {reason}",
                restart.previous,
                restart.current
            );
        }
        let permits =
            std::sync::Arc::new(tokio::sync::Semaphore::new(SGW_RESTART_DELETE_CONCURRENCY));
        let mut tasks = tokio::task::JoinSet::new();
        for sess in stale {
            let Ok(permit) = permits.clone().acquire_owned().await else {
                break;
            };
            tasks.spawn(async move {
                delete_pdn_connection_locally(&sess, reason).await;
                SGW_RESTART_PDN_CONNECTIONS_DELETED.fetch_add(1, Ordering::Relaxed);
                drop(permit);
            });
        }
        while tasks.join_next().await.is_some() {}
        if n > 0 {
            log::warn!("S5/S8: {n} PDN connection(s) of SGW-C {sgw} deleted ({reason})");
        }
        n
    })
}

/// Wait (bounded) until no restarted SGW-C's deletions are running (#1198 review MAJOR).
#[cfg(test)]
pub(crate) async fn settle_sgw_restart_deletions_for_test() {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    while SGW_RESTART_DELETIONS_RUNNING.load(std::sync::atomic::Ordering::SeqCst) > 0
        && tokio::time::Instant::now() < deadline
    {
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
}

/// TS 29.274 §7.2.1: the existing context a Create Session Request collides with, by
/// [IMSI, EPS Bearer ID, interface type], is deleted before the new session is created:
/// the PDN connection when the EBI is its default bearer's, the dedicated bearer when it
/// is a dedicated bearer's. #1194: without this every MME or SGW-C restart left one more
/// PGW-U session and PDN address for the same UE.
async fn delete_colliding_contexts(req: &CreateSessionRequest, peer: std::net::SocketAddr) {
    let Some(ebi) = req.bearer_contexts.first().map(|bc| bc.ebi) else {
        return;
    };
    let interface = req.sender_f_teid.as_ref().map(|f| f.interface_type);
    // Owned, so no guard is held across the N4 exchanges below.
    let found: Vec<(crate::context::SmfSess, Option<crate::context::SmfBearer>)> =
        match crate::context::smf_self().read() {
            Ok(ctx) => {
                // A UE has one record for its sessions from 5GS and one for those from EPS.
                let supi = format!("imsi-{}", buffer_to_bcd(&req.imsi));
                let records = [ctx.ue_find_by_imsi(&req.imsi), ctx.ue_find_by_supi(&supi)];
                let is_its = |id| records.iter().flatten().any(|ue| ue.id == id);
                ctx.sess_find_all_by(|s| {
                    s.in_eps() && is_its(s.smf_ue_id) && Some(s.sgw_s5c_interface_type) == interface
                })
                .into_iter()
                .filter_map(|sess| {
                    let bearer = ctx.bearer_find_by_ebi(sess.id, ebi)?;
                    // The default bearer is the first one, the one Create Session made.
                    let is_default = sess.bearer_ids.first().is_some_and(|id| *id == bearer.id);
                    Some((sess, (!is_default).then_some(bearer)))
                })
                .collect()
            }
            Err(_) => return,
        };
    for (sess, dedicated) in found {
        match dedicated {
            None => {
                log::warn!(
                    "S5/S8 Create Session Request from {peer} for EBI {ebi} collides with the \
                     default bearer of PDN connection {}: deleted first (TS 29.274 §7.2.1)",
                    sess.id
                );
                delete_collided(sess, "a Create Session Request collided with it").await;
            }
            Some(bearer) => {
                log::warn!(
                    "S5/S8 Create Session Request from {peer} for EBI {ebi} collides with a \
                     dedicated bearer of PDN connection {}: the bearer is deleted first (TS \
                     29.274 §7.2.1)",
                    sess.id
                );
                if !crate::eps_bearer::delete_dedicated_bearer_locally(&sess, &bearer).await {
                    // Rules this PGW-C did not install here cannot be removed one by one;
                    // the connection goes rather than leave them steering traffic.
                    delete_collided(
                        sess,
                        "a Create Session Request collided with a dedicated bearer whose \
                         PGW-U rules are not this PGW-C's own",
                    )
                    .await;
                }
            }
        }
    }
}

/// Route a triggered S5/S8 message that closed one of this node's transactions.
pub fn dispatch_s5s8_response(msg_type: u8, _raw: &[u8], peer: std::net::SocketAddr) {
    log::info!("S5/S8 response type={msg_type} from {peer} correlated");
}

/// TS 29.274 Table 7.2.2-1: the answer has the ePCO when the UE, the MME and the SGW support it,
/// which a request with one shows too, else the PCO.
pub(crate) fn answers_extended(req: &CreateSessionRequest) -> bool {
    req.extended_options || req.epco.is_some()
}

/// The contents of the (e)PCO for a UE with the addresses `ue`: `containers`, then what it asked
/// for of the DNS servers and the MTU in `config`.
fn answered_options(
    req: &CreateSessionRequest,
    mut containers: Vec<crate::eps_iwk::Container>,
    ue: crate::SessionAddress,
    (dns, mtu): (&[std::net::IpAddr], Option<u16>),
) -> Option<Vec<u8>> {
    if let Some(asked) = req.epco.as_deref().or(req.pco.as_deref()) {
        let dns = crate::dns_servers_for_ue(ue, Default::default(), dns);
        containers.extend(crate::eps_iwk::requested_containers(asked, &dns, mtu));
    }
    crate::eps_iwk::build_options(&containers, answers_extended(req))
}

/// Terminate a Create Session Request: allocate the PDN Address, provision the PGW-U
/// over N4, and answer from what actually happened (#52 criterion 2).
///
/// TS 23.401 §5.3.2.1 makes address allocation a PGW function, which is why the PAA the
/// SGW-C sent is discarded rather than echoed — echoing it is precisely what sgwcd used
/// to do, and it meant no node in the deployment ever allocated an address.
async fn create_session(
    server: &crate::gtp_path::S5S8Server,
    sequence_number: u32,
    raw: &[u8],
    peer: std::net::SocketAddr,
) {
    let mut bytes = bytes::Bytes::copy_from_slice(raw);
    let msg = match Gtp2Message::decode(&mut bytes) {
        Ok(m) => m,
        Err(e) => {
            log::error!("S5/S8 Create Session Request from {peer} undecodable: {e}");
            return;
        }
    };

    let req = match parse_create_session_request(&msg) {
        Ok(req) => req,
        Err(cause) => {
            log::warn!("S5/S8 Create Session Request from {peer} rejected: cause {cause:?}");
            refuse(server, sequence_number, peer, cause).await;
            return;
        }
    };

    // #718 review M3: a shutting-down PGW-C takes no new PDN connection; its N4
    // association is about to go, and an EPC session would not survive the restart.
    if crate::SHUTDOWN.load(std::sync::atomic::Ordering::SeqCst) {
        log::warn!("S5/S8 Create Session Request from {peer} refused: the PGW-C is shutting down");
        refuse(
            server,
            sequence_number,
            peer,
            Gtp2Cause::NoResourcesAvailable,
        )
        .await;
        return;
    }

    // #1194, TS 23.007 §18 and §17.1A.1: the Recovery IE is the Restart counter of the
    // GTP-C entity named by the sender F-TEID. A restarted SGW-C holds none of the PDN
    // connections it set up before, so they are deleted here, before this one is set up.
    // #1198 review m1: one request per IMSI from here to the new connection's creation.
    let _imsi = server.csr_lock(&req.imsi).await;
    let sgw_entity = sgw_entity(&req, peer);
    if let Some(counter) = req.recovery {
        if let Some(restart) = server.note_sgw_restart_counter(sgw_entity, counter) {
            // #1198 review MAJOR: the stale set is taken here, the deletions run in the
            // background and this request is answered without waiting for them.
            delete_pdn_connections_of_sgw(sgw_entity, restart, "the SGW-C restarted");
        }
    }
    // #3707. An ePDG sets the indication for a PDN connection of its own.
    if req.handover && req.rat_type != crate::gtp_build::gtp2_rat_type::WLAN {
        Box::pin(give_to_eps(server, sequence_number, &req, peer)).await;
        return;
    }
    // #1194, TS 29.274 §7.2.1: a request for an [IMSI, EBI, interface type] that already
    // has a PDN connection is a request for a new one; the old one is deleted first.
    delete_colliding_contexts(&req, peer).await;

    let apn = req.apn.clone().unwrap_or_default();
    let context = crate::context::smf_self();

    // #2666, TS 23.501 §5.10.3: no PDN connection in EPS when integrity protection is
    // required, as this PGW-C does not know whether the UE, eNB and MME support it. #3818: the
    // UE gets the ESM cause #32 for "Service not supported", and does not ask again at once.
    let policy = crate::up_security::configured(&apn, None);
    if policy.is_some_and(|p| p.up_integr == crate::up_security::Protection::Required) {
        log::warn!(
            "S5/S8 Create Session Request from {peer}, APN '{apn}' refused: its user plane \
             integrity protection is required"
        );
        refuse(
            server,
            sequence_number,
            peer,
            Gtp2Cause::ServiceNotSupported,
        )
        .await;
        return;
    }

    // #2670: this PGW-C has no secondary authentication for it, and does not let the UE around
    // the one that it has with 5GS.
    if crate::secondary_auth::refuses_pdn_connection(&buffer_to_bcd(&req.imsi), &apn).await {
        log::warn!(
            "S5/S8 Create Session Request from {peer}, APN '{apn}' refused: a PDU session to it \
             needs a secondary authentication"
        );
        refuse(
            server,
            sequence_number,
            peer,
            Gtp2Cause::UserAuthenticationFailed,
        )
        .await;
        return;
    }

    // #3542: its type, by what the APN may have and what there is.
    let configured = session_types::configured(&apn, None);
    let asked = match Asked::new(req.pdn_type, req.dual_address_bearer, configured) {
        Ok(asked) => asked,
        Err(cause) => {
            log::warn!(
                "S5/S8 Create Session Request from {peer}, APN '{apn}' refused: PDN type {} is \
                 not allowed",
                req.pdn_type
            );
            refuse(server, sequence_number, peer, cause).await;
            return;
        }
    };
    let router = match asked.may_use_ipv6() {
        true => Box::pin(crate::router_side(false)).await,
        false => None,
    };
    let short = |why: Shortage| why.note(&apn, None);
    if router.is_none() && asked.wants_ipv6(true) {
        short(Shortage::Tunnel);
    }

    // The PDN Address. Allocated HERE, by the anchor, which is the whole point.
    let given = asked.may_have_ipv4().then(|| {
        context.read().map_or(Err(NoAddress::Exhausted), |ctx| {
            ctx.ipv4_pool.allocate_for(&apn, None)
        })
    });
    let ue_ipv4 = match given {
        Some(Ok(address)) => Some(address),
        _ if router.is_some() && asked.wants_ipv6(false) => {
            if given.is_some() {
                short(Shortage::Ipv4Address);
            }
            None
        }
        Some(Err(why)) => {
            log::error!("S5/S8 Create Session Request from {peer}, APN '{apn}': {why}");
            let cause = match why {
                NoAddress::NoPool => Gtp2Cause::MissingOrUnknownApn,
                NoAddress::Exhausted => {
                    let held = context
                        .read()
                        .map(|ctx| ctx.ipv4_pool.held_after_release())
                        .unwrap_or(0);
                    crate::n4_release::log_held_addresses(held);
                    Gtp2Cause::AllDynamicAddressesAreOccupied
                }
            };
            refuse(server, sequence_number, peer, cause).await;
            return;
        }
        None => {
            let cause = Gtp2Cause::NoResourcesAvailable;
            refuse(server, sequence_number, peer, cause).await;
            return;
        }
    };

    log::info!("S5/S8 Create Session Request from {peer}: APN '{apn}'");

    // The UE and the session. `pdn_connection_add` is the EPS entry into the session model
    // — it sets `epc = true` and takes the APN and RAT type — and had no production
    // caller before #52, because nothing terminated S5/S8 to call it.
    //
    // The guard is taken and DROPPED before anything is awaited. A `std::sync` read
    // guard held across an `.await` is not `Send` (so this would not compile inside a
    // spawned task) and would hold the whole SMF context for the duration of an N4
    // round trip, blocking every 5G session on this daemon behind one LTE one.
    let created = match context.read() {
        Ok(ctx) => ctx.pdn_connection_add(&req.imsi, &apn, req.rat_type),
        Err(_) => None,
    };
    let Some((mut smf_ue, mut sess)) = created else {
        release_and_reject(
            server,
            &context,
            (ue_ipv4, None),
            peer,
            sequence_number,
            Gtp2Cause::NoResourcesAvailable,
        )
        .await;
        return;
    };

    // #2291: the session and UE as they were found, so only what this handler sets is
    // written back across its N4 round trips.
    let (sess_created, ue_found) = (sess.clone(), smf_ue.clone());

    // The SGW's control-plane TEID is what the response is addressed to, and the PDN
    // address is the one THIS node allocated rather than the one the SGW-C proposed.
    if let Some(ref sender) = req.sender_f_teid {
        sess.sgw_s5c_teid = sender.teid;
    }
    sess.ipv4_addr = ue_ipv4;
    // The session holds its prefix, and frees it when it ends.
    let wants_ipv6 = router.is_some() && asked.wants_ipv6(ue_ipv4.is_some());
    let prefix = match wants_ipv6 {
        true => crate::allocate_prefix(Some(sess.id), &apn, None, None),
        false => None,
    };
    if wants_ipv6 && prefix.is_none() {
        short(Shortage::Ipv6Prefix);
    }
    let has_free = || {
        let ctx = context.read();
        ctx.is_ok_and(|ctx| ctx.ipv6_pool.has_free(&apn, None))
    };
    let ipv6 = prefix.is_some() || (router.is_some() && !wants_ipv6 && has_free());
    let Some((selected, accept_cause)) = asked.choose(ue_ipv4.is_some(), ipv6) else {
        let cause = Gtp2Cause::AllDynamicAddressesAreOccupied;
        let taken = (ue_ipv4, Some(sess.id));
        release_and_reject(server, &context, taken, peer, sequence_number, cause).await;
        return;
    };
    let router = router.filter(|_| prefix.is_some());
    sess.session_type = crate::context::PduSessionType::of(selected);
    if let Some(prefix) = prefix {
        sess.set_ipv6_prefix(64, prefix);
    }
    if let Some((ul_kbps, dl_kbps)) = req.ambr {
        sess.session_ambr.uplink = u64::from(ul_kbps) * 1000;
        sess.session_ambr.downlink = u64::from(dl_kbps) * 1000;
    }

    let bc = &req.bearer_contexts[0];
    let qos = bc.bearer_qos.as_ref().expect("checked by the parser");
    let mut bearer = crate::context::SmfBearer {
        ebi: bc.ebi,
        // #1165: the Bearer QoS's kbit/s (TS 29.274 §8.15) as the bit/s N4 and N2 read.
        qos: qos.to_qos(),
        ..Default::default()
    };
    if let Some(ref s5u) = bc.s5u_sgw_f_teid {
        bearer.sgw_s5u_teid = s5u.teid;
        bearer.sgw_s5u_ip.ipv4 = s5u.ipv4_addr;
    }

    // Validate through the handler this issue exists to make reachable. It has always
    // been correct; it just had `#[cfg(test)]` callers only.
    //
    // `has_policy_source` and not `has_gx_peer`: this daemon has Gx STATE
    // (`gsm_sm.rs`'s CCR/CCA fields) and no Gx transport, and TS 23.401 does not require
    // a PCRF for a PGW to serve a session. `policy::PolicyDecision::config_default`
    // is a policy source, and it is the same one the 5G path falls back to when no PCF is
    // configured (the recorded precedence is PCF, then subscription, then config
    // default). Passing `false` here would make this endpoint answer
    // `RemotePeerNotResponding` to every Create Session Request — a socket that binds and
    // refuses everything.
    match handle_create_session_request(&mut sess, &mut smf_ue, &req, true, true) {
        CreateSessionResult::Rejected(cause) => {
            log::warn!(
                "S5/S8 Create Session Request from {peer} rejected by the handler: {cause:?}"
            );
            release_and_reject(
                server,
                &context,
                (ue_ipv4, Some(sess.id)),
                peer,
                sequence_number,
                cause,
            )
            .await;
            return;
        }
        CreateSessionResult::Accepted => {}
    }

    // Provision the PGW-U over N4. TS 23.401 §5.3.2.1 has the PGW answer once the user
    // plane exists, and `RequestAccepted` means the request was actually fulfilled — so
    // the response is built AFTER this, from what the UPF gave.
    let session_qos = crate::SessionQos {
        qfi: bc.ebi,
        ambr_ul_bps: sess.session_ambr.uplink,
        ambr_dl_bps: sess.session_ambr.downlink,
        default_rates: None,
    };
    let n4 = match crate::pfcp_session_establish_with(
        sess.smf_n4_seid,
        sess.address(),
        &apn,
        1,
        &session_qos,
        &[],
        &[],
        router.as_ref(),
        None,
        None,
    )
    .await
    {
        Ok(result) => result,
        Err(e) => {
            log::error!(
                "S5/S8 Create Session Request from {peer}: the PGW-U never provisioned the \
                 session ({e}); answering rather than leaving the SGW-C on T3"
            );
            release_and_reject(
                server,
                &context,
                (ue_ipv4, Some(sess.id)),
                peer,
                sequence_number,
                Gtp2Cause::RemotePeerNotResponding,
            )
            .await;
            return;
        }
    };

    // The PGW-U's F-TEID is the uplink endpoint the SGW-U will forward to.
    bearer.pgw_s5u_teid = n4.upf_teid;
    bearer.pgw_s5u_addr = Some(std::net::Ipv4Addr::from(n4.upf_addr));
    sess.upf_n4_seid = n4.upf_seid;

    // #303: point the PGW-U's DOWNLINK at the SGW's S5/S8-U F-TEID, which this very
    // request carried (Bearer Context, F-TEID instance 2; TS 29.274 Table 7.2.1-2).
    //
    // The establishment above is the 5G-shaped one: its downlink FAR is BUFF with no
    // Outer Header Creation, because on N3 the gNB's endpoint arrives later and the
    // SM Context Update activates it. On S5/S8 the far end is already known, and
    // nothing else would ever send it: the SGW-C does not follow an initial attach
    // with an S5 Modify Bearer, so the FAR stayed BUFF for the session's life and the
    // PGW-U answered every downlink packet into a buffer -- "No gNB address provided,
    // using default 127.0.0.1". TS 23.401 §5.3.2.1 step 15 has the PGW forward
    // downlink to the SGW from Create Session onward, so it is activated HERE, before
    // the response claims the session exists.
    if let (teid, Some(addr)) = (bearer.sgw_s5u_teid, bearer.sgw_s5u_ip.ipv4) {
        if teid != 0 {
            if let Err(e) = crate::pfcp_session_modify(
                sess.smf_n4_seid,
                n4.upf_seid,
                teid,
                addr.octets(),
                false,
                None,
            )
            .await
            {
                log::error!(
                    "S5/S8 Create Session Request from {peer}: the PGW-U downlink toward the \
                     SGW S5/S8-U endpoint {addr} TEID 0x{teid:08x} was not activated ({e}); \
                     refusing rather than accepting a session that cannot carry downlink"
                );
                // `n4.record` is dropped unstored: the N4 session is deleted.
                release_and_reject(
                    server,
                    &context,
                    (ue_ipv4, Some(sess.id)),
                    peer,
                    sequence_number,
                    Gtp2Cause::RemotePeerNotResponding,
                )
                .await;
                return;
            }
            log::info!(
                "S5/S8: PGW-U downlink activated toward SGW S5/S8-U {addr} TEID 0x{teid:08x}"
            );
        }
    }

    // STORE what this exchange settled (#223).
    //
    // `pdn_connection_add` returns a CLONE — `context.rs` inserts into `sess_list` and hands
    // back a copy — so every field set above (the SGW's control TEID, the PDN address, the
    // session type, the AMBR) had been landing on a throwaway. The response on the wire was
    // right and the SMF's own state did not know what it had sent: the stored session carried
    // no address, no TEID and no bearer at all.
    //
    // That is why this is fixed HERE rather than filed: the §7.2.3 Delete Session and §7.2.7
    // Modify Bearer procedures below find their session by the TEID the SGW-C addresses them
    // to, and a stored `sgw_s5c_teid` of 0 matches nothing. Without this write-back those
    // procedures would be reachable and inert — the exact defect #223 exists to stop.
    //
    // The bearer is created through `bearer_add` (not a literal) so it gets a context-minted
    // id and is linked into `sess.bearer_ids`; the locally built `bearer` then carries that id
    // forward, because `build_create_session_response` and the modification path both read it.
    // #475: the PDN connection's 5GS identity. A UE that may later move to 5GS allocated a
    // PDU session ID for this PDN connection and sent it in the (e)PCO (TS 24.301
    // §6.5.1.2); this PGW-C+SMF answers with the mapped 5GS parameters (TS 23.502
    // §4.11.1.1) and keeps both, so an EPS→5GS handover over N26 can find "the corresponding
    // PDU Session based on EPS Bearer Context(s)" (§4.11.1.2.2.2 step 4). The QoS flow the
    // default bearer maps onto is identified by the EBI, the same QFI this session's N4 PDRs
    // were installed with above.
    bearer.qfi = bc.ebi;
    let eps_psi = crate::eps_iwk::pdu_session_id_from_pco(req.pco.as_deref(), req.epco.as_deref());
    let extended = answers_extended(&req);
    sess.extended_options = extended;
    let mapped = eps_psi.map(|psi| {
        sess.eps_psi = Some(psi);
        sess.s_nssai = crate::eps_iwk::interworking_snssai();
        let mapped = crate::eps_iwk::mapped_5gs_containers(
            &sess.s_nssai,
            req.serving_network.unwrap_or_default(),
            sess.session_ambr.downlink,
            sess.session_ambr.uplink,
            &bearer,
        );
        log::info!(
            "S5/S8 Create Session Request from {peer}: the UE allocated PDU session ID {psi} for \
             APN '{apn}'; answering with its mapped 5GS parameters (S-NSSAI SST {} SD {:?}, QFI \
             {}) in the {}",
            sess.s_nssai.sst,
            sess.s_nssai.sd,
            bearer.qfi,
            if extended { "ePCO" } else { "PCO" }
        );
        mapped
    });
    // From here on the UE's solicitations are answered.
    let opened = router.zip(n4.router).zip(prefix);
    sess.router = opened.map(|((side, (teid, ip)), prefix)| {
        let router = crate::router_of(prefix, Default::default());
        side.teid.open(teid, ip.into(), router)
    });
    crate::context::interleave("create_session");
    if let Ok(ctx) = context.read() {
        match ctx.bearer_add(sess.id) {
            Some(stored) => {
                bearer.id = stored.id;
                bearer.sess_id = stored.sess_id;
                bearer.qfi = bc.ebi;
                // The bearer was added just now: it takes everything built above, and
                // keeps the packet filters `bearer_add`'s record may already link.
                ctx.bearer_modify(stored.id, |b| {
                    let pf_ids = std::mem::take(&mut b.pf_ids);
                    *b = bearer.clone();
                    b.pf_ids = pf_ids;
                });
            }
            None => {
                // Not fatal: the session is established and the user plane exists, so refusing
                // it now would tear down a working session over bookkeeping. What is lost is
                // the ability to modify this bearer later, which is logged as such.
                log::error!(
                    "S5/S8 Create Session Request from {peer}: the bearer table is full, so EBI \
                     {} is not stored — this session cannot be modified or released by EBI",
                    bc.ebi
                );
            }
        }
        // #2291: in place, only the fields this handler set. `bearer_ids` (which
        // `bearer_add` appends to under the context's own lock) and anything another
        // task wrote across the N4 round trips stay as they are, and a session released
        // meanwhile is not brought back.
        // The MSISDN the request carried (TS 29.274 §8.11), on the UE. It was set on a
        // copy and never stored (#2291).
        ctx.ue_modify(smf_ue.id, |u| {
            crate::context::merge_changed!(u, smf_ue, ue_found; msisdn, msisdn_bcd);
        });
        let stored = ctx.sess_modify(sess.id, |s| {
            crate::context::merge_changed!(s, sess, sess_created;
                sgw_s5c_teid, sgw_s5c_interface_type, sgw_s5c_ip, sgw_restart_counter,
                sgw_attached_at, ipv4_addr, session_type, ue_session_type, session_ambr,
                session_qos, upf_n4_seid, eps_psi, extended_options, s_nssai, router);
        });
        if stored.is_none() {
            crate::close_router(sess.router);
        }
    }
    n4.record.established();

    let local_ipv4 = match server.local_addr().ip() {
        std::net::IpAddr::V4(v4) => Some(v4),
        std::net::IpAddr::V6(_) => None,
    };
    // #475, #3775: the UE's (e)PCO is answered, never sent back. A container means something else
    // in each direction (TS 24.008 Table 10.5.154).
    let options = answered_options(
        &req,
        mapped.unwrap_or_default(),
        sess.address(),
        crate::epco_config(),
    );
    let response = crate::gtp_build::build_create_session_response(
        &sess,
        std::slice::from_ref(&bearer),
        local_ipv4,
        None,
        options.as_deref().filter(|_| !extended),
        None,
        options.as_deref().filter(|_| extended),
        true,
        true,
        accept_cause,
    );
    // The response echoes the request's sequence number: it is a triggered message.
    let response = with_sequence_number(response, sequence_number);
    server.send_response_public(peer, &response).await;
    log::info!(
        "S5/S8 Create Session Response to {peer}: {:?}, {accept_cause:?}, PGW-U TEID {:#x}, EBI {}",
        sess.session_type,
        n4.upf_teid,
        bearer.ebi
    );
    crate::eps_takeover::end_replaced(&req);

    if let (Some(ends), Some(tunnel)) = (sess.router, crate::cp_tunnel::global()) {
        let gap = crate::cp_tunnel::advertisement_gap;
        tokio::spawn(async move { tunnel.advertise_first(ends, gap).await });
    }

    // #619: the PCC rules this PGW-C applies to the PDN connection become dedicated
    // bearers (§5.4.1) right behind the Create Session Response, which is TS 23.401
    // Annex F's "Create Session Response ... combined with Create Bearer Request" (step
    // 5). The MME holds the Bearer Setup until the Attach completes (NOTE 2), and the
    // Attach's outcome does not depend on the dedicated bearer's.
    crate::eps_bearer::activate_local_rules(server, sess.id, &apn).await;
}

/// Answer a Create Session Request with the Handover Indication with the PDU session of the UE
/// ([`crate::eps_takeover`]).
async fn give_to_eps(
    server: &crate::gtp_path::S5S8Server,
    sequence_number: u32,
    req: &CreateSessionRequest,
    peer: std::net::SocketAddr,
) {
    let refused = |cause, why| {
        log::warn!("S5/S8 Create Session Request from {peer} for a session of 5GS refused: {why}");
        refuse(server, sequence_number, peer, cause)
    };
    let offer = match crate::eps_takeover::offer(req, peer).await {
        Ok(offer) => offer,
        Err((cause, why)) => return refused(cause, why).await,
    };
    delete_colliding_contexts(req, peer).await;
    if !offer.keep() {
        let why = "it has ended or moved meanwhile";
        return refused(Gtp2Cause::ContextNotFound, why).await;
    }
    let (view, bearer) = (&offer.view, &offer.bearer);
    let plmn = req.serving_network.unwrap_or_default();
    let options = answered_options(
        req,
        crate::eps_takeover::mapped_containers(view, bearer, plmn),
        view.address(),
        crate::epco_config(),
    );
    let extended = answers_extended(req);
    let own = match server.local_addr().ip() {
        std::net::IpAddr::V4(v4) => Some(v4),
        std::net::IpAddr::V6(_) => None,
    };
    let response = crate::gtp_build::build_create_session_response(
        view,
        std::slice::from_ref(bearer),
        own,
        None,
        options.as_deref().filter(|_| !extended),
        None,
        options.as_deref().filter(|_| extended),
        true,
        true,
        offer.cause,
    );
    let response = with_sequence_number(response, sequence_number);
    server.send_response_public(peer, &response).await;
    log::info!("S5/S8 Create Session Response to {peer}: a session of 5GS, still served there");
}

/// Find the session an initial S5/S8 message is addressed to.
///
/// GTPv2-C addresses a session by the TEID in the header, which the peer learned from the
/// F-TEID this node sent in its Create Session Response — and that F-TEID carries
/// `sess.smf_n4_teid`, which `sess_add_by_*` sets to the N4 SEID's low 32 bits. The lookup
/// is by that TEID, via `sess_find_by_teid`'s own index (#2164: not as a SEID, which differs
/// from it once a boot epoch has moved the SEIDs past 2^32).
///
/// The TEID is `Option` because TS 29.274 §5.5.1 makes it absent on the path-management
/// messages (Echo, Version Not Supported). A session procedure that arrives without one is
/// malformed and names no session, so `None` propagates rather than being defaulted to 0.
///
/// **What that guard is and is not worth.** It is defence in depth, not a live fix: TEID 0 is
/// never handed out (`context.rs`'s `next_n4_seid_with_teid` skips it; before #2164 a boot
/// epoch's first SEID, `epoch << 32`, did yield it), so today a defaulted 0 would fail to
/// match anyway. It is written this way because the safety of `unwrap_or(0)` rests on that
/// allocator rule, and an allocator that ever handed out 0 would silently turn a malformed
/// request into a teardown of an unrelated subscriber. The allocator rule is tested in
/// `context.rs` (`an_epc_session_is_found_by_its_teid_under_a_boot_epoch_2164`).
///
/// `None` means this PGW-C holds no such session: TS 29.274 §7.7's `ContextNotFound` is the
/// answer, not a drop.
fn session_for_teid(teid: Option<u32>) -> Option<crate::context::SmfSess> {
    let teid = teid?;
    crate::context::smf_self()
        .read()
        .ok()
        .and_then(|ctx| ctx.sess_find_by_teid(teid))
}

/// The tunnel for the router's packets of a session. One that came from 5GS has it in its
/// binding (#3542).
fn router_of(sess: &crate::context::SmfSess) -> Option<crate::cp_tunnel::Ends> {
    let binding = || crate::lookup_policy_binding(sess.sm_context_ref.as_deref()?)?.router;
    sess.router.or_else(binding)
}

/// The header TEID rendered for a log line, without inventing a value for its absence.
fn teid_label(teid: Option<u32>) -> String {
    match teid {
        Some(t) => format!("{t:#x}"),
        None => "absent".to_string(),
    }
}

/// Answer a triggered message with a cause, echoing the request's sequence number.
async fn reject(
    server: &crate::gtp_path::S5S8Server,
    response_type: u8,
    teid: u32,
    sequence_number: u32,
    peer: std::net::SocketAddr,
    cause: Gtp2Cause,
) {
    let response = crate::gtp_build::build_error_message(response_type, teid, cause);
    let response = with_sequence_number(response, sequence_number);
    server.send_response_public(peer, &response).await;
}

/// Run the 5GSM release handler over an EPS session and persist what it recorded (#223).
///
/// **This is the live caller `gsm_handler::handle_pdu_session_release_request` did not have.**
/// It validates the session identity and sets `ngap_state = DeleteTriggerUeRequested` — the
/// SMF's own note that a peer asked for this session to go — and the result is written back
/// in place (`sess_modify`), so the mutation lands on the stored session rather than a
/// temporary.
/// `sess` is left carrying it too, so the caller sees the same state the store does.
///
/// **Why the PSI is substituted.** `psi` is 0 on an EPS session (`sess_add_by_apn` sets the
/// APN, not a PSI) and the handler rejects `psi == 0` — correctly, because a 5GSM procedure
/// needs one. The EPS identity of a PDN connection is its default bearer, so the Linked EPS
/// Bearer ID stands in: TS 23.401 §5.4.4.1 makes the LBI the thing that names the PDN
/// connection, exactly as the PSI names the PDU session. Taken from the request when present,
/// falling back to the stored default bearer's EBI, so a request omitting the optional IE
/// still releases. Restored afterwards: the substitution is an argument to the handler, not a
/// change to the session's identity.
///
/// Returns whether the release was recorded. A separate function from [`delete_session`]
/// because that one answers the SGW-C and removes the session in the same breath — within one
/// scheduler tick of this call — so a test cannot observe this mutation through the socket. It
/// can observe it here.
fn record_eps_release(sess: &mut SmfSess, req: &DeleteSessionRequest) -> bool {
    let release_identity = req.linked_ebi.filter(|&ebi| ebi != 0).or_else(|| {
        crate::context::smf_self().read().ok().and_then(|ctx| {
            sess.bearer_ids
                .first()
                .and_then(|&id| ctx.bearer_find_by_id(id))
                .map(|b| b.ebi)
        })
    });
    let Some(identity) = release_identity.filter(|&i| i != 0) else {
        log::warn!(
            "S5/S8 Delete Session for session {}: neither the request nor the stored bearers \
             name an EPS Bearer Identity, so the 5GSM release is not recorded; the teardown \
             proceeds",
            sess.id
        );
        return false;
    };

    let restore_psi = sess.psi;
    sess.psi = identity;
    let release_req = crate::gsm_handler::PduSessionReleaseRequest {
        // The GTPv2 cause is not a 5GSM cause, so none is mapped: the handler only logs it,
        // and inventing a 5GSM value for an EPS teardown would be a fiction.
        gsm_cause: None,
        epco: req.epco.clone(),
        presencemask: 0,
    };
    let outcome = crate::gsm_handler::handle_pdu_session_release_request(sess, &release_req);
    sess.psi = restore_psi;

    match outcome {
        Ok(()) => {
            // Persisted BEFORE the N4 delete, so the recorded release survives a UPF that
            // never answers.
            // #2291: in place; the 5GSM handler sets only the NGAP state.
            if let Ok(ctx) = crate::context::smf_self().read() {
                ctx.sess_modify(sess.id, |s| s.ngap_state = sess.ngap_state);
            }
            true
        }
        Err(cause) => {
            // Not fatal to the teardown. A session the SGW-C has asked to delete is going
            // away whatever the 5GSM validation thinks of its identity; refusing here would
            // strand it at both ends.
            log::warn!(
                "S5/S8 Delete Session for session {}: the 5GSM release handler refused identity \
                 {identity} ({cause:?}); tearing the session down anyway",
                sess.id
            );
            false
        }
    }
}

/// Terminate a Delete Session Request: tear the PDN connection down and answer (#223).
///
/// TS 29.274 §7.2.3 / TS 23.401 §5.4.4.1. Removing the default bearer removes the whole PDN
/// connection, which is why this deletes the session rather than one bearer.
///
/// **This is the live caller criterion 2 asks for.** Two handlers run, and the order is the
/// point: `handle_delete_session_request` is the GTPv2 guard (it refuses when the policy
/// source or, for WLAN, the S6b peer is absent), and
/// `gsm_handler::handle_pdu_session_release_request` is the **session-model** handler that
/// records the release on the session itself. The latter had no production caller at all
/// before this.
///
/// The mutation is observable because the session is re-read from the context, mutated, and
/// written back in place — not built, handed over and dropped, which is the defect #223 was filed
/// about.
async fn delete_session(
    server: &crate::gtp_path::S5S8Server,
    sequence_number: u32,
    raw: &[u8],
    peer: std::net::SocketAddr,
) {
    let mut bytes = bytes::Bytes::copy_from_slice(raw);
    let msg = match Gtp2Message::decode(&mut bytes) {
        Ok(m) => m,
        Err(e) => {
            log::error!("S5/S8 Delete Session Request from {peer} undecodable: {e}");
            return;
        }
    };
    let teid = msg.header.teid;
    let teid_str = teid_label(teid);
    let req = parse_delete_session_request(&msg);

    let Some(mut sess) = session_for_teid(teid) else {
        log::warn!(
            "S5/S8 Delete Session Request from {peer} for TEID {teid_str}: no such session at this \
             PGW-C"
        );
        reject(
            server,
            gtp2_message_type::DELETE_SESSION_RESPONSE,
            0,
            sequence_number,
            peer,
            Gtp2Cause::ContextNotFound,
        )
        .await;
        return;
    };

    // `has_policy_source` / `has_s6b_peer` are both true for the same reason
    // `create_session` passes them: this deployment's policy source is the config default
    // (the 5G path's own fallback when no PCF is configured), and TS 23.401 does not require
    // a PCRF for a PGW to serve a session. Passing `false` would make this endpoint refuse
    // every teardown and leak the session forever, which is strictly worse than serving it.
    if let DeleteSessionResult::Rejected(cause) =
        handle_delete_session_request(&sess, &req, true, true)
    {
        log::warn!("S5/S8 Delete Session Request from {peer} rejected: {cause:?}");
        reject(
            server,
            gtp2_message_type::DELETE_SESSION_RESPONSE,
            sess.sgw_s5c_teid,
            sequence_number,
            peer,
            cause,
        )
        .await;
        return;
    }

    // #3707: an SGW-C cannot end a session that is in 5GS, only its wish to have it.
    if !sess.in_eps() {
        match crate::eps_takeover::withdraw(sess.id, peer) {
            Some(view) => answer_delete_session(server, sequence_number, &view, peer).await,
            None => {
                log::warn!("S5/S8 Delete Session Request from {peer}: the session is in 5GS");
                let kind = gtp2_message_type::DELETE_SESSION_RESPONSE;
                let cause = Gtp2Cause::ContextNotFound;
                reject(server, kind, 0, sequence_number, peer, cause).await;
            }
        }
        return;
    }

    // #3777: the UE has asked for it in 5GS.
    if let Some(reference) = crate::back_from_eps::left_eps(&sess) {
        answer_delete_session(server, sequence_number, &sess, peer).await;
        crate::back_from_eps::buffer(&reference).await;
        return;
    }

    // Record the release on the session the context holds.
    record_eps_release(&mut sess, &req);

    // #3700: with an SM context, as after a move from 5GS, that goes too, and with it the policy
    // association, the registration at the UDM and the router's tunnel. It is taken before the
    // SGW-C has its answer; the rest can take longer.
    if let Some(reference) = sm_context_of(&sess) {
        let _running = crate::SideEffectsRunning::begin();
        let release = crate::release_context(&reference, crate::Release::BySgw);
        let answer = answer_delete_session(server, sequence_number, &sess, peer);
        tokio::join!(Box::pin(release), answer);
        return;
    }

    // The user plane. Best-effort for the same reason the 5GC release path is: a UPF that
    // does not answer must not stop the SMF answering the SGW-C, or the SGW-C retransmits
    // into a session that is already half gone.
    if let Err(e) =
        crate::pfcp_session_delete(sess.smf_n4_seid, sess.upf_n4_seid, sess.address()).await
    {
        log::warn!("S5/S8 Delete Session for TEID {teid_str}: the PGW-U teardown failed ({e})");
    }

    // `sess_remove` releases the UE address back into the pool and drops the bearers.
    if let Ok(ctx) = crate::context::smf_self().read() {
        ctx.sess_remove(sess.id);
    }
    answer_delete_session(server, sequence_number, &sess, peer).await;
}

async fn answer_delete_session(
    server: &crate::gtp_path::S5S8Server,
    sequence_number: u32,
    sess: &crate::context::SmfSess,
    peer: std::net::SocketAddr,
) {
    // No PCO: that of the request is no answer (#3775).
    let response = crate::gtp_build::build_delete_session_response(sess.sgw_s5c_teid, None, None);
    let response = with_sequence_number(response, sequence_number);
    server.send_response_public(peer, &response).await;
    log::info!(
        "S5/S8 Delete Session Response to {peer}: session {} released",
        sess.id
    );
}

/// Terminate a Modify Bearer Request: re-point the downlink and answer (#223).
///
/// TS 29.274 §7.2.7. The SGW sends this after a handover or an idle-to-active transition, and
/// the F-TEID it carries is the new downlink endpoint the PGW-U must forward to.
///
/// **The second live caller criterion 2 asks for.** `handle_modify_bearer_request` decides
/// what changed, and `gsm_handler::handle_pdu_session_modification_request` — the other
/// function the criterion names — records the modification on the session. Both write back.
async fn modify_bearer(
    server: &crate::gtp_path::S5S8Server,
    sequence_number: u32,
    raw: &[u8],
    peer: std::net::SocketAddr,
) {
    let mut bytes = bytes::Bytes::copy_from_slice(raw);
    let msg = match Gtp2Message::decode(&mut bytes) {
        Ok(m) => m,
        Err(e) => {
            log::error!("S5/S8 Modify Bearer Request from {peer} undecodable: {e}");
            return;
        }
    };
    let teid = msg.header.teid;
    let teid_str = teid_label(teid);
    let req = parse_modify_bearer_request(&msg);

    let Some(mut sess) = session_for_teid(teid) else {
        log::warn!(
            "S5/S8 Modify Bearer Request from {peer} for TEID {teid_str}: no such session at this \
             PGW-C"
        );
        reject(
            server,
            gtp2_message_type::MODIFY_BEARER_RESPONSE,
            0,
            sequence_number,
            peer,
            Gtp2Cause::ContextNotFound,
        )
        .await;
        return;
    };

    // #3707: without N26. Over N26 the MME has asked for the session first.
    let is_takeover = req.handover && sess.asked_for_eps_at.is_none();
    if !sess.in_eps() && (sess.takeover.is_open() || is_takeover) {
        match Box::pin(crate::eps_takeover::switch(&sess, &req, peer)).await {
            Ok(sess) => {
                let bearers = req.bearer_contexts.iter();
                let bearers: Vec<_> = bearers
                    .map(|b| (b.ebi, Gtp2Cause::RequestAccepted))
                    .collect();
                let response =
                    crate::gtp_build::build_modify_bearer_response(&sess, &bearers, None, true);
                let response = with_sequence_number(response, sequence_number);
                server.send_response_public(peer, &response).await;
                // #3818: the UE is told its prefix there.
                if let Some(reference) = &sess.sm_context_ref {
                    crate::advertise_prefix(reference).await;
                }
                // #3799: what has changed since the Create Session Response.
                crate::qos_in_eps::tell(sess.id);
                remove_rules_of_ended_flows(&sess).await;
                if let Some(reference) = &sess.sm_context_ref {
                    Box::pin(crate::eps_flows::activate(server, reference)).await;
                }
            }
            Err((cause, why)) => {
                log::warn!("S5/S8 Modify Bearer Request from {peer} for a session of 5GS: {why}");
                let kind = gtp2_message_type::MODIFY_BEARER_RESPONSE;
                let known = sess.takeover.sgw_teid();
                let teid = known
                    .or(req.sender_f_teid.as_ref().map(|f| f.teid))
                    .unwrap_or(0);
                reject(server, kind, teid, sequence_number, peer, cause).await;
            }
        }
        return;
    }

    // #3700: a session that came from 5GS has it with its SM context.
    let (from_5gs, reference) = (sess.upf_n4_seid == 0, sess.sm_context_ref.as_deref());
    if let Some(seid) = reference
        .and_then(crate::lookup_upf_seid)
        .filter(|_| from_5gs)
    {
        if let Ok(ctx) = crate::context::smf_self().read() {
            ctx.sess_modify(sess.id, |s| s.upf_n4_seid = seid);
        }
        sess.upf_n4_seid = seid;
    }

    // #3801: the bearers that the session's QoS flows get by the move to EPS.
    let asked: Vec<u8> = req.bearer_contexts.iter().map(|b| b.ebi).collect();
    let mut of_flows = Box::pin(crate::eps_flows::downlinks(&sess, &asked)).await;
    let was_in_5gs = !sess.in_eps();
    if let Some(now) = of_flows.as_ref().and_then(|_| session_for_teid(teid)) {
        sess.bearer_ids = now.bearer_ids;
    }

    // The session's stored bearers, by value: the handlers take `&mut [SmfBearer]` and the
    // context hands out clones, so these are written back explicitly below.
    let mut bearers: Vec<crate::context::SmfBearer> = match crate::context::smf_self().read() {
        Ok(ctx) => sess
            .bearer_ids
            .iter()
            .filter_map(|&id| ctx.bearer_find_by_id(id))
            .filter(|b| !b.is_ebi_revoked)
            .collect(),
        Err(_) => Vec::new(),
    };
    if bearers.is_empty() {
        log::warn!(
            "S5/S8 Modify Bearer Request for TEID {teid_str}: the session holds no bearer to \
             modify"
        );
        reject(
            server,
            gtp2_message_type::MODIFY_BEARER_RESPONSE,
            sess.sgw_s5c_teid,
            sequence_number,
            peer,
            Gtp2Cause::ContextNotFound,
        )
        .await;
        return;
    }

    // #2291: what was read, against which the write-back below tells what changed.
    let (sess_before, bearers_before) = (sess.clone(), bearers.clone());
    let result = handle_modify_bearer_request(&mut sess, &mut bearers, &req);
    let mut is_served = false;
    let sgw_relocation = match result {
        ModifyBearerResult::Rejected(cause) => {
            log::warn!("S5/S8 Modify Bearer Request from {peer} rejected: {cause:?}");
            reject(
                server,
                gtp2_message_type::MODIFY_BEARER_RESPONSE,
                sess.sgw_s5c_teid,
                sequence_number,
                peer,
                cause,
            )
            .await;
            return;
        }
        ModifyBearerResult::NoModification { sgw_relocation } => sgw_relocation,
        ModifyBearerResult::ModificationNeeded {
            bearers_to_modify,
            end_marker,
            sgw_relocation,
        } => {
            log::info!(
                "S5/S8 Modify Bearer for TEID {teid_str}: {} bearer(s) to modify, end_marker={}",
                bearers_to_modify.len(),
                end_marker
            );

            // The 5GSM modification handler, over the SAME bearer array the GTPv2 handler
            // just updated, so its decisions land on the bearers that are written back.
            //
            // The request is synthesised from the accepted bearer QoS rather than from a NAS
            // container, because an EPS Modify Bearer carries no 5GSM message — a QoS flow
            // description per modified bearer, which is what the handler consumes, and which
            // is the honest translation of "these bearers changed". The handler requires
            // exactly one entry in `qos_flow_to_modify_list` (TS 24.501 runs one procedure at
            // a time), so it is driven for the bearer the SGW actually re-pointed.
            let modification_scope: Vec<crate::gsm_handler::ParsedQosFlowDescription> = bearers
                .iter()
                .filter(|b| bearers_to_modify.contains(&b.id))
                .take(1)
                .map(|b| crate::gsm_handler::ParsedQosFlowDescription {
                    identifier: b.qfi,
                    code: crate::gsm_build::qos_flow_description_code::MODIFY_NEW_QOS_FLOW_DESCRIPTION,
                    e_bit: true,
                    params: vec![crate::gsm_handler::QosFlowParam {
                        identifier: crate::gsm_handler::qos_flow_param_id::FIVE_QI,
                        five_qi: b.qos.index,
                        bitrate: 0,
                    }],
                })
                .collect();
            if !modification_scope.is_empty() {
                let mod_req = crate::gsm_handler::PduSessionModificationRequest {
                    gsm_cause: None,
                    qos_rules: Vec::new(),
                    qos_flow_descriptions: modification_scope,
                    presencemask: 0,
                };
                match crate::gsm_handler::handle_pdu_session_modification_request(
                    &mut sess,
                    &mod_req,
                    &mut bearers,
                ) {
                    Ok(flags) => log::debug!(
                        "S5/S8 Modify Bearer for TEID {teid_str}: 5GSM modification recorded, \
                         PFCP flags {flags:#x}, {} flow(s) pending",
                        sess.qos_flow_to_modify_list.len()
                    ),
                    Err(cause) => log::warn!(
                        "S5/S8 Modify Bearer for TEID {teid_str}: the 5GSM modification handler \
                         refused the synthesised scope ({cause:?}); the GTPv2 endpoint update \
                         still stands"
                    ),
                }
            }

            // Re-point the PGW-U's downlink FAR at the endpoint the SGW just gave for the
            // default bearer, whatever the order of the request (#3703). FAR 2 is its FAR; the
            // dedicated bearers of a session from 5GS share it, but for those of its QoS flows.
            let changed = (bearers.iter()).filter(|b| bearers_to_modify.contains(&b.id));
            let others = (of_flows.as_mut())
                .map(|f| f.change(changed, end_marker))
                .unwrap_or_default();
            let default = (bearers.first()).filter(|b| bearers_to_modify.contains(&b.id));
            let tunnel = default.and_then(|b| Some((b.sgw_s5u_teid, b.sgw_s5u_ip.ipv4?)));
            let (seid, upf_seid) = (sess.smf_n4_seid, sess.upf_n4_seid);
            let changed = match tunnel {
                Some((teid, addr)) => {
                    let to = (teid, addr.octets());
                    crate::pfcp_session_modify_with(seid, upf_seid, to, end_marker, None, others)
                        .await
                }
                None if others.create_fars.is_empty() && others.update_fars_activate.is_empty() => {
                    Ok(())
                }
                None => (crate::pfcp_modify_with(seid, upf_seid, &others).await).map(|_| ()),
            };
            if let Err(e) = changed {
                // #3700: a failure of the default bearer is one of the request (TS 29.274
                // §7.2.8). Nothing is stored, so the SGW-C can ask again.
                log::error!(
                    "S5/S8 Modify Bearer for TEID {teid_str}: the PGW-U downlink was not \
                     re-pointed ({e}); refused"
                );
                reject(
                    server,
                    gtp2_message_type::MODIFY_BEARER_RESPONSE,
                    sess.sgw_s5c_teid,
                    sequence_number,
                    peer,
                    Gtp2Cause::SystemFailure,
                )
                .await;
                return;
            }
            if tunnel.is_some() {
                is_served = true;
                ended_flows::end(&sess, |b| b.is_ebi_revoked);
                if let (Some(ends), Some(tunnel)) = (router_of(&sess), crate::cp_tunnel::global()) {
                    // #3542
                    tunnel.advertise(ends.smf_teid).await;
                }
            }
            sgw_relocation
        }
    };

    // Write back what the handlers changed: the session's SGW control endpoint and
    // modification list, and each bearer's downlink endpoint and QoS. #2291: in place,
    // only fields that differ from what was read before the PFCP round trip, so an update
    // made by another task meanwhile stands, and nothing removed meanwhile comes back.
    crate::context::interleave("modify_bearer");
    if let Ok(ctx) = crate::context::smf_self().read() {
        ctx.sess_modify(sess.id, |s| {
            crate::context::merge_changed!(s, sess, sess_before;
                sgw_s5c_teid, sgw_s5c_interface_type, sgw_s5c_ip, sgw_restart_counter,
                sgw_attached_at, extended_options, qos_flow_to_modify_list);
            s.moved_to_eps |= is_served && !s.epc && s.sm_context_ref.is_some();
        });
        for (bearer, before) in bearers.iter().zip(&bearers_before) {
            ctx.bearer_modify(bearer.id, |b| {
                crate::context::merge_changed!(b, bearer, before; sgw_s5u_teid, sgw_s5u_ip, qos);
            });
        }
    }

    if let Some(of_flows) = of_flows {
        of_flows.done(is_served && was_in_5gs, &asked);
    }

    let outcomes: Vec<(u8, Gtp2Cause)> = (req.bearer_contexts.iter())
        .map(|asked| match bearers.iter().any(|b| b.ebi == asked.ebi) {
            true => (asked.ebi, Gtp2Cause::RequestAccepted),
            false => (asked.ebi, Gtp2Cause::ContextNotFound),
        })
        .collect();
    let response =
        crate::gtp_build::build_modify_bearer_response(&sess, &outcomes, None, sgw_relocation);
    let response = with_sequence_number(response, sequence_number);
    server.send_response_public(peer, &response).await;
    log::info!(
        "S5/S8 Modify Bearer Response to {peer} for session {} (sgw_relocation={sgw_relocation})",
        sess.id
    );
    // #3799: it may have moved to EPS, with a QoS that has changed on the way.
    crate::qos_in_eps::tell(sess.id);
    remove_rules_of_ended_flows(&sess).await;
}

/// #3807: after the response, which does not depend on it.
async fn remove_rules_of_ended_flows(sess: &SmfSess) {
    let Some(reference) = &sess.sm_context_ref else {
        return;
    };
    if let Err(e) = Box::pin(ended_flows::remove_rules(reference)).await {
        log::warn!("ref={reference}: the UPF keeps the rules of ended QoS flows for now: {e}");
    }
}

/// Terminate a Bearer Resource Command: the UE-requested bearer resource modification
/// (#223, #619; TS 29.274 §7.2.5, TS 23.401 §5.4.5).
///
/// The PGW-C answers with the Command's Triggered message, under its sequence number
/// and with the UE's PTI:
/// - a Create Bearer Request for a new dedicated bearer (§5.4.1, `eps_bearer::activate`);
/// - an Update Bearer Request for a TFT or QoS change of an existing one (§5.4.2.1), or a
///   Delete Bearer Request when the change leaves it no packet filter (§5.4.4.1),
///   both by `eps_bearer::modify_on_command`;
/// - a Bearer Resource Failure Indication when it refuses (§7.2.6).
async fn bearer_resource(
    server: &crate::gtp_path::S5S8Server,
    sequence_number: u32,
    raw: &[u8],
    peer: std::net::SocketAddr,
) {
    let mut bytes = bytes::Bytes::copy_from_slice(raw);
    let msg = match Gtp2Message::decode(&mut bytes) {
        Ok(m) => m,
        Err(e) => {
            log::error!("S5/S8 Bearer Resource Command from {peer} undecodable: {e}");
            return;
        }
    };
    let teid = msg.header.teid;
    let teid_str = teid_label(teid);

    let cmd = match parse_bearer_resource_command(&msg) {
        Ok(cmd) => cmd,
        Err(cause) => {
            log::warn!("S5/S8 Bearer Resource Command from {peer} rejected: {cause:?}");
            reject(
                server,
                gtp2_message_type::BEARER_RESOURCE_FAILURE_INDICATION,
                0,
                sequence_number,
                peer,
                cause,
            )
            .await;
            return;
        }
    };

    let Some(sess) = session_for_teid(teid) else {
        log::warn!(
            "S5/S8 Bearer Resource Command from {peer} for TEID {teid_str}: no such session at \
             this PGW-C"
        );
        reject(
            server,
            gtp2_message_type::BEARER_RESOURCE_FAILURE_INDICATION,
            0,
            sequence_number,
            peer,
            Gtp2Cause::ContextNotFound,
        )
        .await;
        return;
    };

    // #619: a request for NEW packet filters with a Flow QoS, naming no existing bearer
    // (no EBI at instance 1), is a request for a new dedicated bearer (TS 23.401 §5.4.5
    // step 2 then §5.4.1). The Create Bearer Request is the Command's triggered message,
    // so it carries the UE's PTI and the Command's sequence number.
    if let Some(mut request) = new_bearer_request(&cmd, &sess) {
        request.command = Some((peer, sequence_number));
        let Some(serving) = server.begin_command_guard(peer, sequence_number) else {
            log::debug!(
                "S5/S8 Bearer Resource Command seq={sequence_number} from {peer} is a \
                 retransmission of one being served; its Create Bearer Request retransmits on \
                 its own"
            );
            return;
        };
        let outcome = crate::eps_bearer::activate(server, sess.id, request).await;
        drop(serving);
        match outcome {
            Ok(bearer) => log::info!(
                "S5/S8 Bearer Resource Command for TEID {teid_str}, PTI {}: dedicated bearer \
                 EBI {} created",
                cmd.pti,
                bearer.ebi
            ),
            Err(crate::eps_bearer::ActivationError::NotSent(cause, why)) => {
                log::warn!(
                    "S5/S8 Bearer Resource Command for TEID {teid_str}, PTI {}: refused, {why}",
                    cmd.pti
                );
                bearer_resource_failure(server, &sess, sequence_number, peer, &cmd, cause).await;
            }
            // The Create Bearer Request went out under the Command's number, so it closed
            // the Command at the SGW-C; a Failure Indication now would answer nothing.
            Err(crate::eps_bearer::ActivationError::Failed(why)) => log::warn!(
                "S5/S8 Bearer Resource Command for TEID {teid_str}, PTI {}: the dedicated bearer \
                 was not established: {why}",
                cmd.pti
            ),
        }
        return;
    }

    // #619: a Command naming an existing bearer (an EPS Bearer ID at instance 1) modifies
    // its TFT or QoS (TS 23.401 §5.4.2.1), or deactivates it when no packet filter is
    // left (§5.4.4.1): an Update or a Delete Bearer Request, the Command's Triggered
    // message. A Command naming no bearer that is not a request for a new one (above)
    // has nothing to act on.
    if cmd.ebi.filter(|&e| e != 0).is_none() {
        let cause = match cmd.tad.as_deref().map(crate::eps_tft::decode) {
            Some(Ok(_)) => Gtp2Cause::SemanticErrorInTheTadOperation,
            _ => Gtp2Cause::SyntacticErrorInTheTadOperation,
        };
        log::warn!(
            "S5/S8 Bearer Resource Command for TEID {teid_str}, PTI {}: names no bearer and \
             asks for no new one ({cause:?})",
            cmd.pti
        );
        bearer_resource_failure(server, &sess, sequence_number, peer, &cmd, cause).await;
        return;
    }
    if !server.begin_command(peer, sequence_number) {
        log::debug!(
            "S5/S8 Bearer Resource Command seq={sequence_number} from {peer} is a \
             retransmission of one being served"
        );
        return;
    }
    let outcome =
        crate::eps_bearer::modify_on_command(server, sess.id, &cmd, peer, sequence_number).await;
    server.end_command(peer, sequence_number);
    match outcome {
        Ok(done) => log::info!(
            "S5/S8 Bearer Resource Command for TEID {teid_str}, PTI {}: {done:?}",
            cmd.pti
        ),
        Err(crate::eps_bearer::CommandError::Refused(cause, why)) => {
            log::warn!(
                "S5/S8 Bearer Resource Command for TEID {teid_str}, PTI {}: refused, {why}",
                cmd.pti
            );
            bearer_resource_failure(server, &sess, sequence_number, peer, &cmd, cause).await;
        }
        // The Update or Delete Bearer Request went out under the Command's number and
        // closed it at the SGW-C; its outcome reaches the UE through the MME.
        Err(crate::eps_bearer::CommandError::Failed(why)) => log::warn!(
            "S5/S8 Bearer Resource Command for TEID {teid_str}, PTI {}: {why}",
            cmd.pti
        ),
    }
}

/// Answer a Bearer Resource Command with a Bearer Resource Failure Indication (TS 29.274
/// §7.2.6): under the Command's sequence number, with the Cause, the Linked EPS Bearer ID
/// and the PTI, all three mandatory (Table 7.2.6-1), so the MME can tell the UE which
/// request failed (TS 23.401 §5.4.5 step 5).
async fn bearer_resource_failure(
    server: &crate::gtp_path::S5S8Server,
    sess: &SmfSess,
    sequence_number: u32,
    peer: std::net::SocketAddr,
    cmd: &BearerResourceCommand,
    cause: Gtp2Cause,
) {
    let fi = crate::gtp_build::Gtp2MessageBuilder::new(
        gtp2_message_type::BEARER_RESOURCE_FAILURE_INDICATION,
    )
    .teid(sess.sgw_s5c_teid)
    .add_cause(cause)
    .add_ebi(cmd.linked_ebi, 0)
    .add_pti(cmd.pti)
    .build();
    server
        .send_response_public(peer, &with_sequence_number(fi, sequence_number))
        .await;
}

/// The dedicated bearer a Bearer Resource Command asks for, when it asks for one (#619).
///
/// Only when the command names no existing bearer (no EBI at instance 1), its TAD decodes
/// as "create new TFT" or "add packet filters" with at least one filter, and it carries a
/// Flow QoS. Anything else keeps its previous handling. The Flow QoS rates are kbit/s on
/// the wire (TS 29.274 §8.16) and bit/s in the store. Flow QoS carries no ARP, so the
/// bearer takes the default bearer's.
fn new_bearer_request(
    cmd: &BearerResourceCommand,
    sess: &SmfSess,
) -> Option<crate::eps_bearer::DedicatedBearerRequest> {
    if cmd.ebi.is_some_and(|e| e != 0) {
        return None;
    }
    let flow_qos = cmd.flow_qos.as_ref()?;
    let tad = crate::eps_tft::decode(cmd.tad.as_deref()?).ok()?;
    if !matches!(
        tad.operation,
        crate::eps_tft::op::CREATE_NEW_TFT | crate::eps_tft::op::ADD_PACKET_FILTERS
    ) || tad.filters.is_empty()
    {
        return None;
    }
    let default_arp = crate::context::smf_self().read().ok().and_then(|ctx| {
        ctx.bearer_find_by_ebi(sess.id, cmd.linked_ebi).map(|b| {
            (
                b.qos.arp_priority_level,
                b.qos.arp_preempt_cap,
                b.qos.arp_preempt_vuln,
            )
        })
    });
    let (pl, cap, vuln) = default_arp.unwrap_or((8, false, true));
    Some(crate::eps_bearer::DedicatedBearerRequest {
        qos: crate::context::Qos {
            index: flow_qos.qci,
            arp_priority_level: pl,
            arp_preempt_cap: cap,
            arp_preempt_vuln: vuln,
            mbr_uplink: crate::gtp_build::gtp2_kbps_to_bps(flow_qos.ul_mbr),
            mbr_downlink: crate::gtp_build::gtp2_kbps_to_bps(flow_qos.dl_mbr),
            gbr_uplink: crate::gtp_build::gtp2_kbps_to_bps(flow_qos.ul_gbr),
            gbr_downlink: crate::gtp_build::gtp2_kbps_to_bps(flow_qos.dl_gbr),
        },
        filters: tad.filters,
        pcc_rule_name: None,
        pti: Some(cmd.pti),
        // Set by the caller, which holds the Command's peer and sequence number.
        command: None,
    })
}

/// Release the allocated address and the session's record, and answer with a cause.
///
/// #3258: nothing else would end the session, and it would count for the
/// limits. The record has no address yet, so [`crate::context::SmfContext::sess_remove`]
/// frees none.
///
/// The address is returned to the pool on every failure path: leaking one per refused
/// request exhausts a /16 silently, and the UE never received it.
async fn release_and_reject(
    server: &crate::gtp_path::S5S8Server,
    context: &std::sync::Arc<crate::context::HealingRwLock<crate::context::SmfContext>>,
    (ue_ipv4, sess_id): (Option<std::net::Ipv4Addr>, Option<u64>),
    peer: std::net::SocketAddr,
    sequence_number: u32,
    cause: Gtp2Cause,
) {
    if let Ok(ctx) = context.read() {
        if let Some(id) = sess_id {
            ctx.sess_remove(id);
        }
        if let Some(address) = ue_ipv4 {
            ctx.ipv4_pool.release(address);
        }
    }
    refuse(server, sequence_number, peer, cause).await;
}

/// Refuse a Create Session Request.
async fn refuse(
    server: &crate::gtp_path::S5S8Server,
    sequence_number: u32,
    peer: std::net::SocketAddr,
    cause: Gtp2Cause,
) {
    // It must echo the sequence number, or the SGW-C waits out T3 on a rejection it
    // already received.
    let kind = gtp2_message_type::CREATE_SESSION_RESPONSE;
    reject(server, kind, 0, sequence_number, peer, cause).await;
}

/// Set the sequence number of an encoded GTPv2-C message.
///
/// The builders in `gtp_build` do not take one — they were written when nothing was
/// transmitted — so rather than thread a sequence number through eight signatures for
/// one caller, the message is decoded, its header set, and re-encoded.
///
/// Decode-and-re-encode rather than patching the three octets in place: the offset
/// depends on whether the TEID-present flag is set, and the first version of this
/// function assumed it was and wrote the sequence four octets early. A triggered
/// message that does not echo the request's sequence cannot be correlated by the peer,
/// so getting this silently wrong is exactly the class of defect #52 is about.
pub(crate) fn with_sequence_number(encoded: Vec<u8>, sequence_number: u32) -> Vec<u8> {
    let mut bytes = bytes::Bytes::copy_from_slice(&encoded);
    match Gtp2Message::decode(&mut bytes) {
        Ok(mut msg) => {
            msg.header.sequence_number = sequence_number;
            msg.encode().to_vec()
        }
        Err(e) => {
            log::error!(
                "cannot set the sequence number on a message this node just built ({e}); sending \
                 it unchanged, which the peer will not be able to correlate"
            );
            encoded
        }
    }
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    // ================================================================
    // #1113: S5/S8 cross-NF, against the SGW-C's real codecs
    // ================================================================

    fn decode_gtp(encoded: &[u8]) -> Gtp2Message {
        let mut bytes = bytes::Bytes::copy_from_slice(encoded);
        Gtp2Message::decode(&mut bytes).expect("decode")
    }

    /// #1113: the S5/S8 leg of an attach and a detach, each message built by one NF and
    /// read by the other's own code. The SGW-C's Create Session Request is parsed here;
    /// this PGW-C's Create Session Response is parsed by sgwcd's
    /// `parse_s5c_create_session_response` and applied by its real
    /// `handle_create_session_response`, which must store this node's S5-C TEID -- it
    /// stored 0, because the F-TEID went out at instance 0 and the SGW-C reads 1. The
    /// SGW-C's Delete Session Request is then addressed to that TEID, and its Modify
    /// Bearer Request carries the S5/S8-U SGW F-TEID where this node reads it.
    ///
    /// It holds the process state lock for sgwcd's process-global context and address slots,
    /// which `moves_through_the_epc` uses too.
    #[test]
    fn sgwcd_and_smfd_agree_on_every_s5_ie_instance() {
        let _state = crate::context::PROCESS_STATE_TEST_LOCK.blocking_lock();
        use nextgcore_sgwcd::context::sgwc_self;
        use nextgcore_sgwcd::{gtp_path, s11_build, s5c_handler};

        // The SGW-C's side of the session, as its dispatcher leaves it.
        let sgwc = sgwc_self();
        sgwc.set_s5c_address(Some(Ipv4Addr::new(10, 10, 0, 65)));
        let ue = sgwc
            .ue_add(&[0x09, 0x91, 0x07, 0x00, 0x00, 0x11, 0x13])
            .unwrap();
        // In place: sgwcd's whole-copy writers are test-only within sgwcd (#2288).
        sgwc.ue_modify(ue.id, |ue| {
            ue.mme_s11_teid = 0x0a0b_0c0d;
            ue.rat_type = gtp2_rat_type::EUTRAN;
        });
        let ue = sgwc.ue_find_by_id(ue.id).unwrap();
        let sgw_sess = sgwc.sess_add(ue.id, "internet").unwrap();
        sgwc.sess_modify(sgw_sess.id, |s| s.paa.pdn_type = 1);
        let sgw_bearer = sgwc.bearer_add(sgw_sess.id).unwrap();
        sgwc.bearer_modify(sgw_bearer.id, |b| {
            b.ebi = 5;
            b.qci = 9;
            b.arp_priority_level = 8;
        });
        let sgw_bearer = sgwc.bearer_find_by_id(sgw_bearer.id).unwrap();
        for tunnel_id in &sgw_bearer.tunnel_ids {
            sgwc.tunnel_modify(*tunnel_id, |tunnel| {
                tunnel.local_teid = 0x1113_0000 + *tunnel_id as u32;
                tunnel.local_addr = Some(Ipv4Addr::new(10, 10, 0, 65));
            });
        }
        let sgw_sess = sgwc.sess_find_by_id(sgw_sess.id).unwrap();
        let sgw_s5u = sgwc.dl_tunnel_in_bearer(sgw_bearer.id).unwrap().local_teid;

        // SGW-C -> PGW-C: Create Session Request.
        let csr = s11_build::build_s5c_create_session_request(&sgw_sess, 7)
            .unwrap()
            .encode();
        let req = parse_create_session_request(&decode_gtp(&csr)).expect("smfd parses it");
        let sender = req.sender_f_teid.expect("the Sender F-TEID, instance 0");
        assert_eq!(sender.teid, sgw_sess.sgw_s5c_teid);
        assert_eq!(
            sender.interface_type,
            crate::gtp_build::gtp2_f_teid_interface::S5_S8_SGW_GTP_C
        );
        let sgw_u = req.bearer_contexts[0]
            .s5u_sgw_f_teid
            .as_ref()
            .expect("the S5/S8-U SGW F-TEID, Bearer Context instance 2");
        assert_eq!(sgw_u.teid, sgw_s5u);

        // PGW-C -> SGW-C: Create Session Response, from this node's builder.
        let mut pgw_sess = SmfSess::default();
        pgw_sess.sgw_s5c_teid = sender.teid;
        pgw_sess.smf_n4_teid = 0x0000_1113;
        pgw_sess.gtp_rat_type = gtp2_rat_type::EUTRAN;
        pgw_sess.ue_session_type = pgw_sess.session_type as u8;
        pgw_sess.ipv4_addr = Some(Ipv4Addr::new(10, 45, 0, 4));
        let mut pgw_bearer = SmfBearer::new(1, pgw_sess.id);
        pgw_bearer.ebi = 5;
        pgw_bearer.pgw_s5u_teid = 0x0000_0099;
        pgw_bearer.pgw_s5u_addr = Some(Ipv4Addr::new(10, 10, 0, 67));
        let csrsp = crate::gtp_build::build_create_session_response(
            &pgw_sess,
            &[pgw_bearer],
            Some(Ipv4Addr::new(10, 10, 0, 66)),
            None,
            None,
            None,
            None,
            false,
            false,
            Gtp2Cause::RequestAccepted,
        );
        let answer = gtp_path::parse_s5c_create_session_response(&decode_gtp(&csrsp));
        assert_eq!(answer.cause, 16);
        let pgw_c = answer
            .pgw_c
            .expect("sgwcd finds the PGW's control F-TEID at instance 1");
        assert_eq!(pgw_c.teid, 0x0000_1113);
        assert_eq!(pgw_c.ipv4_addr, Some([10, 10, 0, 66]));
        let pgw_u = answer
            .pgw_u
            .expect("and the PGW-U's at Bearer Context instance 2");
        assert_eq!(pgw_u.teid, 0x0000_0099);
        let result = s5c_handler::handle_create_session_response(
            Some(&sgw_sess),
            0,
            &[],
            answer.cause,
            pgw_c.teid,
            pgw_u.teid,
            nextgcore_sgwcd::context::IpAddr {
                ipv4: pgw_u.ipv4_addr.map(Ipv4Addr::from),
                ipv6: None,
            },
        );
        assert!(
            matches!(result, s5c_handler::HandlerResult::SendPfcp),
            "{result:?}"
        );
        let sgw_sess = sgwc.sess_find_by_id(sgw_sess.id).unwrap();
        assert_eq!(
            sgw_sess.pgw_s5c_teid, 0x0000_1113,
            "the SGW-C stores this node's S5-C TEID, not 0"
        );

        // SGW-C -> PGW-C: the detach's Delete Session Request reaches this session.
        let dsr = s11_build::build_s5c_delete_session_request(&sgw_sess, 8)
            .unwrap()
            .encode();
        let dsr = decode_gtp(&dsr);
        assert_eq!(dsr.header.teid, Some(pgw_sess.smf_n4_teid));
        assert_eq!(parse_delete_session_request(&dsr).linked_ebi, Some(5));

        // SGW-C -> PGW-C: Modify Bearer Request, the S5/S8-U SGW F-TEID at instance 1.
        let mbr = s11_build::build_s5c_modify_bearer_request(&sgw_sess, 9)
            .unwrap()
            .encode();
        let mbr = parse_modify_bearer_request(&decode_gtp(&mbr));
        assert_eq!(
            mbr.bearer_contexts[0]
                .s4u_sgsn_f_teid
                .as_ref()
                .map(|f| f.teid),
            Some(sgw_s5u),
            "smfd reads the S5/S8-U SGW F-TEID sgwcd sends"
        );

        sgwc.ue_remove(ue.id);
        sgwc.set_s5c_address(None);
    }

    /// #1113 review: over S2b the ePDG's S2b-U F-TEID is instance 5 of the Create
    /// Session Request's Bearer Context (TS 29.274 Table 7.2.1-2). It was never read,
    /// so every S2b establishment off the wire lacked it.
    #[test]
    fn the_s2b_u_epdg_fteid_is_read_at_instance_5() {
        use nextgcore_gtp::v2::{Gtp2BearerContextIe, Gtp2BearerQosIe, Gtp2FTeidIe};
        let mut msg = decode_gtp(&s5c_csr(1, 0x0101, [0; 4]));
        msg.ies
            .retain(|ie| ie.ie_type != Gtp2IeType::BearerContext as u8);
        let mut bc = Gtp2BearerContextIe::new();
        bc.set_ebi(5);
        bc.set_bearer_qos(&Gtp2BearerQosIe::new(9, 0, 0, 0, 0));
        bc.set_fteid(5, &Gtp2FTeidIe::new_ipv4(31, 0x0e0d_0005, [10, 20, 0, 5]));
        msg.add_bearer_context(0, &bc);
        let req = parse_create_session_request(&msg).expect("parsed");
        let bc = &req.bearer_contexts[0];
        let epdg = bc.s2b_u_epdg_f_teid.as_ref().expect("instance 5 is read");
        assert_eq!(
            (epdg.teid, epdg.ipv4_addr),
            (0x0e0d_0005, Some(Ipv4Addr::new(10, 20, 0, 5)))
        );
        assert!(bc.s5u_sgw_f_teid.is_none(), "nothing at instance 2");
    }

    /// #1113 review, TS 29.274 Table 7.2.7-2: the S5/S8-U SGW F-TEID of a Modify
    /// Bearer Request is instance 1. Instance 0 is the S1-U eNodeB F-TEID, an S11 IE,
    /// and is never taken for the SGW's endpoint (it used to be, as a fallback). An
    /// SGW-C from before #1113 put it at instance 2, recognised by its interface type.
    #[test]
    fn the_modify_bearer_sgw_u_fteid_is_instance_1_never_the_enodebs_0() {
        use nextgcore_gtp::v2::{Gtp2BearerContextIe, Gtp2FTeidIe, Gtp2Header};
        let mbr = |instance: u8, iface: u8| {
            let mut msg = Gtp2Message::new(Gtp2Header::new(
                gtp2_message_type::MODIFY_BEARER_REQUEST,
                0x42,
                1,
            ));
            let mut bc = Gtp2BearerContextIe::new();
            bc.set_ebi(5);
            bc.set_fteid(
                instance,
                &Gtp2FTeidIe::new_ipv4(iface, 0x0505, [10, 0, 0, 5]),
            );
            msg.add_bearer_context(0, &bc);
            parse_modify_bearer_request(&msg).bearer_contexts[0]
                .s4u_sgsn_f_teid
                .as_ref()
                .map(|f| f.teid)
        };
        assert_eq!(mbr(1, 4), Some(0x0505), "instance 1");
        assert_eq!(
            mbr(0, 0),
            None,
            "the eNodeB's instance 0 is not the SGW's endpoint"
        );
        assert_eq!(mbr(2, 4), Some(0x0505), "a pre-#1113 SGW-C's instance 2");
        assert_eq!(
            mbr(2, 0),
            None,
            "instance 2 only with the S5/S8 SGW GTP-U type"
        );
    }

    // ================================================================
    // #52: the PGW-C role on the wire
    // ================================================================

    /// Build an S5/S8 Create Session Request the way sgwcd's builder does.
    fn s5c_csr(seq: u32, sgw_c_teid: u32, requested_paa: [u8; 4]) -> bytes::BytesMut {
        s5c_csr_with(seq, sgw_c_teid, requested_paa, 5, None)
    }

    /// [`s5c_csr`] for the default bearer `ebi`, with a Recovery IE when `recovery`.
    fn s5c_csr_with(
        seq: u32,
        sgw_c_teid: u32,
        requested_paa: [u8; 4],
        ebi: u8,
        recovery: Option<u8>,
    ) -> bytes::BytesMut {
        s5c_csr_full(
            seq,
            sgw_c_teid,
            requested_paa,
            ebi,
            recovery,
            &nextgcore_gtp::v2::Gtp2BearerQosIe::new(9, 0, 0, 0, 0),
            "internet",
        )
    }

    /// [`s5c_csr`] with the default bearer's Bearer QoS given (#1165).
    fn s5c_csr_with_qos(
        seq: u32,
        sgw_c_teid: u32,
        requested_paa: [u8; 4],
        bearer_qos: &nextgcore_gtp::v2::Gtp2BearerQosIe,
    ) -> bytes::BytesMut {
        s5c_csr_full(
            seq,
            sgw_c_teid,
            requested_paa,
            5,
            None,
            bearer_qos,
            "internet",
        )
    }

    /// [`s5c_csr`] to `apn`.
    fn s5c_csr_to(seq: u32, sgw_c_teid: u32, apn: &str) -> bytes::BytesMut {
        let qos = nextgcore_gtp::v2::Gtp2BearerQosIe::new(9, 0, 0, 0, 0);
        s5c_csr_full(seq, sgw_c_teid, [0; 4], 5, None, &qos, apn)
    }

    /// The Create Session Request of [`s5c_csr_with`] and [`s5c_csr_with_qos`].
    fn s5c_csr_full(
        seq: u32,
        sgw_c_teid: u32,
        requested_paa: [u8; 4],
        ebi: u8,
        recovery: Option<u8>,
        bearer_qos: &nextgcore_gtp::v2::Gtp2BearerQosIe,
        apn: &str,
    ) -> bytes::BytesMut {
        use nextgcore_gtp::v2::{
            Gtp2ApnIe, Gtp2BearerContextIe, Gtp2FTeidIe, Gtp2Header, Gtp2Message, Gtp2PaaIe,
            Gtp2RatTypeIe,
        };
        let mut msg = Gtp2Message::new(Gtp2Header::new(
            gtp2_message_type::CREATE_SESSION_REQUEST,
            0,
            seq,
        ));
        msg.add_ie(nextgcore_gtp::v2::ie::Gtp2Ie::from_slice(
            Gtp2IeType::Imsi as u8,
            0,
            &[0x09, 0x91, 0x07, 0x00, 0x00, 0x00, 0x00, 0x01],
        ));
        let mut buf = bytes::BytesMut::new();
        Gtp2RatTypeIe::new(6).encode(&mut buf, 0);
        let mut b = buf.freeze();
        msg.add_ie(nextgcore_gtp::v2::ie::Gtp2Ie::decode(&mut b).unwrap());
        msg.add_ie(Gtp2FTeidIe::new_ipv4(7, sgw_c_teid, [127, 0, 0, 1]).to_ie(0));
        // Serving Network and ULI: what sgwcd's relay actually sends since #52, and what
        // this handler requires for an E-UTRAN session. The fixture carried neither at
        // first and the handler answered `ConditionalIeMissing` — which is the handler
        // being right, and is how the missing relay in sgwcd was found.
        msg.add_ie(nextgcore_gtp::v2::ie::Gtp2Ie::from_slice(
            Gtp2IeType::ServingNetwork as u8,
            0,
            &[0x99, 0xf9, 0x07],
        ));
        msg.add_ie(nextgcore_gtp::v2::ie::Gtp2Ie::from_slice(
            Gtp2IeType::Uli as u8,
            0,
            &[
                0x18, 0x99, 0xf9, 0x07, 0x00, 0x01, 0x99, 0xf9, 0x07, 0x00, 0x00, 0x00, 0x01,
            ],
        ));
        let mut buf = bytes::BytesMut::new();
        Gtp2ApnIe::from_string(apn).encode(&mut buf, 0);
        let mut b = buf.freeze();
        msg.add_ie(nextgcore_gtp::v2::ie::Gtp2Ie::decode(&mut b).unwrap());
        // The PAA the SGW-C proposes. TS 23.401 §5.3.2.1 makes this a REQUEST, and the
        // test asserts it is NOT what comes back.
        msg.add_ie(Gtp2PaaIe::ipv4(requested_paa).to_ie(0));
        let mut bc = Gtp2BearerContextIe::new();
        bc.set_ebi(ebi);
        bc.set_bearer_qos(bearer_qos);
        bc.set_fteid(2, &Gtp2FTeidIe::new_ipv4(4, 0x0505_0505, [127, 0, 0, 1]));
        msg.add_bearer_context(0, &bc);
        if let Some(counter) = recovery {
            msg.add_ie(nextgcore_gtp::v2::ie::Gtp2Ie::from_slice(
                Gtp2IeType::Recovery as u8,
                0,
                &[counter],
            ));
        }
        msg.encode()
    }

    /// #52 criterion 2, over the wire: the PGW-C allocates the PDN Address itself.
    ///
    /// The SGW-C's request proposes `10.99.99.99`; the response must carry an address from
    /// this node's own pool instead, because TS 23.401 §5.3.2.1 makes allocation a PGW
    /// function. Before #52 nothing terminated S5/S8 at all, so no address was ever
    /// allocated anywhere in the deployment.
    #[tokio::test]
    async fn a_create_session_request_is_answered_with_an_address_this_node_allocated() {
        let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
        let _seeded = crate::context::SeededState::track();
        let _upf = crate::pfcp_path::stand_in::associated_upf().await;
        crate::context::smf_context_init(64, 256, 512);

        let server = crate::gtp_path::S5S8Server::open("127.0.0.1:0".parse().unwrap(), 3)
            .await
            .expect("bind");
        let sgw = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind sgw");

        const REQUESTED: [u8; 4] = [10, 99, 99, 99];
        sgw.send_to(&s5c_csr(0x77, 0x0A0A_0A0A, REQUESTED), server.local_addr())
            .await
            .expect("send csr");

        let mut buf = vec![0u8; 4096];
        let (len, _) =
            tokio::time::timeout(std::time::Duration::from_secs(3), sgw.recv_from(&mut buf))
                .await
                .expect("the PGW-C must answer")
                .expect("recv");
        let mut bytes = bytes::Bytes::copy_from_slice(&buf[..len]);
        let resp = nextgcore_gtp::v2::Gtp2Message::decode(&mut bytes).expect("decode");

        assert_eq!(
            resp.header.message_type,
            gtp2_message_type::CREATE_SESSION_RESPONSE
        );
        assert_eq!(
            resp.header.sequence_number, 0x77,
            "a triggered message echoes the request's sequence number"
        );
        assert_eq!(
            resp.get_ie(Gtp2IeType::Cause as u8, 0)
                .and_then(|ie| ie.value.first().copied()),
            Some(16),
            "the session must be accepted once the PGW-U is provisioned"
        );

        let paa = resp
            .get_ie(Gtp2IeType::Paa as u8, 0)
            .and_then(|ie| Gtp2PaaIe::decode(&ie.value).ok())
            .expect("the response must carry a PAA");
        let allocated = paa.ipv4_addr.expect("an IPv4 address");
        assert_ne!(
            allocated, REQUESTED,
            "the PGW must ALLOCATE an address, not echo the one the SGW-C proposed"
        );
        assert_eq!(
            allocated[0], 10,
            "the address must come from this node's own pool"
        );

        // APN-Restriction is mandatory in the response for an E-UTRAN session.
        assert!(
            resp.get_ie(Gtp2IeType::ApnRestriction as u8, 0).is_some(),
            "TS 29.274 Table 7.2.2-1 makes APN-Restriction present for E-UTRAN"
        );
        server.close();
    }

    /// #2666, TS 23.501 §5.10.3: no PDN connection where the configured policy requires
    /// integrity protection; another APN is served.
    #[tokio::test]
    async fn a_pdn_connection_that_needs_integrity_protection_is_refused_2666() {
        let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
        let _seeded = crate::context::SeededState::track();
        let _upf = crate::pfcp_path::stand_in::associated_upf().await;
        crate::context::smf_context_init(64, 256, 512);
        let server = crate::gtp_path::S5S8Server::open("127.0.0.1:0".parse().unwrap(), 3)
            .await
            .expect("bind");
        let sgw = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        for (seq, dnn, cause) in [(0x78, "internet", 68), (0x79, "ims", 16)] {
            let _configured = crate::tests::up_security::Configured::new(&format!(
                "[{{dnn: {dnn}, integrity: required, confidentiality: required}}]"
            ));
            let request = s5c_csr(seq, 0x0A0A_0A0B, [0; 4]);
            sgw.send_to(&request, server.local_addr()).await.unwrap();
            let mut buf = vec![0u8; 4096];
            let answer =
                tokio::time::timeout(std::time::Duration::from_secs(3), sgw.recv_from(&mut buf));
            let (len, _) = answer.await.expect("an answer").unwrap();
            let mut bytes = bytes::Bytes::copy_from_slice(&buf[..len]);
            let resp = nextgcore_gtp::v2::Gtp2Message::decode(&mut bytes).unwrap();
            let got = resp.get_ie(Gtp2IeType::Cause as u8, 0).unwrap().value[0];
            assert_eq!(got, cause, "{dnn} is protected");
        }
        server.close();
    }

    /// #2670: no PDN connection where a PDU session needs a secondary authentication; another
    /// APN is served.
    #[tokio::test]
    async fn a_pdn_connection_that_needs_an_authentication_is_refused_2670() {
        let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
        let _seeded = crate::context::SeededState::track();
        let _upf = crate::pfcp_path::stand_in::associated_upf().await;
        crate::context::smf_context_init(64, 256, 512);
        let server = crate::gtp_path::S5S8Server::open("127.0.0.1:0".parse().unwrap(), 3)
            .await
            .expect("bind");
        let sgw = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let nobody = "127.0.0.1:9".parse().unwrap();
        for (seq, set, cause) in [(0x7A, true, 92), (0x7B, false, 16)] {
            let _set = set.then(|| crate::tests::secondary_auth::Set::new("always", nobody));
            let request = s5c_csr(seq, 0x0A0A_0A0C, [0; 4]);
            sgw.send_to(&request, server.local_addr()).await.unwrap();
            let mut buf = vec![0u8; 4096];
            let answer =
                tokio::time::timeout(std::time::Duration::from_secs(3), sgw.recv_from(&mut buf));
            let (len, _) = answer.await.expect("an answer").unwrap();
            let mut bytes = bytes::Bytes::copy_from_slice(&buf[..len]);
            let resp = nextgcore_gtp::v2::Gtp2Message::decode(&mut bytes).unwrap();
            let got = resp.get_ie(Gtp2IeType::Cause as u8, 0).unwrap().value[0];
            assert_eq!(got, cause, "set: {set}");
        }
        server.close();
    }

    /// #2670: each DNN of the subscriber needs the authentication; the emergency one is served.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_emergency_pdn_connection_is_served_2670() {
        let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
        let _ambient = crate::context::AmbientRestore::new(&_state);
        let _seeded = crate::context::SeededState::track();
        let _upf = crate::pfcp_path::stand_in::associated_upf().await;
        crate::context::smf_context_init(64, 256, 512);
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let (udm, _, subscription, _) = crate::tests::subscription::udm_answering().await;
        *subscription.lock().unwrap() = crate::tests::subscription::configured(
            "*",
            serde_json::json!({ "secondaryAuth": true }),
        );
        let server = crate::gtp_path::S5S8Server::open("127.0.0.1:0".parse().unwrap(), 3)
            .await
            .expect("bind");
        let sgw = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        for (seq, apn, cause) in [(0x7C, "internet", 92), (0x7D, "sos", 16)] {
            let request = s5c_csr_to(seq, 0x0A0A_0A0D, apn);
            sgw.send_to(&request, server.local_addr()).await.unwrap();
            let mut buf = vec![0u8; 4096];
            let answer =
                tokio::time::timeout(std::time::Duration::from_secs(3), sgw.recv_from(&mut buf));
            let (len, _) = answer.await.expect("an answer").unwrap();
            let mut bytes = bytes::Bytes::copy_from_slice(&buf[..len]);
            let resp = nextgcore_gtp::v2::Gtp2Message::decode(&mut bytes).unwrap();
            let got = resp.get_ie(Gtp2IeType::Cause as u8, 0).unwrap().value[0];
            assert_eq!(got, cause, "{apn}");
        }
        server.close();
        drop(udm);
    }

    // ================================================================
    // #223: the EPS procedures, and the session model they act on
    // ================================================================

    /// #3258: a Create Session Request that the PGW-U does not fulfil leaves neither a
    /// session nor a UE behind.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_refused_pdn_connection_leaves_no_record_3258() {
        let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
        let _n4 = crate::pfcp_path::N4_TEST_LOCK.lock().await;
        crate::pfcp_path::clear_global_upf_for_test();
        crate::context::smf_context_init(64, 256, 512);
        let server = crate::gtp_path::S5S8Server::open("127.0.0.1:0".parse().unwrap(), 3)
            .await
            .expect("bind");
        let sgw = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let records = || {
            let ctx = crate::context::smf_self();
            let ctx = ctx.read().unwrap();
            (
                ctx.ue_count(),
                ctx.sess_count(),
                ctx.ipv4_pool.active_count(),
            )
        };
        let before = records();
        let mut csr = s5c_csr(0x32, 0x3258_0001, [10, 99, 99, 99]);
        // An IMSI of this test alone (see `establish_over_the_wire`).
        let imsi = csr
            .windows(8)
            .position(|w| w == [0x09, 0x91, 0x07, 0x00, 0x00, 0x00, 0x00, 0x01])
            .expect("the fixture's IMSI");
        csr[imsi + 7] = 0x32;
        sgw.send_to(&csr, server.local_addr()).await.unwrap();
        let mut buf = vec![0u8; 4096];
        let wait = std::time::Duration::from_secs(20);
        let (len, _) = tokio::time::timeout(wait, sgw.recv_from(&mut buf))
            .await
            .expect("an answer")
            .unwrap();
        let mut bytes = bytes::Bytes::copy_from_slice(&buf[..len]);
        let resp = nextgcore_gtp::v2::Gtp2Message::decode(&mut bytes).expect("decode");
        let cause = resp.get_ie(Gtp2IeType::Cause as u8, 0).unwrap().value[0];
        assert_eq!(cause, Gtp2Cause::RemotePeerNotResponding as u8);
        assert_eq!(records(), before);
    }

    /// Establish a session over the real wire and return `(server, sgw_socket, session)`.
    ///
    /// Shared by the #223 tests because all three procedures below act on a session that a
    /// Create Session Request established — which is the point: an EPS teardown or
    /// modification is only meaningful against a session this PGW-C actually holds.
    ///
    /// The caller MUST already hold `PROCESS_STATE_TEST_LOCK` and a stand-in UPF.
    async fn establish_over_the_wire(
        restart_counter: u8,
        imsi_last_octet: u8,
        sgw_c_teid: u32,
    ) -> (
        std::sync::Arc<crate::gtp_path::S5S8Server>,
        tokio::net::UdpSocket,
        crate::context::SmfSess,
    ) {
        crate::context::smf_context_init(64, 256, 512);
        let server =
            crate::gtp_path::S5S8Server::open("127.0.0.1:0".parse().unwrap(), restart_counter)
                .await
                .expect("bind");
        let sgw = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind sgw");

        let mut csr = s5c_csr(0x21, sgw_c_teid, [10, 99, 99, 99]);
        // A distinct IMSI per test: the session store is process-global, and two tests
        // sharing an IMSI would share a UE and each other's session list. `s5c_csr`'s IMSI
        // ends `...01`, so the last octet is overwritten. The value must stay distinct from
        // every other #223 test's and from `s5c_csr`'s own default.
        let imsi_pos = csr
            .windows(8)
            .position(|w| w == [0x09, 0x91, 0x07, 0x00, 0x00, 0x00, 0x00, 0x01])
            .expect("the fixture's IMSI is in the encoded request");
        csr[imsi_pos + 7] = imsi_last_octet;

        sgw.send_to(&csr, server.local_addr())
            .await
            .expect("send csr");
        let mut buf = vec![0u8; 4096];
        let (len, _) =
            tokio::time::timeout(std::time::Duration::from_secs(3), sgw.recv_from(&mut buf))
                .await
                .expect("the PGW-C must answer the establishment")
                .expect("recv");
        let mut bytes = bytes::Bytes::copy_from_slice(&buf[..len]);
        let resp = nextgcore_gtp::v2::Gtp2Message::decode(&mut bytes).expect("decode");
        assert_eq!(
            resp.get_ie(Gtp2IeType::Cause as u8, 0)
                .and_then(|ie| ie.value.first().copied()),
            Some(16),
            "the fixture depends on the establishment being accepted"
        );

        // The session as the CONTEXT holds it, found the way the wire finds it: by the TEID
        // this node advertised in the response's F-TEID.
        let advertised = resp
            .get_ie(Gtp2IeType::FTeid as u8, 1)
            .and_then(|ie| nextgcore_gtp::v2::Gtp2FTeidIe::decode(&ie.value).ok())
            .expect("the response carries the PGW's control F-TEID")
            .teid;
        let sess = session_for_teid(Some(advertised))
            .expect("the established session must be findable by the TEID it advertised");
        (server, sgw, sess)
    }

    /// #303: a Create Session Request activates the PGW-U's downlink toward the SGW's
    /// S5/S8-U F-TEID the request carried, before the response is sent.
    ///
    /// The fixture's Bearer Context names the SGW S5/S8-U endpoint TEID 0x0505_0505 at
    /// 127.0.0.1 (instance 2). Before #303 the establishment left the downlink FAR at
    /// BUFF and nothing ever activated it, because an initial attach is not followed by an
    /// S5 Modify Bearer -- so the real EPC's first ping went 100% lost at the PGW-U. The
    /// N4 Session Modification must carry Outer Header Creation GTP-U/UDP/IPv4
    /// (description 0x0100) to exactly that TEID and address.
    #[tokio::test]
    async fn a_create_session_activates_the_downlink_toward_the_sgw_s5u_endpoint() {
        let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
        let _seeded = crate::context::SeededState::track();
        let upf = crate::pfcp_path::stand_in::associated_upf().await;
        upf.clear_seen();
        // IMSI ...0x37 and SGW TEID 0x3700_0001 are this test's alone.
        let (server, _sgw, _sess) = establish_over_the_wire(3, 0x37, 0x3700_0001).await;

        let mut expected = vec![0x01, 0x00]; // GTP-U/UDP/IPv4
        expected.extend_from_slice(&0x0505_0505u32.to_be_bytes());
        expected.extend_from_slice(&[127, 0, 0, 1]);
        let mods = upf.modification_bodies();
        assert!(
            mods.iter().any(|body| body
                .windows(expected.len())
                .any(|w| w == expected.as_slice())),
            "an N4 Session Modification must point the downlink FAR at the SGW S5/S8-U \
             F-TEID 0x05050505 @ 127.0.0.1; {} modification(s) were sent",
            mods.len()
        );
        server.close();
    }

    /// #303: the Create Session Response carries the PGW-U's S5/S8-U F-TEID at
    /// instance 2 of Bearer Context Created (TS 29.274 Table 7.2.2-2), not instance 0,
    /// which is the S1-U SGW F-TEID's slot.
    #[tokio::test]
    async fn the_response_carries_the_pgw_s5u_fteid_at_instance_2() {
        let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
        let _seeded = crate::context::SeededState::track();
        let upf = crate::pfcp_path::stand_in::associated_upf().await;
        crate::context::smf_context_init(64, 256, 512);
        let server = crate::gtp_path::S5S8Server::open("127.0.0.1:0".parse().unwrap(), 3)
            .await
            .expect("bind");
        let sgw = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind sgw");
        let mut csr = s5c_csr(0x78, 0x3800_0001, [10, 99, 99, 99]);
        let imsi_pos = csr
            .windows(8)
            .position(|w| w == [0x09, 0x91, 0x07, 0x00, 0x00, 0x00, 0x00, 0x01])
            .expect("fixture IMSI");
        csr[imsi_pos + 7] = 0x38;
        sgw.send_to(&csr, server.local_addr())
            .await
            .expect("send csr");
        let mut buf = vec![0u8; 4096];
        let (len, _) =
            tokio::time::timeout(std::time::Duration::from_secs(3), sgw.recv_from(&mut buf))
                .await
                .expect("the PGW-C must answer")
                .expect("recv");
        let mut bytes = bytes::Bytes::copy_from_slice(&buf[..len]);
        let resp = nextgcore_gtp::v2::Gtp2Message::decode(&mut bytes).expect("decode");
        let bc = resp
            .bearer_context(0)
            .expect("bearer context decodes")
            .expect("Bearer Context Created present");
        let pgw_u = bc
            .fteid(2)
            .ok()
            .flatten()
            .expect("the S5/S8-U PGW F-TEID must be at instance 2");
        assert_eq!(pgw_u.teid, upf.upf_teid, "the PGW-U TEID the UPF allocated");
        assert_eq!(pgw_u.ipv4_addr, Some(upf.upf_ip), "and the PGW-U's address");
        assert!(
            bc.fteid(0).ok().flatten().is_none(),
            "instance 0 is the S1-U SGW F-TEID; the PGW must not put its endpoint there"
        );
        server.close();
    }

    /// #223: a Create Session Request STORES what it settled.
    ///
    /// This is the defect found while verifying #223 and not named in the issue.
    /// `sess_add_by_apn` returns a clone, and `create_session` mutated that clone —
    /// so the address, the SGW TEID, the AMBR and the bearer never reached the context.
    ///
    /// Asserted by reading the session back OUT of the context, positively, field by field:
    /// a test that only checked the response would have passed throughout the defect, which
    /// is exactly how it survived #52.
    #[tokio::test]
    async fn an_established_eps_session_is_stored_with_its_address_teid_and_bearer() {
        let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
        let _seeded = crate::context::SeededState::track();
        let _upf = crate::pfcp_path::stand_in::associated_upf().await;
        // IMSI ...0x31 and SGW TEID 0x3100_0001 are this test's alone — see the fixture.
        let (server, _sgw, sess) = establish_over_the_wire(3, 0x31, 0x3100_0001).await;

        assert_eq!(
            sess.sgw_s5c_teid, 0x3100_0001,
            "the stored session must carry the SGW's control TEID, or no later Delete Session \
             or Modify Bearer can be addressed to it"
        );
        let addr = sess
            .ipv4_addr
            .expect("the stored session must carry the PDN address this node allocated");
        assert_eq!(addr.octets()[0], 10, "and it comes from this node's pool");
        assert_eq!(
            sess.session_type,
            crate::context::PduSessionType::Ipv4,
            "the session type this PGW-C actually serves"
        );
        assert!(sess.epc, "sess_add_by_apn marks the EPS entry");

        // The bearer, which the modification and release paths look up by EBI.
        let ctx = crate::context::smf_self();
        let guard = ctx.read().expect("context");
        let bearer = guard
            .bearer_find_by_ebi(sess.id, 5)
            .expect("the accepted bearer context must be stored against the session");
        assert_eq!(
            bearer.pgw_s5u_teid, _upf.upf_teid,
            "the stored bearer must carry the PGW-U F-TEID the UPF allocated"
        );
        assert!(
            sess.bearer_ids.contains(&bearer.id),
            "and the session must link it, so the Modify Bearer path can enumerate it"
        );
        drop(guard);
        server.close();
    }

    /// #1165: the Create Session Request's Bearer QoS rates are kbit/s (TS 29.274 §8.15)
    /// and are stored in the bit/s `context::Qos` holds for N4 and N2; the Create Session
    /// Response codes them back in kbit/s. They were stored unconverted, so N4 and the
    /// EPS→5GS mapping read them 1000 times too low. A default bearer is non-GBR (TS
    /// 23.401 §4.7.2.1) and a conformant SGW sends zero rates for it; non-zero ones here
    /// are what make the unit observable at the boundary.
    #[tokio::test]
    async fn the_bearer_qos_rates_are_kbps_on_s5s8_and_bps_in_the_store() {
        let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
        let _seeded = crate::context::SeededState::track();
        let upf = crate::pfcp_path::stand_in::associated_upf().await;
        upf.clear_seen();
        crate::context::smf_context_init(64, 256, 512);
        let server = crate::gtp_path::S5S8Server::open("127.0.0.1:0".parse().unwrap(), 3)
            .await
            .expect("bind");
        let sgw = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind sgw");
        // kbit/s: MBR 128 / 256, GBR 64 / 96.
        let qos = nextgcore_gtp::v2::Gtp2BearerQosIe::new(9, 128, 256, 64, 96);
        let csr = s5c_csr_with_qos(0x79, 0x1165_0001, [10, 99, 99, 99], &qos);
        // #1221 review: and an APN-AMBR of 1000 / 2000 kbit/s (TS 29.274 §8.7), which
        // the session's QER enforces at the PGW-U.
        let mut csr = {
            let mut b = csr.freeze();
            let mut msg = nextgcore_gtp::v2::Gtp2Message::decode(&mut b).expect("fixture");
            let mut ambr = 1000u32.to_be_bytes().to_vec();
            ambr.extend_from_slice(&2000u32.to_be_bytes());
            msg.add_ie(nextgcore_gtp::v2::ie::Gtp2Ie::from_slice(
                Gtp2IeType::Ambr as u8,
                0,
                &ambr,
            ));
            msg.encode()
        };
        // IMSI ...0x7a is this test's alone (see `establish_over_the_wire`).
        let imsi_pos = csr
            .windows(8)
            .position(|w| w == [0x09, 0x91, 0x07, 0x00, 0x00, 0x00, 0x00, 0x01])
            .expect("fixture IMSI");
        csr[imsi_pos + 7] = 0x7a;
        sgw.send_to(&csr, server.local_addr())
            .await
            .expect("send csr");
        let mut buf = vec![0u8; 4096];
        let (len, _) =
            tokio::time::timeout(std::time::Duration::from_secs(3), sgw.recv_from(&mut buf))
                .await
                .expect("the PGW-C must answer")
                .expect("recv");
        let mut bytes = bytes::Bytes::copy_from_slice(&buf[..len]);
        let resp = nextgcore_gtp::v2::Gtp2Message::decode(&mut bytes).expect("decode");
        assert_eq!(
            resp.get_ie(Gtp2IeType::Cause as u8, 0)
                .and_then(|ie| ie.value.first().copied()),
            Some(16)
        );
        let sent = resp
            .bearer_context(0)
            .expect("bearer context decodes")
            .expect("Bearer Context Created present")
            .bearer_qos()
            .expect("Bearer QoS decodes")
            .expect("the response carries the bearer's QoS");
        assert_eq!(
            (sent.mbr_ul, sent.mbr_dl, sent.gbr_ul, sent.gbr_dl),
            (128, 256, 64, 96),
            "kbit/s on the wire, as received"
        );

        let advertised = resp
            .get_ie(Gtp2IeType::FTeid as u8, 1)
            .and_then(|ie| nextgcore_gtp::v2::Gtp2FTeidIe::decode(&ie.value).ok())
            .expect("the PGW's control F-TEID")
            .teid;
        let sess = session_for_teid(Some(advertised)).expect("the stored session");
        let bearer = crate::context::smf_self()
            .read()
            .expect("context")
            .bearer_find_by_ebi(sess.id, 5)
            .expect("the default bearer");
        assert_eq!(
            (
                bearer.qos.mbr_uplink,
                bearer.qos.mbr_downlink,
                bearer.qos.gbr_uplink,
                bearer.qos.gbr_downlink
            ),
            (128_000, 256_000, 64_000, 96_000),
            "bit/s in the store"
        );
        // #1221 review: the QER the PGW-U enforces. The session's QER carries the APN-AMBR
        // in kbit/s (TS 29.244 §8.2.8), converted from the bit/s the session holds. A
        // default bearer is Non-GBR (TS 23.401 §4.7.2.1), so its own MBR/GBR make no QER.
        assert_eq!(
            (sess.session_ambr.uplink, sess.session_ambr.downlink),
            (1_000_000, 2_000_000),
            "the APN-AMBR in bit/s in the store"
        );
        let mbr_ie = [
            0x00, 0x1a, 0x00, 0x0a, 0, 0, 0, 0x03, 0xe8, 0, 0, 0, 0x07, 0xd0,
        ];
        assert!(
            upf.establishment_bodies()
                .iter()
                .any(|b| b.windows(mbr_ie.len()).any(|w| w == mbr_ie)),
            "the session QER's MBR is 1000 / 2000 kbit/s"
        );
        server.close();
    }

    /// #223 criterion 2, the release half: `gsm_handler::handle_pdu_session_release_request`
    /// runs over a session the CONTEXT holds, and its mutation is observable there.
    ///
    /// The assertion is POSITIVE and on state only this path produces: `ngap_state ==
    /// DeleteTriggerUeRequested`, read back from the store by id. Asserting the absence of an
    /// error, or the arrival of a Delete Session Response, would both be satisfied by a
    /// version that never called the handler — which is the whole complaint of #223.
    ///
    /// Driven through `record_eps_release` rather than through the socket **because** the
    /// full procedure answers the SGW-C and calls `sess_remove` within one scheduler tick of
    /// the handler returning: an earlier version of this test polled the store from a spawned
    /// task and lost the race every time. `a_delete_session_request_tears_the_pdn_connection_down`
    /// below covers the wire half. The session here is a real one, established over the wire,
    /// so this is not a synthesised fixture.
    #[tokio::test]
    async fn a_delete_session_request_records_the_release_on_the_stored_session() {
        let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
        let _seeded = crate::context::SeededState::track();
        let _upf = crate::pfcp_path::stand_in::associated_upf().await;
        // IMSI ...0x35, SGW TEID 0x3500_0005: distinct from every other #223 test's.
        let (server, _sgw, mut sess) = establish_over_the_wire(8, 0x35, 0x3500_0005).await;

        assert_ne!(
            sess.ngap_state,
            crate::context::NgapState::DeleteTriggerUeRequested,
            "the fixture must start in a state the handler has to change, or this proves nothing"
        );

        let req = DeleteSessionRequest {
            linked_ebi: Some(5),
            ..Default::default()
        };
        assert!(
            record_eps_release(&mut sess, &req),
            "the 5GSM release handler must accept the default bearer as the session identity"
        );

        let stored = crate::context::smf_self()
            .read()
            .ok()
            .and_then(|c| c.sess_find_by_id(sess.id))
            .expect("the session is still held: the release is recorded before teardown");
        assert_eq!(
            stored.ngap_state,
            crate::context::NgapState::DeleteTriggerUeRequested,
            "handle_pdu_session_release_request's ONLY effect must reach the session the \
             CONTEXT holds — if this fails the handler was not called, or was called on a copy \
             nobody stored, which is the defect #223 was filed about"
        );
        assert_eq!(
            stored.psi, 0,
            "the EBI substituted for the PSI is an argument to the handler, not a change to \
             the session's identity"
        );
        server.close();
    }

    /// #223: the release is recorded even when the request omits the Linked EPS Bearer ID.
    ///
    /// The LBI is optional in a Delete Session Request (TS 29.274 §7.2.3 Table 7.2.3-1), so
    /// the session identity falls back to the stored default bearer's EBI. That matters
    /// because `handle_pdu_session_release_request` refuses identity 0, and an EPS session's
    /// `psi` IS 0 — so without the fallback a request with no LBI would be torn down with the
    /// release never recorded.
    ///
    /// Added after a revert pass showed the request-side parse and this fallback each covered
    /// for the other: removing either alone broke no test, because the sibling test above
    /// supplies an LBI and this path had none. Two halves, two tests.
    #[tokio::test]
    async fn a_delete_session_request_with_no_linked_ebi_still_records_the_release() {
        let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
        let _seeded = crate::context::SeededState::track();
        let _upf = crate::pfcp_path::stand_in::associated_upf().await;
        // IMSI ...0x37, SGW TEID 0x3700_0007: distinct from every other #223 test's.
        let (server, _sgw, mut sess) = establish_over_the_wire(11, 0x37, 0x3700_0007).await;

        // The distinguishing input: NO Linked EPS Bearer ID.
        let req = DeleteSessionRequest::default();
        assert_eq!(
            req.linked_ebi, None,
            "this test is about the LBI being absent"
        );
        assert!(
            record_eps_release(&mut sess, &req),
            "with no LBI the identity must fall back to the stored default bearer's EBI — \
             without it the 5GSM handler refuses psi 0 and the release goes unrecorded"
        );

        let stored = crate::context::smf_self()
            .read()
            .ok()
            .and_then(|c| c.sess_find_by_id(sess.id))
            .expect("the session is still held");
        assert_eq!(
            stored.ngap_state,
            crate::context::NgapState::DeleteTriggerUeRequested,
            "and the release reaches the STORED session, not a copy"
        );
        server.close();
    }

    /// #223 criterion 2, the wire half: a Delete Session Request is answered and the PDN
    /// connection is gone (TS 29.274 §7.2.3, TS 23.401 §5.4.4.1).
    ///
    /// Before #223 this message fell into the `ServiceNotSupported` arm, so a session this
    /// PGW-C had established could never be torn down by the SGW-C that established it.
    #[tokio::test]
    async fn a_delete_session_request_tears_the_pdn_connection_down() {
        let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
        let _seeded = crate::context::SeededState::track();
        let _upf = crate::pfcp_path::stand_in::associated_upf().await;
        // IMSI ...0x32, SGW TEID 0x3200_0002: distinct from every other #223 test's.
        let (server, sgw, sess) = establish_over_the_wire(4, 0x32, 0x3200_0002).await;
        let established_id = sess.id;

        let dsr = {
            use nextgcore_gtp::v2::{Gtp2Header, Gtp2Message};
            let mut msg = Gtp2Message::new(Gtp2Header::new(
                gtp2_message_type::DELETE_SESSION_REQUEST,
                // Addressed to the TEID this node advertised, which is how a real SGW-C
                // addresses it.
                sess.smf_n4_teid,
                0x22,
            ));
            // Linked EPS Bearer ID: the default bearer, whose removal takes the PDN
            // connection (TS 29.274 §7.2.3).
            msg.add_ie(nextgcore_gtp::v2::ie::Gtp2Ie::from_slice(
                Gtp2IeType::Ebi as u8,
                0,
                &[5],
            ));
            msg.encode()
        };
        sgw.send_to(&dsr, server.local_addr()).await.expect("send");

        let mut buf = vec![0u8; 4096];
        let (len, _) =
            tokio::time::timeout(std::time::Duration::from_secs(3), sgw.recv_from(&mut buf))
                .await
                .expect("the PGW-C must answer a Delete Session Request")
                .expect("recv");
        let mut bytes = bytes::Bytes::copy_from_slice(&buf[..len]);
        let resp = nextgcore_gtp::v2::Gtp2Message::decode(&mut bytes).expect("decode");

        assert_eq!(
            resp.header.message_type,
            gtp2_message_type::DELETE_SESSION_RESPONSE,
            "not Service not supported, which is what this answered before #223"
        );
        assert_eq!(
            resp.header.sequence_number, 0x22,
            "a triggered message echoes the request's sequence number"
        );
        assert_eq!(
            resp.get_ie(Gtp2IeType::Cause as u8, 0)
                .and_then(|ie| ie.value.first().copied()),
            Some(16),
            "Request accepted (TS 29.274 §8.4)"
        );

        assert!(
            crate::context::smf_self()
                .read()
                .ok()
                .and_then(|c| c.sess_find_by_id(established_id))
                .is_none(),
            "the PDN connection must be gone once the response is out: TS 23.401 §5.4.4.1 \
             makes removing the default bearer remove the whole connection"
        );
        server.close();
    }

    /// #223 criterion 2, the modification half: a Modify Bearer Request reaches
    /// `gsm_handler::handle_pdu_session_modification_request`, and both handlers' mutations
    /// are observable on the stored session and bearer.
    ///
    /// Positive assertions on state only this path can produce: the bearer's downlink
    /// endpoint becomes the one the SGW just sent, and `qos_flow_to_modify_list` carries the
    /// flow the 5GSM handler selected. The latter is the mutation criterion 2 names — it is
    /// `handle_pdu_session_modification_request`'s entire effect, and nothing else in this
    /// daemon writes it.
    #[tokio::test]
    async fn a_modify_bearer_request_repoints_the_bearer_and_records_the_modification() {
        let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
        let _seeded = crate::context::SeededState::track();
        let _upf = crate::pfcp_path::stand_in::associated_upf().await;
        // IMSI ...0x33, SGW TEID 0x3300_0003: distinct from every other #223 test's.
        let (server, sgw, sess) = establish_over_the_wire(5, 0x33, 0x3300_0003).await;

        // The endpoint the SGW relocates to. Deliberately different from the establishment's
        // `0x0505_0505` / 127.0.0.1, so "re-pointed" is distinguishable from "unchanged".
        const RELOCATED_TEID: u32 = 0x3300_5555;
        const RELOCATED_ADDR: [u8; 4] = [127, 0, 0, 2];

        let mbr = {
            use nextgcore_gtp::v2::{Gtp2BearerContextIe, Gtp2FTeidIe, Gtp2Header, Gtp2Message};
            let mut msg = Gtp2Message::new(Gtp2Header::new(
                gtp2_message_type::MODIFY_BEARER_REQUEST,
                sess.smf_n4_teid,
                0x23,
            ));
            let mut bc = Gtp2BearerContextIe::new();
            bc.set_ebi(5);
            // Instance 1: the S1-U/S4-U downlink endpoint in a Modify Bearer Request
            // (TS 29.274 Table 7.2.7-2).
            bc.set_fteid(1, &Gtp2FTeidIe::new_ipv4(4, RELOCATED_TEID, RELOCATED_ADDR));
            msg.add_bearer_context(0, &bc);
            msg.encode()
        };
        sgw.send_to(&mbr, server.local_addr()).await.expect("send");

        let mut buf = vec![0u8; 4096];
        let (len, _) =
            tokio::time::timeout(std::time::Duration::from_secs(3), sgw.recv_from(&mut buf))
                .await
                .expect("the PGW-C must answer a Modify Bearer Request")
                .expect("recv");
        let mut bytes = bytes::Bytes::copy_from_slice(&buf[..len]);
        let resp = nextgcore_gtp::v2::Gtp2Message::decode(&mut bytes).expect("decode");
        assert_eq!(
            resp.header.message_type,
            gtp2_message_type::MODIFY_BEARER_RESPONSE,
            "not Service not supported, which is what this answered before #223"
        );
        assert_eq!(resp.header.sequence_number, 0x23);
        assert_eq!(
            resp.get_ie(Gtp2IeType::Cause as u8, 0)
                .and_then(|ie| ie.value.first().copied()),
            Some(16),
        );

        let ctx = crate::context::smf_self();
        let guard = ctx.read().expect("context");
        let bearer = guard
            .bearer_find_by_ebi(sess.id, 5)
            .expect("the bearer survives a modification");
        assert_eq!(
            bearer.sgw_s5u_teid, RELOCATED_TEID,
            "handle_modify_bearer_request's endpoint update must reach the STORED bearer"
        );
        assert_eq!(
            bearer.sgw_s5u_ip.ipv4,
            Some(std::net::Ipv4Addr::from(RELOCATED_ADDR)),
            "and so must the address"
        );

        let stored = guard
            .sess_find_by_id(sess.id)
            .expect("the session survives a modification");
        assert_eq!(
            stored.qos_flow_to_modify_list,
            vec![bearer.id],
            "handle_pdu_session_modification_request's ONLY effect is this list; if it is \
             empty the 5GSM handler was not reached, and if it landed on a temporary the \
             context would not show it"
        );
        drop(guard);
        server.close();
    }

    /// #223, #619: a Bearer Resource Command is routed (TS 29.274 §7.2.5). This one
    /// names no bearer, and its TAD does not decode (a create-new-TFT announcing a
    /// packet filter it does not carry), so it asks for nothing the PGW-C can do. It is
    /// answered with a Bearer Resource Failure Indication, cause 98 "Syntactic error in
    /// the TAD operation", carrying the LBI and the PTI (Table 7.2.6-1). The default
    /// bearer is untouched. Before #619 the Flow QoS was written to the default bearer
    /// and nothing was answered, so the SGW-C's Command ran out its N3.
    #[tokio::test]
    async fn a_bearer_resource_command_asking_for_nothing_is_refused() {
        let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
        let _seeded = crate::context::SeededState::track();
        let _upf = crate::pfcp_path::stand_in::associated_upf().await;
        // IMSI ...0x34, SGW TEID 0x3400_0004: distinct from every other #223 test's.
        let (server, sgw, sess) = establish_over_the_wire(6, 0x34, 0x3400_0004).await;
        let brc = s5c_bearer_resource_command(
            0x8024,
            sess.smf_n4_teid,
            0,
            9,
            &[0x21, 0x01, 0x01],
            Some((9, [3_000, 7_000, 0, 0])),
        );
        sgw.send_to(&brc, server.local_addr()).await.expect("send");
        let (fi, _) = recv_type(&sgw, gtp2_message_type::BEARER_RESOURCE_FAILURE_INDICATION).await;
        assert_eq!(fi.header.sequence_number, 0x8024);
        assert_eq!(
            fi.get_ie(Gtp2IeType::Cause as u8, 0).map(|ie| ie.value[0]),
            Some(98)
        );
        assert_eq!(
            fi.get_ie(Gtp2IeType::Ebi as u8, 0).map(|ie| ie.value[0]),
            Some(5)
        );
        assert_eq!(
            fi.get_ie(Gtp2IeType::Pti as u8, 0).map(|ie| ie.value[0]),
            Some(9)
        );
        let default = crate::context::smf_self()
            .read()
            .unwrap()
            .bearer_find_by_ebi(sess.id, 5)
            .unwrap();
        assert_eq!(
            default.qos.mbr_uplink, 0,
            "the default bearer's QoS is untouched"
        );
        server.close();
    }

    /// #223: a session procedure for a TEID this PGW-C does not hold is answered with a
    /// cause, not dropped and not acted on.
    ///
    /// TS 29.274 §7.7. Asserted because the alternative — silence — leaves the SGW-C to
    /// expire T3 three times over a session that will never exist, and because `Option<u32>`
    /// TEID handling defaulted to 0 would otherwise match whichever session holds SEID 0.
    #[tokio::test]
    async fn a_delete_session_for_an_unknown_teid_is_answered_with_context_not_found() {
        let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
        crate::context::smf_context_init(64, 256, 512);
        let server = crate::gtp_path::S5S8Server::open("127.0.0.1:0".parse().unwrap(), 7)
            .await
            .expect("bind");
        let sgw = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind sgw");

        let dsr = {
            use nextgcore_gtp::v2::{Gtp2Header, Gtp2Message};
            // 0xDEAD_BEEF is no session's SEID in a context that was just initialised.
            Gtp2Message::new(Gtp2Header::new(
                gtp2_message_type::DELETE_SESSION_REQUEST,
                0xDEAD_BEEF,
                0x25,
            ))
            .encode()
        };
        sgw.send_to(&dsr, server.local_addr()).await.expect("send");

        let mut buf = vec![0u8; 4096];
        let (len, _) =
            tokio::time::timeout(std::time::Duration::from_secs(3), sgw.recv_from(&mut buf))
                .await
                .expect("an unknown TEID must still be ANSWERED")
                .expect("recv");
        let mut bytes = bytes::Bytes::copy_from_slice(&buf[..len]);
        let resp = nextgcore_gtp::v2::Gtp2Message::decode(&mut bytes).expect("decode");
        assert_eq!(
            resp.header.message_type,
            gtp2_message_type::DELETE_SESSION_RESPONSE
        );
        assert_eq!(resp.header.sequence_number, 0x25);
        assert_eq!(
            resp.get_ie(Gtp2IeType::Cause as u8, 0)
                .and_then(|ie| ie.value.first().copied()),
            Some(Gtp2Cause::ContextNotFound as u8),
            "TS 29.274 §7.7: Context not found, so the SGW-C stops rather than retrying"
        );
        server.close();
    }

    /// Flow QoS (§8.16) is not Bearer QoS (§8.15): 21 octets, no ARP.
    ///
    /// A unit guard on the decoder because the shared library models only Bearer QoS, and
    /// the first version of `decode_flow_qos` reused `Gtp2BearerQosIe::decode` — which reads
    /// the QCI out of the ARP octet and shifts every rate by one, producing plausible
    /// garbage rather than an error. This pins the octet layout directly.
    #[test]
    fn flow_qos_decodes_without_an_arp_octet() {
        let mut value = vec![7u8]; // QCI at octet 1, NOT an ARP byte
        for rate in [1_000u64, 2_000, 3_000, 4_000] {
            value.extend_from_slice(&rate.to_be_bytes()[3..8]);
        }
        assert_eq!(value.len(), 21, "TS 29.274 §8.16 is 21 octets");
        let qos = decode_flow_qos(&value).expect("a 21-octet Flow QoS decodes");
        assert_eq!(qos.qci, 7, "the QCI is the FIRST octet");
        assert_eq!(qos.ul_mbr, 1_000);
        assert_eq!(qos.dl_mbr, 2_000);
        assert_eq!(qos.ul_gbr, 3_000);
        assert_eq!(qos.dl_gbr, 4_000);

        assert!(
            decode_flow_qos(&value[..20]).is_none(),
            "a truncated IE must be reported as absent rather than decoded from short data"
        );
    }

    /// An Echo Request is answered with this node's Recovery (#52 criterion 3).
    #[tokio::test]
    async fn an_echo_request_is_answered_with_recovery() {
        let server = crate::gtp_path::S5S8Server::open("127.0.0.1:0".parse().unwrap(), 9)
            .await
            .expect("bind");
        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let echo = nextgcore_gtp::v2::Gtp2Message::echo_request(5);
        peer.send_to(&echo.encode(), server.local_addr())
            .await
            .expect("send");

        let mut buf = vec![0u8; 4096];
        let (len, _) =
            tokio::time::timeout(std::time::Duration::from_secs(2), peer.recv_from(&mut buf))
                .await
                .expect("the PGW-C must answer an Echo")
                .expect("recv");
        let mut bytes = bytes::Bytes::copy_from_slice(&buf[..len]);
        let resp = nextgcore_gtp::v2::Gtp2Message::decode(&mut bytes).expect("decode");
        assert_eq!(resp.header.message_type, gtp2_message_type::ECHO_RESPONSE);
        assert_eq!(resp.header.sequence_number, 5);
        assert_eq!(
            resp.get_ie(Gtp2IeType::Recovery as u8, 0)
                .and_then(|ie| ie.value.first().copied()),
            Some(9),
            "Recovery is mandatory in an Echo Response (TS 29.274 §7.1.2)"
        );
        server.close();
    }

    #[test]
    fn test_buffer_to_bcd() {
        // Test IMSI: 001010123456789
        let imsi = vec![0x00, 0x10, 0x10, 0x21, 0x43, 0x65, 0x87, 0x09];
        let bcd = buffer_to_bcd(&imsi);
        assert!(!bcd.is_empty());
    }

    #[test]
    fn test_handle_echo_request() {
        let recovery = handle_echo_request(5);
        assert_eq!(recovery, 5);
    }

    #[test]
    fn test_create_session_request_missing_imsi() {
        let mut sess = SmfSess::default();
        let mut smf_ue = SmfUe::new(1);
        let req = CreateSessionRequest::default();

        let result = handle_create_session_request(&mut sess, &mut smf_ue, &req, true, true);

        match result {
            CreateSessionResult::Rejected(cause) => {
                assert_eq!(cause, Gtp2Cause::ConditionalIeMissing);
            }
            _ => panic!("Expected rejection"),
        }
    }

    #[test]
    fn test_create_session_request_missing_teid() {
        let mut sess = SmfSess::default();
        let mut smf_ue = SmfUe::new(1);
        let req = CreateSessionRequest {
            imsi: vec![0x00, 0x10, 0x10],
            ..Default::default()
        };

        let result = handle_create_session_request(&mut sess, &mut smf_ue, &req, true, true);

        match result {
            CreateSessionResult::Rejected(cause) => {
                assert_eq!(cause, Gtp2Cause::MandatoryIeMissing);
            }
            _ => panic!("Expected rejection"),
        }
    }

    #[test]
    fn test_create_session_request_no_gx_peer() {
        let mut sess = SmfSess::default();
        let mut smf_ue = SmfUe::new(1);
        let req = CreateSessionRequest {
            imsi: vec![0x00, 0x10, 0x10],
            sender_f_teid: Some(FTeid::new_ipv4(
                gtp2_f_teid_interface::S5_S8_SGW_GTP_C,
                0x12345678,
                Ipv4Addr::new(192, 168, 1, 1),
            )),
            bearer_contexts: vec![BearerContextToCreate {
                ebi: 5,
                bearer_qos: Some(BearerQos::new(9, 1)),
                s5u_sgw_f_teid: Some(FTeid::new_ipv4(
                    gtp2_f_teid_interface::S5_S8_SGW_GTP_U,
                    0x12345679,
                    Ipv4Addr::new(192, 168, 1, 2),
                )),
                ..Default::default()
            }],
            paa: Some(Paa::ipv4(Ipv4Addr::new(10, 0, 0, 1))),
            serving_network: Some([0x00, 0x01, 0x01]),
            ..Default::default()
        };

        let result = handle_create_session_request(
            &mut sess,
            &mut smf_ue,
            &req,
            false, // No Gx peer
            true,
        );

        match result {
            CreateSessionResult::Rejected(cause) => {
                assert_eq!(cause, Gtp2Cause::RemotePeerNotResponding);
            }
            _ => panic!("Expected rejection"),
        }
    }

    #[test]
    fn test_delete_session_request_no_gx_peer() {
        let sess = SmfSess::default();
        let req = DeleteSessionRequest::default();

        let result = handle_delete_session_request(&sess, &req, false, true);

        match result {
            DeleteSessionResult::Rejected(cause) => {
                assert_eq!(cause, Gtp2Cause::RemotePeerNotResponding);
            }
            _ => panic!("Expected rejection"),
        }
    }

    #[test]
    fn test_delete_session_request_accepted() {
        let sess = SmfSess::default();
        let req = DeleteSessionRequest::default();

        let result = handle_delete_session_request(&sess, &req, true, true);

        match result {
            DeleteSessionResult::Accepted => {}
            _ => panic!("Expected acceptance"),
        }
    }

    #[test]
    fn test_modify_bearer_request_no_modification() {
        let mut sess = SmfSess::default();
        let mut bearers: Vec<SmfBearer> = vec![];
        let req = ModifyBearerRequest::default();

        let result = handle_modify_bearer_request(&mut sess, &mut bearers, &req);

        match result {
            ModifyBearerResult::NoModification { sgw_relocation } => {
                assert!(!sgw_relocation);
            }
            _ => panic!("Expected no modification"),
        }
    }

    #[test]
    fn test_modify_bearer_request_sgw_relocation() {
        let mut sess = SmfSess::default();
        let mut bearers: Vec<SmfBearer> = vec![];
        let req = ModifyBearerRequest {
            sender_f_teid: Some(FTeid::new_ipv4(
                gtp2_f_teid_interface::S5_S8_SGW_GTP_C,
                0x12345678,
                Ipv4Addr::new(192, 168, 1, 1),
            )),
            ..Default::default()
        };

        let result = handle_modify_bearer_request(&mut sess, &mut bearers, &req);

        match result {
            ModifyBearerResult::NoModification { sgw_relocation } => {
                assert!(sgw_relocation);
                assert_eq!(sess.sgw_s5c_teid, 0x12345678);
            }
            _ => panic!("Expected no modification with SGW relocation"),
        }
    }

    #[test]
    fn test_create_bearer_response_rejected() {
        let sess = SmfSess::default();
        let mut bearer = SmfBearer::new(1, 1);
        let rsp = CreateBearerResponse {
            cause: Gtp2Cause::ContextNotFound,
            bearer_context: None,
        };

        let result = handle_create_bearer_response(&sess, &mut bearer, &rsp);

        match result {
            CreateBearerResponseResult::Rejected { bearer_id } => {
                assert_eq!(bearer_id, 1);
            }
            _ => panic!("Expected rejection"),
        }
    }

    #[test]
    fn test_update_bearer_response_accepted() {
        let sess = SmfSess::default();
        let rsp = UpdateBearerResponse {
            cause: Gtp2Cause::RequestAccepted,
            bearer_context: Some(BearerContextUpdated {
                ebi: 5,
                cause: Gtp2Cause::RequestAccepted,
            }),
        };

        let result = handle_update_bearer_response(&sess, 1, &rsp, true, false);

        match result {
            UpdateBearerResponseResult::Accepted {
                bearer_id,
                tft_update,
                qos_update,
            } => {
                assert_eq!(bearer_id, 1);
                assert!(tft_update);
                assert!(!qos_update);
            }
            _ => panic!("Expected acceptance"),
        }
    }

    #[test]
    fn test_delete_bearer_response_default_bearer() {
        let sess = SmfSess::default();
        let rsp = DeleteBearerResponse {
            cause: Gtp2Cause::RequestAccepted,
            linked_ebi: Some(5),
            bearer_context: None,
        };

        let result = handle_delete_bearer_response(&sess, 1, &rsp);

        match result {
            DeleteBearerResponseResult::DefaultBearerDeleted => {}
            _ => panic!("Expected default bearer deleted"),
        }
    }

    #[test]
    fn test_delete_bearer_response_dedicated_bearer() {
        let sess = SmfSess::default();
        let rsp = DeleteBearerResponse {
            cause: Gtp2Cause::RequestAccepted,
            linked_ebi: None,
            bearer_context: Some(BearerContextDeleted {
                ebi: 6,
                cause: Gtp2Cause::RequestAccepted,
            }),
        };

        let result = handle_delete_bearer_response(&sess, 1, &rsp);

        match result {
            DeleteBearerResponseResult::DedicatedBearerDeleted { bearer_id } => {
                assert_eq!(bearer_id, 1);
            }
            _ => panic!("Expected dedicated bearer deleted"),
        }
    }

    #[test]
    fn test_flow_qos_default() {
        let qos = FlowQos::default();
        assert_eq!(qos.qci, 0);
        assert_eq!(qos.ul_mbr, 0);
        assert_eq!(qos.dl_mbr, 0);
    }

    use crate::gtp_build::gtp2_f_teid_interface;

    // ================================================================
    // #619: dedicated EPS bearer activation by the PGW-C
    // ================================================================

    const VOICE_DL: &str = "permit out 17 from 198.51.100.7 5004 to assigned";
    const VOICE_UL: &str = "permit out 17 from 198.51.100.7 5004 to assigned 6000";
    /// The SGW's S5/S8-U F-TEID for the dedicated bearer, in the stand-in's answer.
    const SGW_DEDICATED_S5U_TEID: u32 = 0x0606_0606;

    fn voice_rule() -> crate::eps_bearer::LocalPccRule {
        use crate::eps_bearer::{Arp, BitRates, Direction, LocalFlow, LocalPccRule};
        LocalPccRule {
            name: "voice".into(),
            apn: Some("INTERNET".into()),
            qci: 1,
            arp: Arp {
                priority_level: 2,
                pre_emption_capability: false,
                pre_emption_vulnerability: true,
            },
            mbr: BitRates {
                uplink: 128_000,
                downlink: 128_000,
            },
            gbr: BitRates {
                uplink: 64_000,
                downlink: 64_000,
            },
            flows: vec![
                LocalFlow {
                    direction: Direction::Downlink,
                    description: VOICE_DL.into(),
                },
                LocalFlow {
                    direction: Direction::Uplink,
                    description: VOICE_UL.into(),
                },
            ],
        }
    }

    /// Addresses the SGW-C's Initial messages at `port` until dropped (TS 29.274
    /// §4.2.1.1: port 2123 in production, an ephemeral one in a test). Hold
    /// [`crate::context::PROCESS_STATE_TEST_LOCK`] for as long as it lives.
    struct SgwPortGuard;
    impl SgwPortGuard {
        fn set(port: u16) -> Self {
            crate::gtp_path::set_sgw_port_for_test(Some(port));
            SgwPortGuard
        }
    }
    impl Drop for SgwPortGuard {
        fn drop(&mut self) {
            crate::gtp_path::set_sgw_port_for_test(None);
        }
    }

    /// The next GTPv2-C message on `sock` of type `msg_type`, with its sender.
    async fn recv_type(
        sock: &tokio::net::UdpSocket,
        msg_type: u8,
    ) -> (nextgcore_gtp::v2::Gtp2Message, std::net::SocketAddr) {
        // Longer than T3 of the bearer requests (15 s), so a lost datagram is sent again.
        let end = tokio::time::Instant::now() + std::time::Duration::from_secs(20);
        let mut others = Vec::new();
        let mut buf = vec![0u8; 4096];
        loop {
            let (len, from) = tokio::time::timeout_at(end, sock.recv_from(&mut buf))
                .await
                .unwrap_or_else(|_| {
                    panic!("no message type {msg_type} arrived, but the types {others:?}")
                })
                .expect("recv");
            let mut b = bytes::Bytes::copy_from_slice(&buf[..len]);
            let msg = nextgcore_gtp::v2::Gtp2Message::decode(&mut b).expect("decode");
            if msg.header.message_type == msg_type {
                return (msg, from);
            }
            others.push(msg.header.message_type);
        }
    }

    /// A Create Bearer Response as an SGW-C sends it on S5/S8 (TS 29.274 Table 7.2.4-2):
    /// the SGW's S5/S8-U F-TEID at instance 2 and the PGW's echoed at instance 3.
    fn s5c_create_bearer_response(
        seq: u32,
        pgw_c_teid: u32,
        ebi: u8,
        cause: u8,
        pgw_s5u: Option<nextgcore_gtp::v2::Gtp2FTeidIe>,
    ) -> bytes::BytesMut {
        use nextgcore_gtp::v2::{
            Gtp2BearerContextIe, Gtp2CauseIe, Gtp2FTeidIe, Gtp2Header, Gtp2Message,
        };
        let mut msg = Gtp2Message::new(Gtp2Header::new(
            gtp2_message_type::CREATE_BEARER_RESPONSE,
            pgw_c_teid,
            seq,
        ));
        msg.add_ie(Gtp2CauseIe::new(cause).to_ie(0));
        let mut bc = Gtp2BearerContextIe::new();
        bc.set_ebi(ebi);
        bc.set_cause(&Gtp2CauseIe::new(cause));
        bc.set_fteid(
            2,
            &Gtp2FTeidIe::new_ipv4(4, SGW_DEDICATED_S5U_TEID, [127, 0, 0, 1]),
        );
        if let Some(p) = pgw_s5u {
            bc.set_fteid(3, &p);
        }
        msg.add_bearer_context(0, &bc);
        msg.encode()
    }

    /// `needle` occurs in one of `bodies`.
    fn sent(bodies: &[Vec<u8>], needle: &[u8]) -> bool {
        bodies
            .iter()
            .any(|b| b.windows(needle.len()).any(|w| w == needle))
    }

    /// PFCP PDR ID IE (type 56) with `id`.
    fn pdr_id_ie(id: u16) -> Vec<u8> {
        let mut v = vec![0x00, 0x38, 0x00, 0x02];
        v.extend_from_slice(&id.to_be_bytes());
        v
    }

    /// PFCP FAR ID IE (type 108) with `id`.
    fn far_id_ie(id: u32) -> Vec<u8> {
        let mut v = vec![0x00, 0x6c, 0x00, 0x04];
        v.extend_from_slice(&id.to_be_bytes());
        v
    }

    /// The stored bearer with `ebi` on `sess_id`, polled until present (or `None`).
    async fn stored_bearer(sess_id: u64, ebi: u8) -> Option<crate::context::SmfBearer> {
        for _ in 0..400 {
            let found = crate::context::smf_self()
                .read()
                .ok()
                .and_then(|c| c.bearer_find_by_ebi(sess_id, ebi));
            if found.is_some() {
                return found;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        None
    }

    /// #619: a local PCC rule becomes a dedicated EPS bearer over S5/S8 and at the PGW-U.
    ///
    /// The stand-in SGW-C establishes a PDN connection to APN `internet` and then gets a
    /// Create Bearer Request carrying everything TS 29.274 Table 7.2.3-1 asks for. It
    /// answers EBI 6. The PGW-C stores the bearer and its filters, and installs the uplink
    /// on the UPF-chosen F-TEID the request advertised, and the downlink toward the SGW's
    /// per-bearer S5/S8-U F-TEID on the TFT's downlink filter.
    #[tokio::test]
    async fn a_local_pcc_rule_is_activated_as_a_dedicated_bearer_over_s5s8() {
        use nextgcore_gtp::v2::{Gtp2BearerQosIe, Gtp2FTeidIe};
        let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
        let _seeded = crate::context::SeededState::track();
        let upf = crate::pfcp_path::stand_in::associated_upf().await;
        crate::context::smf_context_init(64, 256, 512);
        let server = crate::gtp_path::S5S8Server::open("127.0.0.1:0".parse().unwrap(), 3)
            .await
            .expect("bind");
        server.set_local_pcc_rules(vec![voice_rule()]);
        // The SGW-C's GTP-C port, where an Initial message goes (TS 29.274 §4.2.1.1), and
        // the ephemeral port its Create Session Request leaves from: a different one, so
        // the Create Bearer Request must be addressed to the first.
        let sgw = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind sgw");
        let _port = SgwPortGuard::set(sgw.local_addr().unwrap().port());
        let csr_src = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind csr source");
        upf.clear_seen();

        let mut csr = s5c_csr(0x61, 0x6100_0001, [10, 99, 99, 99]);
        let imsi_pos = csr
            .windows(8)
            .position(|w| w == [0x09, 0x91, 0x07, 0x00, 0x00, 0x00, 0x00, 0x01])
            .expect("IMSI");
        csr[imsi_pos + 7] = 0x61;
        csr_src
            .send_to(&csr, server.local_addr())
            .await
            .expect("send");
        let (csresp, _) = recv_type(&csr_src, gtp2_message_type::CREATE_SESSION_RESPONSE).await;
        let pgw_c_teid = csresp
            .get_ie(Gtp2IeType::FTeid as u8, 1)
            .and_then(|ie| Gtp2FTeidIe::decode(&ie.value).ok())
            .expect("PGW S5/S8-C F-TEID")
            .teid;
        let sess = session_for_teid(Some(pgw_c_teid)).expect("the session");

        // The Create Bearer Request.
        let (cbr, from) = recv_type(&sgw, gtp2_message_type::CREATE_BEARER_REQUEST).await;
        assert_eq!(from, server.local_addr());
        assert_eq!(
            cbr.header.teid,
            Some(0x6100_0001),
            "addressed to the SGW-C's S5/S8-C TEID"
        );
        assert_eq!(
            cbr.get_ie(Gtp2IeType::Ebi as u8, 0).map(|ie| ie.value[0]),
            Some(5),
            "the Linked EPS Bearer ID is the default bearer's"
        );
        assert!(
            cbr.get_ie(Gtp2IeType::Pti as u8, 0).is_none(),
            "no PTI: the network asked, not the UE"
        );
        let bc = cbr.bearer_context(0).unwrap().expect("Bearer Context");
        assert_eq!(
            bc.ebi().unwrap(),
            0,
            "TS 29.274 §7.2.3: the PGW sends EBI 0"
        );
        assert!(
            bc.fteid(0).unwrap().is_none(),
            "instance 0 is the S1-U SGW F-TEID's slot"
        );
        let pgw_u = bc
            .fteid(1)
            .unwrap()
            .expect("the S5/S8-U PGW F-TEID at instance 1 (Table 7.2.3-2)");
        assert_eq!(pgw_u.interface_type, 5, "S5/S8 PGW GTP-U");
        assert_eq!(
            pgw_u.teid,
            crate::pfcp_path::stand_in::N3_STAND_IN_TEID,
            "the F-TEID the PGW-U chose for the bearer's uplink PDR"
        );
        let qos: Gtp2BearerQosIe = bc.bearer_qos().unwrap().expect("Bearer QoS");
        assert_eq!((qos.qci, qos.pl, qos.pvi), (1, 2, true));
        assert_eq!(
            (qos.mbr_ul, qos.gbr_ul, qos.gbr_dl),
            (128, 64, 64),
            "kbit/s on the wire"
        );
        let tft = crate::eps_tft::decode(
            &bc.get_ie(Gtp2IeType::BearerTft as u8, 0)
                .expect("Bearer TFT")
                .value,
        )
        .expect("a TFT the UE can decode");
        assert_eq!(tft.operation, crate::eps_tft::op::CREATE_NEW_TFT);
        assert_eq!(
            tft.filters
                .iter()
                .map(|f| (f.direction, f.flow_description.as_str()))
                .collect::<Vec<_>>(),
            vec![
                (crate::context::FlowDirection::DownlinkOnly, VOICE_DL),
                (crate::context::FlowDirection::UplinkOnly, VOICE_UL),
            ]
        );

        // The uplink was installed BEFORE the request, on that F-TEID.
        let mods = upf.modification_bodies();
        assert!(
            sent(&mods, &pdr_id_ie(0x61)),
            "Create PDR 0x61 (the bearer's S5/S8-U uplink)"
        );

        sgw.send_to(
            &s5c_create_bearer_response(cbr.header.sequence_number, pgw_c_teid, 6, 16, Some(pgw_u)),
            server.local_addr(),
        )
        .await
        .expect("send");

        let bearer = stored_bearer(sess.id, 6)
            .await
            .expect("the bearer is stored under the EBI the MME assigned");
        assert_eq!(bearer.sgw_s5u_teid, SGW_DEDICATED_S5U_TEID);
        assert_eq!(bearer.qos.gbr_downlink, 64_000, "bit/s in the store");
        assert_eq!(bearer.pf_ids.len(), 2, "both packet filters stored");
        assert_eq!(bearer.pcc_rule_name.as_deref(), Some("voice"));

        // The downlink: FAR 0x81 toward the SGW's per-bearer tunnel, PDR 0x81 on the
        // TFT's downlink filter.
        for _ in 0..200 {
            if sent(&upf.modification_bodies(), &far_id_ie(0x81)) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        let mods = upf.modification_bodies();
        let mut ohc = vec![0x01, 0x00];
        ohc.extend_from_slice(&SGW_DEDICATED_S5U_TEID.to_be_bytes());
        ohc.extend_from_slice(&[127, 0, 0, 1]);
        let dl = mods
            .iter()
            .find(|b| sent(std::slice::from_ref(b), &far_id_ie(0x81)))
            .expect("Create FAR 0x81");
        assert!(
            sent(std::slice::from_ref(dl), &ohc),
            "OHC to the SGW's TEID"
        );
        assert!(
            sent(std::slice::from_ref(dl), &pdr_id_ie(0x81)),
            "Create PDR 0x81"
        );
        assert!(
            sent(std::slice::from_ref(dl), VOICE_DL.as_bytes()),
            "the DL PDR's SDF filter is the TFT's downlink filter"
        );
        assert!(
            !sent(std::slice::from_ref(dl), VOICE_UL.as_bytes()),
            "an uplink-only filter is not a downlink SDF filter"
        );
        assert_eq!(
            server.outstanding().await,
            0,
            "the response closed the request"
        );
        server.close();
    }

    /// #619: a refused Create Bearer leaves no bearer in the store and no rule at the PGW-U.
    #[tokio::test]
    async fn a_refused_create_bearer_removes_the_bearer_and_its_uplink() {
        let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
        let _seeded = crate::context::SeededState::track();
        let upf = crate::pfcp_path::stand_in::associated_upf().await;
        crate::context::smf_context_init(64, 256, 512);
        let server = crate::gtp_path::S5S8Server::open("127.0.0.1:0".parse().unwrap(), 3)
            .await
            .expect("bind");
        server.set_local_pcc_rules(vec![voice_rule()]);
        let sgw = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind sgw");
        let _port = SgwPortGuard::set(sgw.local_addr().unwrap().port());
        let mut csr = s5c_csr(0x62, 0x6200_0001, [10, 99, 99, 99]);
        let imsi_pos = csr
            .windows(8)
            .position(|w| w == [0x09, 0x91, 0x07, 0x00, 0x00, 0x00, 0x00, 0x01])
            .expect("IMSI");
        csr[imsi_pos + 7] = 0x62;
        sgw.send_to(&csr, server.local_addr()).await.expect("send");
        let (csresp, _) = recv_type(&sgw, gtp2_message_type::CREATE_SESSION_RESPONSE).await;
        let pgw_c_teid = csresp
            .get_ie(Gtp2IeType::FTeid as u8, 1)
            .and_then(|ie| nextgcore_gtp::v2::Gtp2FTeidIe::decode(&ie.value).ok())
            .unwrap()
            .teid;
        let sess = session_for_teid(Some(pgw_c_teid)).unwrap();
        let (cbr, _) = recv_type(&sgw, gtp2_message_type::CREATE_BEARER_REQUEST).await;
        upf.clear_seen();
        // 73: No resources available, as an MME answers when the UE refuses.
        sgw.send_to(
            &s5c_create_bearer_response(cbr.header.sequence_number, pgw_c_teid, 6, 73, None),
            server.local_addr(),
        )
        .await
        .expect("send");

        let mut removed = false;
        for _ in 0..400 {
            let mut remove_pdr = vec![0x00, 0x0f, 0x00, 0x06];
            remove_pdr.extend_from_slice(&pdr_id_ie(0x61));
            if sent(&upf.modification_bodies(), &remove_pdr) {
                removed = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert!(
            removed,
            "Remove PDR 0x61: the uplink installed for the refused bearer"
        );
        let held = crate::context::smf_self()
            .read()
            .unwrap()
            .sess_find_by_id(sess.id)
            .unwrap()
            .bearer_ids
            .len();
        assert_eq!(held, 1, "only the default bearer is left");
        assert!(
            !sent(&upf.modification_bodies(), &far_id_ie(0x81)),
            "no downlink for a refused bearer"
        );
        server.close();
    }

    /// A second local rule for the same APN as [`voice_rule`], on other ports.
    fn video_rule() -> crate::eps_bearer::LocalPccRule {
        let mut rule = voice_rule();
        rule.name = "video".into();
        rule.qci = 2;
        for f in rule.flows.iter_mut() {
            f.description = f.description.replace("5004", "5006");
        }
        rule
    }

    /// A PDN connection established over S5/S8 with `rules` configured, from a stand-in
    /// SGW-C whose GTP-C port is `sgw`. Returns the server, the SGW socket, its port
    /// guard, the session and the PGW's S5/S8-C TEID.
    async fn pdn_with_local_rules(
        tag: u8,
        rules: Vec<crate::eps_bearer::LocalPccRule>,
    ) -> (
        std::sync::Arc<crate::gtp_path::S5S8Server>,
        tokio::net::UdpSocket,
        SgwPortGuard,
        crate::context::SmfSess,
        u32,
    ) {
        crate::context::smf_context_init(64, 256, 512);
        let server = crate::gtp_path::S5S8Server::open("127.0.0.1:0".parse().unwrap(), 3)
            .await
            .expect("bind");
        server.set_local_pcc_rules(rules);
        let sgw = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind sgw");
        let port = SgwPortGuard::set(sgw.local_addr().unwrap().port());
        let sgw_teid = u32::from(tag) << 24 | 0x0001;
        let mut csr = s5c_csr(u32::from(tag), sgw_teid, [10, 99, 99, 99]);
        let imsi_pos = csr
            .windows(8)
            .position(|w| w == [0x09, 0x91, 0x07, 0x00, 0x00, 0x00, 0x00, 0x01])
            .expect("IMSI");
        csr[imsi_pos + 7] = tag;
        sgw.send_to(&csr, server.local_addr()).await.expect("send");
        let (csresp, _) = recv_type(&sgw, gtp2_message_type::CREATE_SESSION_RESPONSE).await;
        let pgw_c_teid = csresp
            .get_ie(Gtp2IeType::FTeid as u8, 1)
            .and_then(|ie| nextgcore_gtp::v2::Gtp2FTeidIe::decode(&ie.value).ok())
            .unwrap()
            .teid;
        let sess = session_for_teid(Some(pgw_c_teid)).unwrap();
        (server, sgw, port, sess, pgw_c_teid)
    }

    /// Wait until `done` holds for the stand-in UPF's modification bodies.
    async fn upf_until(
        upf: &crate::pfcp_path::stand_in::StandInUpf,
        done: impl Fn(&[Vec<u8>]) -> bool,
    ) -> bool {
        for _ in 0..400 {
            if done(&upf.modification_bodies()) {
                return true;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        false
    }

    /// #1182 review: two dedicated bearers on one PDN connection get distinct rule
    /// indexes, so their PGW-U rules (UL PDR/QER 0x60+k, DL PDR/FAR 0x80+k) do not
    /// collide.
    #[tokio::test]
    async fn two_dedicated_bearers_on_one_pdn_connection_get_distinct_rules() {
        let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
        let _seeded = crate::context::SeededState::track();
        let upf = crate::pfcp_path::stand_in::associated_upf().await;
        upf.clear_seen();
        let (server, sgw, _port, sess, pgw_c_teid) =
            pdn_with_local_rules(0x64, vec![voice_rule(), video_rule()]).await;
        for ebi in [6u8, 7] {
            let (cbr, _) = recv_type(&sgw, gtp2_message_type::CREATE_BEARER_REQUEST).await;
            let pgw_u = cbr.bearer_context(0).unwrap().unwrap().fteid(1).unwrap();
            sgw.send_to(
                &s5c_create_bearer_response(cbr.header.sequence_number, pgw_c_teid, ebi, 16, pgw_u),
                server.local_addr(),
            )
            .await
            .expect("send");
            stored_bearer(sess.id, ebi).await.expect("stored");
        }
        assert!(
            upf_until(&upf, |m| sent(m, &far_id_ie(0x82))).await,
            "the second bearer's downlink"
        );
        let mods = upf.modification_bodies();
        for id in [0x61u16, 0x62, 0x81, 0x82] {
            assert!(sent(&mods, &pdr_id_ie(id)), "PDR {id:#x}");
        }
        let k: Vec<u8> = {
            let handle = crate::context::smf_self();
            let ctx = handle.read().unwrap();
            [6u8, 7]
                .iter()
                .map(|e| ctx.bearer_find_by_ebi(sess.id, *e).unwrap().eps_rule_index)
                .collect()
        };
        assert_eq!(k, vec![1, 2], "distinct rule indexes");
        server.close();
    }

    /// #1293, TS 24.301 §6.4.2.4 d) 2): two local rules of two flows each on one PDN
    /// connection give two Create Bearer Requests whose TFTs share no packet filter
    /// precedence. Before, both were numbered 0, 1, and the UE deleted the first
    /// bearer's filters (and so the bearer) when the second arrived.
    #[tokio::test]
    async fn two_local_rules_get_filter_precedences_unique_on_the_pdn_connection() {
        let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
        let _seeded = crate::context::SeededState::track();
        let _upf = crate::pfcp_path::stand_in::associated_upf().await;
        let (server, sgw, _port, sess, pgw_c_teid) =
            pdn_with_local_rules(0x6d, vec![voice_rule(), video_rule()]).await;
        let mut per_bearer: Vec<Vec<u8>> = Vec::new();
        for ebi in [6u8, 7] {
            let (cbr, _) = recv_type(&sgw, gtp2_message_type::CREATE_BEARER_REQUEST).await;
            let bc = cbr.bearer_context(0).unwrap().unwrap();
            let tft = crate::eps_tft::decode(
                &bc.get_ie(Gtp2IeType::BearerTft as u8, 0)
                    .expect("Bearer TFT")
                    .value,
            )
            .expect("a TFT the UE can decode");
            per_bearer.push(tft.filters.iter().map(|f| f.precedence).collect());
            let pgw_u = bc.fteid(1).unwrap();
            sgw.send_to(
                &s5c_create_bearer_response(cbr.header.sequence_number, pgw_c_teid, ebi, 16, pgw_u),
                server.local_addr(),
            )
            .await
            .expect("send");
            stored_bearer(sess.id, ebi).await.expect("stored");
        }
        // The first rule keeps its 0, 1; the second, asking for 0, 1 as well, gets
        // the next free ones in the same order.
        assert_eq!(per_bearer, vec![vec![0, 1], vec![2, 3]]);
        // And they are what the PGW-C holds for the bearers.
        let stored: Vec<u8> = {
            let handle = crate::context::smf_self();
            let ctx = handle.read().unwrap();
            let mut p: Vec<u8> = [6u8, 7]
                .iter()
                .flat_map(|e| ctx.bearer_find_by_ebi(sess.id, *e).unwrap().pf_ids)
                .filter_map(|id| ctx.pf_find_by_id(id))
                .map(|pf| pf.precedence)
                .collect();
            p.sort_unstable();
            p
        };
        assert_eq!(stored, vec![0, 1, 2, 3]);
        server.close();
    }

    /// #1182 review, TS 23.401 §5.4.4.1: a bearer the SGW-C accepted but the PGW-U could
    /// not carry (its downlink install refused) is deleted at the SGW-C too.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_dedicated_bearer_whose_downlink_fails_is_deleted_at_the_sgw() {
        let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
        let _seeded = crate::context::SeededState::track();
        let upf = crate::pfcp_path::stand_in::associated_upf().await;
        let (server, sgw, _port, sess, pgw_c_teid) =
            pdn_with_local_rules(0x65, vec![voice_rule()]).await;
        let (cbr, _) = recv_type(&sgw, gtp2_message_type::CREATE_BEARER_REQUEST).await;
        upf.reject_modification(1);
        sgw.send_to(
            &s5c_create_bearer_response(cbr.header.sequence_number, pgw_c_teid, 6, 16, None),
            server.local_addr(),
        )
        .await
        .expect("send");
        let (dbr, _) = recv_type(&sgw, gtp2_message_type::DELETE_BEARER_REQUEST).await;
        assert_eq!(dbr.header.teid, Some(0x6500_0001));
        assert_eq!(
            dbr.get_ie(Gtp2IeType::Ebi as u8, 1).map(|ie| ie.value[0]),
            Some(6),
            "the dedicated bearer, at instance 1 (Table 7.2.9.2-1)"
        );
        assert!(stored_bearer(sess.id, 6).await.is_none(), "removed here");
        server.close();
    }

    /// #1182 review: an EBI the PGW-C already holds for another bearer of the PDN
    /// connection is not kept, and the bearer the SGW-C accepted under it is deleted there.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_dedicated_bearer_under_a_taken_ebi_is_deleted_at_the_sgw() {
        let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
        let _seeded = crate::context::SeededState::track();
        let upf = crate::pfcp_path::stand_in::associated_upf().await;
        upf.clear_seen();
        let (server, sgw, _port, sess, pgw_c_teid) =
            pdn_with_local_rules(0x66, vec![voice_rule(), video_rule()]).await;
        for _ in 0..2 {
            let (cbr, _) = recv_type(&sgw, gtp2_message_type::CREATE_BEARER_REQUEST).await;
            sgw.send_to(
                &s5c_create_bearer_response(cbr.header.sequence_number, pgw_c_teid, 6, 16, None),
                server.local_addr(),
            )
            .await
            .expect("send");
            stored_bearer(sess.id, 6)
                .await
                .expect("the first holds EBI 6");
        }
        let (dbr, _) = recv_type(&sgw, gtp2_message_type::DELETE_BEARER_REQUEST).await;
        assert_eq!(
            dbr.get_ie(Gtp2IeType::Ebi as u8, 1).map(|ie| ie.value[0]),
            Some(6)
        );
        let mut remove_pdr = vec![0x00, 0x0f, 0x00, 0x06];
        remove_pdr.extend_from_slice(&pdr_id_ie(0x62));
        assert!(
            upf_until(&upf, |m| sent(m, &remove_pdr)).await,
            "the second bearer's uplink is removed"
        );
        let held = crate::context::smf_self()
            .read()
            .unwrap()
            .sess_find_by_id(sess.id)
            .unwrap()
            .bearer_ids
            .len();
        assert_eq!(held, 2, "the default and the first dedicated bearer");
        server.close();
    }

    /// #1182 review, TS 23.401 §5.4.4.2: the MME's Delete Bearer Command for a dedicated
    /// bearer is answered with a Delete Bearer Request under the Command's sequence number;
    /// once the SGW-C accepts, the bearer and its PGW-U rules go. A Command naming no
    /// dedicated bearer gets a Delete Bearer Failure Indication, "Context not found".
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_delete_bearer_command_deletes_the_dedicated_bearer() {
        let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
        let _seeded = crate::context::SeededState::track();
        let upf = crate::pfcp_path::stand_in::associated_upf().await;
        let (server, sgw, _port, sess, pgw_c_teid) =
            pdn_with_local_rules(0x67, vec![voice_rule()]).await;
        let (cbr, _) = recv_type(&sgw, gtp2_message_type::CREATE_BEARER_REQUEST).await;
        sgw.send_to(
            &s5c_create_bearer_response(cbr.header.sequence_number, pgw_c_teid, 6, 16, None),
            server.local_addr(),
        )
        .await
        .expect("send");
        stored_bearer(sess.id, 6).await.expect("EBI 6 active");
        assert!(upf_until(&upf, |m| sent(m, &far_id_ie(0x81))).await);
        upf.clear_seen();

        let dbc = |seq: u32, ebi: u8| {
            use nextgcore_gtp::v2::{Gtp2BearerContextIe, Gtp2Header, Gtp2Message};
            let mut m = Gtp2Message::new(Gtp2Header::new(
                gtp2_message_type::DELETE_BEARER_COMMAND,
                pgw_c_teid,
                seq,
            ));
            let mut bc = Gtp2BearerContextIe::new();
            bc.set_ebi(ebi);
            m.add_bearer_context(0, &bc);
            m.encode()
        };
        // An EBI the PDN connection does not hold.
        sgw.send_to(&dbc(0x8009, 9), server.local_addr())
            .await
            .expect("send");
        let (fi, _) = recv_type(&sgw, gtp2_message_type::DELETE_BEARER_FAILURE_INDICATION).await;
        assert_eq!(fi.header.sequence_number, 0x8009);
        assert_eq!(
            fi.get_ie(Gtp2IeType::Cause as u8, 0).map(|ie| ie.value[0]),
            Some(64)
        );

        sgw.send_to(&dbc(0x8006, 6), server.local_addr())
            .await
            .expect("send");
        let (dbr, _) = recv_type(&sgw, gtp2_message_type::DELETE_BEARER_REQUEST).await;
        assert_eq!(
            dbr.header.sequence_number, 0x8006,
            "the Command's Triggered message (TS 29.274 §7.6)"
        );
        assert_eq!(dbr.header.teid, Some(0x6700_0001));
        assert_eq!(
            dbr.get_ie(Gtp2IeType::Ebi as u8, 1).map(|ie| ie.value[0]),
            Some(6)
        );
        assert!(
            stored_bearer(sess.id, 6).await.is_some(),
            "kept until the SGW-C answers"
        );
        let rsp = {
            use nextgcore_gtp::v2::{Gtp2BearerContextIe, Gtp2CauseIe, Gtp2Header, Gtp2Message};
            let mut m = Gtp2Message::new(Gtp2Header::new(
                gtp2_message_type::DELETE_BEARER_RESPONSE,
                pgw_c_teid,
                0x8006,
            ));
            m.add_ie(Gtp2CauseIe::new(16).to_ie(0));
            let mut bc = Gtp2BearerContextIe::new();
            bc.set_ebi(6);
            bc.set_cause(&Gtp2CauseIe::new(16));
            m.add_bearer_context(0, &bc);
            m.encode()
        };
        sgw.send_to(&rsp, server.local_addr()).await.expect("send");
        let mut remove_far = vec![0x00, 0x10, 0x00, 0x08];
        remove_far.extend_from_slice(&far_id_ie(0x81));
        assert!(
            upf_until(&upf, |m| sent(m, &remove_far)).await,
            "Remove FAR 0x81 (and its PDRs) at the PGW-U"
        );
        let mut remove_ul = vec![0x00, 0x0f, 0x00, 0x06];
        remove_ul.extend_from_slice(&pdr_id_ie(0x61));
        assert!(
            sent(&upf.modification_bodies(), &remove_ul),
            "Remove PDR 0x61"
        );
        let held = crate::context::smf_self()
            .read()
            .unwrap()
            .sess_find_by_id(sess.id)
            .unwrap()
            .bearer_ids
            .len();
        assert_eq!(held, 1, "only the default bearer is left");
        assert_eq!(server.outstanding().await, 0);
        server.close();
    }

    /// #619 follow-up (#1293 PR): a second Delete Bearer Command, under its own sequence
    /// number, for a bearer whose Delete Bearer Request is still in flight is answered,
    /// with a Delete Bearer Failure Indication cause #101 "Collision with network
    /// initiated request" (TS 29.274 §7.2.17.2, Table 8.4-1). Before, it got nothing.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_second_delete_bearer_command_for_a_bearer_being_deleted_is_answered() {
        let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
        let _seeded = crate::context::SeededState::track();
        let _upf = crate::pfcp_path::stand_in::associated_upf().await;
        let (server, sgw, _port, sess, pgw_c_teid) =
            pdn_with_local_rules(0x6e, vec![voice_rule()]).await;
        let (cbr, _) = recv_type(&sgw, gtp2_message_type::CREATE_BEARER_REQUEST).await;
        sgw.send_to(
            &s5c_create_bearer_response(cbr.header.sequence_number, pgw_c_teid, 6, 16, None),
            server.local_addr(),
        )
        .await
        .expect("send");
        stored_bearer(sess.id, 6).await.expect("EBI 6 active");
        let dbc = |seq: u32, ebi: u8| {
            use nextgcore_gtp::v2::{Gtp2BearerContextIe, Gtp2Header, Gtp2Message};
            let mut m = Gtp2Message::new(Gtp2Header::new(
                gtp2_message_type::DELETE_BEARER_COMMAND,
                pgw_c_teid,
                seq,
            ));
            let mut bc = Gtp2BearerContextIe::new();
            bc.set_ebi(ebi);
            m.add_bearer_context(0, &bc);
            m.encode()
        };
        sgw.send_to(&dbc(0x8016, 6), server.local_addr())
            .await
            .expect("send");
        let (dbr, _) = recv_type(&sgw, gtp2_message_type::DELETE_BEARER_REQUEST).await;
        assert_eq!(dbr.header.sequence_number, 0x8016);
        // Not answered yet: the bearer is being deleted. A second Command for it.
        sgw.send_to(&dbc(0x8017, 6), server.local_addr())
            .await
            .expect("send");
        let (fi, _) = recv_type(&sgw, gtp2_message_type::DELETE_BEARER_FAILURE_INDICATION).await;
        assert_eq!(
            fi.header.sequence_number, 0x8017,
            "under the second Command's"
        );
        assert_eq!(fi.header.teid, Some(0x6e00_0001));
        assert_eq!(
            fi.get_ie(Gtp2IeType::Cause as u8, 0).map(|ie| ie.value[0]),
            Some(101),
            "Collision with network initiated request"
        );
        let bc = fi.bearer_context(0).unwrap().expect("Bearer Context");
        assert_eq!(bc.ebi().ok(), Some(6));
        assert_eq!(
            bc.get_ie(Gtp2IeType::Cause as u8, 0).map(|ie| ie.value[0]),
            Some(101)
        );
        assert!(stored_bearer(sess.id, 6).await.is_some(), "still held");
        server.close();
    }

    /// #1182 review: a Delete Bearer Response that refuses one of two bearers (cause 17,
    /// the second Bearer Context refused) keeps that bearer and its PGW-U rules; and a
    /// dedicated bearer this PGW-C did not create (no rule index of its own) is refused
    /// in a Failure Indication, not dropped from the store alone.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_delete_bearer_command_keeps_the_bearers_the_answer_refuses() {
        let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
        let _seeded = crate::context::SeededState::track();
        let upf = crate::pfcp_path::stand_in::associated_upf().await;
        let (server, sgw, _port, sess, pgw_c_teid) =
            pdn_with_local_rules(0x6a, vec![voice_rule(), video_rule()]).await;
        for ebi in [6u8, 7] {
            let (cbr, _) = recv_type(&sgw, gtp2_message_type::CREATE_BEARER_REQUEST).await;
            sgw.send_to(
                &s5c_create_bearer_response(cbr.header.sequence_number, pgw_c_teid, ebi, 16, None),
                server.local_addr(),
            )
            .await
            .expect("send");
            stored_bearer(sess.id, ebi).await.expect("active");
        }
        assert!(upf_until(&upf, |m| sent(m, &far_id_ie(0x82))).await);
        upf.clear_seen();
        let dbc = {
            use nextgcore_gtp::v2::{Gtp2BearerContextIe, Gtp2Header, Gtp2Message};
            let mut m = Gtp2Message::new(Gtp2Header::new(
                gtp2_message_type::DELETE_BEARER_COMMAND,
                pgw_c_teid,
                0x8106,
            ));
            for ebi in [6u8, 7] {
                let mut bc = Gtp2BearerContextIe::new();
                bc.set_ebi(ebi);
                m.add_bearer_context(0, &bc);
            }
            m.encode()
        };
        sgw.send_to(&dbc, server.local_addr()).await.expect("send");
        let (dbr, _) = recv_type(&sgw, gtp2_message_type::DELETE_BEARER_REQUEST).await;
        assert_eq!(
            dbr.get_ies(Gtp2IeType::Ebi as u8).len(),
            2,
            "both bearers asked for"
        );
        let rsp = {
            use nextgcore_gtp::v2::{Gtp2BearerContextIe, Gtp2CauseIe, Gtp2Header, Gtp2Message};
            let mut m = Gtp2Message::new(Gtp2Header::new(
                gtp2_message_type::DELETE_BEARER_RESPONSE,
                pgw_c_teid,
                0x8106,
            ));
            m.add_ie(Gtp2CauseIe::new(17).to_ie(0));
            for (ebi, cause) in [(6u8, 16u8), (7, 88)] {
                let mut bc = Gtp2BearerContextIe::new();
                bc.set_ebi(ebi);
                bc.set_cause(&Gtp2CauseIe::new(cause));
                m.add_bearer_context(0, &bc);
            }
            m.encode()
        };
        sgw.send_to(&rsp, server.local_addr()).await.expect("send");
        let remove_far = |id: u32| {
            let mut v = vec![0x00, 0x10, 0x00, 0x08];
            v.extend_from_slice(&far_id_ie(id));
            v
        };
        let far81 = remove_far(0x81);
        assert!(upf_until(&upf, |m| sent(m, &far81)).await, "EBI 6 removed");
        assert!(
            !sent(&upf.modification_bodies(), &remove_far(0x82)),
            "EBI 7's rules stay"
        );
        assert!(stored_bearer(sess.id, 7).await.is_some(), "EBI 7 stays");

        // A dedicated bearer without a rule index of this module's.
        let foreign = {
            let handle = crate::context::smf_self();
            let ctx = handle.read().unwrap();
            let mut b = ctx.bearer_add(sess.id).unwrap();
            b.ebi = 9;
            b.qfi = 9;
            ctx.bearer_update(&b);
            b.id
        };
        let dbc9 = {
            use nextgcore_gtp::v2::{Gtp2BearerContextIe, Gtp2Header, Gtp2Message};
            let mut m = Gtp2Message::new(Gtp2Header::new(
                gtp2_message_type::DELETE_BEARER_COMMAND,
                pgw_c_teid,
                0x8109,
            ));
            let mut bc = Gtp2BearerContextIe::new();
            bc.set_ebi(9);
            m.add_bearer_context(0, &bc);
            m.encode()
        };
        sgw.send_to(&dbc9, server.local_addr()).await.expect("send");
        let (fi, _) = recv_type(&sgw, gtp2_message_type::DELETE_BEARER_FAILURE_INDICATION).await;
        assert_eq!(fi.header.sequence_number, 0x8109);
        assert!(
            crate::context::smf_self()
                .read()
                .unwrap()
                .bearer_find_by_id(foreign)
                .is_some(),
            "refused, not dropped from the store alone"
        );
        server.close();
    }

    /// #619: a Bearer Resource Command asking for new packet filters with a Flow QoS gets
    /// a Create Bearer Request under the COMMAND's sequence number, carrying its PTI
    /// (TS 29.274 §7.6, TS 23.401 §5.4.5). A retransmitted Command does not start a second
    /// bearer.
    #[tokio::test]
    async fn a_bearer_resource_command_is_answered_with_a_create_bearer_request() {
        let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
        let _seeded = crate::context::SeededState::track();
        let _upf = crate::pfcp_path::stand_in::associated_upf().await;
        let (server, sgw, sess) = establish_over_the_wire(7, 0x63, 0x6300_0001).await;
        let upf = _upf;

        const CMD_SEQ: u32 = 0x4242;
        let brc = {
            use nextgcore_gtp::v2::{Gtp2Header, Gtp2Message};
            let mut msg = Gtp2Message::new(Gtp2Header::new(
                gtp2_message_type::BEARER_RESOURCE_COMMAND,
                sess.smf_n4_teid,
                CMD_SEQ,
            ));
            msg.add_ie(nextgcore_gtp::v2::ie::Gtp2Ie::from_slice(
                Gtp2IeType::Ebi as u8,
                0,
                &[5],
            ));
            msg.add_ie(nextgcore_gtp::v2::ie::Gtp2Ie::from_slice(
                Gtp2IeType::Pti as u8,
                0,
                &[7],
            ));
            let tad = crate::eps_tft::encode(
                crate::eps_tft::op::CREATE_NEW_TFT,
                &[crate::eps_tft::PacketFilter {
                    direction: crate::context::FlowDirection::Bidirectional,
                    identifier: 1,
                    precedence: 0,
                    flow_description: VOICE_DL.into(),
                }],
            )
            .unwrap();
            msg.add_ie(nextgcore_gtp::v2::ie::Gtp2Ie::from_slice(
                Gtp2IeType::Tad as u8,
                0,
                &tad,
            ));
            let mut flow_qos = vec![1u8];
            for kbps in [96u64, 96, 32, 48] {
                flow_qos.extend_from_slice(&kbps.to_be_bytes()[3..8]);
            }
            msg.add_ie(nextgcore_gtp::v2::ie::Gtp2Ie::from_slice(
                Gtp2IeType::FlowQos as u8,
                0,
                &flow_qos,
            ));
            msg.encode()
        };
        sgw.send_to(&brc, server.local_addr()).await.expect("send");
        let (cbr, _) = recv_type(&sgw, gtp2_message_type::CREATE_BEARER_REQUEST).await;
        assert_eq!(
            cbr.header.sequence_number, CMD_SEQ,
            "the triggered request carries the Command's sequence number"
        );
        assert_eq!(
            cbr.get_ie(Gtp2IeType::Pti as u8, 0).map(|ie| ie.value[0]),
            Some(7),
            "and the UE's PTI"
        );
        // #1165: kbit/s on S5/S8 both ways, and in the QER's GBR (TS 29.244 §8.2.9),
        // from the bit/s the bearer holds.
        let q = cbr
            .bearer_context(0)
            .expect("decodes")
            .expect("a bearer context")
            .bearer_qos()
            .expect("decodes")
            .expect("a Bearer QoS");
        assert_eq!((q.mbr_ul, q.mbr_dl, q.gbr_ul, q.gbr_dl), (96, 96, 32, 48));
        let gbr_ie = [0x00, 0x1b, 0x00, 0x0a, 0, 0, 0, 0, 32, 0, 0, 0, 0, 48];
        assert!(
            upf.modification_bodies()
                .iter()
                .any(|b| b.windows(gbr_ie.len()).any(|w| w == gbr_ie)),
            "the bearer's QER carries GBR 32/48 kbit/s"
        );

        // A retransmission of the Command must not be served again.
        sgw.send_to(&brc, server.local_addr()).await.expect("send");
        let mut buf = vec![0u8; 4096];
        let second = tokio::time::timeout(
            std::time::Duration::from_millis(400),
            sgw.recv_from(&mut buf),
        )
        .await;
        assert!(
            second.is_err(),
            "a retransmitted Command produced another message: a second bearer"
        );

        let pgw_c_teid = sess.smf_n4_teid;
        sgw.send_to(
            &s5c_create_bearer_response(CMD_SEQ, pgw_c_teid, 7, 16, None),
            server.local_addr(),
        )
        .await
        .expect("send");
        let bearer = stored_bearer(sess.id, 7).await.expect("EBI 7 stored");
        assert_eq!(
            (
                bearer.qos.index,
                bearer.qos.gbr_uplink,
                bearer.qos.gbr_downlink
            ),
            (1, 32_000, 48_000),
            "the Flow QoS the UE asked for, in bit/s"
        );

        // A late retransmission, after the procedure has finished, within the SGW-C's
        // retransmission window: still the same Command, still not served again.
        let sgw_addr = sgw.local_addr().unwrap();
        for _ in 0..400 {
            if server.command_ended(sgw_addr, CMD_SEQ) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert!(
            server.command_ended(sgw_addr, CMD_SEQ),
            "the procedure ended"
        );
        sgw.send_to(&brc, server.local_addr()).await.expect("send");
        let late = tokio::time::timeout(
            std::time::Duration::from_millis(400),
            sgw.recv_from(&mut buf),
        )
        .await;
        assert!(
            late.is_err(),
            "a late retransmission of the Command started a second bearer"
        );
        assert_eq!(server.outstanding().await, 0);
        server.close();
    }

    /// #1296 review: a Bearer Resource Command adding a filter to EBI 6 and, while its
    /// Update Bearer Request is unanswered, a second Command asking for a new bearer.
    /// Both ask for precedence 2, which no stored filter uses. The first one's added
    /// filter is not in the store until the SGW-C accepts it, so before the
    /// per-PDN-connection allocator the second also got 2. It now gets 3.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_in_flight_commands_precedence_is_not_handed_out_twice() {
        let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
        let _seeded = crate::context::SeededState::track();
        let upf = crate::pfcp_path::stand_in::associated_upf().await;
        let (server, sgw, _port, sess, pgw_c_teid) = pdn_with_voice_bearer(0x6f, &upf).await;
        let filter = |prec: u8, flow: &str| crate::eps_tft::PacketFilter {
            direction: crate::context::FlowDirection::Bidirectional,
            identifier: 1,
            precedence: prec,
            flow_description: flow.into(),
        };
        let add = crate::eps_tft::encode(
            crate::eps_tft::op::ADD_PACKET_FILTERS,
            &[filter(
                2,
                "permit out 17 from 198.51.100.7 5030 to assigned",
            )],
        )
        .unwrap();
        sgw.send_to(
            &s5c_bearer_resource_command(0x5101, pgw_c_teid, 6, 9, &add, None),
            server.local_addr(),
        )
        .await
        .expect("send");
        let (ubr, _) = recv_type(&sgw, gtp2_message_type::UPDATE_BEARER_REQUEST).await;
        let precedences = |m: &nextgcore_gtp::v2::Gtp2Message| -> Vec<u8> {
            let bc = m.bearer_context(0).unwrap().unwrap();
            crate::eps_tft::decode(&bc.get_ie(Gtp2IeType::BearerTft as u8, 0).unwrap().value)
                .unwrap()
                .filters
                .iter()
                .map(|f| f.precedence)
                .collect()
        };
        assert_eq!(precedences(&ubr), vec![2], "the add keeps its free 2");

        let new = crate::eps_tft::encode(
            crate::eps_tft::op::CREATE_NEW_TFT,
            &[filter(
                2,
                "permit out 17 from 198.51.100.7 5040 to assigned",
            )],
        )
        .unwrap();
        sgw.send_to(
            &s5c_bearer_resource_command(
                0x5102,
                pgw_c_teid,
                0,
                10,
                &new,
                Some((1, [96, 96, 32, 32])),
            ),
            server.local_addr(),
        )
        .await
        .expect("send");
        let (cbr, _) = recv_type(&sgw, gtp2_message_type::CREATE_BEARER_REQUEST).await;
        assert_eq!(
            precedences(&cbr),
            vec![3],
            "2 is held by the in-flight Command on EBI 6"
        );

        // Both accepted: the PDN connection holds no precedence twice.
        sgw.send_to(
            &s5c_bearer_answer(
                gtp2_message_type::UPDATE_BEARER_RESPONSE,
                ubr.header.sequence_number,
                pgw_c_teid,
                6,
                16,
            ),
            server.local_addr(),
        )
        .await
        .expect("send");
        sgw.send_to(
            &s5c_create_bearer_response(cbr.header.sequence_number, pgw_c_teid, 7, 16, None),
            server.local_addr(),
        )
        .await
        .expect("send");
        stored_bearer(sess.id, 7).await.expect("EBI 7 stored");
        let mut all = Vec::new();
        for _ in 0..400 {
            all = {
                let handle = crate::context::smf_self();
                let ctx = handle.read().unwrap();
                let s = ctx.sess_find_by_id(sess.id).unwrap();
                s.bearer_ids
                    .iter()
                    .filter_map(|&id| ctx.bearer_find_by_id(id))
                    .flat_map(|b| b.pf_ids)
                    .filter_map(|id| ctx.pf_find_by_id(id))
                    .map(|pf| pf.precedence)
                    .collect::<Vec<u8>>()
            };
            if all.len() == 4 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        all.sort_unstable();
        assert_eq!(all, vec![0, 1, 2, 3]);
        server.close();
    }

    /// #1307 review: lock order. A Bearer Resource Command on EBI 6 reaches the precedence
    /// allocator; while it holds it, a second thread takes the SMF context's write lock
    /// and then wants the allocator, as any path in the documented order (context, then
    /// allocator) does. The write lock stands in for the reader an activation holds
    /// behind a queued writer, and makes the interleaving deterministic. With the
    /// Command taking the context only inside the allocator, the two deadlocked: the
    /// writer got the context at once, the Command waited for it, and the writer waited
    /// for the allocator until its timeout. Taking the context first, the writer waits
    /// for the Command, then gets both.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_command_takes_the_context_before_the_precedence_allocator() {
        let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
        let _seeded = crate::context::SeededState::track();
        let upf = crate::pfcp_path::stand_in::associated_upf().await;
        let (server, sgw, _port, sess, pgw_c_teid) = pdn_with_voice_bearer(0x70, &upf).await;

        let (result_tx, result_rx) = std::sync::mpsc::channel::<bool>();
        let probe = move || {
            let (writing_tx, writing_rx) = std::sync::mpsc::channel::<()>();
            std::thread::spawn(move || {
                let handle = crate::context::smf_self();
                let _writer = handle.write().unwrap();
                let _ = writing_tx.send(());
                let took = crate::eps_bearer::reservations_lockable_within(
                    std::time::Duration::from_secs(2),
                );
                let _ = result_tx.send(took);
            });
            // In the old order the writer has the context at once; let it take it before
            // the Command reads it. In the new one it is queued behind the Command.
            let _ = writing_rx.recv_timeout(std::time::Duration::from_millis(300));
        };
        *crate::eps_bearer::ALLOCATION_PROBE.lock().unwrap() = Some((sess.id, Box::new(probe)));

        let add = crate::eps_tft::encode(
            crate::eps_tft::op::ADD_PACKET_FILTERS,
            &[crate::eps_tft::PacketFilter {
                direction: crate::context::FlowDirection::Bidirectional,
                identifier: 1,
                precedence: 2,
                flow_description: "permit out 17 from 198.51.100.7 5030 to assigned".into(),
            }],
        )
        .unwrap();
        sgw.send_to(
            &s5c_bearer_resource_command(0x5201, pgw_c_teid, 6, 11, &add, None),
            server.local_addr(),
        )
        .await
        .expect("send");
        let took = tokio::task::spawn_blocking(move || {
            result_rx.recv_timeout(std::time::Duration::from_secs(10))
        })
        .await
        .unwrap();
        assert_eq!(
            took,
            Ok(true),
            "a path in the documented order (context, then allocator) deadlocked against \
             the Command"
        );
        let (ubr, _) = recv_type(&sgw, gtp2_message_type::UPDATE_BEARER_REQUEST).await;
        assert_eq!(ubr.header.sequence_number, 0x5201);
        server.close();
    }

    /// A Bearer Resource Command from the stand-in SGW-C on the PDN connection whose PGW
    /// S5/S8-C TEID is `pgw_c_teid`: LBI 5, the bearer `ebi` at instance 1 (none when
    /// 0), PTI `pti`, the TAD and, when given, a Flow QoS (QCI, MBR UL/DL, GBR UL/DL in
    /// kbit/s).
    fn s5c_bearer_resource_command(
        seq: u32,
        pgw_c_teid: u32,
        ebi: u8,
        pti: u8,
        tad: &[u8],
        flow_qos: Option<(u8, [u64; 4])>,
    ) -> bytes::BytesMut {
        use nextgcore_gtp::v2::{ie::Gtp2Ie, Gtp2Header, Gtp2Message};
        let mut msg = Gtp2Message::new(Gtp2Header::new(
            gtp2_message_type::BEARER_RESOURCE_COMMAND,
            pgw_c_teid,
            seq,
        ));
        msg.add_ie(Gtp2Ie::from_slice(Gtp2IeType::Ebi as u8, 0, &[5]));
        if ebi != 0 {
            msg.add_ie(Gtp2Ie::from_slice(Gtp2IeType::Ebi as u8, 1, &[ebi]));
        }
        msg.add_ie(Gtp2Ie::from_slice(Gtp2IeType::Pti as u8, 0, &[pti]));
        msg.add_ie(Gtp2Ie::from_slice(Gtp2IeType::Tad as u8, 0, tad));
        if let Some((qci, rates)) = flow_qos {
            let mut v = vec![qci];
            for r in rates {
                v.extend_from_slice(&r.to_be_bytes()[3..8]);
            }
            msg.add_ie(Gtp2Ie::from_slice(Gtp2IeType::FlowQos as u8, 0, &v));
        }
        msg.encode()
    }

    /// An Update or Delete Bearer Response (TS 29.274 §7.2.16, §7.2.10.2) from the
    /// stand-in SGW-C: `cause`, and one Bearer Context for `ebi` with `cause`.
    fn s5c_bearer_answer(
        msg_type: u8,
        seq: u32,
        pgw_c_teid: u32,
        ebi: u8,
        cause: u8,
    ) -> bytes::BytesMut {
        use nextgcore_gtp::v2::{Gtp2BearerContextIe, Gtp2CauseIe, Gtp2Header, Gtp2Message};
        let mut m = Gtp2Message::new(Gtp2Header::new(msg_type, pgw_c_teid, seq));
        m.add_ie(Gtp2CauseIe::new(cause).to_ie(0));
        let mut bc = Gtp2BearerContextIe::new();
        bc.set_ebi(ebi);
        bc.set_cause(&Gtp2CauseIe::new(cause));
        m.add_bearer_context(0, &bc);
        m.encode()
    }

    /// A PDN connection with the voice rule's dedicated bearer active as EBI 6: packet
    /// filters 1 (downlink, `VOICE_DL`) and 2 (uplink, `VOICE_UL`), QCI 1, GBR 64 kbit/s.
    async fn pdn_with_voice_bearer(
        tag: u8,
        upf: &crate::pfcp_path::stand_in::StandInUpf,
    ) -> (
        std::sync::Arc<crate::gtp_path::S5S8Server>,
        tokio::net::UdpSocket,
        SgwPortGuard,
        crate::context::SmfSess,
        u32,
    ) {
        let (server, sgw, port, sess, pgw_c_teid) =
            pdn_with_local_rules(tag, vec![voice_rule()]).await;
        let (cbr, _) = recv_type(&sgw, gtp2_message_type::CREATE_BEARER_REQUEST).await;
        sgw.send_to(
            &s5c_create_bearer_response(cbr.header.sequence_number, pgw_c_teid, 6, 16, None),
            server.local_addr(),
        )
        .await
        .expect("send");
        stored_bearer(sess.id, 6).await.expect("EBI 6 active");
        assert!(upf_until(upf, |m| sent(m, &far_id_ie(0x81))).await);
        upf.clear_seen();
        (server, sgw, port, sess, pgw_c_teid)
    }

    /// The stored packet filters of EBI 6 on `sess_id`: (identifier, direction, flow).
    fn stored_filters_of(
        sess_id: u64,
        ebi: u8,
    ) -> Vec<(u8, crate::context::FlowDirection, String)> {
        let ctx = crate::context::smf_self();
        let ctx = ctx.read().unwrap();
        let Some(b) = ctx.bearer_find_by_ebi(sess_id, ebi) else {
            return Vec::new();
        };
        let mut v: Vec<_> = b
            .pf_ids
            .iter()
            .filter_map(|id| ctx.pf_find_by_id(*id))
            .map(|pf| {
                (
                    pf.identifier,
                    pf.direction,
                    pf.flow_description.unwrap_or_default(),
                )
            })
            .collect();
        v.sort_by_key(|f| f.0);
        v
    }

    /// #619, TS 23.401 §5.4.5 then §5.4.2.1: the UE asks to add a packet filter to its
    /// dedicated bearer and raise its GBR. The PGW-C answers with an Update Bearer
    /// Request as the Command's Triggered message: the Command's sequence number, the
    /// UE's PTI, the bearer's EBI, the Bearer QoS in kbit/s, and the TFT "add packet
    /// filters" with the new filter under an identifier the PGW assigned (3: 1 and 2 are
    /// taken). Nothing changes until the SGW-C accepts. Then the store holds the three
    /// filters and the new QoS, and the PGW-U gets an Update QER with the new GBR and an
    /// Update PDR 0x81 whose SDF filters include the new downlink flow (TS 29.244 Table
    /// 7.5.4.2-1).
    #[tokio::test]
    async fn a_bearer_resource_command_on_a_dedicated_bearer_is_an_update_bearer_request() {
        let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
        let _seeded = crate::context::SeededState::track();
        let upf = crate::pfcp_path::stand_in::associated_upf().await;
        let (server, sgw, _port, sess, pgw_c_teid) = pdn_with_voice_bearer(0x71, &upf).await;

        const SEQ: u32 = 0x8071;
        const VIDEO_DL: &str = "permit out 17 from 198.51.100.7 5008 to assigned";
        let tad = crate::eps_tft::encode(
            crate::eps_tft::op::ADD_PACKET_FILTERS,
            &[crate::eps_tft::PacketFilter {
                direction: crate::context::FlowDirection::Bidirectional,
                identifier: 0,
                precedence: 7,
                flow_description: VIDEO_DL.into(),
            }],
        )
        .unwrap();
        let brc = s5c_bearer_resource_command(
            SEQ,
            pgw_c_teid,
            6,
            9,
            &tad,
            Some((1, [256, 256, 128, 96])),
        );
        sgw.send_to(&brc, server.local_addr()).await.expect("send");
        let (ubr, _) = recv_type(&sgw, gtp2_message_type::UPDATE_BEARER_REQUEST).await;
        assert_eq!(
            ubr.header.sequence_number, SEQ,
            "the Command's Triggered message"
        );
        assert_eq!(
            ubr.header.teid,
            Some(0x7100_0001),
            "the SGW-C's S5/S8-C TEID"
        );
        assert_eq!(
            ubr.get_ie(Gtp2IeType::Pti as u8, 0).map(|ie| ie.value[0]),
            Some(9)
        );
        let bc = ubr.bearer_context(0).unwrap().expect("a Bearer Context");
        assert_eq!(bc.ebi().unwrap(), 6);
        let q = bc
            .bearer_qos()
            .unwrap()
            .expect("the Bearer QoS: it changed");
        assert_eq!(
            (q.qci, q.mbr_ul, q.mbr_dl, q.gbr_ul, q.gbr_dl),
            (1, 256, 256, 128, 96)
        );
        let tft = crate::eps_tft::decode(
            &bc.get_ie(nextgcore_gtp::v2::Gtp2IeType::BearerTft as u8, 0)
                .expect("the TFT")
                .value,
        )
        .unwrap();
        assert_eq!(tft.operation, crate::eps_tft::op::ADD_PACKET_FILTERS);
        assert_eq!(
            tft.filters
                .iter()
                .map(|f| (f.identifier, f.precedence, f.flow_description.as_str()))
                .collect::<Vec<_>>(),
            vec![(3, 7, VIDEO_DL)]
        );
        // Not applied before the answer.
        let before = stored_bearer(sess.id, 6).await.unwrap();
        assert_eq!(before.qos.gbr_uplink, 64_000);
        assert_eq!(stored_filters_of(sess.id, 6).len(), 2);
        assert!(upf.modification_bodies().is_empty());

        sgw.send_to(
            &s5c_bearer_answer(
                gtp2_message_type::UPDATE_BEARER_RESPONSE,
                SEQ,
                pgw_c_teid,
                6,
                16,
            ),
            server.local_addr(),
        )
        .await
        .expect("send");
        // TS 29.244 §8.2.9: kbit/s.
        let gbr_ie = [0x00, 0x1b, 0x00, 0x0a, 0, 0, 0, 0, 0x80, 0, 0, 0, 0, 0x60];
        assert!(
            upf_until(&upf, |m| sent(m, &gbr_ie)).await,
            "Update QER with GBR 128000/96000 bit/s (128/96 kbit/s): {:02x?}",
            upf.modification_bodies()
        );
        let mods = upf.modification_bodies();
        assert!(sent(&mods, &[0x00, 0x0e]), "an Update QER");
        let update_pdr_81 = mods.iter().any(|b| {
            b.windows(2).any(|w| w == [0x00, 0x09])
                && b.windows(6).any(|w| w == pdr_id_ie(0x81).as_slice())
                && b.windows(VIDEO_DL.len()).any(|w| w == VIDEO_DL.as_bytes())
                && b.windows(VOICE_DL.len()).any(|w| w == VOICE_DL.as_bytes())
        });
        assert!(
            update_pdr_81,
            "Update PDR 0x81 with both downlink SDF filters"
        );
        let after = stored_bearer(sess.id, 6).await.unwrap();
        assert_eq!(
            (
                after.qos.index,
                after.qos.mbr_uplink,
                after.qos.gbr_uplink,
                after.qos.gbr_downlink
            ),
            (1, 256_000, 128_000, 96_000)
        );
        assert_eq!(after.qos.arp_priority_level, 2, "the ARP is the bearer's");
        assert_eq!(
            stored_filters_of(sess.id, 6),
            vec![
                (
                    1,
                    crate::context::FlowDirection::DownlinkOnly,
                    VOICE_DL.to_string()
                ),
                (
                    2,
                    crate::context::FlowDirection::UplinkOnly,
                    VOICE_UL.to_string()
                ),
                (
                    3,
                    crate::context::FlowDirection::Bidirectional,
                    VIDEO_DL.to_string()
                ),
            ]
        );
        assert_eq!(server.outstanding().await, 0);
        server.close();
    }

    /// #1538, TS 23.401 §4.7.3 (only a GBR bearer has an MBR and a GBR), TS 29.274
    /// §8.15/§8.16 (zero for non-GBR): a local PCC rule with a non-GBR QCI and a
    /// configured MBR/GBR activates a bearer with no MBR or GBR, in the Create Bearer
    /// Request, in the store and on the PGW-U (a Create QER with no MBR IE). A Bearer
    /// Resource Command on it (QCI 8 -> 9) with a non-zero MBR in its Flow QoS is
    /// signalled and stored with none, and its Update QER carries none: there is no
    /// cap on the PGW-U that an absent MBR would leave in place (TS 29.244 Table
    /// 7.5.4.5-1, upfd since #1535).
    ///
    /// REVERT-VERIFIED: without `drop_non_gbr_rates` in `activate`, the Create Bearer
    /// Request carries MBR 128/128 kbit/s and the Create QER an MBR IE; without it in
    /// `modify_on_command`, the Update Bearer Request carries MBR 256/256.
    #[tokio::test]
    async fn a_non_gbr_bearer_carries_no_mbr_from_activation_to_modification_1538() {
        let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
        let _seeded = crate::context::SeededState::track();
        let upf = crate::pfcp_path::stand_in::associated_upf().await;
        let mut rule = voice_rule();
        rule.name = "bulk".into();
        rule.qci = 8;
        let (server, sgw, _port, sess, pgw_c_teid) = pdn_with_local_rules(0x78, vec![rule]).await;
        // The PFCP MBR IE header (type 26, length 10), TS 29.244 §8.2.8.
        const MBR_IE: [u8; 4] = [0x00, 0x1a, 0x00, 0x0a];
        let rates = |q: &nextgcore_gtp::v2::Gtp2BearerQosIe| {
            (q.qci, q.mbr_ul, q.mbr_dl, q.gbr_ul, q.gbr_dl)
        };

        // ---- activation ----
        let (cbr, _) = recv_type(&sgw, gtp2_message_type::CREATE_BEARER_REQUEST).await;
        let cbr_qos = cbr
            .bearer_context(0)
            .unwrap()
            .expect("a Bearer Context")
            .bearer_qos()
            .unwrap()
            .expect("the Bearer QoS");
        sgw.send_to(
            &s5c_create_bearer_response(cbr.header.sequence_number, pgw_c_teid, 6, 16, None),
            server.local_addr(),
        )
        .await
        .expect("send");
        let activated = stored_bearer(sess.id, 6).await.expect("EBI 6 active");
        assert!(upf_until(&upf, |m| sent(m, &far_id_ie(0x81))).await);
        let activation_bodies = upf.modification_bodies();
        upf.clear_seen();

        // ---- a Bearer Resource Command: QCI 8 -> 9, Flow QoS MBR 256/256 kbit/s ----
        const SEQ: u32 = 0x8078;
        let tad = crate::eps_tft::encode(crate::eps_tft::op::NO_TFT_OPERATION, &[]).unwrap();
        let brc = s5c_bearer_resource_command(
            SEQ,
            pgw_c_teid,
            6,
            0x15,
            &tad,
            Some((9, [256, 256, 0, 0])),
        );
        sgw.send_to(&brc, server.local_addr()).await.expect("send");
        let (ubr, _) = recv_type(&sgw, gtp2_message_type::UPDATE_BEARER_REQUEST).await;
        let ubr_qos = ubr
            .bearer_context(0)
            .unwrap()
            .expect("a Bearer Context")
            .bearer_qos()
            .unwrap()
            .expect("the Bearer QoS: it changed");
        sgw.send_to(
            &s5c_bearer_answer(
                gtp2_message_type::UPDATE_BEARER_RESPONSE,
                SEQ,
                pgw_c_teid,
                6,
                16,
            ),
            server.local_addr(),
        )
        .await
        .expect("send");
        assert!(
            upf_until(&upf, |m| sent(m, &[0x00, 0x0e])).await,
            "an Update QER"
        );
        let modification_bodies = upf.modification_bodies();
        let modified = stored_bearer(sess.id, 6).await.expect("EBI 6");
        assert_eq!(server.outstanding().await, 0);
        server.close();

        assert_eq!(rates(&cbr_qos), (8, 0, 0, 0, 0), "non-GBR: no MBR, no GBR");
        let q = &activated.qos;
        assert_eq!(
            (
                q.index,
                q.mbr_uplink,
                q.mbr_downlink,
                q.gbr_uplink,
                q.gbr_downlink
            ),
            (8, 0, 0, 0, 0)
        );
        assert!(
            sent(&activation_bodies, &[0x00, 0x07]),
            "a Create QER: {activation_bodies:02x?}"
        );
        assert!(
            !sent(&activation_bodies, &MBR_IE),
            "and no MBR on it: {activation_bodies:02x?}"
        );
        assert_eq!(rates(&ubr_qos), (9, 0, 0, 0, 0), "the QCI change, no MBR");
        let q = &modified.qos;
        assert_eq!(
            (
                q.index,
                q.mbr_uplink,
                q.mbr_downlink,
                q.gbr_uplink,
                q.gbr_downlink
            ),
            (9, 0, 0, 0, 0)
        );
        assert!(
            !sent(&modification_bodies, &MBR_IE),
            "the Update QER has no MBR to leave in place: {modification_bodies:02x?}"
        );
    }

    /// #1567 review: an operator-specific QCI (130, TS 23.203 §6.1.7.1: its resource
    /// type is the operator's) keeps its MBR and GBR, at activation and through a
    /// Bearer Resource Command: the Create Bearer Request carries 128/128 and 64/64
    /// kbit/s and the Create QER an MBR IE; the Command's 256/256 and 128/96 reach the
    /// Update Bearer Request, the store and the Update QER's MBR.
    ///
    /// REVERT-VERIFIED: with the drop keyed on `!is_gbr_qci` again, the Command's rates
    /// are dropped too, so it changes nothing and no Update Bearer Request (type 97)
    /// arrives; the config-load test fails on the QCI 130 rule's zeroed rates.
    #[tokio::test]
    async fn an_operator_specific_qci_keeps_its_rates_1567() {
        let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
        let _seeded = crate::context::SeededState::track();
        let upf = crate::pfcp_path::stand_in::associated_upf().await;
        let mut rule = voice_rule();
        rule.name = "vip-video".into();
        rule.qci = 130;
        let (server, sgw, _port, sess, pgw_c_teid) = pdn_with_local_rules(0x79, vec![rule]).await;
        const MBR_IE: [u8; 4] = [0x00, 0x1a, 0x00, 0x0a];
        let rates = |q: &nextgcore_gtp::v2::Gtp2BearerQosIe| {
            (q.qci, q.mbr_ul, q.mbr_dl, q.gbr_ul, q.gbr_dl)
        };

        let (cbr, _) = recv_type(&sgw, gtp2_message_type::CREATE_BEARER_REQUEST).await;
        let cbr_qos = cbr
            .bearer_context(0)
            .unwrap()
            .expect("a Bearer Context")
            .bearer_qos()
            .unwrap()
            .expect("the Bearer QoS");
        sgw.send_to(
            &s5c_create_bearer_response(cbr.header.sequence_number, pgw_c_teid, 6, 16, None),
            server.local_addr(),
        )
        .await
        .expect("send");
        stored_bearer(sess.id, 6).await.expect("EBI 6 active");
        assert!(upf_until(&upf, |m| sent(m, &far_id_ie(0x81))).await);
        let activation_bodies = upf.modification_bodies();
        upf.clear_seen();

        const SEQ: u32 = 0x8079;
        let tad = crate::eps_tft::encode(crate::eps_tft::op::NO_TFT_OPERATION, &[]).unwrap();
        let brc = s5c_bearer_resource_command(
            SEQ,
            pgw_c_teid,
            6,
            0x16,
            &tad,
            Some((130, [256, 256, 128, 96])),
        );
        sgw.send_to(&brc, server.local_addr()).await.expect("send");
        let (ubr, _) = recv_type(&sgw, gtp2_message_type::UPDATE_BEARER_REQUEST).await;
        let ubr_qos = ubr
            .bearer_context(0)
            .unwrap()
            .expect("a Bearer Context")
            .bearer_qos()
            .unwrap()
            .expect("the Bearer QoS: it changed");
        sgw.send_to(
            &s5c_bearer_answer(
                gtp2_message_type::UPDATE_BEARER_RESPONSE,
                SEQ,
                pgw_c_teid,
                6,
                16,
            ),
            server.local_addr(),
        )
        .await
        .expect("send");
        assert!(
            upf_until(&upf, |m| sent(m, &[0x00, 0x0e])).await,
            "an Update QER"
        );
        let modification_bodies = upf.modification_bodies();
        let modified = stored_bearer(sess.id, 6).await.expect("EBI 6");
        assert_eq!(server.outstanding().await, 0);
        server.close();

        assert_eq!(
            rates(&cbr_qos),
            (130, 128, 128, 64, 64),
            "kept at activation"
        );
        assert!(
            sent(&activation_bodies, &MBR_IE),
            "the Create QER has its MBR: {activation_bodies:02x?}"
        );
        assert_eq!(
            rates(&ubr_qos),
            (130, 256, 256, 128, 96),
            "kept on the Command"
        );
        let q = &modified.qos;
        assert_eq!(
            (
                q.index,
                q.mbr_uplink,
                q.mbr_downlink,
                q.gbr_uplink,
                q.gbr_downlink
            ),
            (130, 256_000, 256_000, 128_000, 96_000)
        );
        assert!(
            sent(&modification_bodies, &MBR_IE),
            "the Update QER carries the new MBR: {modification_bodies:02x?}"
        );
    }

    /// #619 follow-up 2: a Bearer Resource Command for a dedicated bearer whose
    /// Command-triggered procedure is still running is refused at once with a Bearer
    /// Resource Failure Indication, cause #101 "Collision with network initiated
    /// request" (TS 29.274 §7.2.6, §8.4), carrying its own PTI. It is not queued past
    /// the UE's T3481, and it does not overwrite the first's result: once the first is
    /// answered, the bearer has the first's filter only.
    #[tokio::test]
    async fn a_second_bearer_resource_command_on_a_busy_bearer_collides() {
        let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
        let _seeded = crate::context::SeededState::track();
        let upf = crate::pfcp_path::stand_in::associated_upf().await;
        let (server, sgw, _port, sess, pgw_c_teid) = pdn_with_voice_bearer(0x7a, &upf).await;
        const VIDEO_DL: &str = "permit out 17 from 198.51.100.7 5008 to assigned";
        const GAME_DL: &str = "permit out 17 from 198.51.100.9 7000 to assigned";
        let add = |precedence: u8, flow: &str| {
            crate::eps_tft::encode(
                crate::eps_tft::op::ADD_PACKET_FILTERS,
                &[crate::eps_tft::PacketFilter {
                    direction: crate::context::FlowDirection::Bidirectional,
                    identifier: 0,
                    precedence,
                    flow_description: flow.into(),
                }],
            )
            .unwrap()
        };
        let first = s5c_bearer_resource_command(0x807a, pgw_c_teid, 6, 4, &add(7, VIDEO_DL), None);
        let second = s5c_bearer_resource_command(0x807b, pgw_c_teid, 6, 5, &add(8, GAME_DL), None);
        sgw.send_to(&first, server.local_addr())
            .await
            .expect("send");
        let (ubr1, _) = recv_type(&sgw, gtp2_message_type::UPDATE_BEARER_REQUEST).await;
        sgw.send_to(&second, server.local_addr())
            .await
            .expect("send");
        let started = std::time::Instant::now();
        let (brfi, _) =
            recv_type(&sgw, gtp2_message_type::BEARER_RESOURCE_FAILURE_INDICATION).await;
        let answered_in = started.elapsed();
        sgw.send_to(
            &s5c_bearer_answer(
                gtp2_message_type::UPDATE_BEARER_RESPONSE,
                ubr1.header.sequence_number,
                pgw_c_teid,
                6,
                16,
            ),
            server.local_addr(),
        )
        .await
        .expect("send");
        let sgw_addr = sgw.local_addr().unwrap();
        for _ in 0..400 {
            if server.command_ended(sgw_addr, 0x807a) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        let flows: Vec<String> = stored_filters_of(sess.id, 6)
            .into_iter()
            .map(|(_, _, f)| f)
            .collect();
        server.close();

        assert!(
            answered_in < std::time::Duration::from_secs(1),
            "refused at once: {answered_in:?}"
        );
        assert_eq!(brfi.header.sequence_number, 0x807b, "the second Command's");
        assert_eq!(
            brfi.get_ie(Gtp2IeType::Cause as u8, 0)
                .and_then(|ie| ie.value.first().copied()),
            Some(101),
            "Collision with network initiated request"
        );
        assert_eq!(
            brfi.get_ie(Gtp2IeType::Pti as u8, 0).map(|ie| ie.value[0]),
            Some(5),
            "its own PTI"
        );
        assert!(
            flows.iter().any(|f| f == VIDEO_DL),
            "the first's change: {flows:?}"
        );
        assert!(!flows.iter().any(|f| f == GAME_DL), "not the refused one's");
    }

    /// #619 follow-up 2: a Delete Bearer Command for a bearer whose modification is
    /// running does not wait for it: deactivation supersedes the modification (TS 24.301
    /// §6.5.4.5 c). Its Delete Bearer Request goes out while the Update Bearer Request
    /// is still unanswered, and the modification's late answer stores nothing for the
    /// deleted bearer.
    #[tokio::test]
    async fn a_delete_bearer_command_does_not_wait_for_a_running_modification() {
        let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
        let _seeded = crate::context::SeededState::track();
        let upf = crate::pfcp_path::stand_in::associated_upf().await;
        let (server, sgw, _port, sess, pgw_c_teid) = pdn_with_voice_bearer(0x7b, &upf).await;
        let tad = crate::eps_tft::encode(
            crate::eps_tft::op::ADD_PACKET_FILTERS,
            &[crate::eps_tft::PacketFilter {
                direction: crate::context::FlowDirection::Bidirectional,
                identifier: 0,
                precedence: 7,
                flow_description: "permit out 17 from 198.51.100.7 5008 to assigned".into(),
            }],
        )
        .unwrap();
        let brc = s5c_bearer_resource_command(0x807c, pgw_c_teid, 6, 4, &tad, None);
        sgw.send_to(&brc, server.local_addr()).await.expect("send");
        let (ubr, _) = recv_type(&sgw, gtp2_message_type::UPDATE_BEARER_REQUEST).await;
        let dbc = {
            use nextgcore_gtp::v2::{Gtp2BearerContextIe, Gtp2Header, Gtp2Message};
            let mut m = Gtp2Message::new(Gtp2Header::new(
                gtp2_message_type::DELETE_BEARER_COMMAND,
                pgw_c_teid,
                0x807d,
            ));
            let mut bc = Gtp2BearerContextIe::new();
            bc.set_ebi(6);
            m.add_bearer_context(0, &bc);
            m.encode()
        };
        sgw.send_to(&dbc, server.local_addr()).await.expect("send");
        let started = std::time::Instant::now();
        let (dbr, _) = recv_type(&sgw, gtp2_message_type::DELETE_BEARER_REQUEST).await;
        let sent_in = started.elapsed();
        sgw.send_to(
            &s5c_bearer_answer(
                gtp2_message_type::DELETE_BEARER_RESPONSE,
                dbr.header.sequence_number,
                pgw_c_teid,
                6,
                16,
            ),
            server.local_addr(),
        )
        .await
        .expect("send");
        let sgw_addr = sgw.local_addr().unwrap();
        for _ in 0..400 {
            if server.command_ended(sgw_addr, 0x807d) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        // The modification's answer comes after the deletion.
        sgw.send_to(
            &s5c_bearer_answer(
                gtp2_message_type::UPDATE_BEARER_RESPONSE,
                ubr.header.sequence_number,
                pgw_c_teid,
                6,
                16,
            ),
            server.local_addr(),
        )
        .await
        .expect("send");
        for _ in 0..400 {
            if server.command_ended(sgw_addr, 0x807c) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        let gone = stored_bearer(sess.id, 6).await.is_none();
        server.close();
        assert!(
            sent_in < std::time::Duration::from_secs(1),
            "the deletion did not wait for the modification: {sent_in:?}"
        );
        assert!(
            gone,
            "the bearer is deleted, and the late modification stores nothing"
        );
    }

    /// #619 follow-up 3: while a Delete Bearer Request is in flight for a bearer, the
    /// bearer is being deleted. A modification the SGW-C accepts meanwhile stores nothing
    /// and changes nothing at the PGW-U, and a second Delete Bearer Command for the bearer
    /// sends no second Delete Bearer Request.
    #[tokio::test]
    async fn a_bearer_being_deleted_takes_no_modification_and_no_second_delete() {
        let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
        let _seeded = crate::context::SeededState::track();
        let upf = crate::pfcp_path::stand_in::associated_upf().await;
        let (server, sgw, _port, sess, pgw_c_teid) = pdn_with_voice_bearer(0x7c, &upf).await;
        const VIDEO_DL: &str = "permit out 17 from 198.51.100.7 5008 to assigned";
        let tad = crate::eps_tft::encode(
            crate::eps_tft::op::ADD_PACKET_FILTERS,
            &[crate::eps_tft::PacketFilter {
                direction: crate::context::FlowDirection::Bidirectional,
                identifier: 0,
                precedence: 7,
                flow_description: VIDEO_DL.into(),
            }],
        )
        .unwrap();
        let dbc = |seq: u32| {
            use nextgcore_gtp::v2::{Gtp2BearerContextIe, Gtp2Header, Gtp2Message};
            let mut m = Gtp2Message::new(Gtp2Header::new(
                gtp2_message_type::DELETE_BEARER_COMMAND,
                pgw_c_teid,
                seq,
            ));
            let mut bc = Gtp2BearerContextIe::new();
            bc.set_ebi(6);
            m.add_bearer_context(0, &bc);
            m.encode()
        };
        let brc = s5c_bearer_resource_command(0x807e, pgw_c_teid, 6, 4, &tad, None);
        sgw.send_to(&brc, server.local_addr()).await.expect("send");
        let (ubr, _) = recv_type(&sgw, gtp2_message_type::UPDATE_BEARER_REQUEST).await;
        sgw.send_to(&dbc(0x807f), server.local_addr())
            .await
            .expect("send");
        let (dbr, _) = recv_type(&sgw, gtp2_message_type::DELETE_BEARER_REQUEST).await;
        upf.clear_seen();
        // The modification is accepted while the Delete Bearer Request is outstanding.
        sgw.send_to(
            &s5c_bearer_answer(
                gtp2_message_type::UPDATE_BEARER_RESPONSE,
                ubr.header.sequence_number,
                pgw_c_teid,
                6,
                16,
            ),
            server.local_addr(),
        )
        .await
        .expect("send");
        let sgw_addr = sgw.local_addr().unwrap();
        for _ in 0..400 {
            if server.command_ended(sgw_addr, 0x807e) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        let stored_meanwhile: Vec<String> = stored_filters_of(sess.id, 6)
            .into_iter()
            .map(|(_, _, f)| f)
            .collect();
        let upf_meanwhile = upf.modification_bodies().len();
        // A second Delete Bearer Command for the same bearer, under another number.
        sgw.send_to(&dbc(0x8080), server.local_addr())
            .await
            .expect("send");
        let mut buf = vec![0u8; 4096];
        let second = tokio::time::timeout(
            std::time::Duration::from_millis(300),
            sgw.recv_from(&mut buf),
        )
        .await
        .ok()
        .and_then(|r| r.ok())
        .and_then(|(len, _)| crate::gtp_handler::tests::message_type_of(&buf[..len]));
        sgw.send_to(
            &s5c_bearer_answer(
                gtp2_message_type::DELETE_BEARER_RESPONSE,
                dbr.header.sequence_number,
                pgw_c_teid,
                6,
                16,
            ),
            server.local_addr(),
        )
        .await
        .expect("send");
        for _ in 0..400 {
            if server.command_ended(sgw_addr, 0x807f) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        let gone = stored_bearer(sess.id, 6).await.is_none();
        server.close();

        assert!(
            !stored_meanwhile.iter().any(|f| f == VIDEO_DL),
            "the late modification stored nothing: {stored_meanwhile:?}"
        );
        assert_eq!(upf_meanwhile, 0, "nor changed the PGW-U");
        assert_ne!(
            second,
            Some(gtp2_message_type::DELETE_BEARER_REQUEST),
            "no second Delete Bearer Request"
        );
        assert!(gone, "the bearer is deleted once");
    }

    /// The GTPv2-C message type of an encoded message.
    pub(crate) fn message_type_of(raw: &[u8]) -> Option<u8> {
        raw.get(1).copied()
    }

    /// #619: an Update Bearer Request the SGW-C refuses (the MME or the UE did), or one
    /// it never answers, leaves the bearer as it was: its QoS, its filters, and no
    /// PGW-U change.
    #[tokio::test]
    async fn a_refused_or_unanswered_update_bearer_leaves_the_bearer_as_it_was() {
        let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
        let _seeded = crate::context::SeededState::track();
        let upf = crate::pfcp_path::stand_in::associated_upf().await;
        let (server, sgw, _port, sess, pgw_c_teid) = pdn_with_voice_bearer(0x72, &upf).await;
        let tad = crate::eps_tft::encode(crate::eps_tft::op::NO_TFT_OPERATION, &[]).unwrap();
        let brc = |seq| {
            s5c_bearer_resource_command(
                seq,
                pgw_c_teid,
                6,
                3,
                &tad,
                Some((1, [256, 256, 128, 128])),
            )
        };

        sgw.send_to(&brc(0x8072), server.local_addr())
            .await
            .expect("send");
        let (ubr, _) = recv_type(&sgw, gtp2_message_type::UPDATE_BEARER_REQUEST).await;
        let bc = ubr.bearer_context(0).unwrap().unwrap();
        assert!(
            bc.get_ie(nextgcore_gtp::v2::Gtp2IeType::BearerTft as u8, 0)
                .is_none(),
            "no TFT operation: no TFT"
        );
        // Cause 88, "UE refuses" (TS 29.274 Table 8.4-1).
        sgw.send_to(
            &s5c_bearer_answer(
                gtp2_message_type::UPDATE_BEARER_RESPONSE,
                0x8072,
                pgw_c_teid,
                6,
                88,
            ),
            server.local_addr(),
        )
        .await
        .expect("send");
        let sgw_addr = sgw.local_addr().unwrap();
        for _ in 0..400 {
            if server.command_ended(sgw_addr, 0x8072) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert!(server.command_ended(sgw_addr, 0x8072));
        let b = stored_bearer(sess.id, 6).await.unwrap();
        assert_eq!((b.qos.gbr_uplink, b.qos.mbr_uplink), (64_000, 128_000));

        // Unanswered: the request's T3 x (N3 + 1) runs out, with T3 shortened here.
        server
            .set_bearer_t3_for_test(std::time::Duration::from_millis(300))
            .await;
        sgw.send_to(&brc(0x8073), server.local_addr())
            .await
            .expect("send");
        recv_type(&sgw, gtp2_message_type::UPDATE_BEARER_REQUEST).await;
        for _ in 0..1200 {
            if server.command_ended(sgw_addr, 0x8073) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert!(server.command_ended(sgw_addr, 0x8073), "N3 ran out");
        let b = stored_bearer(sess.id, 6).await.unwrap();
        assert_eq!(b.qos.gbr_uplink, 64_000);
        assert_eq!(stored_filters_of(sess.id, 6).len(), 2);
        assert!(upf.modification_bodies().is_empty(), "nothing at the PGW-U");
        server.close();
    }

    /// #619, TS 23.401 §5.4.5 step 5 then §5.4.4.1: a Command deleting every packet
    /// filter of the dedicated bearer deactivates it. The Delete Bearer Request is
    /// the Command's Triggered message and carries the PTI and the EBI at instance 1.
    /// On the answer, the bearer and its PGW-U rules go.
    #[tokio::test]
    async fn a_bearer_resource_command_deleting_every_filter_deletes_the_bearer() {
        let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
        let _seeded = crate::context::SeededState::track();
        let upf = crate::pfcp_path::stand_in::associated_upf().await;
        let (server, sgw, _port, sess, pgw_c_teid) = pdn_with_voice_bearer(0x73, &upf).await;
        let tad = crate::eps_tft::encode_delete(&[1, 2]).unwrap();
        sgw.send_to(
            &s5c_bearer_resource_command(0x8074, pgw_c_teid, 6, 4, &tad, None),
            server.local_addr(),
        )
        .await
        .expect("send");
        let (dbr, _) = recv_type(&sgw, gtp2_message_type::DELETE_BEARER_REQUEST).await;
        assert_eq!(dbr.header.sequence_number, 0x8074);
        assert_eq!(
            dbr.get_ie(Gtp2IeType::Pti as u8, 0).map(|ie| ie.value[0]),
            Some(4)
        );
        assert_eq!(
            dbr.get_ie(Gtp2IeType::Ebi as u8, 1).map(|ie| ie.value[0]),
            Some(6)
        );
        sgw.send_to(
            &s5c_bearer_answer(
                gtp2_message_type::DELETE_BEARER_RESPONSE,
                0x8074,
                pgw_c_teid,
                6,
                16,
            ),
            server.local_addr(),
        )
        .await
        .expect("send");
        let mut remove_far = vec![0x00, 0x10, 0x00, 0x08];
        remove_far.extend_from_slice(&far_id_ie(0x81));
        assert!(
            upf_until(&upf, |m| sent(m, &remove_far)).await,
            "Remove FAR 0x81"
        );
        assert!(
            crate::context::smf_self()
                .read()
                .unwrap()
                .bearer_find_by_ebi(sess.id, 6)
                .is_none(),
            "the bearer is gone"
        );
        server.close();
    }

    /// #619, TS 23.401 §5.4.5 step 5 and TS 24.301 §6.4.3.4 c) 2): deleting the
    /// bearer's only uplink filter would leave a downlink-only TFT, which the UE
    /// refuses. The PGW-C adds the disallowing uplink filter instead, and sends the
    /// whole TFT as a new one, because a delete operation cannot also add.
    #[tokio::test]
    async fn deleting_the_uplink_filter_leaves_the_pgws_disallowing_one() {
        let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
        let _seeded = crate::context::SeededState::track();
        let upf = crate::pfcp_path::stand_in::associated_upf().await;
        let (server, sgw, _port, sess, pgw_c_teid) = pdn_with_voice_bearer(0x74, &upf).await;
        let tad = crate::eps_tft::encode_delete(&[2]).unwrap();
        sgw.send_to(
            &s5c_bearer_resource_command(0x8075, pgw_c_teid, 6, 5, &tad, None),
            server.local_addr(),
        )
        .await
        .expect("send");
        let (ubr, _) = recv_type(&sgw, gtp2_message_type::UPDATE_BEARER_REQUEST).await;
        let bc = ubr.bearer_context(0).unwrap().unwrap();
        assert!(bc.bearer_qos().unwrap().is_none(), "the QoS did not change");
        let tft = crate::eps_tft::decode(
            &bc.get_ie(nextgcore_gtp::v2::Gtp2IeType::BearerTft as u8, 0)
                .unwrap()
                .value,
        )
        .unwrap();
        assert_eq!(tft.operation, crate::eps_tft::op::CREATE_NEW_TFT);
        let got: Vec<_> = tft
            .filters
            .iter()
            .map(|f| (f.identifier, f.direction, f.flow_description.as_str()))
            .collect();
        assert_eq!(
            got,
            vec![
                (1, crate::context::FlowDirection::DownlinkOnly, VOICE_DL),
                (
                    2,
                    crate::context::FlowDirection::UplinkOnly,
                    crate::eps_bearer::DISALLOW_UPLINK
                ),
            ]
        );
        sgw.send_to(
            &s5c_bearer_answer(
                gtp2_message_type::UPDATE_BEARER_RESPONSE,
                0x8075,
                pgw_c_teid,
                6,
                16,
            ),
            server.local_addr(),
        )
        .await
        .expect("send");
        let sgw_addr = sgw.local_addr().unwrap();
        for _ in 0..400 {
            if server.command_ended(sgw_addr, 0x8075) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert_eq!(
            stored_filters_of(sess.id, 6),
            vec![
                (
                    1,
                    crate::context::FlowDirection::DownlinkOnly,
                    VOICE_DL.to_string()
                ),
                (
                    2,
                    crate::context::FlowDirection::UplinkOnly,
                    crate::eps_bearer::DISALLOW_UPLINK.to_string()
                ),
            ]
        );
        assert!(
            upf.modification_bodies().is_empty(),
            "the downlink filters did not change, nor the QoS: nothing at the PGW-U"
        );
        server.close();
    }

    /// #619, TS 24.301 §6.4.2.4 c) 2): a dedicated bearer whose rule has downlink flows
    /// only goes out with the PGW's disallowing uplink filter in its TFT, which the UE
    /// would otherwise refuse with cause #44.
    #[tokio::test]
    async fn a_downlink_only_bearer_gets_the_disallowing_uplink_filter() {
        let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
        let _seeded = crate::context::SeededState::track();
        let _upf = crate::pfcp_path::stand_in::associated_upf().await;
        let mut rule = voice_rule();
        rule.flows.truncate(1);
        let (server, sgw, _port, _sess, _pgw_c_teid) = pdn_with_local_rules(0x76, vec![rule]).await;
        let (cbr, _) = recv_type(&sgw, gtp2_message_type::CREATE_BEARER_REQUEST).await;
        let bc = cbr.bearer_context(0).unwrap().unwrap();
        let tft = crate::eps_tft::decode(
            &bc.get_ie(nextgcore_gtp::v2::Gtp2IeType::BearerTft as u8, 0)
                .unwrap()
                .value,
        )
        .unwrap();
        let got: Vec<_> = tft
            .filters
            .iter()
            .map(|f| (f.identifier, f.direction, f.flow_description.as_str()))
            .collect();
        assert_eq!(
            got,
            vec![
                (1, crate::context::FlowDirection::DownlinkOnly, VOICE_DL),
                (
                    2,
                    crate::context::FlowDirection::UplinkOnly,
                    crate::eps_bearer::DISALLOW_UPLINK
                ),
            ]
        );
        server.close();
    }

    /// #619: a Bearer Resource Command for the default bearer, or for a bearer the PDN
    /// connection does not hold, is answered with a Bearer Resource Failure Indication
    /// carrying the Cause, the LBI and the PTI (TS 29.274 Table 7.2.6-1), under the
    /// Command's sequence number.
    #[tokio::test]
    async fn a_bearer_resource_command_it_refuses_gets_a_failure_indication() {
        let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
        let _seeded = crate::context::SeededState::track();
        let upf = crate::pfcp_path::stand_in::associated_upf().await;
        let (server, sgw, _port, _sess, pgw_c_teid) = pdn_with_voice_bearer(0x75, &upf).await;
        let tad = crate::eps_tft::encode(crate::eps_tft::op::NO_TFT_OPERATION, &[]).unwrap();
        for (seq, ebi, cause) in [(0x8076u32, 5u8, 68u8), (0x8077, 9, 64)] {
            sgw.send_to(
                &s5c_bearer_resource_command(seq, pgw_c_teid, ebi, 6, &tad, Some((9, [0; 4]))),
                server.local_addr(),
            )
            .await
            .expect("send");
            let (fi, _) =
                recv_type(&sgw, gtp2_message_type::BEARER_RESOURCE_FAILURE_INDICATION).await;
            assert_eq!(fi.header.sequence_number, seq);
            assert_eq!(fi.header.teid, Some(0x7500_0001));
            assert_eq!(
                fi.get_ie(Gtp2IeType::Cause as u8, 0).map(|ie| ie.value[0]),
                Some(cause),
                "EBI {ebi}"
            );
            assert_eq!(
                fi.get_ie(Gtp2IeType::Ebi as u8, 0).map(|ie| ie.value[0]),
                Some(5)
            );
            assert_eq!(
                fi.get_ie(Gtp2IeType::Pti as u8, 0).map(|ie| ie.value[0]),
                Some(6)
            );
        }
        server.close();
    }

    /// #687: a PGW-U restart deletes each EPC PDN connection toward its SGW.
    ///
    /// The PDN connection arrived over S5/S8, so it has no SM context and no
    /// `pfcp_sessions` entry, and the 5G restoration path never counted it. The
    /// release must put a Delete Bearer Request on the wire to the SGW's S5/S8-C
    /// F-TEID (127.0.0.1 in the fixture), addressed to the SGW's TEID, naming the
    /// default bearer as the Linked EBI with cause 8 "Reactivation requested"
    /// (TS 29.274 Table 8.4-1), and must drop the session and its address.
    #[tokio::test]
    async fn a_pgwu_restart_deletes_the_epc_pdn_connection_toward_the_sgw() {
        let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
        let _seeded = crate::context::SeededState::track();
        let _upf = crate::pfcp_path::stand_in::associated_upf().await;
        // IMSI ...0x68 and SGW TEID 0x6870_0001 are this test's alone.
        let (server, sgw, sess) = establish_over_the_wire(9, 0x68, 0x6870_0001).await;
        let addr = sess.ipv4_addr.expect("the session holds its PDN address");
        assert_eq!(
            sess.sgw_s5c_ip.ipv4,
            Some(std::net::Ipv4Addr::LOCALHOST),
            "the SGW's S5/S8-C address comes from the request's Sender F-TEID"
        );

        let sent = crate::restoration::release_epc_pdn_connections_via(
            &server,
            sgw.local_addr().expect("sgw addr").port(),
            "peer restarted",
        )
        .await;
        assert!(sent >= 1, "at least this test's PDN connection is deleted");

        let mut buf = vec![0u8; 4096];
        let dbr = loop {
            let (len, _) =
                tokio::time::timeout(std::time::Duration::from_secs(3), sgw.recv_from(&mut buf))
                    .await
                    .expect("the PGW-C must send a Delete Bearer Request to the SGW")
                    .expect("recv");
            let mut bytes = bytes::Bytes::copy_from_slice(&buf[..len]);
            let msg = nextgcore_gtp::v2::Gtp2Message::decode(&mut bytes).expect("decode");
            if msg.header.teid == Some(0x6870_0001) {
                break msg;
            }
        };
        assert_eq!(
            dbr.header.message_type,
            gtp2_message_type::DELETE_BEARER_REQUEST
        );
        assert_eq!(
            dbr.get_ie(Gtp2IeType::Ebi as u8, 0)
                .and_then(|ie| ie.value.first().copied()),
            Some(5),
            "the default bearer, as the Linked EBI, so the whole PDN connection goes"
        );
        assert_eq!(
            dbr.get_ie(Gtp2IeType::Cause as u8, 0)
                .and_then(|ie| ie.value.first().copied()),
            Some(8),
            "TS 29.274 Table 8.4-1: 8 is Reactivation requested"
        );
        assert!(
            session_for_teid(Some(sess.smf_n4_teid)).is_none(),
            "the session is gone at the PGW-C"
        );
        let held = crate::context::smf_self()
            .read()
            .ok()
            .and_then(|ctx| ctx.sess_find_by_ipv4(addr));
        assert!(held.is_none(), "the PDN address is released");
        server.close();
    }

    // ================================================================
    // #1194: colliding Create Session Requests and SGW-C restarts
    // ================================================================

    /// A Create Session Request for IMSI `...00 <imsi_last>` and default bearer `ebi`.
    fn csr_for(
        seq: u32,
        imsi_last: u8,
        sgw_c_teid: u32,
        ebi: u8,
        recovery: Option<u8>,
    ) -> bytes::BytesMut {
        csr_for_sgw(seq, imsi_last, sgw_c_teid, ebi, recovery, [127, 0, 0, 1])
    }

    /// [`csr_for`] from the SGW-C at `sgw`: a test whose restart must not reach the
    /// other tests' PDN connections of the shared default address.
    fn csr_for_sgw(
        seq: u32,
        imsi_last: u8,
        sgw_c_teid: u32,
        ebi: u8,
        recovery: Option<u8>,
        sgw: [u8; 4],
    ) -> bytes::BytesMut {
        let mut csr = s5c_csr_with(seq, sgw_c_teid, [10, 99, 99, 99], ebi, recovery);
        // The sender F-TEID's address follows its TEID.
        let mut at = sgw_c_teid.to_be_bytes().to_vec();
        at.extend_from_slice(&[127, 0, 0, 1]);
        let pos = csr
            .windows(8)
            .position(|w| w == at.as_slice())
            .expect("the sender F-TEID");
        csr[pos + 4..pos + 8].copy_from_slice(&sgw);
        let imsi_pos = csr
            .windows(8)
            .position(|w| w == [0x09, 0x91, 0x07, 0x00, 0x00, 0x00, 0x00, 0x01])
            .expect("IMSI");
        csr[imsi_pos + 6] = 0x11;
        csr[imsi_pos + 7] = imsi_last;
        csr
    }

    fn imsi_for(imsi_last: u8) -> Vec<u8> {
        vec![0x09, 0x91, 0x07, 0x00, 0x00, 0x00, 0x11, imsi_last]
    }

    /// Remove the UEs `imsi_last` (and their sessions) a test created.
    fn forget_ues(imsi_lasts: &[u8]) {
        let handle = crate::context::smf_self();
        let ctx = handle.read().unwrap();
        for last in imsi_lasts {
            if let Some(ue) = ctx.ue_find_by_imsi(&imsi_for(*last)) {
                ctx.ue_remove(ue.id);
            }
        }
    }

    /// The EPC sessions the context holds for the UE `imsi_last`.
    fn sessions_of(imsi_last: u8) -> Vec<crate::context::SmfSess> {
        let handle = crate::context::smf_self();
        let ctx = handle.read().unwrap();
        let Some(ue) = ctx.ue_find_by_imsi(&imsi_for(imsi_last)) else {
            return Vec::new();
        };
        ctx.sess_find_all_by(|s| s.epc && s.smf_ue_id == ue.id)
    }

    /// Send a Create Session Request and return the accepted response's raw bytes.
    async fn create_over_the_wire(
        server: &crate::gtp_path::S5S8Server,
        sgw: &tokio::net::UdpSocket,
        csr: &[u8],
    ) -> Vec<u8> {
        sgw.send_to(csr, server.local_addr()).await.expect("send");
        let mut buf = vec![0u8; 4096];
        let (len, _) =
            tokio::time::timeout(std::time::Duration::from_secs(3), sgw.recv_from(&mut buf))
                .await
                .expect("answered")
                .expect("recv");
        let raw = buf[..len].to_vec();
        let mut b = bytes::Bytes::copy_from_slice(&raw);
        let resp = nextgcore_gtp::v2::Gtp2Message::decode(&mut b).expect("decode");
        assert_eq!(
            resp.get_ie(Gtp2IeType::Cause as u8, 0)
                .and_then(|ie| ie.value.first().copied()),
            Some(16),
            "accepted"
        );
        raw
    }

    async fn s5s8_pair() -> (
        std::sync::Arc<crate::gtp_path::S5S8Server>,
        tokio::net::UdpSocket,
    ) {
        crate::context::smf_context_init(64, 256, 512);
        let server = crate::gtp_path::S5S8Server::open("127.0.0.1:0".parse().unwrap(), 3)
            .await
            .expect("bind");
        let sgw = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind sgw");
        (server, sgw)
    }

    /// Wait until `done` holds.
    async fn eventually(done: impl Fn() -> bool) -> bool {
        for _ in 0..400 {
            if done() {
                return true;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        false
    }

    /// #1194, TS 29.274 §7.2.1: a Create Session Request for the [IMSI, EBI] of an existing
    /// PDN connection's default bearer (the UE re-attached after an MME restart) is a
    /// request for a new one. The old one is deleted first, at the PGW-U too, and its PDN
    /// address freed. Before, every re-attach left one more PGW-U session and address.
    #[tokio::test]
    async fn a_create_session_colliding_with_a_default_bearer_replaces_the_pdn_connection() {
        let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
        let _seeded = crate::context::SeededState::track();
        let upf = crate::pfcp_path::stand_in::associated_upf().await;
        let (server, sgw) = s5s8_pair().await;
        create_over_the_wire(
            &server,
            &sgw,
            &csr_for(0x0011_9401, 0x41, 0x4100_0001, 5, None),
        )
        .await;
        let old = sessions_of(0x41);
        assert_eq!(old.len(), 1);
        let old_addr = old[0].ipv4_addr.expect("an address");
        upf.clear_seen();

        create_over_the_wire(
            &server,
            &sgw,
            &csr_for(0x0011_9402, 0x41, 0x4100_0002, 5, None),
        )
        .await;
        let now = sessions_of(0x41);
        let deleted = upf.seen().contains(&54);
        let old_held = crate::context::smf_self()
            .read()
            .ok()
            .and_then(|ctx| ctx.sess_find_by_ipv4(old_addr))
            .is_some_and(|s| s.id == old[0].id);
        forget_ues(&[0x41]);
        server.close();

        assert_eq!(
            now.len(),
            1,
            "one PDN connection for [IMSI, EBI 5]: {now:?}"
        );
        assert_eq!(now[0].sgw_s5c_teid, 0x4100_0002, "the new one");
        assert!(
            deleted,
            "the old PGW-U session is deleted (PFCP Session Deletion)"
        );
        assert!(
            !old_held,
            "the old PDN address is no longer held by the old session"
        );
    }

    /// #1194: a PDN connection on another EBI of the same UE is not a collision.
    #[tokio::test]
    async fn a_create_session_on_another_ebi_keeps_the_existing_pdn_connection() {
        let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
        let _seeded = crate::context::SeededState::track();
        let _upf = crate::pfcp_path::stand_in::associated_upf().await;
        let (server, sgw) = s5s8_pair().await;
        create_over_the_wire(
            &server,
            &sgw,
            &csr_for(0x0011_9411, 0x42, 0x4200_0001, 5, None),
        )
        .await;
        create_over_the_wire(
            &server,
            &sgw,
            &csr_for(0x0011_9412, 0x42, 0x4200_0002, 6, None),
        )
        .await;
        let now = sessions_of(0x42);
        forget_ues(&[0x42]);
        server.close();
        assert_eq!(now.len(), 2, "two PDN connections, EBI 5 and EBI 6");
    }

    /// #1194, TS 29.274 §7.6: a retransmitted Create Session Request is answered with the
    /// response already sent, and creates nothing. Served again, it would collide with
    /// the PDN connection its first copy created and replace it under the SGW-C's feet.
    #[tokio::test]
    async fn a_retransmitted_create_session_request_gets_the_same_response() {
        let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
        let _seeded = crate::context::SeededState::track();
        let _upf = crate::pfcp_path::stand_in::associated_upf().await;
        let (server, sgw) = s5s8_pair().await;
        let csr = csr_for(0x0011_9421, 0x43, 0x4300_0001, 5, None);
        let first = create_over_the_wire(&server, &sgw, &csr).await;
        let before = sessions_of(0x43);
        let second = create_over_the_wire(&server, &sgw, &csr).await;
        let after = sessions_of(0x43);
        forget_ues(&[0x43]);
        server.close();
        assert_eq!(first, second, "the same response, byte for byte");
        assert_eq!(after.len(), 1);
        assert_eq!(
            after[0].id, before[0].id,
            "the first copy's PDN connection stands"
        );
    }

    /// #1194, TS 23.007 §18 and §17.1A.1: a Create Session Request whose Recovery IE
    /// carries a Restart counter ahead of the one stored for that SGW-C says it restarted.
    /// The PDN connections it set up before are deleted, here and at the PGW-U.
    #[tokio::test]
    async fn an_sgw_c_restart_counter_change_deletes_its_pdn_connections() {
        let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
        let _seeded = crate::context::SeededState::track();
        let _upf = crate::pfcp_path::stand_in::associated_upf().await;
        let (server, sgw) = s5s8_pair().await;
        create_over_the_wire(
            &server,
            &sgw,
            &csr_for(0x0011_9431, 0x44, 0x4400_0001, 5, Some(1)),
        )
        .await;
        // The same incarnation: nothing goes.
        create_over_the_wire(
            &server,
            &sgw,
            &csr_for(0x0011_9432, 0x45, 0x4500_0001, 5, Some(1)),
        )
        .await;
        let kept = sessions_of(0x44).len();
        // Restarted.
        create_over_the_wire(
            &server,
            &sgw,
            &csr_for(0x0011_9433, 0x46, 0x4600_0001, 5, Some(2)),
        )
        .await;
        // #1198 review MAJOR: the deletions run after the answer.
        settle_sgw_restart_deletions_for_test().await;
        let gone = (sessions_of(0x44).len(), sessions_of(0x45).len());
        let new = sessions_of(0x46);
        forget_ues(&[0x44, 0x45, 0x46]);
        server.close();
        assert_eq!(kept, 1, "an unchanged counter deletes nothing");
        assert_eq!(
            gone,
            (0, 0),
            "the restarted SGW-C's PDN connections are deleted"
        );
        assert_eq!(new.len(), 1, "the request that told is served");
    }

    /// #1194, TS 23.007 §18: an Echo Request's Recovery is the SGW-C's at its source
    /// address; a new Restart counter deletes the PDN connections it held (§17.1A.1).
    #[tokio::test]
    async fn an_echo_with_a_new_restart_counter_deletes_the_sgw_c_pdn_connections() {
        let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
        let _seeded = crate::context::SeededState::track();
        let _upf = crate::pfcp_path::stand_in::associated_upf().await;
        let (server, sgw) = s5s8_pair().await;
        create_over_the_wire(
            &server,
            &sgw,
            &csr_for(0x0011_9441, 0x47, 0x4700_0001, 5, Some(7)),
        )
        .await;
        let mut echo = nextgcore_gtp::v2::Gtp2Message::echo_request(0x0011_9442);
        echo.add_ie(nextgcore_gtp::v2::ie::Gtp2Ie::from_slice(
            Gtp2IeType::Recovery as u8,
            0,
            &[7],
        ));
        sgw.send_to(&echo.encode(), server.local_addr())
            .await
            .expect("send");
        let _ = recv_type(&sgw, gtp2_message_type::ECHO_RESPONSE).await;
        let kept = sessions_of(0x47).len();
        let mut echo = nextgcore_gtp::v2::Gtp2Message::echo_request(0x0011_9443);
        echo.add_ie(nextgcore_gtp::v2::ie::Gtp2Ie::from_slice(
            Gtp2IeType::Recovery as u8,
            0,
            &[8],
        ));
        sgw.send_to(&echo.encode(), server.local_addr())
            .await
            .expect("send");
        let _ = recv_type(&sgw, gtp2_message_type::ECHO_RESPONSE).await;
        let gone = eventually(|| sessions_of(0x47).is_empty()).await;
        forget_ues(&[0x47]);
        server.close();
        assert_eq!(kept, 1, "the same counter deletes nothing");
        assert!(gone, "a new counter deletes the SGW-C's PDN connections");
    }

    /// An Echo Request from `sgw` carrying Restart counter `counter`, answered.
    async fn echo_with(
        server: &crate::gtp_path::S5S8Server,
        sgw: &tokio::net::UdpSocket,
        seq: u32,
        counter: u8,
    ) {
        let mut echo = nextgcore_gtp::v2::Gtp2Message::echo_request(seq);
        echo.add_ie(nextgcore_gtp::v2::ie::Gtp2Ie::from_slice(
            Gtp2IeType::Recovery as u8,
            0,
            &[counter],
        ));
        sgw.send_to(&echo.encode(), server.local_addr())
            .await
            .expect("send");
        let _ = recv_type(sgw, gtp2_message_type::ECHO_RESPONSE).await;
    }

    /// #1198 review B1, TS 23.007 §16.1.1/§17.1A.1: an Echo-detected restart deletes
    /// only the OLD incarnation's PDN connections. The same-IP SGW-C restarts (an EKS
    /// liveness restart keeps the pod IP) and its UE re-attaches with a Create Session
    /// Request carrying no Recovery IE, before its first Echo shows the new counter.
    /// That connection is after the old incarnation's last proof of life (Echo 7), so it
    /// survives Echo 8. One set up before Echo 7 with no counter, and one set up under
    /// counter 7, are the old incarnation's and go. Before, every connection of the
    /// SGW-C's address went, the live one included.
    #[tokio::test]
    async fn an_echo_restart_keeps_the_new_incarnations_pdn_connections() {
        let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
        let _seeded = crate::context::SeededState::track();
        let _upf = crate::pfcp_path::stand_in::associated_upf().await;
        let (server, sgw) = s5s8_pair().await;
        // The old incarnation: one connection with no counter, one under counter 7.
        create_over_the_wire(
            &server,
            &sgw,
            &csr_for(0x0011_9461, 0x4A, 0x4A00_0001, 5, None),
        )
        .await;
        create_over_the_wire(
            &server,
            &sgw,
            &csr_for(0x0011_9462, 0x4B, 0x4B00_0001, 5, Some(7)),
        )
        .await;
        echo_with(&server, &sgw, 0x0011_9463, 7).await;
        // The SGW-C restarts as 8; its UE re-attaches, the request carries no Recovery.
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        create_over_the_wire(
            &server,
            &sgw,
            &csr_for(0x0011_9464, 0x49, 0x4900_0001, 5, None),
        )
        .await;
        echo_with(&server, &sgw, 0x0011_9465, 8).await;
        settle_sgw_restart_deletions_for_test().await;
        let left = (
            sessions_of(0x49).len(),
            sessions_of(0x4A).len(),
            sessions_of(0x4B).len(),
        );
        forget_ues(&[0x49, 0x4A, 0x4B]);
        server.close();
        assert_eq!(
            left,
            (1, 0, 0),
            "the new incarnation's live PDN connection survives; the old ones go"
        );
    }

    /// #1198 review MAJOR: a Create Session Request that shows its SGW-C restarted is
    /// answered without waiting for the old incarnation's PGW-U Session Deletions, which
    /// with thousands of connections, or a slow PGW-U, outlast the SGW-C's T3 x N3. Here
    /// the PGW-U answers each deletion after 2 s; the request is answered well within
    /// that, and the old connections are still deleted afterwards.
    #[tokio::test]
    async fn a_restart_shown_by_a_create_session_is_answered_before_the_cleanup() {
        let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
        let _seeded = crate::context::SeededState::track();
        let upf = crate::pfcp_path::stand_in::associated_upf().await;
        let (server, sgw) = s5s8_pair().await;
        for (i, last) in [0x4C_u8, 0x4D].into_iter().enumerate() {
            create_over_the_wire(
                &server,
                &sgw,
                &csr_for(
                    0x0011_9471 + i as u32,
                    last,
                    0x4C00_0001 + i as u32,
                    5,
                    Some(3),
                ),
            )
            .await;
        }
        upf.delay_deletions(2_000);
        let started = std::time::Instant::now();
        create_over_the_wire(
            &server,
            &sgw,
            &csr_for(0x0011_9475, 0x4E, 0x4E00_0001, 5, Some(4)),
        )
        .await;
        let answered_in = started.elapsed();
        settle_sgw_restart_deletions_for_test().await;
        let left = (
            sessions_of(0x4C).len(),
            sessions_of(0x4D).len(),
            sessions_of(0x4E).len(),
        );
        upf.delay_deletions(0);
        forget_ues(&[0x4C, 0x4D, 0x4E]);
        server.close();
        assert!(
            answered_in < std::time::Duration::from_millis(1_500),
            "answered before the deletions finish: {answered_in:?}"
        );
        assert_eq!(
            left,
            (0, 0, 1),
            "the old connections are deleted afterwards"
        );
    }

    /// #1198 review round 2: a restarted SGW-C's UE re-attaches. Its Create Session
    /// Request both shows the restart (the old connection is stale) and collides with
    /// that connection by [IMSI, EBI] (TS 29.274 §7.2.1). The background cleanup and the
    /// collision path pick the same connection, and exactly one PFCP Session Deletion
    /// reaches the PGW-U. Two would hit a PGW-U that reused the F-SEID in between.
    #[tokio::test]
    async fn a_restart_and_a_collision_on_one_pdn_connection_delete_it_once() {
        let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
        let _seeded = crate::context::SeededState::track();
        let upf = crate::pfcp_path::stand_in::associated_upf().await;
        let (server, sgw) = s5s8_pair().await;
        create_over_the_wire(
            &server,
            &sgw,
            &csr_for_sgw(0x0011_9491, 0x50, 0x5000_0001, 5, Some(3), [10, 99, 1, 98]),
        )
        .await;
        upf.clear_seen();
        // A slow PGW-U, so the two paths overlap.
        upf.delay_deletions(300);
        create_over_the_wire(
            &server,
            &sgw,
            &csr_for_sgw(0x0011_9492, 0x50, 0x5000_0002, 5, Some(4), [10, 99, 1, 98]),
        )
        .await;
        settle_sgw_restart_deletions_for_test().await;
        tokio::time::sleep(std::time::Duration::from_millis(400)).await;
        let deletions = upf
            .seen()
            .iter()
            .filter(|t| **t == crate::pfcp_path::pfcp_message_type::SESSION_DELETION_REQUEST)
            .count();
        let now = sessions_of(0x50);
        upf.delay_deletions(0);
        forget_ues(&[0x50]);
        server.close();
        assert_eq!(
            deletions, 1,
            "one PFCP Session Deletion for the old connection"
        );
        assert_eq!(now.len(), 1, "the replacement stands");
        assert_eq!(now[0].sgw_s5c_teid, 0x5000_0002);
    }

    /// #1198 review m1: two Create Session Requests for the same [IMSI, EBI] (an MME
    /// retry under a new sequence number) arriving together are served one after the
    /// other, so the second collides with the first's PDN connection and replaces it.
    /// Served at once, both passed the collision check and the UE held two.
    #[tokio::test]
    async fn concurrent_create_sessions_for_one_imsi_leave_one_pdn_connection() {
        let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
        let _seeded = crate::context::SeededState::track();
        let _upf = crate::pfcp_path::stand_in::associated_upf().await;
        let (server, sgw) = s5s8_pair().await;
        let first = csr_for(0x0011_9481, 0x4F, 0x4F00_0001, 5, None);
        let second = csr_for(0x0011_9482, 0x4F, 0x4F00_0002, 5, None);
        sgw.send_to(&first, server.local_addr())
            .await
            .expect("send");
        sgw.send_to(&second, server.local_addr())
            .await
            .expect("send");
        for _ in 0..2 {
            let _ = recv_type(&sgw, gtp2_message_type::CREATE_SESSION_RESPONSE).await;
        }
        let held = sessions_of(0x4F).len();
        forget_ues(&[0x4F]);
        server.close();
        assert_eq!(held, 1, "one PDN connection for [IMSI, EBI 5]");
    }

    /// #1198 review m3: a request being served is ended when its guard drops, even by a
    /// panic, so its retransmissions are answered from the cache or dropped for the
    /// hold only, not for ever.
    #[tokio::test]
    async fn a_panicking_request_still_ends_its_number() {
        let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
        let _seeded = crate::context::SeededState::track();
        let (server, _sgw) = s5s8_pair().await;
        let peer: std::net::SocketAddr = "127.0.0.1:2123".parse().unwrap();
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _serving = server.begin_command_guard(peer, 0x1198).expect("new");
            panic!("the procedure panics");
        }));
        let ended = server.command_ended(peer, 0x1198);
        assert!(
            server.begin_command_guard(peer, 0x1198).is_none(),
            "a retransmission within the hold is still not served again"
        );
        server.close();
        assert!(ended, "the number is ended, not left in progress");
    }

    /// #1194, TS 29.274 §7.2.1: a Create Session Request whose EBI is a dedicated bearer's
    /// of an existing PDN connection deletes that bearer (and its PGW-U rules), not the
    /// PDN connection.
    #[tokio::test]
    async fn a_create_session_colliding_with_a_dedicated_bearer_deletes_the_bearer() {
        let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
        let _seeded = crate::context::SeededState::track();
        let upf = crate::pfcp_path::stand_in::associated_upf().await;
        let (server, sgw, _port, sess, pgw_c_teid) =
            pdn_with_local_rules(0x48, vec![voice_rule()]).await;
        let (cbr, _) = recv_type(&sgw, gtp2_message_type::CREATE_BEARER_REQUEST).await;
        let pgw_u = cbr.bearer_context(0).unwrap().unwrap().fteid(1).unwrap();
        sgw.send_to(
            &s5c_create_bearer_response(cbr.header.sequence_number, pgw_c_teid, 6, 16, pgw_u),
            server.local_addr(),
        )
        .await
        .expect("send");
        stored_bearer(sess.id, 6)
            .await
            .expect("the dedicated bearer");
        upf.clear_seen();

        // pdn_with_local_rules's IMSI ends `...00 48`.
        let mut csr = s5c_csr_with(0x0011_9451, 0x4800_0002, [10, 99, 99, 99], 6, None);
        let imsi_pos = csr
            .windows(8)
            .position(|w| w == [0x09, 0x91, 0x07, 0x00, 0x00, 0x00, 0x00, 0x01])
            .expect("IMSI");
        csr[imsi_pos + 7] = 0x48;
        sgw.send_to(&csr, server.local_addr()).await.expect("send");
        let _ = recv_type(&sgw, gtp2_message_type::CREATE_SESSION_RESPONSE).await;
        let dedicated = crate::context::smf_self()
            .read()
            .ok()
            .and_then(|ctx| ctx.bearer_find_by_ebi(sess.id, 6));
        let old_kept = crate::context::smf_self()
            .read()
            .ok()
            .and_then(|ctx| ctx.sess_find_by_id(sess.id))
            .is_some();
        let mods = upf.modification_bodies();
        // pdn_with_local_rules's UE, IMSI `...00 48`.
        if let Ok(ctx) = crate::context::smf_self().read() {
            let imsi = [0x09, 0x91, 0x07, 0x00, 0x00, 0x00, 0x00, 0x48];
            if let Some(ue) = ctx.ue_find_by_imsi(&imsi) {
                ctx.ue_remove(ue.id);
            }
        }
        server.close();
        assert!(
            dedicated.is_none(),
            "the colliding dedicated bearer is deleted"
        );
        assert!(old_kept, "its PDN connection stays");
        // Remove PDR (TS 29.244 §7.5.4.6, IE 15) around PDR ID 0x61.
        let mut remove_ul = vec![0x00, 0x0f, 0x00, 0x06];
        remove_ul.extend(pdr_id_ie(0x61));
        assert!(
            sent(&mods, &remove_ul),
            "its PGW-U rules are removed (Remove PDR 0x61)"
        );
    }

    // ---- #2291: no copy held across an await is written back whole ----

    /// The one session this test's fresh context holds (tests run one at a time under
    /// `PROCESS_STATE_TEST_LOCK`).
    fn the_only_session() -> Option<crate::context::SmfSess> {
        crate::context::smf_self()
            .read()
            .ok()
            .and_then(|c| c.sess_find_by(|_| true))
    }

    /// #2291: a Create Session's write-back keeps what another task wrote to the new
    /// session across its N4 round trips. The `create_session` interleaving point sets
    /// a field the handler never sets (`sm_context_status_uri`), the way a concurrent
    /// writer would, just before the handler writes its own fields back. The handler's
    /// fields (the address, the PGW-U SEID) land too.
    ///
    /// REVERT-VERIFIED: with the handler writing its copy back whole (`sess_update`)
    /// the concurrent value is reverted and "the concurrent update stands" fails.
    #[tokio::test]
    async fn a_create_session_keeps_a_concurrent_update_2291() {
        let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
        let _seeded = crate::context::SeededState::track();
        let _upf = crate::pfcp_path::stand_in::associated_upf().await;
        let _hook = crate::context::set_interleave("create_session", || {
            if let (Some(s), Ok(ctx)) = (the_only_session(), crate::context::smf_self().read()) {
                ctx.sess_modify(s.id, |s| {
                    s.sm_context_status_uri = Some("concurrent".into())
                });
            }
        });
        // IMSI ...0x91, SGW TEID 0x2291_0001: this test's alone.
        let (server, _sgw, sess) = establish_over_the_wire(7, 0x91, 0x2291_0001).await;
        let stored = crate::context::smf_self()
            .read()
            .unwrap()
            .sess_find_by_id(sess.id)
            .expect("the session");
        assert_eq!(
            stored.sm_context_status_uri.as_deref(),
            Some("concurrent"),
            "the concurrent update stands"
        );
        assert!(stored.ipv4_addr.is_some(), "the handler's address landed");
        assert_ne!(stored.upf_n4_seid, 0, "the handler's PGW-U SEID landed");
        assert_eq!(
            stored.bearer_ids.len(),
            1,
            "and the default bearer is linked"
        );
        server.close();
    }

    /// #2291: the MSISDN a Create Session Request carries (TS 29.274 §8.11) is stored
    /// on the UE. The handler set it on a copy of the UE that nothing wrote back, so the
    /// stored UE never had it.
    ///
    /// REVERT-VERIFIED: with the UE write-back (`ue_modify`) removed, "the MSISDN is
    /// stored on the UE" fails.
    #[tokio::test]
    async fn a_create_session_stores_the_msisdn_on_the_ue_2291() {
        let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
        let _seeded = crate::context::SeededState::track();
        let _upf = crate::pfcp_path::stand_in::associated_upf().await;
        crate::context::smf_context_init(64, 256, 512);
        let server = crate::gtp_path::S5S8Server::open("127.0.0.1:0".parse().unwrap(), 3)
            .await
            .expect("bind");
        let sgw = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind sgw");
        // IMSI ...0x94: this test's alone. MSISDN 46 70 12 34 56 (BCD, TS 29.274 §8.11).
        let mut csr = s5c_csr(0x94, 0x2294_0001, [10, 99, 99, 99]);
        let imsi_pos = csr
            .windows(8)
            .position(|w| w == [0x09, 0x91, 0x07, 0x00, 0x00, 0x00, 0x00, 0x01])
            .expect("IMSI");
        csr[imsi_pos + 7] = 0x94;
        let msisdn = [0x64, 0x07, 0x21, 0x43, 0x65];
        let mut b = bytes::Bytes::copy_from_slice(&csr);
        let mut msg = nextgcore_gtp::v2::Gtp2Message::decode(&mut b).expect("decode");
        msg.add_ie(nextgcore_gtp::v2::ie::Gtp2Ie::from_slice(
            Gtp2IeType::Msisdn as u8,
            0,
            &msisdn,
        ));
        sgw.send_to(&msg.encode(), server.local_addr())
            .await
            .expect("send");
        let _ = recv_type(&sgw, gtp2_message_type::CREATE_SESSION_RESPONSE).await;
        let ue = the_only_session()
            .and_then(|s| {
                crate::context::smf_self()
                    .read()
                    .unwrap()
                    .ue_find_by_id(s.smf_ue_id)
            })
            .expect("the UE");
        assert_eq!(ue.msisdn, msisdn, "the MSISDN is stored on the UE");
        assert_eq!(ue.msisdn_bcd, buffer_to_bcd(&msisdn));
        server.close();
    }

    /// #2291: a Modify Bearer's write-back keeps what another task wrote across its
    /// PFCP round trip, and does not bring back a session released meanwhile. At the
    /// `modify_bearer` interleaving point, run 1 sets the session's AMBR and the
    /// bearer's PCC rule name (neither of which the handler changes); run 2 removes the
    /// session.
    ///
    /// REVERT-VERIFIED: with the session and bearers written back whole
    /// (`sess_update` / `bearer_update`), "the concurrent AMBR stands" fails.
    #[tokio::test]
    async fn a_modify_bearer_keeps_a_concurrent_update_and_resurrects_nothing_2291() {
        use nextgcore_gtp::v2::{Gtp2BearerContextIe, Gtp2FTeidIe, Gtp2Header, Gtp2Message};
        let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
        let _seeded = crate::context::SeededState::track();
        let _upf = crate::pfcp_path::stand_in::associated_upf().await;
        let (server, sgw, sess) = establish_over_the_wire(8, 0x92, 0x2292_0001).await;
        let bearer_id = crate::context::smf_self()
            .read()
            .unwrap()
            .bearer_find_by_ebi(sess.id, 5)
            .expect("the default bearer")
            .id;
        let mbr = |seq: u32, teid: u32| {
            let mut msg = Gtp2Message::new(Gtp2Header::new(
                gtp2_message_type::MODIFY_BEARER_REQUEST,
                sess.smf_n4_teid,
                seq,
            ));
            let mut bc = Gtp2BearerContextIe::new();
            bc.set_ebi(5);
            bc.set_fteid(1, &Gtp2FTeidIe::new_ipv4(4, teid, [127, 0, 0, 2]));
            msg.add_bearer_context(0, &bc);
            msg.encode()
        };
        async fn answered(sgw: &tokio::net::UdpSocket, seq: u32) {
            let mut buf = vec![0u8; 4096];
            loop {
                let (len, _) = tokio::time::timeout(
                    std::time::Duration::from_secs(3),
                    sgw.recv_from(&mut buf),
                )
                .await
                .expect("the PGW-C answers")
                .expect("recv");
                let mut b = bytes::Bytes::copy_from_slice(&buf[..len]);
                let m = nextgcore_gtp::v2::Gtp2Message::decode(&mut b).expect("decode");
                if m.header.sequence_number == seq {
                    return;
                }
            }
        }

        // Run 1: concurrent updates to fields the handler leaves alone.
        let (sid, bid) = (sess.id, bearer_id);
        let hook = crate::context::set_interleave("modify_bearer", move || {
            let ctx = crate::context::smf_self();
            let ctx = ctx.read().unwrap();
            ctx.sess_modify(sid, |s| s.session_ambr.uplink = 2_291_000);
            ctx.bearer_modify(bid, |b| b.pcc_rule_name = Some("concurrent".into()));
        });
        sgw.send_to(&mbr(0x41, 0x2292_5555), server.local_addr())
            .await
            .expect("send");
        answered(&sgw, 0x41).await;
        drop(hook);
        {
            let ctx = crate::context::smf_self();
            let ctx = ctx.read().unwrap();
            let s = ctx.sess_find_by_id(sess.id).expect("the session");
            let b = ctx.bearer_find_by_id(bearer_id).expect("the bearer");
            assert_eq!(
                s.session_ambr.uplink, 2_291_000,
                "the concurrent AMBR stands"
            );
            assert_eq!(
                b.pcc_rule_name.as_deref(),
                Some("concurrent"),
                "the concurrent bearer update stands"
            );
            assert_eq!(b.sgw_s5u_teid, 0x2292_5555, "the handler's endpoint landed");
            assert_eq!(s.qos_flow_to_modify_list, vec![bearer_id], "and its list");
        }

        // Run 2: the session is released meanwhile; nothing brings it back.
        let hook = crate::context::set_interleave("modify_bearer", move || {
            let ctx = crate::context::smf_self();
            let ctx = ctx.read().unwrap();
            ctx.bearer_remove(bid);
            ctx.sess_remove(sid);
        });
        sgw.send_to(&mbr(0x42, 0x2292_6666), server.local_addr())
            .await
            .expect("send");
        answered(&sgw, 0x42).await;
        drop(hook);
        let ctx = crate::context::smf_self();
        let ctx = ctx.read().unwrap();
        assert!(
            ctx.sess_find_by_id(sess.id).is_none(),
            "the session stays released"
        );
        assert!(
            ctx.bearer_find_by_id(bearer_id).is_none(),
            "and so does its bearer"
        );
        drop(ctx);
        server.close();
    }

    /// #2291: a dedicated bearer's activation keeps what another task wrote to the
    /// bearer across its S5/S8 and PFCP round trips. At each of its two write-backs
    /// (`eps_bearer_uplink` after the uplink's PFCP modification, `eps_bearer_active`
    /// after the Create Bearer Response and the downlink's), a concurrent QoS change is
    /// made to the stored bearer; both must survive, and so must the activation's own
    /// fields.
    ///
    /// REVERT-VERIFIED: with either write-back restored to a whole copy
    /// (`bearer_update`), its marker is reverted and the matching assertion fails.
    #[tokio::test]
    async fn a_dedicated_bearer_activation_keeps_a_concurrent_update_2291() {
        let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
        let _seeded = crate::context::SeededState::track();
        let upf = crate::pfcp_path::stand_in::associated_upf().await;
        let voice = |set: fn(&mut crate::context::SmfBearer)| {
            move || {
                let ctx = crate::context::smf_self();
                let ctx = ctx.read().unwrap();
                if let Some(b) = ctx
                    .sess_find_all_by(|_| true)
                    .into_iter()
                    .find_map(|s| ctx.bearer_find_by_pcc_rule_name(s.id, "voice"))
                {
                    ctx.bearer_modify(b.id, set);
                }
            }
        };
        let _uplink = crate::context::set_interleave(
            "eps_bearer_uplink",
            voice(|b| b.qos.mbr_uplink = 2_291_001),
        );
        let _active = crate::context::set_interleave(
            "eps_bearer_active",
            voice(|b| b.qos.mbr_downlink = 2_291_002),
        );
        upf.clear_seen();
        let (server, sgw, _port, sess, pgw_c_teid) =
            pdn_with_local_rules(0x93, vec![voice_rule()]).await;
        let (cbr, _) = recv_type(&sgw, gtp2_message_type::CREATE_BEARER_REQUEST).await;
        let pgw_u = cbr
            .bearer_context(0)
            .unwrap()
            .expect("Bearer Context")
            .fteid(1)
            .unwrap()
            .expect("the PGW's S5/S8-U F-TEID");
        let pgw_u_teid = pgw_u.teid;
        sgw.send_to(
            &s5c_create_bearer_response(cbr.header.sequence_number, pgw_c_teid, 6, 16, Some(pgw_u)),
            server.local_addr(),
        )
        .await
        .expect("send");
        let bearer = stored_bearer(sess.id, 6).await.expect("the active bearer");
        assert_eq!(
            bearer.qos.mbr_downlink, 2_291_002,
            "the concurrent update made during the activation's round trips stands"
        );
        assert_eq!(
            bearer.qos.mbr_uplink, 2_291_001,
            "the concurrent update made during the uplink's round trip stands"
        );
        assert_eq!(
            bearer.sgw_s5u_teid, SGW_DEDICATED_S5U_TEID,
            "the activation landed"
        );
        assert_eq!(bearer.pgw_s5u_teid, pgw_u_teid, "and so did the uplink");
        server.close();
    }

    /// #3775, TS 24.008 Table 10.5.154: the UE gets what it asked for and this PGW has, for the
    /// addresses that it has, and nothing of its own request back.
    #[test]
    fn a_ue_gets_the_options_it_asked_for_3775() {
        use crate::SessionAddress;
        let dns: Vec<std::net::IpAddr> = ["192.0.2.53", "2001:db8::53", "192.0.2.54"]
            .map(|a| a.parse().unwrap())
            .to_vec();
        let six = "2001:db8:1::1".parse().unwrap();
        let v4 = SessionAddress {
            v4: Some([10, 45, 0, 2].into()),
            ..Default::default()
        };
        let both = SessionAddress {
            v6: Some(six),
            ..v4
        };
        // PAP with a password, the P-CSCF, both kinds of DNS server, the MTU.
        let asked = b"\x80\xc0\x23\x06secret\x00\x01\x00\x00\x03\x00\x00\x0d\x00\x00\x10\x00";
        let of = |epco: bool, flag, asked: &[u8], ue, mtu| {
            let asked = Some(asked.to_vec());
            let (pco, epco) = if epco { (None, asked) } else { (asked, None) };
            let req = CreateSessionRequest {
                pco,
                epco,
                extended_options: flag,
                ..Default::default()
            };
            let options = answered_options(&req, Vec::new(), ue, (&dns, mtu));
            (answers_extended(&req), options)
        };
        let servers = [0x80, 0, 0x0d, 4, 192, 0, 2, 53, 0, 0x0d, 4, 192, 0, 2, 54];
        let link = [0, 0x10, 2, 0x05, 0x78];
        let four = [&servers[..], &link].concat();
        assert_eq!(
            of(false, false, asked, v4, Some(1400)),
            (false, Some(four.clone()))
        );
        // The ePCO has the same coding.
        assert_eq!(
            of(true, false, asked, v4, Some(1400)),
            (true, Some(four.clone()))
        );
        assert_eq!(of(false, true, asked, v4, Some(1400)), (true, Some(four)));
        let mut dual = servers[..8].to_vec();
        dual.extend_from_slice(&[0, 0x03, 16, 0x20, 0x01, 0x0d, 0xb8]);
        dual.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x53]);
        dual.extend_from_slice(&servers[8..]);
        assert_eq!(of(false, false, asked, both, None), (false, Some(dual)));
        // One thing asked; nothing that this PGW has; and unusable options.
        let one = [&[0x80][..], &link].concat();
        assert_eq!(
            of(false, false, &[0x80, 0, 0x10, 0], v4, Some(1400)).1,
            Some(one)
        );
        assert_eq!(of(false, false, &[0x80, 0, 0x10, 0], v4, None).1, None);
        for unusable in [
            &[][..],
            &[0x80],
            &[0x80, 0],
            &[0x80, 0, 0x0d],
            &[0x80, 0, 1, 9],
        ] {
            assert_eq!(of(false, false, unusable, v4, Some(1400)).1, None);
        }
    }

    /// #3775: a PCO has 251 octets at most, and the ePCO no such limit.
    #[test]
    fn a_pco_does_not_get_too_long_3775() {
        use crate::eps_iwk::build_options;
        let containers = vec![(1u16, vec![1; 200]), (2, vec![2; 45]), (3, vec![3; 44])];
        let pco = build_options(&containers, false).unwrap();
        assert_eq!((pco.len(), &pco[204..207]), (251, &[0, 3, 44][..]));
        let epco = build_options(&containers, true).unwrap();
        assert_eq!(epco.len(), 1 + 203 + 48 + 47);
        assert_eq!(build_options(&[(1, vec![0; 256])], true), None);
        assert_eq!(build_options(&[], false), None);
    }
}
