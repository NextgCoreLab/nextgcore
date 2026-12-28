//! The MME's N26/S10 GTPv2-C endpoint and the idle-mode TAU-with-N26 procedure (#347).
//!
//! TS 23.502 §4.11.1.3.2 ("5GS to EPS Idle mode mobility using N26 interface") layered
//! over TS 23.401 §5.3.3.1 ("Tracking Area Update procedure with Serving GW change").
//! This MME is the **new** node: a UE that has left NG-RAN sends it a TRACKING AREA
//! UPDATE REQUEST, and the UE's context has to be fetched from the AMF that still holds
//! it.
//!
//! ```text
//! UE --TAU REQUEST--> MME
//!                     MME --Context Request (130)--> AMF
//!                     MME <--Context Response (131)-- AMF   (MM Context + PDN Connections)
//!                     MME --Context Acknowledge (132)--> AMF
//!                     MME --Modify Bearer Request--> SGW
//! UE <--TAU ACCEPT--- MME
//! ```
//!
//! # A runtime switch, not a cargo feature
//!
//! `MME_N26_INTERWORKING=1`, default **off**, for the reason `smfd/src/eps_iwk.rs:19-29`
//! records: CI builds default features, so a cargo-feature-gated path is left
//! **uncompiled** and rots. A runtime switch is compiled always and exercised in *both*
//! states by one `cargo test` run — which is what makes #347's criterion 8 ("standalone
//! EPC unchanged with the switch off") something a test asserts rather than a claim about
//! a build CI never performs.
//!
//! # Modelled on `gtp_path`, deliberately
//!
//! Same [`Gtp2XactMgr`], same `OnceLock` server, same blocking socket with a read
//! timeout and a receive thread. N26 and S11 are two GTPv2-C interfaces on one node, and
//! a second transport design would be a second answer to "how long may a GTPv2-C message
//! take" and "when is a peer down". The NAS path that originates a Context Request
//! (`nas_dispatch::emm_tau_request`) is synchronous, so a blocking socket is also what
//! fits the caller.

use crate::context::{mme_self, EpsGuti, MmeContext};
use crate::moved_ue::MovedTau;
use crate::n26_build::{self, ContextResponseData};
use bytes::Bytes;
use nextgcore_gtp::v2::xact::{Gtp2XactConfig, Gtp2XactMgr};
use nextgcore_gtp::v2::{Gtp2FTeidIe, Gtp2Ie, Gtp2Message, Gtp2MessageType, Gtp2RecoveryIe};
use std::collections::HashMap;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

/// Is the N26 interworking leg enabled for this process?
static N26_ENABLED: AtomicBool = AtomicBool::new(false);

/// The environment variable that turns the leg on.
pub const N26_ENV_VAR: &str = "MME_N26_INTERWORKING";

/// Read the switch from the environment and record it.
///
/// Called once from startup, before anything can ask [`enabled`]. Returns whether the
/// leg is on, so the caller can decide whether to bind a socket.
pub fn init_from_env() -> bool {
    let on = std::env::var(N26_ENV_VAR)
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    N26_ENABLED.store(on, Ordering::SeqCst);
    if on {
        log::info!(
            "[MME] N26 interworking ENABLED: an inter-system TAU from 5GS will retrieve the \
             UE context from the old AMF with a GTPv2-C Context Request (TS 23.502 \
             §4.11.1.3.2)"
        );
    } else {
        log::info!(
            "[MME] N26 interworking is OFF ({N26_ENV_VAR} unset): an inter-system TAU from \
             5GS is rejected with EMM cause #9, as TS 24.301 requires of an MME with no \
             N26 interface"
        );
    }
    on
}

/// Whether the N26 leg is enabled.
pub fn enabled() -> bool {
    N26_ENABLED.load(Ordering::SeqCst)
}

/// Test-only: set the switch without going through startup.
///
/// The caller must hold [`crate::gtp_path::S11_TEST_LOCK`] via
/// [`crate::gtp_path::lock_s11`]. This module deliberately declares **no lock of its
/// own**: one lock per switch serialises that switch's writers and orders nothing else,
/// and the globals involved here (`N26_ENABLED`, `N26_SERVER`, `PENDING_CONTEXT_REQUESTS`
/// and the UE/session/bearer pools this procedure writes) overlap the ones S11's lock
/// already guards. #276 showed that a second lock over the same variables *hangs* the
/// suite rather than merely flaking it.
#[cfg(test)]
pub fn set_for_test(on: bool) {
    N26_ENABLED.store(on, Ordering::SeqCst);
}

/// The installed N26 server exists after this: the first test that needs one installs it. Callers
/// hold [`crate::gtp_path::S11_TEST_LOCK`].
#[cfg(test)]
pub(crate) fn serve_for_test() {
    if server().is_none() {
        let any = "127.0.0.1:0".parse().unwrap();
        install_server(N26Server::open(any, Gtp2XactConfig::default(), 3).unwrap());
    }
}

struct N26Inner {
    socket: UdpSocket,
    local_addr: SocketAddr,
    restart_counter: u8,
    xact: Mutex<Gtp2XactMgr>,
    running: AtomicBool,
}

/// The MME's N26 (and S10) GTPv2-C endpoint.
#[derive(Clone)]
pub struct N26Server {
    inner: Arc<N26Inner>,
}

/// The process-wide N26 server, installed at startup.
///
/// A `OnceLock` rather than a parameter, for the same reason `gtp_path::S11_SERVER` is
/// one: the NAS path that originates a Context Request is synchronous code that threads
/// no transport handle. `None` means the socket was never bound — because the switch is
/// off or no address was configured — and every send then reports that rather than
/// pretending to have transmitted.
static N26_SERVER: OnceLock<N26Server> = OnceLock::new();

/// Install the process-wide N26 server. Returns `false` if one is already installed.
pub fn install_server(server: N26Server) -> bool {
    N26_SERVER.set(server).is_ok()
}

/// The installed N26 server, or `None` when the socket was never bound.
pub fn server() -> Option<&'static N26Server> {
    N26_SERVER.get()
}

/// What a sent Context Request was for, so its response can continue the TAU that
/// started it.
///
/// # Why this exists
///
/// Exactly the shape `gtp_path::PENDING_CREATES` exists for, and for the reason #329
/// records: the response path receives only raw bytes, a message type, a sequence number
/// and a peer. Without a record it cannot tell which UE's TAU a Context Response answers,
/// and would either continue the wrong procedure or none.
///
/// Keyed by **sequence number** because that is what the transaction layer already
/// correlates on ([`Gtp2XactMgr::match_response`]), so there is one notion of "which
/// request is this the answer to" rather than two that can disagree. Keying by the local
/// TEID instead would collapse two concurrent TAUs for the same UE.
///
/// Entries are **taken**, not read: a response consumes its record, so a retransmitted or
/// duplicated Context Response cannot drive the TAU continuation twice — which would send
/// the UE two TAU ACCEPTs and install its bearers twice.
#[derive(Debug, Clone, Copy)]
pub struct PendingContextRequest {
    /// The UE whose context is being fetched.
    pub mme_ue_id: u64,
    /// Its TAU REQUEST.
    pub tau: MovedTau,
}

static PENDING_CONTEXT_REQUESTS: OnceLock<Mutex<HashMap<u32, PendingContextRequest>>> =
    OnceLock::new();

fn pending_context_requests() -> &'static Mutex<HashMap<u32, PendingContextRequest>> {
    PENDING_CONTEXT_REQUESTS.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Take the record for the Context Request at `seq`, if this MME sent one.
///
/// `None` means either a response to a request this MME did not send, or one whose record
/// a first copy already consumed. Both are reasons NOT to continue the procedure, which
/// is why the caller treats them the same way.
pub fn take_pending_context_request(seq: u32) -> Option<PendingContextRequest> {
    pending_context_requests().lock().ok()?.remove(&seq)
}

/// Whether the Context Response for `mme_ue_id`'s TAU is still to come (#3703).
pub fn context_response_to_come(mme_ue_id: u64) -> bool {
    pending_context_requests()
        .lock()
        .is_ok_and(|map| map.values().any(|p| p.mme_ue_id == mme_ue_id))
}

fn record_pending_context_request(seq: u32, pending: PendingContextRequest) {
    if let Ok(mut map) = pending_context_requests().lock() {
        map.insert(seq, pending);
    }
}

/// Record a pending Context Request without sending anything.
///
/// Test-only. The response path's behaviour turns entirely on whether a record exists and
/// which UE it names, and driving that through a real socket would make every
/// response-side test also a transport test. Callers hold
/// [`crate::gtp_path::S11_TEST_LOCK`].
#[cfg(test)]
pub fn record_pending_context_request_for_test(seq: u32, pending: PendingContextRequest) {
    record_pending_context_request(seq, pending);
}

/// Drop every pending record. Declared beside the map, not in a `mod tests`, per #308.
#[cfg(test)]
pub fn clear_pending_context_requests_for_test() {
    if let Ok(mut map) = pending_context_requests().lock() {
        map.clear();
    }
}

/// Where a UE that arrived over N26 came from, so its source AMF can be told it landed (#408).
///
/// # Why this exists
///
/// The S1AP path that learns the UE arrived (`s1ap_handler::handle_handover_notify`) knows only
/// the eNB's identifiers. Without this record it cannot tell an N26 arrival from an intra-LTE
/// one, and TS 23.502 §4.11.1.2.1 step 12d makes the difference load-bearing: the source AMF
/// starts the timer that releases its NG-RAN resources *on this notification*, so an MME that
/// stays silent leaves the source gNB holding radio resources for a UE that has left.
///
/// Keyed by `mme_ue_id` because that is the identity `handle_handover_notify` resolves to, so
/// there is one notion of "which UE arrived" rather than two that can disagree.
#[derive(Debug, Clone, Copy)]
pub struct ForwardRelocationSource {
    /// The source AMF's N26 address.
    pub peer: SocketAddr,
    /// The TEID from its Sender's F-TEID, which the notification must be addressed to.
    pub amf_teid: u32,
}

static FORWARD_RELOCATION_SOURCES: OnceLock<Mutex<HashMap<u64, ForwardRelocationSource>>> =
    OnceLock::new();

fn forward_relocation_sources() -> &'static Mutex<HashMap<u64, ForwardRelocationSource>> {
    FORWARD_RELOCATION_SOURCES.get_or_init(|| Mutex::new(HashMap::new()))
}

fn record_forward_relocation_source(mme_ue_id: u64, source: ForwardRelocationSource) {
    if let Ok(mut map) = forward_relocation_sources().lock() {
        map.insert(mme_ue_id, source);
    }
}

/// Whether `mme_ue_id` is arriving over N26 from a source AMF: its Forward
/// Relocation is recorded and not yet completed. Read, not taken (#730 review B1:
/// the Handover Notify checks it before completing the handover).
pub fn forward_relocation_in_flight(mme_ue_id: u64) -> bool {
    forward_relocation_sources()
        .lock()
        .map(|m| m.contains_key(&mme_ue_id))
        .unwrap_or(false)
}

/// Take this UE's N26 arrival record, if it has one — the decision half of
/// [`notify_forward_relocation_complete`] (#408).
///
/// `Some` means "this UE arrived over N26 from that AMF, and it must be told". `None` means an
/// intra-LTE handover, which is the common case and reaches the same S1AP handler: S1AP's
/// HandoverNotify carries nothing about where the UE came from, so this record is the ONLY thing
/// distinguishing the two.
///
/// **Taken, not read.** A UE arrives once. A retained record would have a later handover for the
/// same UE notify its old source AMF a second time, and each notification starts a fresh
/// resource-release timer there (TS 23.502 §4.11.1.2.1 step 12d).
///
/// Public so the decision can be asserted without a bound socket — a test that could only
/// observe the send would read `false` for "not an N26 arrival" and `false` for "no socket"
/// alike, and so could not tell a missing gate from a missing socket.
pub fn take_forward_relocation_source(mme_ue_id: u64) -> Option<ForwardRelocationSource> {
    forward_relocation_sources().lock().ok()?.remove(&mme_ue_id)
}

/// Tell the source AMF that a UE which arrived over N26 has landed (TS 29.274 §7.3.3), #408.
///
/// Answers `false` when this UE did not arrive over N26, which is the common case — every
/// intra-LTE handover reaches here too, and an MME that sent a Forward Relocation Complete
/// Notification for one would be telling an AMF about a UE it never handed over.
///
/// The record is **taken**, not read: a UE arrives once, and a retained record would have a
/// later handover for the same UE notify an AMF a second time. That is also what makes the
/// return value meaningful — a second call for one arrival answers `false`.
///
/// # Production caller
///
/// `s1ap_handler::handle_handover_notify`, reached from the S1AP receive loop's
/// `HandoverNotify` arm — a live path, not a test-only function.
pub fn notify_forward_relocation_complete(mme_ue_id: u64) -> bool {
    // The DECISION, split from the transmission so it is assertable: the send needs a bound
    // socket a unit harness has none of, and a test that could only observe the send would read
    // `false` for "not an N26 arrival" and `false` for "no socket" alike -- so it could not tell
    // a missing gate from a missing socket. `take_forward_relocation_source` answering `Some` IS
    // the statement "this UE arrived over N26", which is the same decision/transmission split
    // `inter_system_handover_refusal` and `handle_uplink_ran_status_transfer` already use.
    let Some(source) = take_forward_relocation_source(mme_ue_id) else {
        return false;
    };
    let Some(server) = server() else {
        log::warn!(
            "UE {mme_ue_id} arrived over N26 but the N26 socket is gone, so its source AMF \
             cannot be told. That AMF will hold the UE's context and its source NG-RAN \
             resources until its own guard timer expires (TS 23.502 §4.11.1.2.1 step 12d \
             starts that timer on this notification)."
        );
        return false;
    };
    let seq = server.alloc_sequence();
    let notify = n26_build::build_forward_relocation_complete_notification(seq, source.amf_teid);
    match server.send_request(source.peer, &notify) {
        Ok(seq) => {
            log::info!(
                "N26 Forward Relocation Complete Notification sent to AMF {} (seq={seq}) for UE \
                 {mme_ue_id}: the UE has arrived on E-UTRAN. TS 23.502 §4.11.1.2.1 step 12d has \
                 the source AMF answer with a Complete Acknowledge and start the timer that \
                 releases its NG-RAN resources (step 21).",
                source.peer
            );
            true
        }
        Err(e) => {
            log::error!(
                "N26 Forward Relocation Complete Notification to {} failed: {e}. The source AMF \
                 will not learn the UE arrived and will hold its context and source NG-RAN \
                 resources until its own guard timer expires.",
                source.peer
            );
            false
        }
    }
}

/// Record an N26 arrival without driving one. Test-only; declared beside the map, not in a
/// `mod tests`, per #308.
#[cfg(test)]
pub fn record_forward_relocation_source_for_test(mme_ue_id: u64, source: ForwardRelocationSource) {
    record_forward_relocation_source(mme_ue_id, source);
}

/// Drop every N26 arrival record. Declared beside the map, not in a `mod tests`.
#[cfg(test)]
pub fn clear_forward_relocation_sources_for_test() {
    if let Ok(mut map) = forward_relocation_sources().lock() {
        map.clear();
    }
}

// ============================================================================
// EPS→5GS handover, the MME as SOURCE (#584, TS 23.502 §4.11.1.2.2)
// ============================================================================

/// An EPS→5GS relocation this MME started as the **source** (#584).
///
/// The S1AP side that started it (HANDOVER REQUIRED) and the N26 side that
/// finishes it (Forward Relocation Response, then Forward Relocation Complete
/// Notification) meet only through this record: the N26 messages carry only
/// this MME's TEID, so without it a response could not be tied to the source
/// eNB UE context its HANDOVER COMMAND must go to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EpsTo5gsRelocation {
    /// The UE being handed over.
    pub mme_ue_id: u64,
    /// Its source eNB UE context, which the HANDOVER COMMAND (or PREPARATION
    /// FAILURE) and later the UE CONTEXT RELEASE COMMAND go to.
    pub source_enb_ue_id: u64,
    /// Sequence number of the Forward Relocation Request.
    pub sequence: u32,
    /// The target AMF's N26 address.
    pub amf_peer: SocketAddr,
    /// The target AMF's N26 TEID, known once its response accepted.
    pub amf_teid: Option<u32>,
}

/// Keyed by this MME's N26 TEID for the relocation, which is the header TEID
/// of every message the AMF sends back for it (TS 29.274 §5.5.1).
static EPS_TO_5GS_RELOCATIONS: OnceLock<Mutex<HashMap<u32, EpsTo5gsRelocation>>> = OnceLock::new();

fn eps_to_5gs_relocations() -> &'static Mutex<HashMap<u32, EpsTo5gsRelocation>> {
    EPS_TO_5GS_RELOCATIONS.get_or_init(|| Mutex::new(HashMap::new()))
}

/// The N26 TEID this MME uses for `mme_ue_id`'s relocation: the UE's pool id,
/// the identity space `handle_forward_relocation_request` already uses.
pub fn eps_to_5gs_local_teid(mme_ue_id: u64) -> u32 {
    mme_ue_id as u32
}

/// The relocation in flight for `mme_ue_id`, if any.
pub fn eps_to_5gs_relocation(mme_ue_id: u64) -> Option<EpsTo5gsRelocation> {
    eps_to_5gs_relocations()
        .lock()
        .ok()?
        .get(&eps_to_5gs_local_teid(mme_ue_id))
        .copied()
}

/// Drop `mme_ue_id`'s relocation (HANDOVER CANCEL from the source eNB, TS
/// 23.502 §4.11.1.2.3), so a late Forward Relocation Response cannot send a
/// HANDOVER COMMAND for a handover the eNB gave up. Returns whether one was in
/// flight.
pub fn cancel_eps_to_5gs_relocation(mme_ue_id: u64) -> bool {
    take_eps_to_5gs_relocation(mme_ue_id).is_some()
}

/// Drop `mme_ue_id`'s relocation and return it (#592): the HANDOVER CANCEL path
/// needs the record to tell the target AMF.
pub fn take_eps_to_5gs_relocation(mme_ue_id: u64) -> Option<EpsTo5gsRelocation> {
    eps_to_5gs_relocations()
        .lock()
        .ok()
        .and_then(|mut m| m.remove(&eps_to_5gs_local_teid(mme_ue_id)))
}

/// Tell the target AMF that an EPS→5GS handover was cancelled (TS 23.502
/// §4.11.1.2.3 step 2, #592): a Relocation Cancel Request carrying the UE's
/// IMSI, so the AMF releases the target NG-RAN resources and the SM contexts
/// it prepared. Returns the request's sequence number; the Relocation Cancel
/// Response closes it.
pub fn send_relocation_cancel(
    ctx: &MmeContext,
    record: &EpsTo5gsRelocation,
) -> Result<u32, String> {
    let server = server().ok_or_else(|| "no N26 socket bound".to_string())?;
    // The same IMSI digits the Forward Relocation Request carried.
    let imsi = ctx
        .mme_ue_find_by_id(record.mme_ue_id)
        .map(|ue| ue.imsi_bcd)
        .unwrap_or_default();
    let msg =
        n26_build::build_relocation_cancel_request(server.alloc_sequence(), record.amf_teid, &imsi);
    let seq = server.send_request(record.amf_peer, &msg)?;
    log::info!(
        "N26 Relocation Cancel Request sent to AMF {} (seq={seq}, TEID {:#x}) for UE {}: the \
         source eNB cancelled the EPS to 5GS handover (TS 23.502 §4.11.1.2.3 step 2)",
        record.amf_peer,
        record.amf_teid.unwrap_or(0),
        record.mme_ue_id
    );
    Ok(seq)
}

/// Record a relocation without sending. Test-only; declared beside the map.
/// Callers hold [`crate::gtp_path::S11_TEST_LOCK`].
#[cfg(test)]
pub fn record_eps_to_5gs_relocation_for_test(record: EpsTo5gsRelocation) {
    if let Ok(mut map) = eps_to_5gs_relocations().lock() {
        map.insert(eps_to_5gs_local_teid(record.mme_ue_id), record);
    }
}

/// Drop every relocation record. Test-only; declared beside the map. Callers
/// hold [`crate::gtp_path::S11_TEST_LOCK`].
#[cfg(test)]
pub fn clear_eps_to_5gs_relocations_for_test() {
    if let Ok(mut map) = eps_to_5gs_relocations().lock() {
        map.clear();
    }
}

/// Send the Forward Relocation Request of an EPS→5GS handover (TS 23.502
/// §4.11.1.2.2.2 step 3) to the configured AMF and record the relocation.
///
/// `build` gets the sequence number and this MME's Sender's F-TEID and returns
/// the message. Every reason nothing was sent is an `Err` naming it, so the
/// caller answers the source eNB with HANDOVER PREPARATION FAILURE rather than
/// leaving it waiting out TS1RELOCprep.
pub fn send_eps_to_5gs_relocation<F>(
    ctx: &MmeContext,
    mme_ue_id: u64,
    source_enb_ue_id: u64,
    build: F,
) -> Result<u32, String>
where
    F: FnOnce(u32, &Gtp2FTeidIe) -> Gtp2Message,
{
    if !enabled() {
        return Err(format!(
            "N26 interworking is off ({N26_ENV_VAR} unset): this MME has no interface to a 5GS \
             target"
        ));
    }
    let server = server().ok_or_else(|| {
        "no N26 socket bound: mme.n26.server is unset or the bind failed".to_string()
    })?;
    let peer = *ctx
        .amf_n26_list
        .first()
        .ok_or_else(|| "no AMF N26 peer configured (mme.n26.client.amf)".to_string())?;
    let std::net::IpAddr::V4(v4) = server.local_addr().ip() else {
        return Err(
            "the N26 socket is bound to an IPv6 address; this MME builds an IPv4 F-TEID only"
                .to_string(),
        );
    };
    let local_teid = eps_to_5gs_local_teid(mme_ue_id);
    let seq = server.alloc_sequence();
    let fteid = Gtp2FTeidIe::new_ipv4(n26_build::S10_N26_MME_GTP_C, local_teid, v4.octets());
    let msg = build(seq, &fteid);
    // Recorded BEFORE the send (#359): the response can race the return.
    if let Ok(mut map) = eps_to_5gs_relocations().lock() {
        map.insert(
            local_teid,
            EpsTo5gsRelocation {
                mme_ue_id,
                source_enb_ue_id,
                sequence: seq,
                amf_peer: peer,
                amf_teid: None,
            },
        );
    }
    match server.send_request(peer, &msg) {
        Ok(seq) => {
            log::info!(
                "N26 Forward Relocation Request sent to AMF {peer} (seq={seq}) for UE \
                 {mme_ue_id}: EPS to 5GS handover, this MME is the source (TS 23.502 \
                 §4.11.1.2.2.2 step 3)"
            );
            Ok(seq)
        }
        Err(e) => {
            cancel_eps_to_5gs_relocation(mme_ue_id);
            Err(e)
        }
    }
}

/// Act on a Forward Relocation Response to an EPS→5GS Forward Relocation
/// Request (TS 23.502 §4.11.1.2.2.2 step 14): the S1AP PDUs to send, which are
/// the HANDOVER COMMAND to the source eNB on acceptance and a HANDOVER
/// PREPARATION FAILURE otherwise. Empty when the response is for no relocation
/// this MME has in flight (a late or stray response).
pub fn handle_eps_to_5gs_relocation_response(
    ctx: &MmeContext,
    msg: &Gtp2Message,
) -> Vec<crate::s1ap_handler::S1apSend> {
    let teid = msg.header.teid.unwrap_or(0);
    let record = eps_to_5gs_relocations()
        .lock()
        .ok()
        .and_then(|m| m.get(&teid).copied())
        .filter(|r| r.sequence == msg.header.sequence_number);
    let Some(record) = record else {
        log::info!(
            "N26 Forward Relocation Response (TEID {teid:#x}, seq={}) matches no EPS to 5GS \
             relocation in flight; not acted on",
            msg.header.sequence_number
        );
        return Vec::new();
    };
    let response = match n26_build::parse_eps_to_5gs_forward_relocation_response(msg) {
        Ok(r) => r,
        Err(e) => {
            log::error!("N26 Forward Relocation Response unusable: {e}");
            cancel_eps_to_5gs_relocation(record.mme_ue_id);
            return crate::s1ap_handler::eps_to_5gs_preparation_failed(ctx, &record);
        }
    };
    if response.cause != n26_build::CAUSE_REQUEST_ACCEPTED {
        log::warn!(
            "N26 Forward Relocation Response from AMF {} REFUSED the EPS to 5GS handover of UE \
             {} (cause {})",
            record.amf_peer,
            record.mme_ue_id,
            response.cause
        );
        cancel_eps_to_5gs_relocation(record.mme_ue_id);
        return crate::s1ap_handler::eps_to_5gs_preparation_failed(ctx, &record);
    }
    let out = crate::s1ap_handler::eps_to_5gs_handover_command(ctx, &record, &response);
    if out.is_empty() {
        cancel_eps_to_5gs_relocation(record.mme_ue_id);
        return crate::s1ap_handler::eps_to_5gs_preparation_failed(ctx, &record);
    }
    if let Ok(mut map) = eps_to_5gs_relocations().lock() {
        if let Some(r) = map.get_mut(&teid) {
            r.amf_teid = response.amf_teid;
        }
    }
    out
}

/// Act on a Forward Relocation Complete Notification from the target AMF (TS
/// 23.502 §4.11.1.2.2.3 steps 5-6, 13): the UE has arrived in NG-RAN. Returns
/// the Forward Relocation Complete Acknowledge to answer with and the S1AP
/// PDUs to send (the source eNB's UE CONTEXT RELEASE COMMAND); `None` when the
/// notification is for no relocation this MME has in flight.
///
/// The record is TAKEN: the UE arrives once, and a retransmitted notification
/// is answered from the transaction layer's response cache.
pub fn complete_eps_to_5gs_relocation(
    ctx: &MmeContext,
    msg: &Gtp2Message,
) -> Option<(Gtp2Message, Vec<crate::s1ap_handler::S1apSend>)> {
    let teid = msg.header.teid.unwrap_or(0);
    let record = eps_to_5gs_relocations().lock().ok()?.remove(&teid)?;
    let ack = n26_build::build_forward_relocation_complete_acknowledge(
        msg.header.sequence_number,
        record.amf_teid.unwrap_or(0),
        n26_build::CAUSE_REQUEST_ACCEPTED,
    );
    let release = crate::s1ap_handler::release_after_eps_to_5gs(ctx, &record);
    Some((ack, release))
}

/// A Forward Relocation Request whose transaction ran out of retransmissions
/// (N3): the AMF never answered, so the source eNB is told the preparation
/// failed rather than left to its own timer.
fn abandon_eps_to_5gs_relocation_by_seq(seq: u32) {
    let record = eps_to_5gs_relocations().lock().ok().and_then(|mut m| {
        let teid = m
            .iter()
            .find(|(_, r)| r.sequence == seq)
            .map(|(teid, _)| *teid)?;
        m.remove(&teid)
    });
    if let Some(record) = record {
        for send in crate::s1ap_handler::eps_to_5gs_preparation_failed(mme_self(), &record) {
            crate::s1ap_path::s1ap_send(send);
        }
    }
}

impl N26Server {
    /// Bind the N26 socket and start the receive and retransmission loops.
    pub fn open(
        bind: SocketAddr,
        config: Gtp2XactConfig,
        restart_counter: u8,
    ) -> Result<Self, String> {
        let socket = UdpSocket::bind(bind).map_err(|e| format!("bind {bind}: {e}"))?;
        // A read timeout rather than a non-blocking socket, so the receive thread can
        // observe `running` and exit at shutdown instead of spinning — same as S11's.
        socket
            .set_read_timeout(Some(Duration::from_millis(100)))
            .map_err(|e| e.to_string())?;
        let local_addr = socket.local_addr().map_err(|e| e.to_string())?;

        let inner = Arc::new(N26Inner {
            socket,
            local_addr,
            restart_counter,
            xact: Mutex::new(Gtp2XactMgr::new(config)),
            running: AtomicBool::new(true),
        });

        {
            let inner = inner.clone();
            std::thread::Builder::new()
                .name("mme-n26-recv".into())
                .spawn(move || {
                    let mut buf = [0u8; 4096];
                    while inner.running.load(Ordering::SeqCst) {
                        match inner.socket.recv_from(&mut buf) {
                            Ok((len, peer)) => handle_datagram(&inner, &buf[..len], peer),
                            Err(e)
                                if e.kind() == std::io::ErrorKind::WouldBlock
                                    || e.kind() == std::io::ErrorKind::TimedOut => {}
                            Err(e) => {
                                if inner.running.load(Ordering::SeqCst) {
                                    log::error!("N26 recv error: {e}");
                                }
                            }
                        }
                    }
                })
                .map_err(|e| e.to_string())?;
        }

        // T3-RESPONSE / N3-REQUESTS (TS 29.274 §7.6). A Context Request that is never
        // answered has to time out, or the UE's TAU hangs with no reject and the UE
        // waits out its own T3430 instead of re-attaching.
        {
            let inner = inner.clone();
            std::thread::Builder::new()
                .name("mme-n26-rtx".into())
                .spawn(move || {
                    while inner.running.load(Ordering::SeqCst) {
                        std::thread::sleep(Duration::from_millis(20));
                        let poll = {
                            let Ok(mut xact) = inner.xact.lock() else {
                                continue;
                            };
                            xact.poll(std::time::Instant::now())
                        };
                        for (peer, encoded) in poll.retransmits {
                            log::warn!("N26 T3 expiry: retransmitting to {peer}");
                            if let Err(e) = inner.socket.send_to(&encoded, peer) {
                                log::error!("N26 retransmit to {peer} failed: {e}");
                            }
                        }
                        for xact in poll.exhausted {
                            log::error!(
                                "N26 N3 exhausted: AMF {} not responding (type={}, seq={}). The \
                                 UE's inter-system TAU cannot be completed; its pending record \
                                 is dropped so a late response cannot drive it.",
                                xact.peer,
                                xact.message_type,
                                xact.sequence_number
                            );
                            // Dropped here and not left to rot: a record that outlives its
                            // transaction would let a response arriving after N3 exhaustion
                            // resume a procedure the MME has already given up on, and the UE
                            // would get a TAU ACCEPT long after it stopped waiting.
                            take_pending_context_request(xact.sequence_number);
                            // #584: an EPS to 5GS Forward Relocation Request nobody
                            // answered fails the source eNB's preparation.
                            if xact.message_type == Gtp2MessageType::ForwardRelocationRequest as u8
                            {
                                abandon_eps_to_5gs_relocation_by_seq(xact.sequence_number);
                            }
                        }
                    }
                })
                .map_err(|e| e.to_string())?;
        }

        log::info!("MME N26 GTP-C server listening on {local_addr}");
        Ok(Self { inner })
    }

    /// Stop the receive and retransmission loops.
    pub fn close(&self) {
        self.inner.running.store(false, Ordering::SeqCst);
    }

    /// Local bound address — the one the MME puts in its own F-TEID.
    pub fn local_addr(&self) -> SocketAddr {
        self.inner.local_addr
    }

    /// Outstanding transactions awaiting a triggered message.
    pub fn outstanding(&self) -> usize {
        self.inner.xact.lock().map(|x| x.outstanding()).unwrap_or(0)
    }

    /// Allocate a GTPv2-C sequence number for an initial message.
    pub fn alloc_sequence(&self) -> u32 {
        self.inner
            .xact
            .lock()
            .map(|mut x| x.alloc_sequence())
            .unwrap_or(1)
    }

    /// Send an initial (request) message and arm T3/N3.
    pub fn send_request(&self, peer: SocketAddr, msg: &Gtp2Message) -> Result<u32, String> {
        let encoded = Bytes::from(msg.encode().to_vec());
        let seq = msg.header.sequence_number;
        {
            let mut xact = self.inner.xact.lock().map_err(|e| e.to_string())?;
            xact.register_request(seq, msg.header.message_type, peer, encoded.clone(), 0);
        }
        self.inner
            .socket
            .send_to(&encoded, peer)
            .map_err(|e| e.to_string())?;
        log::debug!(
            "N26 TX request type={} seq={seq} to {peer} len={}",
            msg.header.message_type,
            encoded.len()
        );
        Ok(seq)
    }

    /// Send a triggered (response) message, caching it so a retransmitted request is
    /// answered identically.
    pub fn send_response(&self, peer: SocketAddr, msg: &Gtp2Message) -> Result<(), String> {
        let encoded = Bytes::from(msg.encode().to_vec());
        if let Ok(mut xact) = self.inner.xact.lock() {
            xact.cache_response(peer, msg.header.sequence_number, encoded.clone());
        }
        self.inner
            .socket
            .send_to(&encoded, peer)
            .map_err(|e| e.to_string())?;
        Ok(())
    }
}

/// Route an N26 datagram.
///
/// Correlation happens FIRST and only then dispatch, the same ordering
/// `gtp_path::handle_datagram` uses and for the same reason: an uncorrelated response is
/// one this MME did not ask for, and letting it reach the procedure would allow a stray
/// datagram to install a UE's security context.
fn handle_datagram(inner: &Arc<N26Inner>, data: &[u8], peer: SocketAddr) {
    let mut bytes = Bytes::copy_from_slice(data);
    let msg = match Gtp2Message::decode(&mut bytes) {
        Ok(m) => m,
        Err(e) => {
            log::error!("[DROP] cannot decode N26 datagram from {peer}: {e}");
            return;
        }
    };
    let msg_type = msg.header.message_type;
    let seq = msg.header.sequence_number;

    // Echo is path management and needs no session state (TS 29.274 §7.1.1).
    if msg_type == Gtp2MessageType::EchoRequest as u8 {
        let reply = Gtp2Message::echo_response(seq, inner.restart_counter);
        if let Err(e) = inner.socket.send_to(&reply.encode(), peer) {
            log::error!("N26 Echo Response to {peer} failed: {e}");
        }
        return;
    }
    if msg_type == Gtp2MessageType::EchoResponse as u8 {
        return;
    }

    // Only a request sent to `peer` can be closed by what `peer` sends (#735).
    //
    // Close first, dispatch second, deliberately (#942 review): once the
    // transaction is closed no retransmission timer can resend the request
    // while its procedure runs, and a duplicate of this response is matched to
    // nothing rather than dispatched twice. The cost is that `outstanding() ==
    // 0` does not mean the procedure has run yet; a test waits for the
    // procedure's own effect (#934).
    let matched = match inner.xact.lock() {
        Ok(mut xact) => xact.match_response_from(peer, seq, msg_type),
        Err(_) => None,
    };

    if matched.is_some() {
        if msg_type == Gtp2MessageType::ContextResponse as u8 {
            handle_context_response(mme_self(), &msg, seq, peer);
        } else if msg_type == Gtp2MessageType::ForwardRelocationResponse as u8 {
            // #584: this MME is the SOURCE of an EPS to 5GS handover.
            for send in handle_eps_to_5gs_relocation_response(mme_self(), &msg) {
                crate::s1ap_path::s1ap_send(send);
            }
        } else if msg_type == Gtp2MessageType::RelocationCancelResponse as u8 {
            // #592: TS 23.502 §4.11.1.2.3 step 5. The source eNB was already
            // acknowledged; this only closes the request.
            let cause = n26_build::relocation_cancel_response_cause(&msg);
            if cause == Some(n26_build::CAUSE_REQUEST_ACCEPTED) {
                log::info!(
                    "N26 Relocation Cancel Response from AMF {peer} (seq={seq}): the target \
                     released its preparation"
                );
            } else {
                log::warn!(
                    "N26 Relocation Cancel Response from AMF {peer} (seq={seq}) cause {cause:?}: \
                     the target did not confirm the release"
                );
            }
        } else if msg_type == Gtp2MessageType::ForwardRelocationCompleteAcknowledge as u8 {
            // #408: the source AMF has confirmed the handover completed, which per
            // TS 23.401 §5.5.1.2.2 step 15 is what licences the target MME to stop treating
            // the move as in flight. The context is already installed and the UE is already
            // being served, so there is nothing to apply -- saying so beats a silent drop.
            log::info!(
                "N26 Forward Relocation Complete Acknowledge from AMF {peer} (seq={seq}): the \
                 source AMF has confirmed the relocation and will release its NG-RAN resources \
                 (TS 23.502 §4.11.1.2.1 step 12d starts that timer, step 21 sends the release). \
                 This MME already serves the UE; nothing further is owed on N26."
            );
        } else {
            log::info!(
                "N26 triggered message type={msg_type} seq={seq} from {peer} correlated but \
                 not acted on: this MME has no handler for it"
            );
        }
        return;
    }

    // #735, TS 29.274 §7.6: a retransmitted initial message (the peer lost the
    // response) is answered with the response already sent, not processed again.
    // Before #735 the cached Forward Relocation Complete Acknowledge was never
    // read, so a lost Acknowledge left the AMF retransmitting into "matches no
    // relocation in flight" until its N3 ran out; and a retransmitted Forward
    // Relocation Request would have installed a second context.
    if let Some(cached) = cached_response_for(inner, peer, seq, msg_type) {
        log::info!(
            "N26 retransmitted message type={msg_type} seq={seq} from {peer}: answered with the \
             cached response (TS 29.274 §7.6)"
        );
        if let Err(e) = inner.socket.send_to(&cached, peer) {
            log::error!("N26 cached response to {peer} failed: {e}");
        }
        return;
    }

    // #408: Forward Relocation Request (133) is an INITIAL message, so it does not correlate
    // to an outstanding transaction and is dispatched here. The base at `fd99448` reached the
    // log below for it, which is what this arm replaces.
    if msg_type == Gtp2MessageType::ForwardRelocationRequest as u8 {
        handle_forward_relocation_request(inner, &msg, seq, peer);
        return;
    }

    // #584: the target AMF reports the UE arrived in NG-RAN (an initial message).
    if msg_type == Gtp2MessageType::ForwardRelocationCompleteNotification as u8 {
        match complete_eps_to_5gs_relocation(mme_self(), &msg) {
            Some((ack, release)) => {
                send_response_from(inner, peer, &ack);
                for send in release {
                    crate::s1ap_path::s1ap_send(send);
                }
            }
            None => {
                // TS 29.274 §5.5.2: an unknown TEID-C is answered "Context not found" with
                // header TEID 0, so the AMF stops retransmitting now rather than after N3 x T3
                // and knows this MME holds no such relocation. Cached like any response, so a
                // retransmission gets the same answer.
                log::info!(
                    "N26 Forward Relocation Complete Notification (TEID {:#x}, seq={seq}) from \
                     {peer} matches no EPS to 5GS relocation in flight: answered 'Context not \
                     found'",
                    msg.header.teid.unwrap_or(0)
                );
                let ack = n26_build::build_forward_relocation_complete_acknowledge(
                    seq,
                    0,
                    n26_build::CAUSE_CONTEXT_NOT_FOUND,
                );
                send_response_from(inner, peer, &ack);
            }
        }
        return;
    }

    // #963: the source AMF cancels a 5GS to EPS handover this MME is the target of
    // (TS 23.502 §4.11.1.2.3 step 2). An initial message, so it is answered here.
    if msg_type == Gtp2MessageType::RelocationCancelRequest as u8 {
        let response = handle_relocation_cancel_request(mme_self(), &msg, peer);
        send_response_from(inner, peer, &response);
        return;
    }

    log::info!(
        "N26 message type={msg_type} seq={seq} from {peer} matches no outstanding \
         transaction. Implemented: Context Request/Response/Acknowledge as the NEW node \
         (#347) and Forward Relocation Request (133) as the TARGET of a 5GS-to-EPS handover \
         (#408). Anything else is either an initial message this MME does not serve or a late \
         duplicate response."
    );
}

/// Handle a **Relocation Cancel Request** (TS 29.274 §7.3.16, type 139) from the source
/// AMF of a 5GS to EPS handover this MME is preparing as the target (TS 23.502 §4.11.1.2.3
/// step 2, #963), and return the Relocation Cancel Response.
///
/// The relocation is found among this MME's N26 arrivals not yet completed, from `peer`:
/// - by the header TEID, which is the TEID this MME gave in its Forward Relocation
///   Response (the MME UE id);
/// - or, with TEID 0 (the AMF had no response yet, §5.5.2), by the IMSI.
///
/// The UE context `handle_forward_relocation_request` installed is released: its bearers,
/// PDN connections, the eNB UE context and the MME UE. This MME creates no Serving GW
/// session for an N26 arrival before the UE lands, so there is none to delete. Answered
/// "Request accepted", or "IMSI/IMEI not known" (§7.3.17) when nothing matches.
pub fn handle_relocation_cancel_request(
    ctx: &MmeContext,
    msg: &Gtp2Message,
    peer: SocketAddr,
) -> Gtp2Message {
    let seq = msg.header.sequence_number;
    let teid = msg.header.teid.unwrap_or(0);
    let imsi = n26_build::relocation_cancel_request_imsi(msg);
    let candidates: Vec<(u64, ForwardRelocationSource)> = forward_relocation_sources()
        .lock()
        .map(|m| {
            m.iter()
                .filter(|(_, s)| s.peer == peer)
                .map(|(id, s)| (*id, *s))
                .collect()
        })
        .unwrap_or_default();
    let found = candidates.into_iter().find(|(id, _)| {
        if teid != 0 {
            *id as u32 == teid
        } else {
            imsi.as_deref().is_some_and(|imsi| {
                ctx.mme_ue_find_by_id(*id)
                    .is_some_and(|ue| ue.imsi_bcd == imsi)
            })
        }
    });
    let Some((mme_ue_id, source)) = found else {
        log::info!(
            "N26 Relocation Cancel Request from {peer} (seq={seq}, TEID {teid:#x}, IMSI \
             {imsi:?}) matches no 5GS to EPS relocation in flight: answered 'IMSI/IMEI not \
             known'"
        );
        return n26_build::build_relocation_cancel_response(
            seq,
            0,
            n26_build::CAUSE_IMSI_IMEI_NOT_KNOWN,
        );
    };
    take_forward_relocation_source(mme_ue_id);
    // By owner, from the pools: what the install added, whether or not it reached the UE's
    // and the sessions' lists.
    let bearers: Vec<u64> = ctx
        .bearer_pool
        .read()
        .map(|p| {
            p.iter()
                .filter(|(_, b)| b.mme_ue_id == mme_ue_id)
                .map(|(id, _)| *id)
                .collect()
        })
        .unwrap_or_default();
    for id in bearers {
        ctx.bearer_remove(id);
    }
    let sessions: Vec<u64> = ctx
        .sess_pool
        .read()
        .map(|p| {
            p.iter()
                .filter(|(_, s)| s.mme_ue_id == mme_ue_id)
                .map(|(id, _)| *id)
                .collect()
        })
        .unwrap_or_default();
    for id in sessions {
        ctx.sess_remove(id);
    }
    if let Some(ue) = ctx.mme_ue_find_by_id(mme_ue_id) {
        ctx.enb_ue_remove(ue.enb_ue_id);
        ctx.mme_ue_remove(mme_ue_id);
    }
    log::info!(
        "N26 Relocation Cancel Request from AMF {peer} (seq={seq}): the 5GS to EPS handover of \
         UE {mme_ue_id} is cancelled; its prepared context and bearers are released \
         (TS 23.502 §4.11.1.2.3 step 2)"
    );
    n26_build::build_relocation_cancel_response(
        seq,
        source.amf_teid,
        n26_build::CAUSE_REQUEST_ACCEPTED,
    )
}

/// Handle a **Forward Relocation Request** (TS 29.274 §7.3.1, type 133), #408.
///
/// This MME is the **target** of a 5GS→EPS connected-mode handover (TS 23.502 §4.11.1.2.1
/// step 3 over TS 23.401 §5.5.1.2.2 step 4): the source AMF has handed over the UE's mapped EPS
/// security context and its PDN connections, and the MME must install them and admit the bearers.
///
/// # Production reachability
///
/// Reached from [`handle_datagram`], driven by the receive thread [`N26Server::open`] spawns,
/// which [`n26_open`] installs from `main.rs` at startup when the switch is on. Stated here
/// because "correct but unreachable" is this tree's commonest defect.
///
/// # The install is the SAME one #347 built, deliberately
///
/// [`install_transferred_context`] is reused unchanged rather than a second installer being
/// written for the connected-mode case. The UE context an MME must end up holding is the same
/// whether it arrived via a Context Response or a Forward Relocation Request — same MM Context,
/// same PDN connections, same write-back discipline (`&mut` under the pool write lock, because
/// `mme_ue_find_by_id` hands out a CLONE and mutating that is the defect #223/#361 found three
/// times). A second installer would be two answers to "what does a transferred context become".
fn handle_forward_relocation_request(
    inner: &Arc<N26Inner>,
    msg: &Gtp2Message,
    seq: u32,
    peer: SocketAddr,
) {
    let data = match n26_build::parse_forward_relocation_request(msg) {
        Ok(data) => data,
        Err(e) => {
            log::error!(
                "N26 Forward Relocation Request from {peer} (seq={seq}) unusable: {e}. Answering \
                 'Relocation failure' so the source AMF refuses the preparation rather than \
                 waiting out its own timer."
            );
            // Addressed to the Sender's F-TEID if the message had one; 0 otherwise, which is
            // the honest value when the very IE that would address the answer is what was
            // missing.
            let amf_teid = msg
                .get_ie(nextgcore_gtp::v2::Gtp2IeType::FTeid as u8, 0)
                .and_then(|ie| Gtp2FTeidIe::decode(&ie.value).ok())
                .map(|f| f.teid)
                .unwrap_or(0);
            let reject = n26_build::build_forward_relocation_response(
                seq,
                amf_teid,
                crate::n26_build::CAUSE_RELOCATION_FAILURE,
                None,
                &[],
                &[],
            );
            send_response_from(inner, peer, &reject);
            return;
        }
    };

    let amf_teid = data.sender_fteid.as_ref().map(|f| f.teid).unwrap_or(0);

    // The target eNB is the one the Target Identification names (TS 29.274 §8.51, #741):
    // Table 7.3.1-1 makes the IE conditional on, among others, a 5GS to EPS handover, and the
    // source gNB chose that eNB. Admitting the UE onto any other connected eNB would prepare
    // resources where the UE is not going.
    let ctx = mme_self();
    let target_ie = nextgcore_gtp::v2::Gtp2IeType::TargetIdentification as u8;
    let target = match data.target_identification.as_deref() {
        None => {
            log::error!(
                "N26 Forward Relocation Request from {peer} (seq={seq}) has no Target \
                 Identification, which Table 7.3.1-1 requires for a 5GS to EPS handover \
                 (29274-j60.txt:18029); answering 'Conditional IE missing'"
            );
            let reject = n26_build::build_forward_relocation_rejection(
                seq,
                amf_teid,
                n26_build::CAUSE_CONDITIONAL_IE_MISSING,
                target_ie,
                0,
            );
            send_response_from(inner, peer, &reject);
            return;
        }
        Some(body) => match n26_build::parse_enb_target_identification(body) {
            Ok(target) => target,
            Err(why) => {
                log::error!(
                    "N26 Forward Relocation Request from {peer} (seq={seq}): {why}; answering \
                     'Mandatory IE incorrect' (§7.7.8) naming the Target Identification"
                );
                let reject = n26_build::build_forward_relocation_rejection(
                    seq,
                    amf_teid,
                    n26_build::CAUSE_MANDATORY_IE_INCORRECT,
                    target_ie,
                    0,
                );
                send_response_from(inner, peer, &reject);
                return;
            }
        },
    };
    let enb_id = match select_target_enb(ctx, &target) {
        Some(id) => id,
        None => {
            log::warn!(
                "N26 Forward Relocation Request from {peer}: target eNB {:#x} ({}-bit id) of \
                 the named PLMN is not S1-connected to this MME, so there is no target to admit \
                 the UE onto. Answering 'Relocation failure' -- installing a context for a UE \
                 that can never be reached would leak on every refused handover.",
                target.enb_id,
                target.enb_id_bits
            );
            let reject = n26_build::build_forward_relocation_response(
                seq,
                amf_teid,
                crate::n26_build::CAUSE_RELOCATION_FAILURE,
                None,
                &[],
                &[],
            );
            send_response_from(inner, peer, &reject);
            return;
        }
    };
    if !HANDOVER_FROM_5GS_PREPARED.load(Ordering::SeqCst) {
        log::warn!(
            "N26 Forward Relocation Request from {peer} (seq={seq}) refused: this MME does not \
             ask the target eNB for the UE's resources yet, so the UE stays in 5GS"
        );
        let reject = n26_build::build_forward_relocation_response(
            seq,
            amf_teid,
            n26_build::CAUSE_RELOCATION_FAILURE,
            None,
            &[],
            &[],
        );
        send_response_from(inner, peer, &reject);
        return;
    }
    let enb_ue_id = ctx.enb_ue_add(enb_id, crate::context::INVALID_UE_S1AP_ID);
    let mme_ue_id = ctx.mme_ue_add(enb_ue_id);

    // The install, through the production path, with the Forward Relocation data mapped onto the
    // same shape a Context Response produces. `ContextResponseData`'s fields are exactly what
    // the installer needs, so this is a projection rather than a conversion with judgement in it.
    let as_context = ContextResponseData {
        cause: n26_build::CAUSE_REQUEST_ACCEPTED,
        imsi_bcd: data.imsi_bcd.clone(),
        mm_context: data.mm_context.clone(),
        pdn_connections: data.pdn_connections.clone(),
        amf_fteid: data.sender_fteid.clone(),
    };

    if let Err(why) = install_transferred_context(ctx, mme_ue_id, &as_context) {
        log::error!(
            "N26 Forward Relocation Request from {peer} could not be installed: {why}. Answering \
             'Relocation failure' and releasing the contexts allocated for it, rather than \
             accepting a partial context the UE would arrive onto and find unusable."
        );
        // Allocated above and now useless: leaving them would leak a UE and an eNB UE context on
        // every failed relocation.
        ctx.mme_ue_remove(mme_ue_id);
        ctx.enb_ue_remove(enb_ue_id);
        let reject = n26_build::build_forward_relocation_response(
            seq,
            amf_teid,
            crate::n26_build::CAUSE_RELOCATION_FAILURE,
            None,
            &[],
            &[],
        );
        send_response_from(inner, peer, &reject);
        return;
    }

    // THE DATA-FORWARDING DECISION on this side (#408 criterion 6), and here it is the source's
    // to make: §8.12 bit 5's DFI is what says direct forwarding applies, and Table 7.3.2-2
    // conditions the instance-2 forwarding F-TEID on indirect forwarding APPLYING. This tree's
    // AMF sets neither, so the response offers no forwarding endpoint -- which is consistent
    // rather than a second ceiling. The state is NAMED so an operator reading the log knows
    // which bearers carry no forwarded data and whose decision that was.
    let bearers: Vec<(u8, Option<Gtp2FTeidIe>)> = {
        let mme_ue = ctx.mme_ue_find_by_id(mme_ue_id);
        let mut out = Vec::new();
        if let Some(mme_ue) = mme_ue {
            for sess_id in &mme_ue.sess_list {
                if let Some(sess) = ctx.sess_find_by_id(*sess_id) {
                    for bearer_id in &sess.bearer_list {
                        if let Some(bearer) = ctx.bearer_find_by_id(*bearer_id) {
                            // No forwarding endpoint: see below for why, per bearer.
                            out.push((bearer.ebi, None));
                        }
                    }
                }
            }
        }
        out
    };

    if data.direct_forwarding {
        log::info!(
            "N26 Forward Relocation Request from {peer} set the Direct Forwarding Indication, so \
             the source RAN will forward straight to the target eNB and this MME establishes no \
             indirect tunnel -- Table 7.3.2-2 conditions the instance-2 SGW/UPF forwarding \
             F-TEID on INDIRECT forwarding (29274-j60.txt:19461-19468), so the response \
             correctly carries none."
        );
    } else {
        log::info!(
            "N26 Forward Relocation Request from {peer} carries NO Direct Forwarding Indication, \
             and this MME does not establish an indirect forwarding tunnel for it either. \
             Consequence, per bearer {:?}: downlink data in flight at the source NG-RAN is \
             DISCARDED, not forwarded. This is the SOURCE's decision expressed on the wire -- \
             Table 7.3.1-1 includes the Indication only 'if any one of the applicable flags [is] \
             set to 1' (29274-j60.txt:17874), so its absence means the source asked for no \
             forwarding. Offering an endpoint unasked would have the source relay it to an \
             NG-RAN that was never told to forward into it.",
            bearers.iter().map(|(ebi, _)| *ebi).collect::<Vec<_>>()
        );
    }

    // The local F-TEID: the address this MME's N26 socket is bound to, so the source AMF's
    // Forward Relocation Complete Acknowledge reaches where this MME listens. The MME UE id is
    // the TEID, which is the same identity space `send_context_request` uses.
    let local_fteid = match inner.local_addr.ip() {
        std::net::IpAddr::V4(v4) => Some(Gtp2FTeidIe::new_ipv4(
            n26_build::S10_N26_MME_GTP_C,
            mme_ue_id as u32,
            v4.octets(),
        )),
        std::net::IpAddr::V6(_) => {
            log::warn!(
                "the N26 socket is bound to an IPv6 address; TS 29.274 §8.22 allows it but this \
                 MME builds an IPv4 F-TEID only, so no Sender's F-TEID is offered and the source \
                 AMF's Complete Acknowledge will land on TEID 0"
            );
            None
        }
    };

    // The Target-to-Source container the target eNB produces in its S1AP HANDOVER REQUEST
    // ACKNOWLEDGE is not available yet -- the eNB has not been asked. Answering with an empty
    // one is what Table 7.3.2-1 permits (the IE is conditional), and it is what a real MME does
    // before admission completes. Stating it here rather than fabricating a container: TS 38.413
    // §9.3.1.21 has the source AMF relay these bytes straight to the source gNB, which WOULD
    // decode them.
    log::info!(
        "N26 Forward Relocation Response to AMF {peer} (seq={seq}): ACCEPTED with {} bearer(s) \
         set up for UE {mme_ue_id}. The Target-to-Source transparent container is EMPTY because \
         the target eNB has not yet answered a HANDOVER REQUEST -- Table 7.3.2-1 makes that IE \
         conditional, and a fabricated container would be decoded by the source gNB.",
        bearers.len()
    );

    let response = n26_build::build_forward_relocation_response(
        seq,
        amf_teid,
        n26_build::CAUSE_REQUEST_ACCEPTED,
        local_fteid.as_ref(),
        &bearers,
        &[],
    );
    send_response_from(inner, peer, &response);

    // Remember that this UE arrived over N26 and where its source AMF is, so
    // `notify_forward_relocation_complete` can tell that AMF when the target eNB reports the UE
    // has landed. Recorded only on the ACCEPT path: a refused relocation produces no arrival, and
    // a record left behind would have a later intra-LTE handover for a recycled UE id send a
    // Forward Relocation Complete Notification to an AMF that is not expecting one.
    record_forward_relocation_source(mme_ue_id, ForwardRelocationSource { peer, amf_teid });
}

/// Whether a handover from 5GS is prepared. Off: the preparation below neither sends the target
/// eNB a HANDOVER REQUEST nor gives the PDN connections to the Serving GW, so an accepted one
/// sent the UE to an eNB that did not expect it. Refused, the UE stays in 5GS. #3706 finishes the
/// preparation and takes this away; the tests of the finished parts set it.
static HANDOVER_FROM_5GS_PREPARED: AtomicBool = AtomicBool::new(false);

/// The parts of the preparation that exist run until this drops. Callers hold
/// [`crate::gtp_path::S11_TEST_LOCK`].
#[cfg(test)]
struct HandoverFrom5gsPrepared(bool);

#[cfg(test)]
impl HandoverFrom5gsPrepared {
    fn set() -> Self {
        Self(HANDOVER_FROM_5GS_PREPARED.swap(true, Ordering::SeqCst))
    }
}

#[cfg(test)]
impl Drop for HandoverFrom5gsPrepared {
    fn drop(&mut self) {
        HANDOVER_FROM_5GS_PREPARED.store(self.0, Ordering::SeqCst);
    }
}

/// [`FORWARD_RELOCATION_TAC_NOT_ANNOUNCED`] in the Prometheus text format, for the
/// MME's `/metrics` (#858 review, MINOR A).
pub fn render_metrics() -> String {
    format!(
        "# HELP mme_n26_forward_relocation_tac_not_announced_total Forward Relocations \
         admitted onto an eNB that did not announce the selected EPS TAC in its S1 Setup \
         (a misconfigured neighbour table, or a stale S1 Setup)\n\
         # TYPE mme_n26_forward_relocation_tac_not_announced_total counter\n\
         mme_n26_forward_relocation_tac_not_announced_total {}\n",
        FORWARD_RELOCATION_TAC_NOT_ANNOUNCED.load(std::sync::atomic::Ordering::Relaxed)
    )
}

/// Forward Relocations admitted onto an eNB that did not announce the selected EPS TAC in
/// its S1 Setup (#741): a non-zero count points an operator at a misconfigured neighbour
/// table on the source side or a stale S1 Setup on the target.
pub static FORWARD_RELOCATION_TAC_NOT_ANNOUNCED: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// The S1-connected eNB a Target Identification names: same eNB id KIND (its length in bits),
/// value and PLMN, S1 Setup complete (#741). The kind matters: a macro eNB `0x12345` and a
/// home eNB `0x0012345` are different eNBs, and a home eNB is never a Type 1 or Type 4 target
/// (§8.51.4 is Type 3). A selected TAI the eNB did not announce in its S1 Setup is logged and
/// counted, not refused: the TAI does not address the eNB, and the eNB id and PLMN already do.
fn select_target_enb(
    ctx: &crate::context::MmeContext,
    target: &n26_build::EnbTarget,
) -> Option<u64> {
    let enb_id = match target.enb_id_bits {
        20 => nextgcore_s1ap::EnbId::Macro(target.enb_id),
        18 => nextgcore_s1ap::EnbId::ShortMacro(target.enb_id),
        21 => nextgcore_s1ap::EnbId::LongMacro(target.enb_id),
        _ => return None,
    };
    let id = ctx.enb_find_by_global_enb_id(&target.plmn_id, enb_id)?;
    let announced = ctx.enb_find_by_id(id).is_some_and(|enb| {
        enb.supported_ta_list.is_empty()
            || enb
                .supported_ta_list
                .iter()
                .any(|tai| tai.tac == target.tac && tai.plmn_id == target.plmn_id)
    });
    if !announced {
        FORWARD_RELOCATION_TAC_NOT_ANNOUNCED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        log::warn!(
            "N26 Forward Relocation target eNB {:#x} did not announce the selected EPS TAC \
             {:#06x} in its S1 Setup; relocating to it anyway, as the eNB id names it",
            target.enb_id,
            target.tac
        );
    }
    Some(id)
}

/// The response this MME already sent for initial message `msg_type` at
/// (`peer`, `seq`), if one is cached and it answers that message type: a
/// sequence number alone does not name one transaction (the S11 rule,
/// `gtp_path::cached_response_for`).
fn cached_response_for(
    inner: &Arc<N26Inner>,
    peer: SocketAddr,
    seq: u32,
    msg_type: u8,
) -> Option<Bytes> {
    let expected = nextgcore_gtp::v2::xact::triggered_message_type(msg_type)?;
    let cached = inner.xact.lock().ok()?.lookup_cached_response(peer, seq)?;
    (cached.get(1) == Some(&expected)).then_some(cached)
}

/// Send a triggered message from the receive thread, caching it for retransmission.
///
/// The receive thread holds `&Arc<N26Inner>` rather than an `N26Server`, so this is the same
/// send [`N26Server::send_response`] performs, reached from where the datagram was decoded. One
/// function rather than two spellings of "cache then send", because a cached response that
/// differs from the sent one is how a retransmitted request gets a different answer.
fn send_response_from(inner: &Arc<N26Inner>, peer: SocketAddr, msg: &Gtp2Message) {
    let encoded = Bytes::from(msg.encode().to_vec());
    if let Ok(mut xact) = inner.xact.lock() {
        xact.cache_response(peer, msg.header.sequence_number, encoded.clone());
    }
    if let Err(e) = inner.socket.send_to(&encoded, peer) {
        log::error!("N26 send to {peer} failed: {e}");
    }
}

/// Send a **Context Request** to the old AMF for a UE performing an inter-system TAU
/// (TS 23.401 §5.3.3.1 step 4).
///
/// Returns the sequence number on success. Every failure is named rather than silently
/// swallowed, because the caller has to decide between continuing the TAU and rejecting
/// it — and a Context Request that was never sent must not leave the UE waiting.
///
/// # Production caller
///
/// `crate::nas_dispatch::emm_tau_request`, reached from
/// `nas_dispatch::emm_message_dispatch`'s `emm_type::TAU_REQUEST` arm — a live S1AP NAS
/// path, not a test-only function. "Correct but unreachable" is this tree's commonest
/// defect, so this is stated where a reader will look for it.
pub fn send_context_request(
    ctx: &MmeContext,
    mme_ue_id: u64,
    tau: MovedTau,
    guti: &EpsGuti,
    complete_tau_request: &[u8],
    ue_validated: bool,
) -> Result<u32, String> {
    if !enabled() {
        return Err(format!(
            "N26 interworking is off ({N26_ENV_VAR} unset), so no Context Request is sent"
        ));
    }
    let server = server().ok_or_else(|| {
        "no N26 socket bound: mme.n26.server is unset or the bind failed".to_string()
    })?;
    let peer = *ctx
        .amf_n26_list
        .first()
        .ok_or_else(|| "no AMF N26 peer configured (mme.n26.client.amf)".to_string())?;

    let seq = server.alloc_sequence();
    // The MME's own F-TEID: the address the socket is actually bound to, so the AMF
    // answers where this MME listens. The TEID is the local S11 TEID space's -- the
    // sequence number is reused as the N26 TEID because this MME keys the response by
    // sequence number anyway (see `PendingContextRequest`), and a second TEID allocator
    // would be a second identity space for one transaction.
    let local = Gtp2FTeidIe::new_ipv4(
        n26_build::S10_N26_MME_GTP_C,
        seq,
        match server.local_addr().ip() {
            std::net::IpAddr::V4(v4) => v4.octets(),
            std::net::IpAddr::V6(_) => {
                return Err(
                    "the N26 socket is bound to an IPv6 address; TS 29.274 §8.22 allows it \
                     but this MME builds an IPv4 F-TEID only, so the AMF would be told an \
                     address it cannot reach"
                        .to_string(),
                )
            }
        },
    );

    let mut msg =
        n26_build::build_context_request(seq, guti, complete_tau_request, &local, ue_validated);
    // Recovery, so the AMF learns this MME's restart counter (TS 23.007 §18) on the
    // first message of the interface rather than only from an Echo.
    let mut rec = bytes::BytesMut::new();
    Gtp2RecoveryIe::new(server.inner.restart_counter).encode(&mut rec, 0);
    let mut rec = rec.freeze();
    if let Ok(ie) = Gtp2Ie::decode(&mut rec) {
        msg.add_ie(ie);
    }

    // Recorded BEFORE the send, so a send that fails after the datagram left the socket
    // cannot lose the record of what it was for -- the #359 lesson, applied the same way
    // `gtp_path::send_create_session_request` applies it.
    record_pending_context_request(seq, PendingContextRequest { mme_ue_id, tau });

    match server.send_request(peer, &msg) {
        Ok(seq) => {
            log::info!(
                "N26 Context Request sent to AMF {peer} (seq={seq}) for 4G-GUTI \
                 (MME GID={:#06x}, MME code={:#04x}, M-TMSI={:#010x}) mapped from the UE's \
                 5G-GUTI; awaiting MM context and PDN connections (TS 23.502 §4.11.1.3.2 \
                 step 4)",
                guti.mme_gid,
                guti.mme_code,
                guti.m_tmsi
            );
            Ok(seq)
        }
        Err(e) => {
            // The record is useless now and would let a stray datagram resume a TAU
            // whose request never reached the AMF.
            take_pending_context_request(seq);
            Err(e)
        }
    }
}

/// Apply a **Context Response** and continue the TAU (TS 23.401 §5.3.3.1 steps 5-8).
///
/// This is where the transfer becomes real: without the write-back below, the MME would
/// have decoded a correct message and kept no record of it — the defect #223 found in
/// smfd, where `create_session` mutated a clone returned by `sess_add_by_apn` so the wire
/// response was right while the SMF held nothing.
pub(crate) fn handle_context_response(
    ctx: &MmeContext,
    msg: &Gtp2Message,
    seq: u32,
    peer: SocketAddr,
) {
    let data = match n26_build::parse_context_response(msg) {
        Ok(data) => data,
        Err(e) => {
            log::error!("N26 Context Response from {peer} (seq={seq}) unparsable: {e}");
            return;
        }
    };

    let Some(pending) = take_pending_context_request(seq) else {
        log::debug!(
            "N26 Context Response (seq={seq}) has no pending record; nothing continued. \
             Either this MME did not send the request or a first copy already consumed it."
        );
        return;
    };

    if !data.accepted() {
        // TS 29.274 §7.3.6 names "IMSI/IMEI not known", "P-TMSI Signature mismatch",
        // "User authentication failed" and "Target access restricted for the subscriber".
        // Any of them means the old AMF will not hand the context over, so the UE has to
        // re-attach: EMM cause #9 is what TS 24.301 §5.5.3.2.5 gives for an identity the
        // network cannot derive.
        log::warn!(
            "N26 Context Response from {peer} REFUSED the transfer (cause={}); the UE's \
             inter-system TAU is rejected so it re-attaches rather than waiting",
            data.cause
        );
        reject_inter_system_tau(ctx, pending, "the old AMF refused the context transfer");
        return;
    }

    // Not acknowledged, so the AMF keeps the context (#3703).
    if pending.tau.too_late(std::time::Instant::now()) {
        reject_inter_system_tau(ctx, pending, "the old AMF answered too late");
        return;
    }

    if let Err(why) = install_transferred_context(ctx, pending.mme_ue_id, &data) {
        log::error!(
            "N26 Context Response from {peer} was accepted by the AMF but could not be \
             installed: {why}. The UE's TAU is rejected rather than accepted with a partial \
             context, which would leave it believing it has bearers this MME cannot serve."
        );
        reject_inter_system_tau(
            ctx,
            pending,
            "the transferred context could not be installed",
        );
        return;
    }

    // Step 7: Context Acknowledge. Sent only after the context is installed, so an
    // acknowledge cannot tell the AMF to release state this MME then failed to take over.
    if let Some(server) = server() {
        let amf_teid = data.amf_fteid.as_ref().map(|f| f.teid).unwrap_or(0);
        let ack =
            n26_build::build_context_acknowledge(seq, amf_teid, n26_build::CAUSE_REQUEST_ACCEPTED);
        if let Err(e) = server.send_response(peer, &ack) {
            log::error!(
                "N26 Context Acknowledge to {peer} failed: {e}. The old AMF will keep this \
                 UE's context until its guard timer expires (TS 23.502 §4.11.1.3.2 step 6) \
                 and will not discard buffered data (TS 23.401 §5.3.3.1 step 5)."
            );
        } else {
            log::info!("N26 Context Acknowledge sent to AMF {peer} (seq={seq})");
        }
    }

    // Steps 8-14, then the TAU ACCEPT (step 17): a Create Session Request for every PDN
    // connection, and the UE is answered when the Serving GW has.
    crate::moved_ue::start(ctx, pending.mme_ue_id, pending.tau);
}

/// Install a transferred context, for tests, through the **production** function.
///
/// Exposed rather than reimplemented so the end-to-end test drives the same write-back the
/// receive loop drives. A test that installed the context itself would prove only that the
/// test can write to the pools — and the write-back is exactly where #223 found smfd
/// mutating a detached clone while the wire response looked right.
#[cfg(test)]
pub fn install_transferred_context_for_test(
    ctx: &MmeContext,
    mme_ue_id: u64,
    data: &ContextResponseData,
) -> Result<(), String> {
    install_transferred_context(ctx, mme_ue_id, data)
}

/// Install a transferred MM context and its PDN connections onto this MME's UE.
///
/// Returns `Err` naming what was wrong rather than installing part of it: a session with
/// no bearers, or bearers with no security context, is a UE the MME would accept and then
/// be unable to serve.
fn install_transferred_context(
    ctx: &MmeContext,
    mme_ue_id: u64,
    data: &ContextResponseData,
) -> Result<(), String> {
    let mm_context = data
        .mm_context
        .as_ref()
        .ok_or_else(|| "accepted Context Response carries no MM Context".to_string())?;

    // Decode every PDN connection BEFORE writing anything, so a malformed second
    // connection cannot leave the first half-installed.
    let mut connections = Vec::new();
    for pdn in &data.pdn_connections {
        connections.push(n26_build::transferred_pdn_connection(pdn)?);
    }
    if connections.is_empty() {
        return Err(
            "accepted Context Response carries no PDN Connection: TS 29.274 §7.3.6 makes it \
             conditional on the UE having at least one PDU session, so an accept with none \
             describes a UE with nothing to transfer"
                .to_string(),
        );
    }

    // The security context and identity, under the pool write lock. `&mut` rather than a
    // clone-and-put-back: `mme_ue_find_by_id` hands out a CLONE, and mutating that is the
    // single most repeated defect in this tree (#223, #361).
    {
        let mut pool = ctx
            .mme_ue_pool
            .write()
            .map_err(|_| "UE pool poisoned".to_string())?;
        let mme_ue = pool
            .get_mut(&mme_ue_id)
            .ok_or_else(|| format!("UE {mme_ue_id} is gone"))?;
        n26_build::apply_mm_context(mme_ue, mm_context);
        if let Some(imsi) = &data.imsi_bcd {
            mme_ue.set_imsi(imsi);
            mme_ue.imsi_authenticated = true;
            ctx.enb_ue_is_authenticated(mme_ue.enb_ue_id);
        }
        if let Some(mei) = (!mm_context.mei.is_empty()).then_some(&mm_context.mei) {
            let len = mei.len().min(mme_ue.imeisv.len());
            mme_ue.imeisv[..len].copy_from_slice(&mei[..len]);
            mme_ue.imeisv_len = len;
        }
    }

    let kept: Vec<(u8, u32)> = connections
        .iter()
        .map(|c| (c.linked_ebi, c.pgw_s5c_teid))
        .collect();
    crate::moved_ue::replace_older_context(ctx, mme_ue_id, &kept);

    // Then the sessions and bearers.
    for conn in &connections {
        let sess_id = ctx.sess_add(mme_ue_id, 0);
        {
            let mut pool = ctx
                .sess_pool
                .write()
                .map_err(|_| "session pool poisoned".to_string())?;
            let sess = pool
                .get_mut(&sess_id)
                .ok_or_else(|| format!("session {sess_id} vanished after sess_add"))?;
            sess.apn = conn.apn.clone();
            sess.linked_ebi = Some(conn.linked_ebi);
            sess.pgw_s5c_teid = conn.pgw_s5c_teid;
            if let Some(v4) = conn.pgw_s5c_ipv4 {
                // `context::IpAddr` is mmed's own optional-v4/optional-v6 pair, not
                // `std::net::IpAddr`: an S5/S8 endpoint may be reachable over either
                // family or both, and `Option<Ipv4Addr>` alone cannot say "both".
                sess.pgw_s5c_ip = crate::context::IpAddr {
                    ipv4: Some(v4),
                    ipv6: None,
                };
            }
            sess.ambr.uplink = conn.ambr_uplink;
            sess.ambr.downlink = conn.ambr_downlink;
            if let Some(pdn_type) = conn.pdn_type() {
                // The type goes to the SGW too, in the Create Session Request.
                sess.ue_request_pdn_type = pdn_type;
                sess.paa.pdn_type = pdn_type;
                sess.paa.addr = conn.ue_ipv4.unwrap_or_default();
                sess.paa.addr6 = conn.ue_ipv6.unwrap_or_default();
            }
        }

        for bearer in &conn.bearers {
            let bearer_id = ctx.bearer_add(sess_id, mme_ue_id);
            {
                let mut pool = ctx
                    .bearer_pool
                    .write()
                    .map_err(|_| "bearer pool poisoned".to_string())?;
                let b = pool
                    .get_mut(&bearer_id)
                    .ok_or_else(|| format!("bearer {bearer_id} vanished after bearer_add"))?;
                b.ebi = bearer.ebi;
                b.qos.qci = bearer.qos.qci;
                b.qos.arp.priority_level = bearer.qos.pl;
                b.qos.arp.pre_emption_capability = u8::from(bearer.qos.pci);
                b.qos.arp.pre_emption_vulnerability = u8::from(bearer.qos.pvi);
                b.qos.mbr.uplink = bearer.qos.mbr_ul.saturating_mul(1000);
                b.qos.mbr.downlink = bearer.qos.mbr_dl.saturating_mul(1000);
                b.qos.gbr.uplink = bearer.qos.gbr_ul.saturating_mul(1000);
                b.qos.gbr.downlink = bearer.qos.gbr_dl.saturating_mul(1000);
                if let Some(teid) = bearer.pgw_s5u_teid {
                    b.pgw_s5u_teid = teid;
                }
                if let Some(v4) = bearer.pgw_s5u_ipv4 {
                    b.pgw_s5u_ip = crate::context::IpAddr {
                        ipv4: Some(v4),
                        ipv6: None,
                    };
                }
            }
            // The session has to KNOW its bearers: `nas_dispatch` reads
            // `sess.bearer_list` to build the TAU ACCEPT's EPS bearer context status, so
            // a bearer in the pool but not on the list is a bearer the UE is never told
            // about.
            if let Ok(mut pool) = ctx.sess_pool.write() {
                if let Some(sess) = pool.get_mut(&sess_id) {
                    sess.bearer_list.push(bearer_id);
                }
            }
        }

        if let Ok(mut pool) = ctx.mme_ue_pool.write() {
            if let Some(mme_ue) = pool.get_mut(&mme_ue_id) {
                mme_ue.sess_list.push(sess_id);
                mme_ue.num_of_session = mme_ue.sess_list.len();
            }
        }

        log::info!(
            "N26: installed transferred PDN connection APN='{}' (linked EBI {}, PGW-C \
             S5/S8 TEID={:#010x}, {} bearer(s)) on UE {mme_ue_id}",
            conn.apn,
            conn.linked_ebi,
            conn.pgw_s5c_teid,
            conn.bearers.len()
        );
    }

    Ok(())
}

/// Reject an inter-system TAU that could not be completed.
///
/// EMM cause **#9** "UE identity cannot be derived by the network", which is not a choice:
/// TS 24.301 (`24301-k00.txt:18854-18858`) requires it of an MME that cannot serve an
/// inter-system change from N1 mode to S1 mode, and case (c) at `:18876-18878` repeats it
/// for the failed-verification path.
pub fn reject_inter_system_tau(ctx: &MmeContext, pending: PendingContextRequest, why: &str) {
    log::info!(
        "Rejecting the inter-system TAU for UE {} with EMM cause #9 'UE identity cannot \
         be derived by the network' ({why}). TS 24.301 requires cause #9 of an MME that \
         cannot complete an N1-to-S1 change, so the UE re-attaches on EPS rather than \
         retrying a move that cannot succeed.",
        pending.mme_ue_id
    );
    let Some(enb_ue) = ctx.enb_ue_find_by_id(pending.tau.enb_ue_id) else {
        log::warn!("the eNB UE context for the rejected TAU is gone; no TAU Reject can be sent");
        return;
    };
    let Ok(mut pool) = ctx.mme_ue_pool.write() else {
        return;
    };
    let Some(mme_ue) = pool.get_mut(&pending.mme_ue_id) else {
        return;
    };
    if let Err(e) = crate::nas_path::nas_eps_send_tau_reject(
        &enb_ue,
        mme_ue,
        crate::emm_build::EmmCause::UeIdentityCannotBeDerived,
    ) {
        log::error!("TAU Reject send failed: {e}");
    }
}

/// The AMF's T3-RESPONSE in seconds (TS 29.274 §7.6), used to size how long a sent N26
/// response is kept for its retransmitted request.
pub const N26_PEER_T3_ENV: &str = "MME_N26_PEER_T3_SECS";
/// The AMF's N3-REQUESTS (TS 29.274 §7.6), with [`N26_PEER_T3_ENV`].
pub const N26_PEER_N3_ENV: &str = "MME_N26_PEER_N3";

/// Ceilings on the AMF timers [`n26_xact_config`] accepts (#897 review): a mistyped
/// value would otherwise keep every cached response for hours. 60 s x (10 + 1) is
/// over ten minutes, beyond any GTP-C retransmission schedule in use.
pub const N26_PEER_T3_MAX_SECS: u64 = 60;
/// See [`N26_PEER_T3_MAX_SECS`].
pub const N26_PEER_N3_MAX: u32 = 10;

/// The N26 transaction config, its response hold derived from the AMF's timers.
///
/// TS 29.274 §7.6: a retransmitted initial message is answered with the response already
/// sent. The AMF retransmits up to N3 times, T3 apart, so a cached response must outlive
/// (N3 + 1) x T3 of the **peer's** timers, not this MME's: an AMF configured with a longer
/// schedule than ours would otherwise retransmit after the entry had gone and have its
/// Forward Relocation Request processed a second time. Unset or unparsable values fall back to
/// the TS 29.274 defaults this tree uses everywhere (T3 = 3 s, N3 = 3, a 12 s hold); an
/// unparsable one is logged, since silently using the default is how a mistyped override goes
/// unnoticed. T3 is floored at 1 s: a zero T3 would make the hold zero and the cache useless.
pub fn n26_xact_config(peer_t3: Option<&str>, peer_n3: Option<&str>) -> Gtp2XactConfig {
    let base = Gtp2XactConfig::default();
    let t3 = match peer_t3.map(|v| v.trim().parse::<u64>()) {
        None => base.t3_response,
        Some(Ok(secs)) if secs > N26_PEER_T3_MAX_SECS => {
            log::warn!(
                "{N26_PEER_T3_ENV}={secs} is above {N26_PEER_T3_MAX_SECS}; using \
                 {N26_PEER_T3_MAX_SECS} so a mistyped value cannot keep every cached N26 \
                 response for hours"
            );
            std::time::Duration::from_secs(N26_PEER_T3_MAX_SECS)
        }
        Some(Ok(secs)) => std::time::Duration::from_secs(secs.max(1)),
        Some(Err(_)) => {
            log::warn!(
                "{N26_PEER_T3_ENV}={:?} is not a whole number of seconds; using {}s",
                peer_t3.unwrap_or_default(),
                base.t3_response.as_secs()
            );
            base.t3_response
        }
    };
    let n3 = match peer_n3.map(|v| v.trim().parse::<u32>()) {
        None => base.n3_requests,
        Some(Ok(n)) if n > N26_PEER_N3_MAX => {
            log::warn!("{N26_PEER_N3_ENV}={n} is above {N26_PEER_N3_MAX}; using {N26_PEER_N3_MAX}");
            N26_PEER_N3_MAX
        }
        Some(Ok(n)) => n,
        Some(Err(_)) => {
            log::warn!(
                "{N26_PEER_N3_ENV}={:?} is not a whole number; using {}",
                peer_n3.unwrap_or_default(),
                base.n3_requests
            );
            base.n3_requests
        }
    };
    Gtp2XactConfig {
        response_hold: t3.saturating_mul(n3.saturating_add(1)),
        ..base
    }
}

/// Bind the N26 socket from configuration and install it process-wide.
///
/// Returns `Ok(())` and logs why when the leg is off or no address is configured: an MME
/// with no N26 address is a standalone-EPC deployment, and refusing to start would break
/// every existing config that never needed the socket — which is exactly #347's criterion
/// 8.
pub fn n26_open() -> Result<(), String> {
    if !init_from_env() {
        return Ok(());
    }
    let ctx = mme_self();
    let Some(bind) = crate::config::preferred_listen(&ctx.n26_list) else {
        log::warn!(
            "{N26_ENV_VAR} is set but no mme.n26.server address is configured: the N26 \
             interface is NOT bound, so an inter-system TAU is still rejected with EMM \
             cause #9"
        );
        return Ok(());
    };
    if ctx.amf_n26_list.is_empty() {
        log::warn!(
            "{N26_ENV_VAR} is set and mme.n26.server is bound, but no mme.n26.client.amf \
             peer is configured: a Context Request has nowhere to go"
        );
    }
    // The restart counter S11 already advertises, READ from the installed server rather
    // than derived again. TS 23.007 §18 makes the counter a property of the node, and
    // `gtp_path::advance_persistent_restart_counter` increments and persists — so calling
    // it a second time here would have N26 advertise one number and S11 another, telling
    // a peer the MME had restarted between binding its two sockets.
    //
    // `gtp_open` runs before this (see `main.rs`), so the server is installed. Falling
    // back to 0 if it is not: TS 23.007 §18 treats 0 as "restart counter not available",
    // which is the truthful answer when there is no S11 socket to have derived one.
    let restart_counter = crate::gtp_path::server()
        .map(|s| s.restart_counter())
        .unwrap_or(0);
    let config = n26_xact_config(
        std::env::var(N26_PEER_T3_ENV).ok().as_deref(),
        std::env::var(N26_PEER_N3_ENV).ok().as_deref(),
    );
    let server = N26Server::open(bind, config, restart_counter)?;
    if !install_server(server) {
        log::warn!("an N26 server is already installed; this one is dropped");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gtp_path::lock_s11;

    /// #858 review, MINOR A: the not-announced-TAC count is on the MME's `/metrics`.
    #[test]
    fn the_tac_not_announced_count_is_exported() {
        let before =
            FORWARD_RELOCATION_TAC_NOT_ANNOUNCED.load(std::sync::atomic::Ordering::Relaxed);
        FORWARD_RELOCATION_TAC_NOT_ANNOUNCED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let text = render_metrics();
        assert!(text.contains("# TYPE mme_n26_forward_relocation_tac_not_announced_total counter"));
        let value: u64 = text
            .lines()
            .find_map(|l| l.strip_prefix("mme_n26_forward_relocation_tac_not_announced_total "))
            .and_then(|v| v.trim().parse().ok())
            .expect("a sample line");
        assert!(value > before, "the sample carries the count");
    }

    /// #618: each N26 response arriving on the REAL socket closes its request and
    /// reaches the procedure. Before #618 the transaction layer had no N26 pair, so
    /// `handle_datagram` dispatched none of them: the Context Response never reached
    /// the TAU, the Forward Relocation Response never reached the handover, and every
    /// request ran out its N3. The answers are built by **amfd's** own N26 builders.
    #[test]
    fn n26_responses_on_the_socket_close_their_requests_and_reach_the_procedure() {
        let _guard = lock_s11();
        clear_pending_context_requests_for_test();
        clear_eps_to_5gs_relocations_for_test();
        let amf = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        amf.set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .unwrap();
        let amf_addr = amf.local_addr().unwrap();
        let server = N26Server::open(
            "127.0.0.1:0".parse().unwrap(),
            // N3 x T3 (3.3 s) outlasts every wait below, so a request can only leave
            // the table by being answered, never by running out its retransmissions.
            Gtp2XactConfig {
                t3_response: std::time::Duration::from_millis(300),
                n3_requests: 10,
                response_hold: std::time::Duration::from_secs(1),
            },
            3,
        )
        .unwrap();
        let wait_idle = |server: &N26Server| {
            for _ in 0..200 {
                if server.outstanding() == 0 {
                    return;
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        };
        // #934: the receive thread closes the transaction BEFORE it dispatches
        // the response to the procedure (`handle_datagram`), so `outstanding()`
        // reaching 0 does not mean the procedure has run. Under a loaded full
        // suite the thread can be descheduled between the two, and asserting the
        // procedure's effect right after `wait_idle` then fails. The effect is
        // waited for instead (bounded), and asserted after.
        let wait_for = |done: &dyn Fn() -> bool| {
            for _ in 0..500 {
                if done() {
                    return;
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        };
        let pending_context_request = |seq: u32| {
            pending_context_requests()
                .lock()
                .map(|m| m.contains_key(&seq))
                .unwrap_or(false)
        };
        let request = |t: Gtp2MessageType, teid: u32| {
            let seq = server.alloc_sequence();
            let msg = Gtp2Message::new(nextgcore_gtp::v2::Gtp2Header::new(t as u8, teid, seq));
            server.send_request(amf_addr, &msg).unwrap();
            let mut buf = [0u8; 2048];
            let (_, from) = amf.recv_from(&mut buf).unwrap();
            (seq, from)
            // (Retransmissions of earlier requests cannot be read here: each one is
            // answered before the next is sent.)
        };

        // Context Request -> Context Response (a refusal): the TAU's record is consumed.
        let (seq, from) = request(Gtp2MessageType::ContextRequest, 0);
        record_pending_context_request_for_test(
            seq,
            PendingContextRequest {
                mme_ue_id: 0x618_0001,
                tau: MovedTau::for_test(0x618_0002),
            },
        );
        let rsp = nextgcore_amfd::n26_path::build_context_response_reject(
            seq,
            0,
            nextgcore_amfd::n26_path::CAUSE_IMSI_IMEI_NOT_KNOWN,
        );
        amf.send_to(&rsp.encode(), from).unwrap();
        wait_idle(&server);
        assert_eq!(
            server.outstanding(),
            0,
            "the Context Response closes the request"
        );
        wait_for(&|| !pending_context_request(seq));
        assert!(
            take_pending_context_request(seq).is_none(),
            "the Context Response reached the TAU continuation"
        );

        // Forward Relocation Request -> Forward Relocation Response (a refusal): the
        // relocation reaches the handler, which drops it.
        let mme_ue_id = 0x618_0003;
        let (seq, from) = request(Gtp2MessageType::ForwardRelocationRequest, 0);
        record_eps_to_5gs_relocation_for_test(EpsTo5gsRelocation {
            mme_ue_id,
            source_enb_ue_id: 0x618_0004,
            sequence: seq,
            amf_peer: amf_addr,
            amf_teid: None,
        });
        let rsp = nextgcore_amfd::n26_eps_to_5gs::build_forward_relocation_response_refusal(
            seq,
            eps_to_5gs_local_teid(mme_ue_id),
            81,
        );
        amf.send_to(&rsp.encode(), from).unwrap();
        wait_idle(&server);
        assert_eq!(
            server.outstanding(),
            0,
            "the Forward Relocation Response closes the request"
        );
        wait_for(&|| eps_to_5gs_relocation(mme_ue_id).is_none());
        assert!(
            eps_to_5gs_relocation(mme_ue_id).is_none(),
            "the refusal reached the handover, which abandoned it"
        );

        // Forward Relocation Complete Notification -> Acknowledge.
        let (seq, from) = request(
            Gtp2MessageType::ForwardRelocationCompleteNotification,
            0x618,
        );
        let ack =
            nextgcore_amfd::n26_build::build_forward_relocation_complete_acknowledge(seq, 0, 16);
        amf.send_to(&ack.encode(), from).unwrap();
        wait_idle(&server);
        assert_eq!(
            server.outstanding(),
            0,
            "the Acknowledge closes the notification"
        );

        // And nothing is retransmitted after the answers.
        amf.set_read_timeout(Some(std::time::Duration::from_millis(700)))
            .unwrap();
        let mut buf = [0u8; 2048];
        assert!(amf.recv_from(&mut buf).is_err(), "no retransmission");
        server.close();
    }

    /// A Forward Relocation Request from amfd's real builder, for the cache tests below.
    fn forward_relocation_request_840(imsi: &str, seq: u32, ebi: u8) -> Gtp2Message {
        use nextgcore_gtp::v2::{Gtp2AmbrIe, Gtp2ApnIe, Gtp2FTeidIe, Gtp2PdnConnectionIe};
        let mut amf_ue = nextgcore_amfd::context::AmfUe::new(0x840_0200, 840);
        amf_ue.supi = Some(format!("imsi-{imsi}"));
        amf_ue.kamf = [0x84; 32];
        amf_ue.dl_count = 0x840;
        amf_ue.nas_ksi = 3;
        amf_ue.selected_enc_algorithm = 2;
        amf_ue.selected_int_algorithm = 1;
        let mm_context = nextgcore_amfd::n26_build::build_handover_mm_context(&amf_ue, 0x840);
        let mut pdn = Gtp2PdnConnectionIe::new();
        pdn.add_ie(Gtp2ApnIe::from_string("n26cache").to_ie(0));
        pdn.add_ie(nextgcore_gtp::v2::Gtp2EbiIe::new(ebi).to_ie(0));
        pdn.add_ie(Gtp2FTeidIe::new_ipv4(7, 0x0840_0BC1, [10, 8, 4, 47]).to_ie(0));
        let mut bearer = nextgcore_gtp::v2::Gtp2BearerContextIe::new();
        bearer.set_ebi(ebi);
        bearer.set_bearer_qos(&nextgcore_gtp::v2::Gtp2BearerQosIe::new(9, 0, 0, 0, 0));
        pdn.add_ie(bearer.to_ie(0));
        pdn.add_ie(Gtp2AmbrIe::new(1_000, 2_000).to_ie(0));
        nextgcore_amfd::n26_build::build_forward_relocation_request(
            seq,
            Some(imsi),
            &Gtp2FTeidIe::new_ipv4(
                nextgcore_amfd::n26_path::N26_AMF_GTP_C,
                0x0840_0200,
                [10, 8, 4, 1],
            ),
            &mm_context,
            &[pdn.to_ie(0)],
            &[0xA8, 0x40],
            &nextgcore_amfd::n26_build::encode_enb_target_identification(
                &[0x00, 0xF1, 0x10],
                nextgcore_amfd::ngap_types::NgEnbId::Macro(0x804),
                [0x00, 0x01],
            )
            .expect("a macro eNB id encodes"),
            &[0x00, 0xF1, 0x10],
        )
    }

    /// Send `msg` to `server` and return the next datagram of `answer_type` it sends back.
    fn exchange(
        amf: &std::net::UdpSocket,
        server: &N26Server,
        msg: &Gtp2Message,
        answer_type: u8,
    ) -> Vec<u8> {
        amf.send_to(&msg.encode(), server.local_addr()).unwrap();
        let mut buf = [0u8; 4096];
        loop {
            let (len, _) = amf.recv_from(&mut buf).expect("an answer");
            if buf.get(1) == Some(&answer_type) {
                return buf[..len].to_vec();
            }
        }
    }

    /// #840 follow-up, TS 29.274 §7.6: a retransmitted Forward Relocation Request (the AMF
    /// lost the response) is answered from the cache with the SAME response and installs no
    /// second context. Processed again it would allocate a second UE, whose TEID would head a
    /// different Sender's F-TEID, so the two answers would differ and the IMSI would be held
    /// twice.
    #[test]
    fn a_retransmitted_forward_relocation_request_installs_once_and_is_answered_alike() {
        let _guard = lock_s11();
        let _prepared = HandoverFrom5gsPrepared::set();
        const IMSI: &str = "001010000000840";
        let ctx = mme_self();
        ctx.init();
        let target = ctx.enb_add("127.0.0.1:36412".parse().unwrap());
        // #858: the Target Identification names this eNB by its Global eNB ID.
        ctx.enb_set_s1_connected_for_test(
            target,
            &[0x00, 0xF1, 0x10],
            nextgcore_s1ap::EnbId::Macro(0x804),
        );
        let amf = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        amf.set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .unwrap();
        let server =
            N26Server::open("127.0.0.1:0".parse().unwrap(), Gtp2XactConfig::default(), 3).unwrap();
        let request = forward_relocation_request_840(IMSI, 0x0840, 9);
        let first = exchange(&amf, &server, &request, 134);
        let second = exchange(&amf, &server, &request, 134);
        let held = |imsi: &str| {
            ctx.mme_ue_pool
                .read()
                .unwrap()
                .iter()
                .filter(|(_, ue)| ue.imsi_bcd == imsi)
                .map(|(id, _)| *id)
                .collect::<Vec<_>>()
        };
        let installed = held(IMSI);
        assert_eq!(installed.len(), 1, "one context installed, not two");
        let response =
            Gtp2Message::decode(&mut bytes::Bytes::from(first.clone())).expect("decodes");
        assert_eq!(
            response
                .get_ie(nextgcore_gtp::v2::Gtp2IeType::Cause as u8, 0)
                .map(|ie| ie.value[0]),
            Some(crate::n26_build::CAUSE_REQUEST_ACCEPTED),
            "the first request was accepted"
        );
        assert_eq!(first, second, "the retransmission gets the same response");
        server.close();
        for id in installed {
            take_forward_relocation_source(id);
            ctx.mme_ue_remove(id);
        }
    }

    /// #840 follow-up: the cache answers a retransmission of the SAME initial message only. A
    /// different initial message reusing a cached sequence number (the AMF's counter wrapped,
    /// or a second procedure) is processed: a Forward Relocation Complete Notification on the
    /// Forward Relocation Request's number is not answered with the Forward Relocation
    /// Response. And a Notification matching no relocation is answered 'Context not found'
    /// with header TEID 0 (TS 29.274 §5.5.2), not left to run out the AMF's N3.
    #[test]
    fn the_cache_answers_only_its_own_message_type_and_an_unknown_notification_is_refused() {
        let _guard = lock_s11();
        let _prepared = HandoverFrom5gsPrepared::set();
        const IMSI: &str = "001010000000841";
        let ctx = mme_self();
        ctx.init();
        let target = ctx.enb_add("127.0.0.1:36412".parse().unwrap());
        // #858: the Target Identification names this eNB by its Global eNB ID.
        ctx.enb_set_s1_connected_for_test(
            target,
            &[0x00, 0xF1, 0x10],
            nextgcore_s1ap::EnbId::Macro(0x804),
        );
        let amf = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        amf.set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .unwrap();
        let server =
            N26Server::open("127.0.0.1:0".parse().unwrap(), Gtp2XactConfig::default(), 3).unwrap();
        exchange(
            &amf,
            &server,
            &forward_relocation_request_840(IMSI, 0x0841, 10),
            134,
        );
        // Same peer, same sequence number, a TEID no relocation holds.
        let notification =
            nextgcore_amfd::n26_eps_to_5gs::build_forward_relocation_complete_notification(
                0x0841,
                0x0841_DEAD,
            );
        amf.send_to(&notification.encode(), server.local_addr())
            .unwrap();
        let mut buf = [0u8; 4096];
        let (len, _) = amf.recv_from(&mut buf).expect("an answer");
        let answer = Gtp2Message::decode(&mut bytes::Bytes::copy_from_slice(&buf[..len])).unwrap();
        assert_eq!(
            answer.header.message_type,
            Gtp2MessageType::ForwardRelocationCompleteAcknowledge as u8,
            "processed as a Notification, not answered with the cached Forward Relocation \
             Response"
        );
        assert_eq!(answer.header.sequence_number, 0x0841);
        assert_eq!(answer.header.teid, Some(0), "TEID 0 (TS 29.274 §5.5.2)");
        let cause = answer
            .get_ie(nextgcore_gtp::v2::Gtp2IeType::Cause as u8, 0)
            .map(|ie| ie.value[0]);
        assert_eq!(cause, Some(crate::n26_build::CAUSE_CONTEXT_NOT_FOUND));
        server.close();
        let ids: Vec<u64> = ctx
            .mme_ue_pool
            .read()
            .unwrap()
            .iter()
            .filter(|(_, ue)| ue.imsi_bcd == IMSI)
            .map(|(id, _)| *id)
            .collect();
        for id in ids {
            take_forward_relocation_source(id);
            ctx.mme_ue_remove(id);
        }
    }

    /// #840 follow-up: the response hold covers the AMF's whole retransmission schedule,
    /// (N3 + 1) x T3 of the peer's timers; unset or unparsable values keep the defaults.
    #[test]
    fn the_n26_response_hold_follows_the_peers_timers() {
        let secs = |t3, n3| n26_xact_config(t3, n3).response_hold.as_secs();
        assert_eq!(secs(None, None), 12);
        assert_eq!(secs(Some("5"), Some("4")), 25);
        assert_eq!(secs(Some(" 10 "), None), 40);
        assert_eq!(secs(Some("x"), Some("-1")), 12, "unparsable: defaults");
        assert_eq!(secs(Some("0"), Some("0")), 1, "T3 floored at 1 s");
        assert_eq!(
            secs(Some("3"), Some("3000")),
            3 * (u64::from(N26_PEER_N3_MAX) + 1),
            "N3 clamped (#897 review)"
        );
        assert_eq!(
            secs(Some("86400"), Some("3")),
            N26_PEER_T3_MAX_SECS * 4,
            "T3 clamped"
        );
        let config = n26_xact_config(Some("5"), Some("4"));
        assert_eq!(
            (config.t3_response, config.n3_requests),
            (
                Gtp2XactConfig::default().t3_response,
                Gtp2XactConfig::default().n3_requests
            ),
            "this MME's own retransmission timers are unchanged"
        );
    }

    /// With the switch off nothing is sent, and the reason names the switch.
    ///
    /// This is #347's criterion 8 as an assertion rather than a claim: the code is
    /// compiled in (a runtime switch, not a cargo feature), and it still declines.
    #[test]
    fn with_the_switch_off_no_context_request_is_sent() {
        let _guard = lock_s11();
        set_for_test(false);
        let ctx = mme_self();
        let err = send_context_request(
            ctx,
            1,
            MovedTau::for_test(1),
            &EpsGuti::default(),
            &[0x07],
            true,
        )
        .expect_err("the switch is off");
        assert!(
            err.contains(N26_ENV_VAR),
            "the refusal must name the switch so an operator can find it, got {err:?}"
        );
        assert!(
            !enabled(),
            "and the switch must read as off, which is what iwk_n26_posture reads"
        );
    }

    /// The switch reads back what was set, in both directions.
    #[test]
    fn the_n26_switch_reads_back_in_both_directions() {
        let _guard = lock_s11();
        set_for_test(true);
        assert!(enabled());
        set_for_test(false);
        assert!(!enabled());
    }

    /// A pending record is TAKEN, so a duplicated Context Response cannot drive the TAU
    /// twice.
    ///
    /// Driving it twice would send the UE two TAU ACCEPTs and install its bearers twice,
    /// so the idempotency here is not hygiene — it is the difference between one session
    /// and two for the same APN.
    #[test]
    fn a_pending_context_request_is_consumed_by_the_first_response() {
        let _guard = lock_s11();
        clear_pending_context_requests_for_test();
        record_pending_context_request_for_test(
            0x5347,
            PendingContextRequest {
                mme_ue_id: 11,
                tau: MovedTau::for_test(22),
            },
        );
        let first = take_pending_context_request(0x5347).expect("the first take succeeds");
        assert_eq!(first.mme_ue_id, 11);
        assert_eq!(first.tau.enb_ue_id, 22);
        assert!(
            take_pending_context_request(0x5347).is_none(),
            "a second Context Response with the same sequence number must find nothing: \
             continuing twice would install the UE's bearers twice"
        );
        clear_pending_context_requests_for_test();
    }

    /// **#347 criterion 4**: the idle-mode TAU-with-N26 transfer completes, end to end,
    /// across BOTH daemons — and the transferred context is readable from the MME's store
    /// afterwards.
    ///
    /// # Why this drives amfd rather than a fixture
    ///
    /// The Context Response is built by `nextgcore_amfd::n26_path::build_context_response`,
    /// the **real** producer, from a real `AmfUe` — and its MM Context by the real
    /// `build_mm_context`. A Context Response hand-written in this crate would agree with
    /// this crate's parser by construction and could not catch the two sides drifting; that
    /// is the whole point of the strict-peer pattern lmfd, pcfd and udmd already use.
    ///
    /// # Every assertion is POSITIVE
    ///
    /// Not "no error was returned" — a negative assertion is satisfied by every path that
    /// never arrives, which is exactly the trap that let a dead MBS manager and a caller-less
    /// `udm_nrf_register` ship. So each of the five things a transfer is *for* is read back
    /// out of the MME's own pools:
    ///
    /// 1. the **IMSI** the AMF holds;
    /// 2. the **K_ASME'**, compared against an independently computed
    ///    `kdf_kasme_prime(kamf, ul_count)` so a zeroed or copied key fails;
    /// 3. the **EBI** on a real `MmeBearer`;
    /// 4. the **PGW-C S5/S8 control TEID** on a real `MmeSess`;
    /// 5. the **APN**.
    #[test]
    fn an_idle_mode_tau_with_n26_transfers_the_ue_context_to_the_mme() {
        use nextgcore_gtp::v2::{
            Gtp2AmbrIe, Gtp2ApnIe, Gtp2FTeidIe, Gtp2Message, Gtp2PdnConnectionIe,
        };

        let _guard = lock_s11();
        clear_pending_context_requests_for_test();

        // ---------------- The AMF side: a UE it still serves ----------------
        //
        // Literal values distinct from every sibling test's: the MME context is
        // process-global and keyed by identity, so a shared IMSI or EBI would let two tests
        // resolve each other's UE. `0x347` prefixes mark them as this test's.
        const IMSI: &str = "001010000000347";
        const EBI: u8 = 9;
        const PGW_TEID: u32 = 0x0347_0BC1;
        const APN: &str = "n26test";
        const KAMF: [u8; 32] = [0x47; 32];
        const UL_COUNT: u32 = 0x0347;

        let mut amf_ue = nextgcore_amfd::context::AmfUe::new(0x347_0100, 100);
        amf_ue.supi = Some(format!("imsi-{IMSI}"));
        amf_ue.kamf = KAMF;
        amf_ue.ul_count = UL_COUNT;
        amf_ue.dl_count = 0x0348;
        amf_ue.nas_ksi = 6;
        amf_ue.selected_enc_algorithm = 2;
        amf_ue.selected_int_algorithm = 1;

        // The PDN connection the AMF assembles from what the SMF returned. Built through
        // the library's grouped-IE API, i.e. the same calls the SMF in `eps_transfer`
        // makes, and carrying a REAL PGW-C control-plane F-TEID so the test can assert the
        // MME recorded it.
        let mut pdn = Gtp2PdnConnectionIe::new();
        pdn.add_ie(Gtp2ApnIe::from_string(APN).to_ie(0));
        pdn.add_ie(nextgcore_gtp::v2::Gtp2EbiIe::new(EBI).to_ie(0));
        // Interface type 7 = S5/S8 PGW GTP-C (TS 29.274 Table 8.22-1).
        pdn.add_ie(Gtp2FTeidIe::new_ipv4(7, PGW_TEID, [10, 45, 3, 47]).to_ie(0));
        let mut bearer = nextgcore_gtp::v2::Gtp2BearerContextIe::new();
        bearer.set_ebi(EBI);
        bearer.set_bearer_qos(&nextgcore_gtp::v2::Gtp2BearerQosIe::new(9, 0, 0, 0, 0));
        pdn.add_ie(bearer.to_ie(0));
        pdn.add_ie(Gtp2AmbrIe::new(1_000, 2_000).to_ie(0));

        // The AMF's REAL Context Response builder.
        let response = nextgcore_amfd::n26_path::build_context_response(
            0x347,
            0xDEAD_0347,
            &amf_ue,
            "10.0.0.47:2124".parse().unwrap(),
            &[pdn.to_ie(0)],
        );

        // ---------------- The wire ----------------
        //
        // Encoded and decoded, so this is a transfer over GTPv2-C rather than a struct
        // handed between two modules. A bug in the message framing fails here.
        let encoded = response.encode();
        let mut bytes = bytes::Bytes::from(encoded.to_vec());
        let on_the_wire =
            Gtp2Message::decode(&mut bytes).expect("the AMF's Context Response decodes");
        assert_eq!(
            on_the_wire.header.message_type, 131,
            "what crossed the wire must be a Context Response (TS 29.274 type 131)"
        );

        // ---------------- The MME side: parse and install ----------------
        let data = crate::n26_build::parse_context_response(&on_the_wire)
            .expect("the MME must parse the AMF's Context Response");
        assert!(
            data.accepted(),
            "the AMF accepted, so the MME must read the cause as Request Accepted"
        );

        let ctx = mme_self();
        ctx.init();
        let enb_id = ctx.enb_add("127.0.0.1:36412".parse().unwrap());
        let enb_ue_id = ctx.enb_ue_add(enb_id, 0x347);
        let mme_ue_id = ctx.mme_ue_add(enb_ue_id);
        if let Some(enb_ue) = ctx.enb_ue_pool.write().unwrap().get_mut(&enb_ue_id) {
            enb_ue.authentication_due = true;
        }

        // Through the PRODUCTION install path, not a test reimplementation of it.
        install_transferred_context_for_test(ctx, mme_ue_id, &data)
            .expect("the transferred context must install");

        // ---------------- Assertions: read it back OUT of the MME ----------------

        let mme_ue = ctx
            .mme_ue_find_by_id(mme_ue_id)
            .expect("the UE must still be in the MME's pool");

        // 1. The IMSI. This is the subscriber identity the MME has, and before the transfer
        //    it had none — which is why the pre-#347 TAU path rejected the UE.
        assert_eq!(
            mme_ue.imsi_bcd, IMSI,
            "the transferred IMSI must be readable from the MME's UE context"
        );
        assert!(mme_ue.imsi_authenticated, "by the AMF");
        assert!(!ctx.enb_ue_find_by_id(enb_ue_id).unwrap().authentication_due);

        // 2. The mapped EPS security context, against an INDEPENDENT derivation. A stubbed,
        //    zeroed or copied-from-K_AMF key fails here and nowhere else.
        let expected_kasme = nextgcore_crypt::kdf::nextgcore_kdf_kasme_prime(&KAMF, UL_COUNT);
        assert_eq!(
            mme_ue.kasme, expected_kasme,
            "the MME's K_ASME must be K_ASME' = KDF(K_AMF, FC 0x73, uplink NAS COUNT) per \
             TS 33.501 Annex A.14.1 -- computed here from K_AMF and the COUNT, not read from \
             the message, so a zeroed or copied key cannot pass"
        );
        assert_ne!(
            mme_ue.kasme, KAMF,
            "and it must NOT be K_AMF itself: that would be a key the AMF still uses"
        );
        assert_eq!(
            mme_ue.nas_eps.mme_ksi.tsc, 1,
            "TSC = 1 marks the context MAPPED, not native (TS 33.501 §8.6.1)"
        );
        assert_eq!(
            mme_ue.nas_eps.mme_ksi.ksi, 6,
            "the eKSI value is the ngKSI's"
        );
        assert!(
            mme_ue.security_context_available,
            "the MME must now hold an established security context: without this the TAU \
             path rejects the very UE whose context it just fetched"
        );

        // 3. and 5. The session: APN and the PGW-C's S5/S8 control-plane TEID.
        assert_eq!(
            mme_ue.sess_list.len(),
            1,
            "one transferred PDN connection must produce exactly one MME session"
        );
        let sess = ctx
            .sess_find_by_id(mme_ue.sess_list[0])
            .expect("the session must be in the MME's pool");
        assert_eq!(sess.apn, APN, "the transferred APN must be readable");
        assert_eq!(
            sess.pgw_s5c_teid, PGW_TEID,
            "the PGW-C's S5/S8 control-plane TEID must be recorded: every later Modify \
             Bearer or Delete Session for this PDN connection is addressed to it, so a \
             session that decoded correctly and stored nothing is the #223 defect exactly"
        );
        assert_eq!(
            sess.pgw_s5c_ip.ipv4,
            Some([10, 45, 3, 47]),
            "and the PGW-C's address with it"
        );
        // TS 29.274 §8.7 AMBR is kbps; MmeSess::ambr is bps.
        assert_eq!(
            sess.ambr.uplink, 1_000_000,
            "the APN-AMBR must be converted from the IE's kbps to the context's bps"
        );
        assert_eq!(sess.ambr.downlink, 2_000_000);

        // 4. The bearer, with its EBI and QoS.
        assert_eq!(
            sess.bearer_list.len(),
            1,
            "the bearer must be on the SESSION's list, not merely in the pool: \
             `continue_inter_system_tau` reads `sess.bearer_list` to build the TAU ACCEPT's \
             EPS bearer context status, so a bearer missing from the list is one the UE is \
             never told about"
        );
        let installed = ctx
            .bearer_find_by_id(sess.bearer_list[0])
            .expect("the bearer must be in the MME's pool");
        assert_eq!(
            installed.ebi, EBI,
            "the transferred EPS Bearer Identity must be readable from the MME's bearer"
        );
        assert_eq!(
            installed.qos.qci, 9,
            "and its QCI, which the SMF mapped from the 5QI per TS 23.502 Annex C"
        );

        clear_pending_context_requests_for_test();
    }

    /// #3542: the addresses of a transferred PDN connection give its type, for the UE's PDN
    /// address and for the Create Session Request to the SGW.
    #[test]
    fn a_transferred_pdn_connection_has_the_type_of_its_addresses_3542() {
        use crate::esm_build::PdnType;
        use nextgcore_gtp::v2::{
            Gtp2AmbrIe, Gtp2ApnIe, Gtp2FTeidIe, Gtp2Ie, Gtp2IeType, Gtp2PdnConnectionIe,
        };
        let _guard = lock_s11();
        let v4 = [10, 35, 42, 2];
        let v6 = [0x20, 1, 0x0d, 0xb8, 0, 7, 0, 1, 0, 0, 0, 0, 0, 0, 0, 2];
        let ctx = mme_self();
        ctx.init();
        let enb_id = ctx.enb_add("127.0.0.1:36412".parse().unwrap());
        for (n, addresses, pdn_type, nas, gtp) in [
            (1, (true, false), PdnType::Ipv4, vec![1, 10, 35, 42, 2], 1),
            (
                2,
                (false, true),
                PdnType::Ipv6,
                vec![2, 0, 0, 0, 0, 0, 0, 0, 2],
                2,
            ),
            (
                3,
                (true, true),
                PdnType::Ipv4v6,
                vec![3, 0, 0, 0, 0, 0, 0, 0, 2, 10, 35, 42, 2],
                3,
            ),
        ] {
            let mut pdn = Gtp2PdnConnectionIe::new();
            pdn.add_ie(Gtp2ApnIe::from_string("n26t3542").to_ie(0));
            let address = Gtp2IeType::IpAddress as u8;
            if addresses.0 {
                pdn.add_ie(Gtp2Ie::from_slice(address, 0, &v4));
            }
            if addresses.1 {
                pdn.add_ie(Gtp2Ie::from_slice(address, 1, &v6));
            }
            pdn.add_ie(nextgcore_gtp::v2::Gtp2EbiIe::new(5).to_ie(0));
            pdn.add_ie(Gtp2FTeidIe::new_ipv4(7, 0x3542_0BC0 + n, [10, 3, 5, 42]).to_ie(0));
            let mut bearer = nextgcore_gtp::v2::Gtp2BearerContextIe::new();
            bearer.set_ebi(5);
            bearer.set_bearer_qos(&nextgcore_gtp::v2::Gtp2BearerQosIe::new(9, 0, 0, 0, 0));
            bearer.set_fteid(
                1,
                &Gtp2FTeidIe::new_ipv4(5, 0x3542_0BD0 + n, [10, 3, 5, 42]),
            );
            pdn.add_ie(bearer.to_ie(0));
            pdn.add_ie(Gtp2AmbrIe::new(1_000, 2_000).to_ie(0));
            let data = ContextResponseData {
                cause: crate::n26_build::CAUSE_REQUEST_ACCEPTED,
                imsi_bcd: Some(format!("00101000003542{n}")),
                mm_context: Some(nextgcore_gtp::v2::Gtp2MmContextIe {
                    kasme: [0x35; 32],
                    ..Default::default()
                }),
                pdn_connections: vec![pdn],
                amf_fteid: None,
            };
            let mme_ue_id = ctx.mme_ue_add(ctx.enb_ue_add(enb_id, 0x3542 + n));
            install_transferred_context_for_test(ctx, mme_ue_id, &data).unwrap();
            let mme_ue = ctx.mme_ue_find_by_id(mme_ue_id).unwrap();
            let sess = ctx.sess_find_by_id(mme_ue.sess_list[0]).unwrap();
            assert_eq!(sess.paa.pdn_type, pdn_type);
            assert_eq!(crate::esm_build::encode_pdn_address(&sess.paa), nas);
            let bearer = ctx.bearer_find_by_id(sess.bearer_list[0]).unwrap();
            let request = crate::s11_build::build_create_session_request(
                &sess,
                &mme_ue,
                &Default::default(),
                crate::s11_build::GtpCreateAction::TrackingAreaUpdate,
                1,
                &[&bearer],
                "127.0.0.1:2123".parse().unwrap(),
            )
            .unwrap();
            let asked = request.get_ie(Gtp2IeType::PdnType as u8, 0).unwrap();
            assert_eq!(asked.value[0], gtp);
        }
    }

    /// An accepted Context Response with **no** PDN connection is REFUSED, not half-installed.
    ///
    /// A UE accepted onto EPS with a security context and no bearers is worse than one
    /// rejected: it completes a TAU and then has no PDN connection to carry traffic, and the
    /// UE has no way to discover that except by timing out.
    #[test]
    fn an_accepted_response_with_no_pdn_connection_is_refused() {
        let _guard = lock_s11();

        let mut kasme = [0u8; 32];
        kasme[0] = 0x47;
        let data = ContextResponseData {
            cause: crate::n26_build::CAUSE_REQUEST_ACCEPTED,
            imsi_bcd: Some("001010000000348".to_string()),
            mm_context: Some(nextgcore_gtp::v2::Gtp2MmContextIe {
                kasme,
                ..Default::default()
            }),
            pdn_connections: Vec::new(),
            amf_fteid: None,
        };

        let ctx = mme_self();
        ctx.init();
        let enb_id = ctx.enb_add("127.0.0.1:36412".parse().unwrap());
        let enb_ue_id = ctx.enb_ue_add(enb_id, 0x348);
        let mme_ue_id = ctx.mme_ue_add(enb_ue_id);

        let err = install_transferred_context_for_test(ctx, mme_ue_id, &data)
            .expect_err("an accept with no PDN connection must not install");
        assert!(
            err.contains("PDN Connection"),
            "the error must name what was missing, got {err:?}"
        );
        assert!(
            ctx.mme_ue_find_by_id(mme_ue_id)
                .expect("the UE is still there")
                .sess_list
                .is_empty(),
            "and no session may be left behind: a UE with a security context and no bearer \
             would complete a TAU and then carry no traffic"
        );
    }

    /// **#741.** A Forward Relocation Request is answered according to the eNB its Target
    /// Identification names, on the real N26 socket: no Target Identification is
    /// 'Conditional IE missing' and a non-eNB Target Type is 'Mandatory IE incorrect', each
    /// naming IE type 121 as the offending IE (§7.7.8); an eNB this MME has no S1 with is
    /// 'Relocation failure'. Before #741 every one of them was admitted onto whichever
    /// connected eNB had the lowest pool id.
    #[test]
    fn a_forward_relocation_request_is_answered_per_its_target_identification() {
        use nextgcore_gtp::v2::{Gtp2FTeidIe, Gtp2IeType, Gtp2Message};
        let _guard = lock_s11();
        let _prepared = HandoverFrom5gsPrepared::set();
        let ctx = mme_self();
        ctx.init();
        // A connected eNB that is NOT the target: before #741 the request would land on it.
        let bystander = ctx.enb_add("127.0.0.1:47411".parse().unwrap());
        ctx.enb_set_enb_id(bystander, 0x7_4101);
        if let Some(enb) = ctx.enb_pool.write().unwrap().get_mut(&bystander) {
            enb.plmn_id = crate::s11_build::decode_plmn_bcd(&[0x00, 0xF1, 0x10]).unwrap();
            enb.enb_id_bits = 20;
            enb.state.s1_setup_success = true;
        }

        let amf = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        amf.set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .unwrap();
        let server =
            N26Server::open("127.0.0.1:0".parse().unwrap(), Gtp2XactConfig::default(), 3).unwrap();
        let mme_addr = server.local_addr();
        let mm = nextgcore_gtp::v2::Gtp2MmContextIe {
            kasme: [0x41; 32],
            ..Default::default()
        };
        // An installable PDN connection, so a request admitted onto the WRONG eNB would be
        // ACCEPTED rather than fail for an unrelated reason.
        let mut pdn = nextgcore_gtp::v2::Gtp2PdnConnectionIe::new();
        pdn.add_ie(nextgcore_gtp::v2::Gtp2ApnIe::from_string("n26t741").to_ie(0));
        pdn.add_ie(nextgcore_gtp::v2::Gtp2EbiIe::new(9).to_ie(0));
        pdn.add_ie(Gtp2FTeidIe::new_ipv4(7, 0x0741_0BC1, [10, 7, 4, 1]).to_ie(0));
        let mut bearer = nextgcore_gtp::v2::Gtp2BearerContextIe::new();
        bearer.set_ebi(9);
        bearer.set_bearer_qos(&nextgcore_gtp::v2::Gtp2BearerQosIe::new(9, 0, 0, 0, 0));
        pdn.add_ie(bearer.to_ie(0));
        pdn.add_ie(nextgcore_gtp::v2::Gtp2AmbrIe::new(1_000, 2_000).to_ie(0));
        let ask = |seq: u32, target: &[u8]| -> (u8, Option<(u8, u8)>) {
            let request = nextgcore_amfd::n26_build::build_forward_relocation_request(
                seq,
                Some("001010000000741"),
                &Gtp2FTeidIe::new_ipv4(
                    nextgcore_amfd::n26_path::N26_AMF_GTP_C,
                    0x741,
                    [127, 0, 0, 1],
                ),
                &mm,
                &[pdn.to_ie(0)],
                &[0xA7, 0x41],
                target,
                &[0x00, 0xF1, 0x10],
            );
            amf.send_to(&request.encode(), mme_addr).unwrap();
            let mut buf = [0u8; 2048];
            let (n, _) = amf.recv_from(&mut buf).unwrap();
            let mut bytes = bytes::Bytes::copy_from_slice(&buf[..n]);
            let rsp = Gtp2Message::decode(&mut bytes).expect("a GTPv2-C response");
            assert_eq!(
                rsp.header.message_type, 134,
                "a Forward Relocation Response"
            );
            assert_eq!(rsp.header.sequence_number, seq);
            let cause = rsp.get_ie(Gtp2IeType::Cause as u8, 0).expect("Cause");
            let offending = (cause.value.len() >= 6).then(|| (cause.value[2], cause.value[5]));
            (cause.value[0], offending)
        };

        assert_eq!(
            ask(0x7_4101, &[]),
            (
                crate::n26_build::CAUSE_CONDITIONAL_IE_MISSING,
                Some((Gtp2IeType::TargetIdentification as u8, 0))
            ),
            "no Target Identification"
        );
        // Target Type 5 (gNodeB ID) names no eNB.
        let gnb =
            crate::n26_build::encode_gnb_target_identification(&crate::n26_build::GnbTarget {
                plmn: [0x00, 0xF1, 0x10],
                gnb_id: 0x7_4101,
                gnb_id_len: 22,
                tac: [0, 0, 1],
            });
        assert_eq!(
            ask(0x7_4102, &gnb.value),
            (
                crate::n26_build::CAUSE_MANDATORY_IE_INCORRECT,
                Some((Gtp2IeType::TargetIdentification as u8, 0))
            ),
            "a gNodeB Target Type"
        );
        // A truncated Type 1 body.
        assert_eq!(
            ask(0x7_4103, &[0x01, 0x00, 0xF1, 0x10, 0x07]).0,
            crate::n26_build::CAUSE_MANDATORY_IE_INCORRECT,
            "a truncated Target Identification"
        );
        // A well-formed eNB this MME has no S1 with.
        let elsewhere = nextgcore_amfd::n26_build::encode_enb_target_identification(
            &[0x00, 0xF1, 0x10],
            nextgcore_amfd::ngap_types::NgEnbId::Macro(0x7_4199),
            [0x00, 0x01],
        )
        .unwrap();
        assert_eq!(
            ask(0x7_4104, &elsewhere).0,
            crate::n26_build::CAUSE_RELOCATION_FAILURE,
            "an eNB that is not connected is a relocation failure, not the bystander"
        );
        // Positive control: the bystander itself, named, is admitted.
        let named = nextgcore_amfd::n26_build::encode_enb_target_identification(
            &[0x00, 0xF1, 0x10],
            nextgcore_amfd::ngap_types::NgEnbId::Macro(0x7_4101),
            [0x00, 0x01],
        )
        .unwrap();
        assert_eq!(
            ask(0x7_4105, &named).0,
            crate::n26_build::CAUSE_REQUEST_ACCEPTED,
            "the named, connected eNB admits the UE"
        );
        // #3703: until a preparation asks the eNB (#3706), it is refused like that too.
        drop(_prepared);
        let before = ctx.mme_ue_pool.read().unwrap().len();
        assert_eq!(
            ask(0x7_4106, &named).0,
            crate::n26_build::CAUSE_RELOCATION_FAILURE,
            "the UE stays in 5GS"
        );
        assert_eq!(ctx.mme_ue_pool.read().unwrap().len(), before);
        server.close();
        ctx.enb_remove(bystander);
    }

    /// **#963**, TS 23.502 §4.11.1.2.3 step 2: the source AMF cancels a 5GS to EPS
    /// handover this MME is preparing. amfd's own N26 server and this MME's talk over real
    /// sockets:
    /// - amfd sends the Forward Relocation Request; this MME installs the UE context;
    /// - amfd's Relocation Cancel Request, at the TEID this MME gave, releases it, and the
    ///   Relocation Cancel Response ("Request accepted", at the AMF's TEID) ends amfd's
    ///   retransmissions;
    /// - a second relocation is cancelled at TEID 0 by its IMSI (the AMF had no response);
    /// - a cancel for nothing is "IMSI/IMEI not known".
    ///
    /// Revert-verified: without the handler the context stays and amfd retransmits.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)]
    async fn a_relocation_cancel_from_the_source_amf_releases_the_prepared_context() {
        use nextgcore_gtp::v2::{Gtp2FTeidIe, Gtp2IeType};
        let _guard = lock_s11();
        let _prepared = HandoverFrom5gsPrepared::set();
        let ctx = mme_self();
        ctx.init();
        clear_forward_relocation_sources_for_test();
        let target = ctx.enb_add("127.0.0.1:49631".parse().unwrap());
        ctx.enb_set_enb_id(target, 0x9_6301);
        if let Some(enb) = ctx.enb_pool.write().unwrap().get_mut(&target) {
            enb.plmn_id = crate::s11_build::decode_plmn_bcd(&[0x00, 0xF1, 0x10]).unwrap();
            enb.enb_id_bits = 20;
            enb.state.s1_setup_success = true;
        }
        let server =
            N26Server::open("127.0.0.1:0".parse().unwrap(), Gtp2XactConfig::default(), 3).unwrap();
        let mme_addr = server.local_addr();
        let amf = nextgcore_amfd::n26_path::N26Server::open("127.0.0.1:0".parse().unwrap(), 1)
            .await
            .expect("amfd N26");

        let mm = nextgcore_gtp::v2::Gtp2MmContextIe {
            kasme: [0x63; 32],
            ..Default::default()
        };
        let mut pdn = nextgcore_gtp::v2::Gtp2PdnConnectionIe::new();
        pdn.add_ie(nextgcore_gtp::v2::Gtp2ApnIe::from_string("n26t963").to_ie(0));
        pdn.add_ie(nextgcore_gtp::v2::Gtp2EbiIe::new(5).to_ie(0));
        pdn.add_ie(Gtp2FTeidIe::new_ipv4(7, 0x0963_0BC1, [10, 9, 6, 3]).to_ie(0));
        let mut bearer = nextgcore_gtp::v2::Gtp2BearerContextIe::new();
        bearer.set_ebi(5);
        bearer.set_bearer_qos(&nextgcore_gtp::v2::Gtp2BearerQosIe::new(9, 0, 0, 0, 0));
        pdn.add_ie(bearer.to_ie(0));
        pdn.add_ie(nextgcore_gtp::v2::Gtp2AmbrIe::new(1_000, 2_000).to_ie(0));
        let named = nextgcore_amfd::n26_build::encode_enb_target_identification(
            &[0x00, 0xF1, 0x10],
            nextgcore_amfd::ngap_types::NgEnbId::Macro(0x9_6301),
            [0x00, 0x01],
        )
        .unwrap();
        // The source AMF prepares a handover for `imsi`; the MME UE id it installed.
        let prepare = |seq: u32, imsi: &'static str| {
            let amf = &amf;
            let named = &named;
            let mm = &mm;
            let pdn = &pdn;
            async move {
                let request = nextgcore_amfd::n26_build::build_forward_relocation_request(
                    seq,
                    Some(imsi),
                    &amf.local_fteid(0x963).expect("IPv4"),
                    mm,
                    &[pdn.to_ie(0)],
                    &[0xA9, 0x63],
                    named,
                    &[0x00, 0xF1, 0x10],
                );
                amf.send_to_mme(mme_addr, &request).await;
                for _ in 0..200 {
                    let installed = ctx
                        .mme_ue_pool
                        .read()
                        .unwrap()
                        .values()
                        .find(|ue| ue.imsi_bcd == imsi)
                        .map(|ue| ue.id);
                    if let Some(id) = installed.filter(|id| forward_relocation_in_flight(*id)) {
                        return id;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
                panic!("the MME installs the relocated context");
            }
        };
        let released = |id: u64| {
            ctx.mme_ue_find_by_id(id).is_none()
                && !forward_relocation_in_flight(id)
                && !ctx
                    .sess_pool
                    .read()
                    .unwrap()
                    .values()
                    .any(|s| s.mme_ue_id == id)
                && !ctx
                    .bearer_pool
                    .read()
                    .unwrap()
                    .values()
                    .any(|b| b.mme_ue_id == id)
        };
        let wait_closed = |seq: u32| async move {
            for _ in 0..200 {
                if !nextgcore_amfd::n26_path::relocation_cancel_outstanding(mme_addr, seq) {
                    return true;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            false
        };

        // At the TEID the MME gave (its MME UE id, the Sender's F-TEID it answered with).
        let first = prepare(0x9_6301, "001010000009631").await;
        let seq = amf
            .send_relocation_cancel(
                nextgcore_amfd::n26_path::FivegsToEpsCancel {
                    peer: mme_addr,
                    mme_teid: Some(first as u32),
                },
                Some("001010000009631"),
            )
            .await;
        assert!(
            wait_closed(seq).await,
            "the Relocation Cancel Response closes it"
        );
        assert!(
            released(first),
            "the prepared context and bearers are released"
        );

        // At TEID 0, by the IMSI.
        let second = prepare(0x9_6302, "001010000009632").await;
        let seq = amf
            .send_relocation_cancel(
                nextgcore_amfd::n26_path::FivegsToEpsCancel {
                    peer: mme_addr,
                    mme_teid: None,
                },
                Some("001010000009632"),
            )
            .await;
        assert!(wait_closed(seq).await);
        assert!(released(second));

        // Nothing in flight: "IMSI/IMEI not known", at TEID 0.
        let request = nextgcore_amfd::n26_build::build_relocation_cancel_request(
            0x9_6303,
            None,
            Some("001010000009633"),
        );
        let response = handle_relocation_cancel_request(ctx, &request, amf.local_addr());
        assert_eq!(response.header.teid, Some(0));
        let cause = response.get_ie(Gtp2IeType::Cause as u8, 0).expect("Cause");
        assert_eq!(cause.value[0], crate::n26_build::CAUSE_IMSI_IMEI_NOT_KNOWN);

        server.close();
        ctx.enb_remove(target);
        clear_forward_relocation_sources_for_test();
    }

    /// **#741.** The target is the S1-connected eNB with the named PLMN, ENB-ID alternative
    /// and value, whichever pool id it has. Every eNB here comes up through the REAL S1
    /// Setup handler, including the Rel-15 short and long macro eNB IDs (TS 36.413
    /// §9.2.1.37). A home eNB, an eNB of another kind with an equal value, one of another
    /// PLMN and one whose S1 Setup failed are never targets.
    #[test]
    fn the_relocation_target_is_the_enb_the_target_identification_names() {
        use crate::context::PlmnId;
        use nextgcore_amfd::ngap_types::NgEnbId;
        use nextgcore_s1ap::EnbId;
        let mut ctx = MmeContext::new();
        assert!(crate::config::load_config(
            &mut ctx,
            "../../../docker/rust/configs/epc/mme.yaml"
        ));
        let served = PlmnId::new("999", "70");
        let set_up = |addr: &str, plmn: &PlmnId, enb_id: EnbId| -> (u64, bool) {
            let pool_id = ctx.enb_add(addr.parse().unwrap());
            let request = nextgcore_s1ap::S1SetupRequest {
                global_enb_id: nextgcore_s1ap::GlobalEnbId {
                    plmn_identity: crate::s1ap_build::encode_plmn_id(plmn),
                    enb_id,
                },
                enb_name: None,
                supported_tas: vec![nextgcore_s1ap::SupportedTaItem {
                    tac: 1,
                    broadcast_plmns: vec![crate::s1ap_build::encode_plmn_id(&served)],
                }],
                default_paging_drx: nextgcore_s1ap::PagingDrx::V64,
            };
            crate::s1ap_handler::handle_s1ap_message(
                &ctx,
                pool_id,
                &crate::s1ap_gen::build_s1_setup_request(&request).unwrap(),
            );
            let up = ctx
                .enb_find_by_id(pool_id)
                .is_some_and(|enb| enb.state.s1_setup_success);
            (pool_id, up)
        };
        let (bystander, _) = set_up("127.0.0.1:47421", &served, EnbId::Macro(0x7_4201));
        // A HOME eNB whose 28-bit id has the macro target's value, set up FIRST.
        let (home_twin, _) = set_up("127.0.0.1:47427", &served, EnbId::Home(0x7_4204));
        let (home_only, _) = set_up("127.0.0.1:47428", &served, EnbId::Home(0x7_4208));
        let (macro_target, _) = set_up("127.0.0.1:47424", &served, EnbId::Macro(0x7_4204));
        let (short_target, short_up) =
            set_up("127.0.0.1:47425", &served, EnbId::ShortMacro(0x2_4205));
        let (long_target, long_up) =
            set_up("127.0.0.1:47426", &served, EnbId::LongMacro(0x1A_4206));
        assert!(
            short_up && long_up,
            "S1 Setup accepts the Rel-15 short and long macro eNB IDs"
        );
        // An association whose S1 Setup has not completed.
        let not_set_up = ctx.enb_add("127.0.0.1:47422".parse().unwrap());
        ctx.enb_set_enb_id(not_set_up, 0x7_4202);
        let other_plmn = PlmnId::new("001", "01");
        let target = |plmn: &PlmnId, id: NgEnbId| {
            let body = nextgcore_amfd::n26_build::encode_enb_target_identification(
                &crate::s1ap_build::encode_plmn_id(plmn),
                id,
                [0x00, 0x01],
            )
            .unwrap();
            select_target_enb(
                &ctx,
                &crate::n26_build::parse_enb_target_identification(&body).unwrap(),
            )
        };
        assert_eq!(
            target(&served, NgEnbId::Macro(0x7_4204)),
            Some(macro_target),
            "the macro eNB, never its home-eNB twin"
        );
        assert_eq!(
            target(&served, NgEnbId::Macro(0x7_4208)),
            None,
            "a home eNB is never a Macro eNodeB target, even with the named value"
        );
        assert_eq!(
            target(&served, NgEnbId::ShortMacro(0x2_4205)),
            Some(short_target)
        );
        assert_eq!(
            target(&served, NgEnbId::LongMacro(0x1A_4206)),
            Some(long_target)
        );
        assert_eq!(
            target(&served, NgEnbId::Macro(0x2_4205)),
            None,
            "a macro id never matches the short-macro eNB of equal value"
        );
        assert_eq!(
            target(&served, NgEnbId::Macro(0x7_4202)),
            None,
            "S1 Setup not complete"
        );
        assert_eq!(
            target(&other_plmn, NgEnbId::Macro(0x7_4201)),
            None,
            "another PLMN"
        );
        assert_eq!(target(&served, NgEnbId::Macro(0x7_4201)), Some(bystander));
        let _ = (home_twin, home_only);
    }

    /// **#408 criterion 8**: a connected-mode inter-system handover transfers the bearer
    /// contexts and tunnel endpoints across BOTH daemons, and they are readable from the MME's
    /// store afterwards.
    ///
    /// # Why this drives amfd rather than a fixture
    ///
    /// The Forward Relocation Request is built by
    /// `nextgcore_amfd::n26_build::build_forward_relocation_request`, the **real** producer, from
    /// a real `AmfUe`, and its MM Context by the real `build_handover_mm_context`. A request
    /// hand-written in this crate would agree with this crate's parser by construction and could
    /// not catch the two sides drifting — the strict-peer pattern lmfd, pcfd and udmd already
    /// use. It is then **encoded and decoded over the wire**, so a framing bug fails here.
    ///
    /// # Every assertion is POSITIVE
    ///
    /// Not "no error was returned" — a negative assertion is satisfied by every path that never
    /// arrives, which is the trap that let a dead MBS manager and a caller-less
    /// `udm_nrf_register` ship. So each of the seven things a connected-mode transfer is *for* is
    /// read back out of the MME's own pools:
    ///
    /// 1. the **IMSI** the AMF held;
    /// 2. the **K_ASME'**, against an independently computed
    ///    `kdf_kasme_prime_handover(kamf, dl_count)` — so a zeroed key, a copied `K_AMF`, an
    ///    FC `0x73` key, and a key from the post-increment COUNT each fail;
    /// 3. the **`{NH, NCC=2}`** pair the MME must put in its S1 HANDOVER REQUEST — the assertion
    ///    #347's idle-mode test could not make, because idle mode has no AS keys;
    /// 4. the **EBI** on a real `MmeBearer`;
    /// 5. the **PGW-C S5/S8 control-plane TEID** and address on a real `MmeSess`;
    /// 6. the **APN** and the converted **APN-AMBR**;
    /// 7. that the bearer is on `sess.bearer_list`, not merely in the pool.
    #[test]
    fn a_connected_mode_inter_system_handover_transfers_the_bearer_contexts_to_the_mme() {
        use nextgcore_gtp::v2::{
            Gtp2AmbrIe, Gtp2ApnIe, Gtp2FTeidIe, Gtp2Message, Gtp2PdnConnectionIe,
        };

        let _guard = lock_s11();

        // ---------------- The AMF side: a UE it still serves, in CM-CONNECTED ----------------
        //
        // Literal values distinct from every sibling test's, including #347's idle-mode
        // end-to-end test: the MME context is process-global and keyed by identity, so a shared
        // IMSI or EBI would let two tests resolve each other's UE. `0x408` prefixes mark these
        // as this issue's, where #347's used `0x347`.
        const IMSI: &str = "001010000000408";
        const EBI: u8 = 8;
        const PGW_TEID: u32 = 0x0408_0BC1;
        const APN: &str = "n26hotest";
        const KAMF: [u8; 32] = [0x74; 32];
        // The DOWNLINK count, not the uplink one -- that is the whole difference from #347's
        // test, and passing an uplink value here would make assertion 2 pass for the wrong
        // reason.
        const DL_COUNT: u32 = 0x0408;
        const UL_COUNT: u32 = 0x0409;

        let mut amf_ue = nextgcore_amfd::context::AmfUe::new(0x408_0200, 200);
        amf_ue.supi = Some(format!("imsi-{IMSI}"));
        amf_ue.kamf = KAMF;
        amf_ue.dl_count = DL_COUNT;
        amf_ue.ul_count = UL_COUNT;
        amf_ue.nas_ksi = 7;
        amf_ue.selected_enc_algorithm = 2;
        amf_ue.selected_int_algorithm = 1;

        // The handover MM Context: FC 0x74 over the DOWNLINK count, with {NH, NCC=2}.
        let mm_context = nextgcore_amfd::n26_build::build_handover_mm_context(&amf_ue, DL_COUNT);

        // The PDN connection the AMF assembles from what the SMF returned, built through the
        // library's grouped-IE API -- the same calls the SMF makes in `eps_transfer`.
        // A REAL PGW-C control-plane F-TEID, so assertion 5 is able to fail.
        let mut pdn = Gtp2PdnConnectionIe::new();
        pdn.add_ie(Gtp2ApnIe::from_string(APN).to_ie(0));
        pdn.add_ie(nextgcore_gtp::v2::Gtp2EbiIe::new(EBI).to_ie(0));
        // Interface type 7 = S5/S8 PGW GTP-C (TS 29.274 Table 8.22-1).
        pdn.add_ie(Gtp2FTeidIe::new_ipv4(7, PGW_TEID, [10, 4, 8, 47]).to_ie(0));
        let mut bearer = nextgcore_gtp::v2::Gtp2BearerContextIe::new();
        bearer.set_ebi(EBI);
        bearer.set_bearer_qos(&nextgcore_gtp::v2::Gtp2BearerQosIe::new(9, 0, 0, 0, 0));
        pdn.add_ie(bearer.to_ie(0));
        pdn.add_ie(Gtp2AmbrIe::new(3_000, 4_000).to_ie(0));

        // The AMF's REAL Forward Relocation Request builder.
        let request = nextgcore_amfd::n26_build::build_forward_relocation_request(
            0x408,
            Some(IMSI),
            &Gtp2FTeidIe::new_ipv4(
                nextgcore_amfd::n26_path::N26_AMF_GTP_C,
                0x0408_0200,
                [10, 4, 8, 1],
            ),
            &mm_context,
            &[pdn.to_ie(0)],
            &[0xA4, 0x08],
            &nextgcore_amfd::n26_build::encode_enb_target_identification(
                &[0x00, 0xF1, 0x10],
                nextgcore_amfd::ngap_types::NgEnbId::Macro(0x408),
                [0x04, 0x08],
            )
            .expect("fits"),
            &[0x00, 0xF1, 0x10],
        );

        // ---------------- The wire ----------------
        //
        // Encoded and decoded, so this is a transfer over GTPv2-C rather than a struct handed
        // between two modules. A bug in the message framing fails here.
        let encoded = request.encode();
        let mut bytes = bytes::Bytes::from(encoded.to_vec());
        let on_the_wire =
            Gtp2Message::decode(&mut bytes).expect("the AMF's Forward Relocation Request decodes");
        assert_eq!(
            on_the_wire.header.message_type, 133,
            "what crossed the wire must be a Forward Relocation Request (TS 29.274 type 133)"
        );

        // ---------------- The MME side: parse and install ----------------
        let data = crate::n26_build::parse_forward_relocation_request(&on_the_wire)
            .expect("the MME must parse the AMF's Forward Relocation Request");
        assert!(
            !data.direct_forwarding,
            "this AMF sets NO Direct Forwarding Indication (#408 criterion 6), so the MME must \
             read the flag as clear -- and Table 7.3.1-1 omits the whole Indication IE when no \
             applicable flag is set, so the MME is reading an ABSENT IE as 'no forwarding' \
             rather than a present-but-zero one"
        );
        assert_eq!(
            data.source_to_target_container.as_deref(),
            Some(&[0xA4, 0x08][..]),
            "the gNB's Source-to-Target container must reach the MME byte-for-byte: it goes \
             straight into the S1AP HANDOVER REQUEST the target eNB decodes"
        );
        // #741: the AMF's Target Identification is the eNB and TAC the MME reads back.
        let target = crate::n26_build::parse_enb_target_identification(
            data.target_identification
                .as_deref()
                .expect("the Target Identification crossed"),
        )
        .expect("the MME parses the AMF's Target Identification");
        assert_eq!(
            (target.enb_id, target.enb_id_bits, target.tac),
            (0x408, 20, 0x0408)
        );

        // Project onto the shape the production installer takes -- the same projection
        // `handle_forward_relocation_request` makes, so this drives the real write-back.
        let as_context = ContextResponseData {
            cause: crate::n26_build::CAUSE_REQUEST_ACCEPTED,
            imsi_bcd: data.imsi_bcd.clone(),
            mm_context: data.mm_context.clone(),
            pdn_connections: data.pdn_connections.clone(),
            amf_fteid: data.sender_fteid.clone(),
        };

        let ctx = mme_self();
        ctx.init();
        let enb_id = ctx.enb_add("127.0.0.1:36412".parse().unwrap());
        let enb_ue_id = ctx.enb_ue_add(enb_id, 0x408);
        let mme_ue_id = ctx.mme_ue_add(enb_ue_id);

        // Through the PRODUCTION install path, not a test reimplementation of it -- the
        // write-back is exactly where #223 found smfd mutating a detached clone while the wire
        // response looked right.
        install_transferred_context_for_test(ctx, mme_ue_id, &as_context)
            .expect("the transferred context must install");

        // ---------------- Assertions: read it back OUT of the MME ----------------

        let mme_ue = ctx
            .mme_ue_find_by_id(mme_ue_id)
            .expect("the UE must still be in the MME's pool");

        // 1. The IMSI.
        assert_eq!(
            mme_ue.imsi_bcd, IMSI,
            "the transferred IMSI must be readable from the MME's UE context"
        );

        // 2. The mapped EPS security context, against an INDEPENDENT derivation with FC 0x74.
        let expected_kasme =
            nextgcore_crypt::kdf::nextgcore_kdf_kasme_prime_handover(&KAMF, DL_COUNT);
        assert_eq!(
            mme_ue.kasme, expected_kasme,
            "the MME's K_ASME must be K_ASME' = KDF(K_AMF, FC 0x74, DOWNLINK NAS COUNT) per \
             TS 33.501 Annex A.14.2 -- computed here from K_AMF and the count, not read from \
             the message, so a zeroed or copied key cannot pass"
        );
        assert_ne!(
            mme_ue.kasme,
            nextgcore_crypt::kdf::nextgcore_kdf_kasme_prime(&KAMF, DL_COUNT),
            "and it must NOT be Annex A.14.1's FC 0x73 idle-mode form for the same count: the \
             two differ only in the FC octet, so this is the assertion a copy-paste fails"
        );
        assert_ne!(
            mme_ue.kasme,
            nextgcore_crypt::kdf::nextgcore_kdf_kasme_prime_handover(&KAMF, UL_COUNT),
            "nor derived from the UPLINK count: A.14.2's P0 is the downlink one"
        );
        assert_ne!(
            mme_ue.kasme,
            nextgcore_crypt::kdf::nextgcore_kdf_kasme_prime_handover(&KAMF, DL_COUNT + 1),
            "nor from the POST-increment count: TS 33.501 §8.3.2 step 2 derives from the \
             CURRENT value and increments afterwards, and an off-by-one here gives the UE a \
             key it cannot reproduce (the nextgsim-#203 defect)"
        );
        assert_ne!(mme_ue.kasme, KAMF, "and it must not be K_AMF itself");
        assert_eq!(
            mme_ue.nas_eps.mme_ksi.tsc, 1,
            "TSC = 1 marks the context MAPPED, not native (TS 33.501 §8.6.1)"
        );
        assert_eq!(
            mme_ue.nas_eps.mme_ksi.ksi, 7,
            "the eKSI value is the ngKSI's"
        );
        assert!(
            mme_ue.security_context_available,
            "the MME must now hold an established security context"
        );

        // 3. {NH, NCC=2} -- what the MME puts in its S1 HANDOVER REQUEST so the target eNB can
        //    compute K_eNB (TS 33.501 §8.3.2 step 4). This is the assertion an idle-mode
        //    transfer cannot make, and it is read from the decoded MM Context because that is
        //    where the MME's S1AP path reads it from.
        let carried = data
            .mm_context
            .as_ref()
            .expect("the MM Context is MANDATORY in a Forward Relocation Request");
        assert!(
            carried.nhi,
            "NHI must be SET: with it clear the MME never reads NH/NCC and would put no AS key \
             material in the S1 HANDOVER REQUEST"
        );
        assert_eq!(
            carried.ncc, 2,
            "NCC must be 2: TS 33.501 §8.3.2 step 2 has the source AMF derive NH TWICE \
             (33501-k20.txt:11370-11375). NCC=1 with the second NH, or NCC=2 with the first, \
             each makes the UE and the target eNB compute different K_eNB."
        );
        let kenb = nextgcore_crypt::kdf::nextgcore_kdf_kenb(&expected_kasme, u32::MAX);
        let nh1 = nextgcore_crypt::kdf::nextgcore_kdf_nh_enb(&expected_kasme, &kenb);
        let expected_nh = nextgcore_crypt::kdf::nextgcore_kdf_nh_enb(&expected_kasme, &nh1);
        assert_eq!(
            carried.nh,
            Some(expected_nh),
            "and the NH must be the SECOND derivation, computed here independently from \
             K_ASME' over an initial K_eNB keyed with 2^32-1 (TS 33.501 §8.3.2 step 2, NOTE 3 \
             at 33501-k20.txt:11384-11389 explains the constant)"
        );
        assert_ne!(carried.nh, Some(nh1), "specifically NOT the first NH");

        // 5. and 6. The session: APN, the PGW-C's S5/S8 control-plane endpoint, the AMBR.
        assert_eq!(
            mme_ue.sess_list.len(),
            1,
            "one transferred PDN connection must produce exactly one MME session"
        );
        let sess = ctx
            .sess_find_by_id(mme_ue.sess_list[0])
            .expect("the session must be in the MME's pool");
        assert_eq!(sess.apn, APN, "the transferred APN must be readable");
        assert_eq!(
            sess.pgw_s5c_teid, PGW_TEID,
            "the PGW-C's S5/S8 control-plane TEID must be recorded: every later Modify Bearer \
             or Delete Session for this PDN connection is addressed to it, so a session that \
             decoded correctly and stored nothing is the #223 defect exactly"
        );
        assert_eq!(
            sess.pgw_s5c_ip.ipv4,
            Some([10, 4, 8, 47]),
            "and the PGW-C's address with it"
        );
        // TS 29.274 §8.7 AMBR is kbps; MmeSess::ambr is bps.
        assert_eq!(
            sess.ambr.uplink, 3_000_000,
            "the APN-AMBR must be converted from the IE's kbps to the context's bps"
        );
        assert_eq!(sess.ambr.downlink, 4_000_000);

        // 4. and 7. The bearer, with its EBI and QoS, ON THE SESSION'S LIST.
        assert_eq!(
            sess.bearer_list.len(),
            1,
            "the bearer must be on the SESSION's list, not merely in the pool: the S1AP \
             handover path reads `sess.bearer_list` to build the HANDOVER REQUEST's E-RAB list, \
             so a bearer missing from the list is one the target eNB is never asked to admit"
        );
        let installed = ctx
            .bearer_find_by_id(sess.bearer_list[0])
            .expect("the bearer must be in the MME's pool");
        assert_eq!(
            installed.ebi, EBI,
            "the transferred EPS Bearer Identity must be readable from the MME's bearer"
        );
        assert_eq!(
            installed.qos.qci, 9,
            "and its QCI, which the SMF mapped from the 5QI per TS 23.502 Annex C"
        );

        // The MME's answer, built by the production builder and read back by amfd's production
        // parser -- so the response leg is proven across the same seam as the request leg.
        let response = crate::n26_build::build_forward_relocation_response(
            0x408,
            data.sender_fteid.as_ref().map(|f| f.teid).unwrap_or(0),
            crate::n26_build::CAUSE_REQUEST_ACCEPTED,
            Some(&Gtp2FTeidIe::new_ipv4(
                crate::n26_build::S10_N26_MME_GTP_C,
                mme_ue_id as u32,
                [10, 4, 8, 2],
            )),
            &[(EBI, None)],
            &[],
        );
        let encoded = response.encode();
        let mut bytes = bytes::Bytes::from(encoded.to_vec());
        let on_the_wire = Gtp2Message::decode(&mut bytes).expect("the response decodes");
        let parsed = nextgcore_amfd::n26_build::parse_forward_relocation_response(&on_the_wire)
            .expect("the AMF must parse the MME's Forward Relocation Response");
        assert!(parsed.accepted(), "the MME accepted");
        assert_eq!(
            parsed.mme_fteid.as_ref().map(|f| f.teid),
            Some(mme_ue_id as u32),
            "the AMF must recover the MME's TEID, or its Forward Relocation Complete \
             Acknowledge lands on no UE context at the MME"
        );
        assert_eq!(
            parsed.set_up_bearers.len(),
            1,
            "and the set-up bearer list must cross the wire"
        );
        assert_eq!(parsed.set_up_bearers[0].ebi, EBI);
        assert_eq!(
            parsed.set_up_bearers[0].forwarding_fteid, None,
            "with NO forwarding endpoint, because this AMF asked for none -- Table 7.3.2-2 \
             conditions the instance-2 F-TEID on indirect forwarding APPLYING \
             (29274-j60.txt:19461-19468), so its absence is the consistent answer rather than \
             a second ceiling"
        );
    }

    /// **#408 criterion 7**: with the switches off, no Forward Relocation is driven and the
    /// refusal stands.
    ///
    /// This is a test rather than a claim about a build CI never performs, which is the whole
    /// reason the leg is behind a **runtime** switch: the code is compiled in and still declines.
    #[test]
    fn with_the_switches_off_no_forward_relocation_is_driven_and_the_refusal_stands() {
        let _guard = lock_s11();
        set_for_test(false);

        assert!(
            !enabled(),
            "the MME's N26 switch must read as off, which is what the Context Request path reads"
        );

        // A Forward Relocation Request arriving with the switch off must still PARSE -- parsing
        // is pure and has no switch -- but nothing about the MME's posture changes, and that is
        // the point: the gate is at the socket, so with the switch off no datagram ever reaches
        // the parser in production because no socket is bound.
        assert!(
            server().is_none() || !enabled(),
            "with the switch off either no socket was ever bound, or the switch reads off so \
             `send_context_request` and the Forward Relocation path both decline"
        );

        // And the AMF side: its drivability predicate is false in every state that lacks the
        // switch, which is what keeps `inter_system_handover_refusal` refusing.
        for socket_bound in [false, true] {
            for has_peer in [false, true] {
                assert!(
                    !nextgcore_amfd::n26_path::is_forward_relocation_drivable(
                        false,
                        socket_bound,
                        has_peer
                    ),
                    "with the AMF switch OFF a Forward Relocation must not be drivable \
                     regardless of socket ({socket_bound}) or peer ({has_peer}): the switch is \
                     the first conjunct, and #408 criterion 7 requires standalone 5GC to be \
                     unchanged with it off"
                );
            }
        }
    }

    /// **#408 criterion 2, and a reachability guard**: the Forward Relocation Complete
    /// Notification fires for an N26 arrival and **not** for an intra-LTE handover.
    ///
    /// # Why this test exists
    ///
    /// The first draft of #408 had `build_forward_relocation_complete_notification` with only a
    /// TEST caller — the "correct but unreachable" defect this tree keeps growing, and it was
    /// caught by grepping for a production caller rather than by any failing assertion. The
    /// builder is now driven by `s1ap_handler::handle_handover_notify` through
    /// [`notify_forward_relocation_complete`], and this test pins the discrimination that makes
    /// that safe: S1AP's HandoverNotify carries nothing saying where the UE came from, so an
    /// MME that notified unconditionally would tell an AMF about every intra-LTE handover.
    ///
    /// The record is also asserted CONSUMED, because a UE arrives once: a retained record would
    /// have a later handover for the same UE notify a second time, and TS 23.502 §4.11.1.2.1
    /// step 12d starts a resource-release timer on each notification.
    #[test]
    fn the_complete_notification_fires_only_for_a_ue_that_arrived_over_n26() {
        let _guard = lock_s11();
        clear_forward_relocation_sources_for_test();

        // Distinct literal ids: the MME context is process-global, so a shared UE id would let
        // a sibling test consume this one's record. `0x4082` marks them as this test's.
        const ARRIVED_OVER_N26: u64 = 0x0408_2001;
        const INTRA_LTE: u64 = 0x0408_2002;

        record_forward_relocation_source_for_test(
            ARRIVED_OVER_N26,
            ForwardRelocationSource {
                peer: "10.4.8.9:2123".parse().expect("a literal address parses"),
                amf_teid: 0x0408_5001,
            },
        );

        // An intra-LTE handover has no record, so the DECISION is "do not notify". This is the
        // assertion that matters most: it is the common case, it reaches the same S1AP handler,
        // and notifying here would tell an AMF about a UE it never handed over.
        //
        // Asserted on `take_forward_relocation_source` rather than on
        // `notify_forward_relocation_complete`, because the latter also answers `false` when
        // there is simply no bound socket -- so it cannot distinguish a missing GATE from a
        // missing socket, and a revert that dropped the gate would still pass.
        assert!(
            take_forward_relocation_source(INTRA_LTE).is_none(),
            "a UE that did NOT arrive over N26 must yield NO source record, so no Forward \
             Relocation Complete Notification is sent: S1AP's HandoverNotify says nothing about \
             where the UE came from, the record is the only thing distinguishing the two, and \
             every intra-LTE handover reaches this same site"
        );

        // The N26 arrival IS recognised, and it names the AMF the notification goes to.
        let source = take_forward_relocation_source(ARRIVED_OVER_N26).expect(
            "a UE that arrived over N26 MUST yield its source record, or its source AMF is \
             never told and holds the source NG-RAN resources until its own timer expires",
        );
        assert_eq!(
            source.amf_teid, 0x0408_5001,
            "and the record must carry the AMF's TEID: Table 7.3.3-1's notification is \
             addressed to it, and TEID 0 lands on no UE context at the peer"
        );
        assert_eq!(
            source.peer,
            "10.4.8.9:2123".parse().expect("a literal address parses"),
            "and the AMF's address, or the notification goes nowhere"
        );

        // TAKEN, not read: a second lookup for one arrival finds nothing.
        assert!(
            take_forward_relocation_source(ARRIVED_OVER_N26).is_none(),
            "the record must be CONSUMED by the first notification: a UE arrives once, and a \
             retained record would have a later handover for the same UE notify its old source \
             AMF a second time -- each notification starts a fresh resource-release timer at \
             that AMF (TS 23.502 §4.11.1.2.1 step 12d)"
        );

        // And the full path declines cleanly for a UE with no record, which is what the S1AP
        // handler's `if` reads.
        assert!(
            !notify_forward_relocation_complete(INTRA_LTE),
            "the full notifier must answer false for an intra-LTE handover"
        );

        clear_forward_relocation_sources_for_test();
    }

    /// An accepted Context Response with **no MM Context** is refused.
    ///
    /// §7.3.6 makes the MM Context conditional on "Request Accepted", so an accept without
    /// one is self-contradictory — and installing the bearers anyway would give the UE
    /// bearers it cannot integrity-protect any NAS message to use.
    #[test]
    fn an_accepted_response_with_no_mm_context_is_refused() {
        let _guard = lock_s11();
        let data = ContextResponseData {
            cause: crate::n26_build::CAUSE_REQUEST_ACCEPTED,
            imsi_bcd: None,
            mm_context: None,
            pdn_connections: Vec::new(),
            amf_fteid: None,
        };
        let ctx = mme_self();
        ctx.init();
        let enb_id = ctx.enb_add("127.0.0.1:36412".parse().unwrap());
        let enb_ue_id = ctx.enb_ue_add(enb_id, 0x349);
        let mme_ue_id = ctx.mme_ue_add(enb_ue_id);
        let err = install_transferred_context_for_test(ctx, mme_ue_id, &data)
            .expect_err("an accept with no MM Context must not install");
        assert!(
            err.contains("MM Context"),
            "the error must name the missing MM Context, got {err:?}"
        );
    }
}
