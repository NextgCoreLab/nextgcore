//! The AMF's N26 GTPv2-C endpoint: answering an MME's Context Request (#347).
//!
//! TS 23.502 §4.11.1.3.2 ("5GS to EPS Idle mode mobility using N26 interface"). This AMF
//! is the **old** node: a UE it still serves has walked into E-UTRAN, sent a TRACKING AREA
//! UPDATE REQUEST to an MME, and the MME now asks this AMF for the UE's context.
//!
//! ```text
//! MME --Context Request (130)--> AMF
//!                                AMF --SmContextRetrieve--> SMF   (per EBI-bearing session)
//! MME <--Context Response (131)- AMF   (MM Context + PDN Connections)
//! MME --Context Acknowledge (132)--> AMF
//! ```
//!
//! # A runtime switch, not a cargo feature
//!
//! `AMF_N26_INTERWORKING=1`, default **off**, for the reason `smfd/src/eps_iwk.rs:19-29`
//! records: CI builds default features, so a cargo-feature-gated path is left
//! **uncompiled** and rots. This switch is also what [`crate::gmm_build`]'s
//! `iwk_n26_posture` reads, so the bit a UE is told and the socket the AMF binds cannot
//! disagree — which is #347's criterion 6 ("never merely because the code exists").
//!
//! # Async, unlike mmed's N26 endpoint
//!
//! A `tokio::net::UdpSocket` and a spawned task rather than mmed's blocking thread,
//! because answering a Context Request requires calling the SMF over N11 (§4.11.1.3.2 step
//! 5a) and every SBI client in amfd is `async`. That mirrors smfd's `S5S8Server`, which is
//! the async one of the two GTPv2-C endpoints this tree already had — so it is one of the
//! two established patterns, chosen by the surrounding code rather than invented.

use crate::context::amf_self;
use crate::context::log_name;
use nextgcore_gtp::v2::peers::{Peer, PeerSet, GTPV2C_PORT};
use nextgcore_gtp::v2::xact::{Gtp2XactConfig, Gtp2XactMgr};
use nextgcore_gtp::v2::{
    Gtp2CauseIe, Gtp2FTeidIe, Gtp2Header, Gtp2Ie, Gtp2IeType, Gtp2Message, Gtp2MessageType,
    Gtp2MmContextIe, Gtp2PdnConnectionIe,
};
use nextgcore_nas::eps::types::EpsGuti;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use tokio::net::UdpSocket;
use tokio::sync::Mutex;

/// F-TEID interface type `N26 AMF GTP-C`.
///
/// TS 29.274 Table 8.22-1. Mirrors `smfd/src/gtp_build.rs:517`'s `N26_AMF_GTP_C`, one of
/// the two constants that were the tree's entire N26 support before this issue and which
/// nothing referenced.
pub const N26_AMF_GTP_C: u8 = 40;

/// GTPv2-C cause `Request accepted` (TS 29.274 Table 8.4-1).
pub use nextgcore_gtp::v2::cause::REQUEST_ACCEPTED as CAUSE_REQUEST_ACCEPTED;

/// GTPv2-C cause `IMSI/IMEI not known` (TS 29.274 Table 8.4-1).
///
/// One of the four message-specific causes §7.3.6 names (`29274-j60.txt:19878`), and the
/// right one when the 4G-GUTI an MME sent does not reverse-map to any UE this AMF serves.
pub use nextgcore_gtp::v2::cause::IMSI_IMEI_NOT_KNOWN as CAUSE_IMSI_IMEI_NOT_KNOWN;

/// GTPv2-C cause `User authentication failed` (TS 29.274 Table 8.4-1): the request of the UE that
/// the MME forwarded did not pass the check.
pub use nextgcore_gtp::v2::cause::USER_AUTHENTICATION_FAILED as CAUSE_USER_AUTHENTICATION_FAILED;

/// GTPv2-C cause `Request rejected` (TS 29.274 Table 8.4-1).
///
/// §7.3.6 requires it *"if the UE is registered to the source AMF without any PDU
/// session"* (`29274-j60.txt:19935-19936`).
pub use nextgcore_gtp::v2::cause::REQUEST_REJECTED_REASON_NOT_SPECIFIED as CAUSE_REQUEST_REJECTED;

/// `Used NAS integrity protection algorithm` / `Used NAS Cipher` in the MM Context are
/// EPS algorithm identifiers, and the AMF's are 5GS ones.
///
/// TS 33.501 §8.6.1 (`33501-k20.txt:11760-11763`) says the mapped context's *"selected EPS
/// NAS algorithms shall be set to the EPS algorithms signalled to the UE by the AMF during
/// an early authentication procedure followed by a NAS SMC"*. The identifier **numbering
/// is the same** in both systems — TS 33.401 Table 5.1.3.2-1 and TS 33.501 Table 5.11.1-1
/// both number the null algorithm 0 and the first three real ones 1..3 — so the value
/// carries across unchanged, and it is the *name* (EEA/EIA vs NEA/NIA) that differs rather
/// than the code.
///
/// That is asserted rather than assumed by
/// `nas_algorithm_identifiers_carry_across_unchanged`, because an off-by-one here would
/// hand the MME a UE that ciphers with a different algorithm than the MME then selects, and
/// every subsequent NAS message would fail its integrity check with a symptom pointing
/// nowhere near this line.
pub const MAX_NAS_ALGORITHM_ID: u8 = 0x0F;

/// Is the N26 interworking leg enabled for this process?
static N26_ENABLED: AtomicBool = AtomicBool::new(false);

/// The environment variable that turns the leg on.
pub const N26_ENV_VAR: &str = "AMF_N26_INTERWORKING";

/// The environment variable naming the MMEs of N26 (#408, #3837): addresses or host names with
/// an optional port (2123 by default), comma-separated. The AMF sends its requests to the first
/// one, and takes N26 messages from all of them.
///
/// Read from the environment rather than the YAML, as `AMF_N26_ADDR` is: amfd reads its
/// endpoints from the environment and its identities (GUAMI, TAI, PLMN) from the config file.
pub const N26_MME_ENV_VAR: &str = "AMF_N26_MME_ADDR";

/// The MMEs in `list`. An entry that is no peer is skipped with a log rather than failing the
/// start: a typo in the interworking must not take the 5GS down, as in [`n26_open`].
fn mme_peers(list: &str) -> PeerSet {
    let entries = list.split(',').map(str::trim).filter(|e| !e.is_empty());
    let peers = entries.filter_map(|entry| {
        Peer::parse(entry, GTPV2C_PORT)
            .map_err(|e| log::warn!("{N26_MME_ENV_VAR}: {e}; the entry is skipped"))
            .ok()
    });
    PeerSet::new(peers.collect())
}

/// `amf_n26_unknown_peer_total`.
pub(crate) fn render_metrics(out: &mut String) {
    let count = server().map_or(0, |server| server.peers.refused());
    out.push_str(&format!(
        "# HELP amf_n26_unknown_peer_total N26 messages of a sender that is not in \
         {N26_MME_ENV_VAR}, not taken\n\
         # TYPE amf_n26_unknown_peer_total counter\n\
         amf_n26_unknown_peer_total {count}\n"
    ));
}

/// Whether a **Forward Relocation procedure can actually be driven** right now (#408).
///
/// This is #408's criterion 4 in one function, and the criterion is explicit that the switch
/// alone is not the test: `inter_system_handover_refusal` must stop declining `FivegsToEps`
/// *"when the N26 leg is enabled **AND** a Forward Relocation procedure can actually be
/// driven — and still decline when it cannot, rather than forwarding a preparation that will
/// fail"*.
///
/// The three inputs are read here and evaluated by [`is_forward_relocation_drivable`], which
/// is the pure function the truth table is asserted against — the same decision/transmission
/// split `inter_system_handover_refusal` itself uses, and necessary here because `N26_SERVER`
/// is a `OnceLock` that a test cannot toggle back to empty.
pub fn forward_relocation_drivable() -> bool {
    let has_peer = server().is_some_and(|server| server.mme().is_some());
    is_forward_relocation_drivable(enabled(), server().is_some(), has_peer)
}

/// The drivability decision, as a pure function of its three inputs (#408 criterion 4).
///
/// **None of the three conjuncts is redundant**, and that is the whole content of the
/// criterion:
///
/// 1. `switch_on` — the runtime switch [`enabled`]. Alone it is exactly the insufficient
///    reading the criterion warns against: a process can have the switch SET and no socket,
///    because [`n26_open`] returns `Err` on a bind failure and `lib.rs` logs and continues
///    rather than taking the daemon down over an interworking misconfiguration.
/// 2. `socket_bound` — [`server`] is `Some`. Without a bound socket there is no source address
///    for the `Sender's F-TEID for Control Plane`, which Table 7.3.1-1
///    (`29274-j60.txt:17797`) makes **mandatory**: the request could not be *built*, never
///    mind sent.
/// 3. `has_peer` — an MME of [`N26_MME_ENV_VAR`] has an address. Without one a Forward
///    Relocation Request has no destination.
///
/// Answering `true` when any of the three is false would forward a `HandoverRequired` the AMF
/// cannot complete — strictly worse than an honest refusal, because the source gNB would wait
/// out its own timer instead of keeping the UE served on 5GS. That is the defect #347
/// deliberately refused to introduce, and criterion 4 exists to keep it refused.
pub fn is_forward_relocation_drivable(switch_on: bool, socket_bound: bool, has_peer: bool) -> bool {
    switch_on && socket_bound && has_peer
}

/// Read the switch from the environment and record it.
pub fn init_from_env() -> bool {
    let on = std::env::var(N26_ENV_VAR)
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    N26_ENABLED.store(on, Ordering::SeqCst);
    if on {
        log::info!(
            "[AMF] N26 interworking ENABLED: this AMF answers an MME's Context Request with \
             the UE's mapped EPS security context and PDN connections (TS 23.502 \
             §4.11.1.3.2), and advertises IWK N26 = 0 to every S1-mode-capable UE"
        );
    } else {
        log::info!(
            "[AMF] N26 interworking is OFF ({N26_ENV_VAR} unset): no N26 socket is bound and \
             every UE is told IWK N26 = 1, i.e. 'interworking without N26 supported'"
        );
    }
    on
}

/// Whether the N26 leg is enabled.
///
/// Read by [`crate::gmm_build`]'s `iwk_n26_posture`, which is what makes the bit a UE is
/// told track the socket the AMF actually bound. **Not** a `cfg!`: with the code compiled
/// in and the switch off this still returns `false`, which is #347's criterion 6 verbatim
/// ("never merely because the code exists").
pub fn enabled() -> bool {
    N26_ENABLED.load(Ordering::SeqCst)
}

/// Test-only: set the switch without going through startup.
///
/// The caller must hold [`crate::test_support::CONTEXT_GUARD`]. This module declares **no
/// lock of its own**: the globals involved (`N26_ENABLED`, `N26_SERVER`, and the AMF UE
/// store this procedure reads) are the ones that guard already covers, and #276 showed a
/// second lock over the same variables *hangs* the suite rather than merely flaking it.
#[cfg(test)]
pub fn set_for_test(on: bool) {
    N26_ENABLED.store(on, Ordering::SeqCst);
}

// ============================================================================
// Forward Relocation transaction state (#408)
// ============================================================================

/// What a sent Forward Relocation Request was for, so its response can continue the handover
/// preparation that started it.
///
/// # Why this exists
///
/// The same shape mmed's `PendingContextRequest` exists for, and for the reason #329 records:
/// the response path receives only raw bytes, a message type, a sequence number and a peer.
/// Without a record it cannot tell which UE's preparation a Forward Relocation Response answers
/// and would either continue the wrong one or none.
///
/// Keyed by **sequence number** because that is what the transaction layer already correlates
/// on, so there is one notion of "which request is this the answer to" rather than two that can
/// disagree.
///
/// Entries are **taken**, not read: a retransmitted or duplicated response cannot drive the
/// preparation twice, which would send the source gNB two HandoverCommands for one UE.
#[derive(Debug, Clone, Copy)]
pub struct PendingForwardRelocation {
    /// The UE whose context is being relocated, as the NGAP layer names it.
    pub amf_ue_ngap_id: u64,
    /// The downlink NAS COUNT the mapped `K_ASME'` was derived from — i.e. the value held
    /// **before** the increment (TS 33.501 §8.3.2 step 2).
    ///
    /// Carried through rather than re-read, because by the time the response arrives the
    /// stored count has advanced and step 7 requires the UE to be told *"the 8 LSB of the
    /// downlink NAS COUNT value used in K_(ASME)' derivation in step 2"*. Re-reading would
    /// report the next message's COUNT — the nextgsim-#203 defect.
    pub dl_count_used: u32,
    /// The target MME's N26 address, which a Relocation Cancel Request goes to if the source
    /// gNB cancels before the MME answers (#963).
    pub peer: SocketAddr,
}

/// What a Forward Relocation preparation concluded with (#408).
///
/// Returned to the NGAP layer as the *decision*, which is what makes it assertable: the
/// HandoverCommand itself goes out over SCTP and a unit harness has no connected gNB. Same
/// decision/transmission split `inter_system_handover_refusal` uses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ForwardRelocationOutcome {
    /// The target MME refused, with the Cause it gave.
    Refused {
        /// The GTPv2-C cause from Table 8.4-1.
        cause: u8,
    },
    /// The target MME accepted and the preparation may proceed to a HandoverCommand.
    Accepted {
        /// The MME's control-plane TEID, `None` when it sent no Sender's F-TEID.
        mme_teid: Option<u32>,
        /// The MME's N26 address, so later messages in the procedure reach it.
        peer: SocketAddr,
        /// The Target-to-Source transparent container, relayed to the gNB byte for byte.
        target_to_source_container: Vec<u8>,
        /// The EBIs the MME set up.
        admitted_ebis: Vec<u8>,
        /// The downlink NAS COUNT the mapped key used — its 8 LSB are what TS 33.501 §8.3.2
        /// step 7 has the AMF tell the UE.
        dl_count_used: u32,
    },
}

type PendingMap = std::sync::Mutex<std::collections::HashMap<u32, PendingForwardRelocation>>;
type OutcomeMap = std::sync::Mutex<std::collections::HashMap<u64, ForwardRelocationOutcome>>;

static PENDING_FORWARD_RELOCATIONS: OnceLock<PendingMap> = OnceLock::new();
static FORWARD_RELOCATION_OUTCOMES: OnceLock<OutcomeMap> = OnceLock::new();

fn pending_forward_relocations() -> &'static PendingMap {
    PENDING_FORWARD_RELOCATIONS.get_or_init(Default::default)
}

fn forward_relocation_outcomes() -> &'static OutcomeMap {
    FORWARD_RELOCATION_OUTCOMES.get_or_init(Default::default)
}

/// Take the record for the Forward Relocation Request at `seq`, if this AMF sent one to `peer`.
///
/// `None` means either a response to a request this AMF did not send, or one whose record a
/// first copy already consumed. Both are reasons NOT to continue, which is why the caller
/// treats them the same way.
pub fn take_pending_forward_relocation(
    seq: u32,
    peer: SocketAddr,
) -> Option<PendingForwardRelocation> {
    let mut pending = pending_forward_relocations().lock().ok()?;
    pending.get(&seq).filter(|asked| asked.peer == peer)?;
    pending.remove(&seq)
}

fn record_pending_forward_relocation(seq: u32, pending: PendingForwardRelocation) {
    if let Ok(mut map) = pending_forward_relocations().lock() {
        map.insert(seq, pending);
    }
}

fn record_forward_relocation_outcome(amf_ue_ngap_id: u64, outcome: ForwardRelocationOutcome) {
    if let Ok(mut map) = forward_relocation_outcomes().lock() {
        map.insert(amf_ue_ngap_id, outcome);
    }
}

// There is deliberately **no public `forward_relocation_outcome(ue)` reader**: the outcome is
// handed to the NGAP layer as a [`FivegsToEpsAnswer`] on a queue (#476), because the N26 receive
// loop is where it arrives and the NGAP server is what owns the source gNB's association. A
// reader polled by `ngap_path` would be a second, racier route to the same fact.
//
// The map itself is read by `take_completed_relocation` below, which is what addresses
// the Forward Relocation Complete Acknowledge.

/// An accepted relocation whose UE has arrived in the EPS.
struct CompletedRelocation {
    amf_ue_ngap_id: u64,
    mme_teid: Option<u32>,
    admitted_ebis: Vec<u8>,
}

/// Take the accepted relocation that `peer` completes: the one of the UE that `teid`, of this
/// AMF's F-TEID, names. Without a TEID it is the only one toward that MME.
fn take_completed_relocation(teid: u32, peer: SocketAddr) -> Option<CompletedRelocation> {
    let mut map = forward_relocation_outcomes().lock().ok()?;
    let is_of_peer = |outcome: &ForwardRelocationOutcome| matches!(outcome, ForwardRelocationOutcome::Accepted { peer: at, .. } if *at == peer);
    let of_peer: Vec<u64> = (map.iter())
        .filter(|(_, outcome)| is_of_peer(outcome))
        .map(|(ue, _)| *ue)
        .collect();
    let ue = match (teid, of_peer.as_slice()) {
        (0, [only]) => *only,
        (teid, ues) => *ues.iter().find(|ue| **ue == u64::from(teid))?,
    };
    match map.remove(&ue)? {
        ForwardRelocationOutcome::Accepted {
            mme_teid,
            admitted_ebis,
            ..
        } => Some(CompletedRelocation {
            amf_ue_ngap_id: ue,
            mme_teid,
            admitted_ebis,
        }),
        ForwardRelocationOutcome::Refused { .. } => None,
    }
}

/// The target MME of a 5GS→EPS preparation the source gNB cancelled (#963).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FivegsToEpsCancel {
    /// The MME's N26 address.
    pub peer: SocketAddr,
    /// Its control-plane TEID, once its Forward Relocation Response gave one.
    pub mme_teid: Option<u32>,
}

/// End `amf_ue_ngap_id`'s 5GS→EPS preparation because the source gNB cancelled it
/// (TS 23.502 §4.11.1.2.3, #963), and say which MME has to be told.
///
/// - A Forward Relocation Request still unanswered: its record is dropped, so the late
///   response continues nothing, and the MME is told with TEID 0 (it has not given one).
/// - An accepted relocation: its outcome is dropped, so no Complete Notification is
///   acknowledged for it, and the MME is told at its TEID.
/// - A refusal: nothing was prepared there, so nobody is told.
///
/// An answer still queued for the NGAP layer is dropped too, so the source gNB that
/// cancelled gets no HANDOVER COMMAND after its HANDOVER CANCEL ACKNOWLEDGE.
pub fn take_fivegs_to_eps_relocation(amf_ue_ngap_id: u64) -> Option<FivegsToEpsCancel> {
    FIVEGS_TO_EPS_ANSWERS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .retain(|a| a.amf_ue_ngap_id != amf_ue_ngap_id);
    let answered = forward_relocation_outcomes()
        .lock()
        .ok()
        .and_then(|mut map| map.remove(&amf_ue_ngap_id));
    let unanswered = pending_forward_relocations()
        .lock()
        .ok()
        .and_then(|mut map| {
            let seq = map
                .iter()
                .find(|(_, p)| p.amf_ue_ngap_id == amf_ue_ngap_id)
                .map(|(seq, _)| *seq)?;
            map.remove(&seq)
        });
    match (answered, unanswered) {
        (Some(ForwardRelocationOutcome::Accepted { mme_teid, peer, .. }), _) => {
            Some(FivegsToEpsCancel { peer, mme_teid })
        }
        (_, Some(p)) => Some(FivegsToEpsCancel {
            peer: p.peer,
            mme_teid: None,
        }),
        _ => None,
    }
}

/// Relocation Cancel Requests this AMF sent and has no response to yet, as (MME, sequence
/// number): a GTPv2-C transaction is the pair (TS 29.274 §7.6), so only the MME it went to
/// can close one (#963, #1143 review). Removed by the response, or once the
/// retransmissions run out.
static RELOCATION_CANCELS: std::sync::Mutex<Vec<(SocketAddr, u32)>> =
    std::sync::Mutex::new(Vec::new());

/// Whether the Relocation Cancel Request `seq` to `peer` is still waiting for its response
/// (#963).
pub fn relocation_cancel_outstanding(peer: SocketAddr, seq: u32) -> bool {
    RELOCATION_CANCELS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .contains(&(peer, seq))
}

/// Close the outstanding Relocation Cancel Request `seq` to `peer`; whether it was
/// outstanding.
fn close_relocation_cancel(peer: SocketAddr, seq: u32) -> bool {
    let mut cancels = RELOCATION_CANCELS.lock().unwrap_or_else(|e| e.into_inner());
    let before = cancels.len();
    cancels.retain(|t| *t != (peer, seq));
    cancels.len() != before
}

/// Record a pending Forward Relocation without sending anything. Test-only.
///
/// The response path's behaviour turns entirely on whether a record exists and which UE it
/// names, and driving that through a real socket would make every response-side test also a
/// transport test. Declared beside the map rather than in a `mod tests`, per #308. Callers hold
/// [`crate::test_support::CONTEXT_GUARD`].
#[cfg(test)]
pub fn record_pending_forward_relocation_for_test(seq: u32, pending: PendingForwardRelocation) {
    record_pending_forward_relocation(seq, pending);
}

/// Whether the target MME's answer for `amf_ue_ngap_id` has been recorded. Test-only;
/// declared beside the map.
#[cfg(test)]
pub fn forward_relocation_answered_for_test(amf_ue_ngap_id: u64) -> bool {
    forward_relocation_outcomes()
        .lock()
        .is_ok_and(|m| m.contains_key(&amf_ue_ngap_id))
}

/// Drop every pending record and outcome. Declared beside the maps, not in a `mod tests`.
#[cfg(test)]
pub fn clear_forward_relocation_state_for_test() {
    if let Ok(mut map) = pending_forward_relocations().lock() {
        map.clear();
    }
    if let Ok(mut map) = forward_relocation_outcomes().lock() {
        map.clear();
    }
}

// ============================================================================
// EPS→5GS preparations handed from the N26 leg to the NGAP layer (#418)
// ============================================================================

/// One PDN connection prepared at its SMF+PGW-C (TS 23.502 §4.11.1.2.2.2 steps 4-7).
#[derive(Debug, Clone)]
pub struct EpsHoSession {
    /// The SMF that holds this SM context: the one that answered the CreateSMContext
    /// (`eps_ho_session_smf`), else the SMF+PGW-C's `nsmf-pdusession` endpoint resolved
    /// by its S5/S8 FQDN (step 3). Kept per session: different PDN connections may anchor
    /// on different SMFs, and every later Update (PREPARED, COMPLETED, CANCELLED) must
    /// reach the one that holds this context.
    pub smf: crate::sbi_path::DialledSmf,
    /// The PDN connection's default bearer, from the MME.
    pub linked_ebi: u8,
    /// The Network Identifier of the PDN connection's APN: the DNN of the session.
    pub dnn: String,
    /// The PDN connection's APN-AMBR from the MME, (uplink, downlink) kbps.
    pub apn_ambr_kbps: Option<(u32, u32)>,
    /// What the SMF answered (step 7).
    pub created: crate::sbi_path::EpsHandoverCreated,
    /// The nonce of the `smContextStatusUri` that the SMF was given (#3747).
    pub status_nonce: String,
}

/// #2403: where an EPS→5GS session's handover steps go: the SMF that answered its
/// CreateSMContext (`created.smf_authority`, which #2375 records as the session's SMF),
/// else `dialled`. They differ when the SBI client failed over and another SMF of the
/// set answered: the steps then went to the endpoint dialled, which holds no context,
/// while every later exchange followed the recorded SMF (TS 23.502 §4.11.1.2.2.2 step 7:
/// the AMF stores the SMF ID that holds the context).
///
/// #2385: and at the context's Location first, with its Routing Binding (TS 29.500
/// §6.12.1, §6.12.2). The steps follow within seconds of the create, so the SMF is
/// taken as the create found it, without a new cache lookup.
pub(crate) fn eps_ho_session_smf(
    dialled: (String, u16),
    created: &crate::sbi_path::EpsHandoverCreated,
) -> crate::sbi_path::DialledSmf {
    crate::sbi_path::SessionSmf {
        endpoint: created
            .smf_authority
            .as_deref()
            .and_then(crate::sbi_path::split_authority)
            .unwrap_or(dialled),
        instance: created.smf_instance_id.clone(),
        shared: created.smf_shared,
        api_root: created.api_root.clone(),
        binding: created.binding.clone(),
        amf_resynched: created.amf_resynched,
    }
    .session_target()
}

/// An EPS→5GS handover the N26 leg prepared up to step 7, waiting for the NGAP layer to send
/// the HandoverRequest (step 9).
pub struct EpsToFivegsPreparation {
    /// The N26 server the request arrived on, which step 14's response leaves from.
    pub server: Arc<N26Server>,
    /// The request's sequence number: the response must echo it (TS 29.274 §7.6).
    pub seq: u32,
    /// The MME's N26 address.
    pub mme_peer: SocketAddr,
    /// The MME's control-plane TEID, from its Sender's F-TEID.
    pub mme_teid: u32,
    /// `imsi-<digits>`.
    pub supi: String,
    /// `imeisv-<digits>`, from the MM Context's MEI.
    pub pei: Option<String>,
    /// The EPS security context as received.
    pub security: crate::n26_eps_to_5gs::EpsSecurityContext,
    /// The mapped 5G security context (TS 33.501 §8.4.2 step 3).
    pub mapped: crate::n26_eps_to_5gs::MappedSecurity,
    /// The target gNB.
    pub target: crate::n26_eps_to_5gs::TargetGnb,
    /// The Source to Target transparent container, without its F-Container type octet.
    pub source_to_target_container: Vec<u8>,
    /// The PDN connections that were prepared.
    pub sessions: Vec<EpsHoSession>,
    /// The UE's `sm_context_status_key`, of which the tokens of `sessions` are (#3747).
    pub status_key: String,
}

impl std::fmt::Debug for EpsToFivegsPreparation {
    // Hand-written so the mapped keys never reach a log line through `{:?}`.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EpsToFivegsPreparation")
            .field("seq", &self.seq)
            .field("mme_peer", &self.mme_peer)
            .field("mme_teid", &self.mme_teid)
            .field("supi", &self.supi)
            .field("target", &self.target)
            .field("sessions", &self.sessions.len())
            .finish_non_exhaustive()
    }
}

/// A 5GS→EPS preparation the target MME has answered, waiting for the NGAP layer to send the
/// HANDOVER COMMAND or the HANDOVER PREPARATION FAILURE to the source gNB (#476).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FivegsToEpsAnswer {
    /// The UE, as the NGAP layer names it.
    pub amf_ue_ngap_id: u64,
    /// What the target MME concluded.
    pub outcome: ForwardRelocationOutcome,
}

/// Answers waiting for the NGAP layer, drained by `ngap_path`'s poll loop — the same hand-off
/// as [`EPS_TO_5GS_PREPARATIONS`], for the same reason: the N26 receive loop does not own the
/// SCTP association the source gNB is on.
static FIVEGS_TO_EPS_ANSWERS: std::sync::Mutex<Vec<FivegsToEpsAnswer>> =
    std::sync::Mutex::new(Vec::new());

/// Queue a 5GS→EPS answer for the NGAP layer.
pub fn enqueue_fivegs_to_eps_answer(answer: FivegsToEpsAnswer) {
    FIVEGS_TO_EPS_ANSWERS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .push(answer);
}

/// Take every queued 5GS→EPS answer.
pub fn drain_fivegs_to_eps_answers() -> Vec<FivegsToEpsAnswer> {
    std::mem::take(
        &mut *FIVEGS_TO_EPS_ANSWERS
            .lock()
            .unwrap_or_else(|e| e.into_inner()),
    )
}

/// Preparations waiting for the NGAP layer, drained by `ngap_path`'s poll loop.
///
/// A queue rather than a call into `ngap_path` because the NGAP server is a single receive
/// loop that owns the SCTP associations; this is the same hand-off shape the PWS and
/// positioning relays use. Declared beside its reader and writer, not in a `mod tests`
/// (#308); tests that touch it hold [`crate::test_support::CONTEXT_GUARD`].
static EPS_TO_5GS_PREPARATIONS: std::sync::Mutex<Vec<EpsToFivegsPreparation>> =
    std::sync::Mutex::new(Vec::new());

/// Queue a prepared EPS→5GS handover for the NGAP layer.
pub fn enqueue_eps_to_5gs_preparation(prep: EpsToFivegsPreparation) {
    log::info!(
        "N26 EPS→5GS (seq={}): {} PDU session(s) prepared; handing to the NGAP layer for the \
         HandoverRequest to gNB {:#x} (TS 23.502 §4.11.1.2.2.2 step 9)",
        prep.seq,
        prep.sessions.len(),
        prep.target.gnb_id
    );
    EPS_TO_5GS_PREPARATIONS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .push(prep);
}

/// Take every queued preparation.
pub fn drain_eps_to_5gs_preparations() -> Vec<EpsToFivegsPreparation> {
    std::mem::take(
        &mut *EPS_TO_5GS_PREPARATIONS
            .lock()
            .unwrap_or_else(|e| e.into_inner()),
    )
}

// ============================================================================
// EPS→5GS handover cancel (#592, TS 23.502 §4.11.1.2.3)
// ============================================================================

/// A Relocation Cancel Request for a preparation the NGAP layer holds, waiting for it.
pub struct EpsToFivegsCancel {
    /// The N26 server the request arrived on, which the response leaves from.
    pub server: Arc<N26Server>,
    /// The request's sequence number, echoed by the response.
    pub seq: u32,
    /// The MME's N26 address.
    pub mme_peer: SocketAddr,
    /// `imsi-<digits>`, when the request carried an IMSI.
    pub supi: Option<String>,
    /// The request's header TEID: this AMF's N26 TEID for the UE, or 0.
    pub amf_teid: u32,
}

impl std::fmt::Debug for EpsToFivegsCancel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EpsToFivegsCancel")
            .field("seq", &self.seq)
            .field("mme_peer", &self.mme_peer)
            .field("supi", &self.supi)
            .field("amf_teid", &self.amf_teid)
            .finish_non_exhaustive()
    }
}

/// Cancels waiting for the NGAP layer, drained by `ngap_path`'s poll loop AFTER the
/// preparations, so a cancel for a preparation queued in the same tick finds it. Declared
/// beside its reader and writer (#308).
static EPS_TO_5GS_CANCELS: std::sync::Mutex<Vec<EpsToFivegsCancel>> =
    std::sync::Mutex::new(Vec::new());

/// Take every queued cancel.
pub fn drain_eps_to_5gs_cancels() -> Vec<EpsToFivegsCancel> {
    std::mem::take(&mut *EPS_TO_5GS_CANCELS.lock().unwrap_or_else(|e| e.into_inner()))
}

/// A preparation the N26 leg is still running (steps 3-7: the SMF round trips), by SUPI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PreparationInProgress {
    /// The MME's control-plane TEID, which the Relocation Cancel Response goes to.
    mme_teid: u32,
    /// A Relocation Cancel Request arrived while the preparation ran.
    cancelled: bool,
    /// #1274: which preparation this record is, so only its own guard removes it.
    id: u64,
}

/// #1274: the id of the next preparation record.
static NEXT_PREPARATION_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

/// Preparations in progress on the N26 leg (#592).
///
/// The receive loop spawns one task per datagram, so a Relocation Cancel Request can arrive
/// while the Forward Relocation Request's task still waits on the SMFs, before anything has
/// reached the NGAP layer. Such a cancel is recorded here, and the preparation is abandoned
/// when it would have been queued. The hand-off from here to the NGAP queue happens under
/// this lock, so a cancel either marks the preparation here or finds it in the NGAP layer;
/// it cannot fall between the two.
static PREPARATIONS_IN_PROGRESS: OnceLock<
    std::sync::Mutex<std::collections::HashMap<String, PreparationInProgress>>,
> = OnceLock::new();

fn preparations_in_progress(
) -> std::sync::MutexGuard<'static, std::collections::HashMap<String, PreparationInProgress>> {
    PREPARATIONS_IN_PROGRESS
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

/// Removes a preparation's in-progress record on every exit of the N26 leg.
///
/// #1274: only ITS record, by id. [`hand_over_unless_cancelled`] removes the record
/// while the leg still holds the guard, so a new preparation for the same SUPI can start
/// before this guard drops. Removing by SUPI alone then dropped the NEW preparation's
/// record: a Relocation Cancel Request for it was queued for the NGAP layer instead of
/// marking it (TS 23.502 §4.11.1.2.2.3), and a third Forward Relocation Request was no
/// longer refused as concurrent (#755).
pub(crate) struct PreparationGuard(String, u64);

impl PreparationGuard {
    /// `None` when a preparation for `supi` is already in progress (#755): a second one
    /// must not overwrite its record -- that un-cancelled a cancelled preparation and let
    /// whichever guard dropped first remove the other's -- and the caller refuses it.
    pub(crate) fn start(supi: &str, mme_teid: u32) -> Option<Self> {
        let mut in_progress = preparations_in_progress();
        if in_progress.contains_key(supi) {
            return None;
        }
        let id = NEXT_PREPARATION_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        in_progress.insert(
            supi.to_string(),
            PreparationInProgress {
                mme_teid,
                cancelled: false,
                id,
            },
        );
        Some(Self(supi.to_string(), id))
    }
}

impl Drop for PreparationGuard {
    fn drop(&mut self) {
        let mut in_progress = preparations_in_progress();
        if in_progress.get(&self.0).is_some_and(|p| p.id == self.1) {
            in_progress.remove(&self.0);
        }
    }
}

/// What a Relocation Cancel Request found on the N26 leg (#592).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CancelOnN26 {
    /// The preparation is still running here and is now marked cancelled; answer the MME
    /// at this TEID.
    MarkedInProgress { mme_teid: u32 },
    /// Nothing runs here for this UE: the cancel was queued for the NGAP layer.
    Queued,
}

/// Route a Relocation Cancel Request (#592): mark a preparation still running on the N26
/// leg, or queue the cancel for the NGAP layer. One lock, see `PREPARATIONS_IN_PROGRESS`.
pub fn route_relocation_cancel(cancel: EpsToFivegsCancel) -> CancelOnN26 {
    let mut in_progress = preparations_in_progress();
    if let Some(p) = cancel.supi.as_ref().and_then(|s| in_progress.get_mut(s)) {
        p.cancelled = true;
        return CancelOnN26::MarkedInProgress {
            mme_teid: p.mme_teid,
        };
    }
    EPS_TO_5GS_CANCELS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .push(cancel);
    CancelOnN26::Queued
}

/// Hand a finished preparation to the NGAP layer, unless the MME cancelled it meanwhile
/// (#592). Returns the preparation back when it was cancelled.
pub(crate) fn hand_over_unless_cancelled(
    prep: EpsToFivegsPreparation,
) -> Option<EpsToFivegsPreparation> {
    let mut in_progress = preparations_in_progress();
    let cancelled = in_progress.remove(&prep.supi).is_some_and(|p| p.cancelled);
    if cancelled {
        return Some(prep);
    }
    // Under the lock: see PREPARATIONS_IN_PROGRESS.
    enqueue_eps_to_5gs_preparation(prep);
    None
}

/// Test door (#1274): remove `supi`'s record as [`hand_over_unless_cancelled`] does
/// when it hands a finished preparation over, while its guard is still held.
#[cfg(test)]
pub(crate) fn hand_over_record_for_test(supi: &str) {
    preparations_in_progress().remove(supi);
}

/// Test door onto the in-progress record (#592).
#[cfg(test)]
pub(crate) fn preparation_in_progress_for_test(supi: &str) -> Option<(u32, bool)> {
    preparations_in_progress()
        .get(supi)
        .map(|p| (p.mme_teid, p.cancelled))
}

impl N26Server {
    /// Send a **Relocation Cancel Request** (TS 29.274 §7.3.16) for a cancelled 5GS→EPS
    /// handover (TS 23.502 §4.11.1.2.3 step 2, #963), retransmitted every T3-RESPONSE up to
    /// N3-REQUESTS times until its Relocation Cancel Response arrives (§7.6). Returns the
    /// sequence number.
    pub async fn send_relocation_cancel(
        self: &Arc<Self>,
        cancel: FivegsToEpsCancel,
        imsi_digits: Option<&str>,
    ) -> u32 {
        let seq = self.alloc_sequence().await;
        let msg =
            crate::n26_build::build_relocation_cancel_request(seq, cancel.mme_teid, imsi_digits);
        RELOCATION_CANCELS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push((cancel.peer, seq));
        let config = n26_xact_config();
        let server = Arc::clone(self);
        tokio::spawn(async move {
            for attempt in 0..=config.n3_requests {
                if !relocation_cancel_outstanding(cancel.peer, seq) {
                    return;
                }
                if attempt > 0 {
                    server.peers.look_again();
                    log::info!(
                        "N26 Relocation Cancel Request (seq={seq}) to MME {}: no response, \
                         retransmission {attempt}/{}",
                        cancel.peer,
                        config.n3_requests
                    );
                }
                server.send(cancel.peer, &msg).await;
                tokio::time::sleep(config.t3_response).await;
            }
            if close_relocation_cancel(cancel.peer, seq) {
                log::warn!(
                    "N26 Relocation Cancel Request (seq={seq}) to MME {}: no response after {} \
                     retransmissions; the MME releases the prepared context on its own timer",
                    cancel.peer,
                    config.n3_requests
                );
            }
        });
        seq
    }

    /// Send `msg` to `peer` from this server's socket (#418): step 14's Forward Relocation
    /// Response and the Complete Notification leave from the NGAP layer, which holds the
    /// preparation's server handle.
    pub async fn send_to_mme(&self, peer: SocketAddr, msg: &Gtp2Message) {
        self.send(peer, msg).await;
    }

    /// Allocate a sequence number for an AMF-initiated message (the Complete Notification).
    pub async fn alloc_sequence(&self) -> u32 {
        self.xact.lock().await.mgr.alloc_sequence()
    }

    /// This AMF's own N26 control-plane F-TEID for a UE context, `None` for an IPv6 bind
    /// (TS 29.274 §8.22 allows one; this AMF builds IPv4 F-TEIDs only).
    pub fn local_fteid(&self, teid: u32) -> Option<Gtp2FTeidIe> {
        match self.local_addr.ip() {
            std::net::IpAddr::V4(v4) => {
                Some(Gtp2FTeidIe::new_ipv4(N26_AMF_GTP_C, teid, v4.octets()))
            }
            std::net::IpAddr::V6(_) => None,
        }
    }
}

/// The AMF's N26 GTPv2-C endpoint.
pub struct N26Server {
    /// The MMEs ([`N26_MME_ENV_VAR`]).
    peers: PeerSet,
    socket: UdpSocket,
    local_addr: SocketAddr,
    restart_counter: u8,
    /// The response cache and the in-flight requests, under ONE lock (#755): the
    /// retransmission check (cache lookup, in-flight check, in-flight insert) and the
    /// response send (cache, in-flight clear) are each a single acquisition, so a
    /// retransmission cannot fall between a response being cached and its in-flight
    /// mark being cleared and be processed a second time.
    xact: Mutex<N26Xact>,
}

/// [`N26Server`]'s transaction state (#755).
struct N26Xact {
    mgr: Gtp2XactMgr,
    /// Requests being handled, keyed by `(peer, sequence number)`, with when each arrived.
    /// A retransmission of one of these is dropped: its first copy is still awaiting the
    /// SMF or the target gNB, and processing it again would start a second preparation.
    /// Removed when the response is sent; an entry whose request never got one expires
    /// after [`N26_IN_FLIGHT_TTL`].
    in_flight: std::collections::HashMap<(SocketAddr, u32), std::time::Instant>,
    /// The UE's TEID in each Context Response that accepted a transfer, keyed by
    /// `(peer, sequence number)`, with when it was sent: what a Context Acknowledge answers.
    contexts_given: std::collections::HashMap<(SocketAddr, u32), (u32, std::time::Instant)>,
}

/// How long a Context Acknowledge is waited for. The MME sends it when its SGW-C has answered
/// for every PDN connection.
const CONTEXT_ACKNOWLEDGE_WAIT: std::time::Duration = std::time::Duration::from_secs(60);

/// The response-cache configuration of the N26 server (#755): a response is held at
/// least as long as a request counts as in flight, so a retransmission arriving late in
/// the MME's window still finds the answer instead of being processed again.
fn n26_xact_config() -> Gtp2XactConfig {
    let default = Gtp2XactConfig::default();
    Gtp2XactConfig {
        response_hold: default.response_hold.max(N26_IN_FLIGHT_TTL),
        ..default
    }
}

/// How long an N26 request with no response yet still counts as in flight (#755). Past
/// the MME's whole retransmission window (TS 29.274 §7.6: T3-RESPONSE x N3-REQUESTS,
/// 3 s x 5 by default), so a retransmission within it is never processed twice.
const N26_IN_FLIGHT_TTL: std::time::Duration = std::time::Duration::from_secs(30);

/// The process-wide N26 server, installed at startup.
static N26_SERVER: OnceLock<Arc<N26Server>> = OnceLock::new();

/// The installed N26 server, or `None` when the socket was never bound.
pub fn server() -> Option<&'static Arc<N26Server>> {
    N26_SERVER.get()
}

/// Test-only: install `server` for the whole process, as the startup does. It is used only while
/// [`set_for_test`] has the switch on.
#[cfg(test)]
pub(crate) fn install_for_test(server: Arc<N26Server>) {
    assert!(N26_SERVER.set(server).is_ok());
}

impl N26Server {
    /// Bind the N26 socket and spawn the receive loop. `peers` are the MMEs that the AMF works
    /// with; a message of another sender is not taken.
    pub async fn open(
        bind: SocketAddr,
        restart_counter: u8,
        peers: PeerSet,
    ) -> Result<Arc<Self>, String> {
        let socket = UdpSocket::bind(bind)
            .await
            .map_err(|e| format!("bind {bind}: {e}"))?;
        let local_addr = socket.local_addr().map_err(|e| e.to_string())?;
        peers.start_lookups("N26").map_err(|e| e.to_string())?;
        let server = Arc::new(Self {
            peers,
            socket,
            local_addr,
            restart_counter,
            xact: Mutex::new(N26Xact {
                mgr: Gtp2XactMgr::new(n26_xact_config()),
                in_flight: std::collections::HashMap::new(),
                contexts_given: std::collections::HashMap::new(),
            }),
        });

        // The receive loop. Spawned here, and `n26_open` is called from `run` at startup,
        // which is what makes `handle_context_request` reachable in production — the thing
        // to check before believing any of this works (#347's "prove the receive loop
        // dispatches to it").
        {
            let server = server.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                loop {
                    match server.socket.recv_from(&mut buf).await {
                        Ok((len, peer)) => {
                            let data = buf[..len].to_vec();
                            let server = server.clone();
                            // Spawned per datagram because handling a Context Request awaits
                            // the SMF over N11: doing it inline would stall the receive loop
                            // for the duration of an SBI round trip, and a second MME's
                            // request would queue behind the first UE's SMF call.
                            tokio::spawn(async move {
                                server.handle_datagram(&data, peer).await;
                            });
                        }
                        Err(e) => {
                            log::error!("N26 recv error: {e}");
                            // A recv error on a bound UDP socket is typically a transient
                            // ICMP-driven one; yielding rather than breaking keeps the leg
                            // alive, and breaking would silently end N26 service for the
                            // process's lifetime.
                            tokio::task::yield_now().await;
                        }
                    }
                }
            });
        }

        log::info!("AMF N26 GTP-C server listening on {local_addr}");
        Ok(server)
    }

    /// Local bound address — what the AMF puts in its own F-TEID.
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    async fn send(&self, peer: SocketAddr, msg: &Gtp2Message) {
        let encoded = msg.encode();
        let msg_type = msg.header.message_type;
        let seq = msg.header.sequence_number;
        // #755: only a RESPONSE (a message that is not itself an initial request) is
        // cached for retransmission answering, and its arrival ends the request's
        // in-flight record. An AMF-initiated request (Forward Relocation Request, Complete
        // Notification) shares no sequence space with the MME's requests, so caching it
        // could answer an MME retransmission with the AMF's own request. Awaited, not
        // `try_lock`: a response that missed the cache under contention would leave its
        // request's retransmission to be processed again.
        if nextgcore_gtp::v2::xact::triggered_message_type(msg_type).is_none() {
            let mut xact = self.xact.lock().await;
            xact.mgr.cache_response(peer, seq, encoded.clone().freeze());
            xact.in_flight.remove(&(peer, seq));
        }
        if let Err(e) = self.socket.send_to(&encoded, peer).await {
            log::error!("N26 send to {peer} failed: {e}");
        }
    }

    /// The MME that the requests of this AMF go to, when it has an address.
    fn mme(&self) -> Option<SocketAddr> {
        self.peers.target(self.local_addr.ip())
    }

    async fn handle_datagram(self: &Arc<Self>, data: &[u8], peer: SocketAddr) {
        // #3837: N26 messages are taken from the configured peers.
        if !self.peers.has(peer.ip()) {
            if let Some(before) = self.peers.refuse() {
                log::warn!(
                    "[DROP] N26 message from {peer}, which is no address of {N26_MME_ENV_VAR} \
                     ({before} more since the last line)"
                );
            }
            return;
        }
        let mut bytes = bytes::Bytes::copy_from_slice(data);
        let msg = match Gtp2Message::decode(&mut bytes) {
            Ok(m) => m,
            Err(e) => {
                log::error!("[DROP] cannot decode N26 datagram from {peer}: {e}");
                return;
            }
        };
        let msg_type = msg.header.message_type;
        let seq = msg.header.sequence_number;

        // #755, TS 29.274 §7.6: a retransmitted REQUEST is answered from the response cache
        // -- the same octets as the first answer -- and never processed again. One whose
        // first copy is still being handled is dropped: the answer is on its way. Before,
        // every datagram was handled afresh, so a retransmitted Forward Relocation Request
        // started a second preparation (and un-cancelled a cancelled one), and a
        // retransmitted Relocation Cancel whose first copy had already released the
        // preparation was answered "IMSI/IMEI not known".
        if let Some(expected) = nextgcore_gtp::v2::xact::triggered_message_type(msg_type) {
            // One acquisition for the lookup, the check and the insert (review of #851).
            let cached = {
                let mut xact = self.xact.lock().await;
                let now = std::time::Instant::now();
                xact.in_flight
                    .retain(|_, since| now.duration_since(*since) < N26_IN_FLIGHT_TTL);
                // The cache is purged here too: nothing else polls this manager, and an
                // unpurged cache keeps every response ever sent.
                xact.mgr.expire_responses(now);
                match xact
                    .mgr
                    .lookup_cached_response(peer, seq)
                    .filter(|c| c.get(1) == Some(&expected))
                {
                    Some(cached) => Some(cached),
                    None if xact.in_flight.contains_key(&(peer, seq)) => {
                        log::info!(
                            "N26 retransmission from {peer} (type={msg_type}, seq={seq}) while \
                             its first copy is still being handled; dropped"
                        );
                        return;
                    }
                    None => {
                        xact.in_flight.insert((peer, seq), now);
                        None
                    }
                }
            };
            if let Some(cached) = cached {
                log::info!(
                    "N26 retransmission from {peer} (type={msg_type}, seq={seq}): answered \
                     from the response cache"
                );
                if let Err(e) = self.socket.send_to(&cached, peer).await {
                    log::error!("N26 send to {peer} failed: {e}");
                }
                return;
            }
        }

        // Echo: path management, no UE state (TS 29.274 §7.1.1).
        if msg_type == Gtp2MessageType::EchoRequest as u8 {
            let mut reply = Gtp2Message::echo_response(seq, self.restart_counter);
            reply.header.sequence_number = seq;
            self.send(peer, &reply).await;
            return;
        }
        if msg_type == Gtp2MessageType::EchoResponse as u8 {
            return;
        }

        if msg_type == Gtp2MessageType::ContextRequest as u8 {
            self.handle_context_request(&msg, seq, peer).await;
            return;
        }

        if msg_type == Gtp2MessageType::ContextAcknowledge as u8 {
            // TS 23.502 §4.11.1.3.2 step 6: the old AMF *"may start an implementation
            // specific (guard) timer for the UE context"*, and step 15 says it removes the
            // context when the timer expires. This AMF does not start one and does not
            // remove the context on the acknowledge either, and that is deliberate rather
            // than unfinished: §4.11.1.3.2 step 15-15c has the removal driven by
            // `Nudm_UECM_DeregistrationNotification` from the HSS+UDM with reason
            // "5GS to EPS Mobility" — the UDM is the authority on which core serves the UE,
            // and an AMF that dropped the context here would race that notification and
            // could lose a UE that never completed the move.
            let cause = msg.get_ie(Gtp2IeType::Cause as u8, 0);
            if cause.and_then(|ie| ie.value.first().copied()) != Some(CAUSE_REQUEST_ACCEPTED) {
                log::warn!(
                    "N26 Context Acknowledge from MME {peer} (seq={seq}): the MME did not take \
                     the UE; its PDU sessions stay in the 5GS"
                );
                return;
            }
            // The answer to a Context Response of this AMF, with the TEID that it gave: the UE's.
            let teid = {
                let mut xact = self.xact.lock().await;
                let given = xact.contexts_given.get(&(peer, seq)).map(|(teid, _)| *teid);
                let teid = given.filter(|teid| Some(*teid) == msg.header.teid);
                if teid.is_some() {
                    xact.contexts_given.remove(&(peer, seq));
                }
                teid
            };
            if teid.is_none() {
                log::warn!(
                    "N26 Context Acknowledge from MME {peer} (seq={seq}) answers no Context \
                     Response; not acted on"
                );
                return;
            }
            if let Some(teid) = teid {
                crate::n26_moved::has_moved(u64::from(teid), None);
            }
            log::info!(
                "N26 Context Acknowledge from MME {peer} (seq={seq}): the transfer is \
                 complete. This AMF keeps the UE context until the UDM notifies \
                 deregistration with reason '5GS to EPS Mobility' (TS 23.502 §4.11.1.3.2 \
                 steps 15-15c), rather than dropping it here and racing that notification."
            );
            return;
        }

        // #418: an INBOUND Forward Relocation Request is the EPS→5GS direction, with this
        // AMF as the target (TS 23.502 §4.11.1.2.2.2 step 3). Before #418 it fell to the
        // catch-all below, which told the operator it would arrive by
        // Namf_Communication_RelocateUEContext instead -- true only with AMF re-allocation,
        // where a DIFFERENT initial AMF has already run steps 3-8.
        if msg_type == Gtp2MessageType::ForwardRelocationRequest as u8 {
            self.handle_forward_relocation_request(&msg, seq, peer)
                .await;
            return;
        }

        // #408: Forward Relocation. The base at `fd99448` logged that types 133-136 were
        // unhandled and named the wrong issue (#404); these two arms are what that log was
        // waiting for.
        if msg_type == Gtp2MessageType::ForwardRelocationResponse as u8 {
            self.handle_forward_relocation_response(&msg, seq, peer)
                .await;
            return;
        }

        if msg_type == Gtp2MessageType::ForwardRelocationCompleteNotification as u8 {
            self.handle_forward_relocation_complete_notification(&msg, seq, peer)
                .await;
            return;
        }

        // #963: the target MME answers this AMF's Relocation Cancel Request for a 5GS→EPS
        // handover the source gNB cancelled (TS 23.502 §4.11.1.2.3 step 2).
        if msg_type == Gtp2MessageType::RelocationCancelResponse as u8 {
            let cause = msg
                .get_ie(Gtp2IeType::Cause as u8, 0)
                .and_then(|ie| Gtp2CauseIe::decode(&ie.value).ok())
                .map(|c| c.cause);
            if !close_relocation_cancel(peer, seq) {
                log::debug!(
                    "N26 Relocation Cancel Response from {peer} (seq={seq}) answers no \
                     request outstanding to that peer; a duplicate or a stray"
                );
            } else if cause == Some(CAUSE_REQUEST_ACCEPTED) {
                log::info!(
                    "N26 Relocation Cancel Response from MME {peer} (seq={seq}): the target \
                     released its preparation"
                );
            } else {
                log::warn!(
                    "N26 Relocation Cancel Response from MME {peer} (seq={seq}) cause \
                     {cause:?}: the target did not confirm the release"
                );
            }
            return;
        }

        // #592: the source MME cancels an EPS→5GS handover (TS 23.502 §4.11.1.2.3 step 2).
        if msg_type == Gtp2MessageType::RelocationCancelRequest as u8 {
            self.handle_relocation_cancel_request(&msg, seq, peer).await;
            return;
        }

        if msg_type == Gtp2MessageType::ForwardRelocationCompleteAcknowledge as u8 {
            // This AMF is the TARGET in that exchange (EPS→5GS), so the acknowledge closes a
            // notification it sent. TS 23.502 §4.11.1.2.2.3 step 5 has the notification tell
            // the source MME the UE arrived; the acknowledge is the MME confirming, after
            // which the MME releases. Nothing further is owed here, and saying so beats a
            // silent drop.
            log::info!(
                "N26 Forward Relocation Complete Acknowledge from MME {peer} (seq={seq}): the \
                 source MME has confirmed the UE arrived on 5GS and will release its context \
                 (TS 23.502 §4.11.1.2.2.3 step 5). Nothing further is owed on N26 for this UE."
            );
            return;
        }

        log::info!(
            "N26 message type={msg_type} seq={seq} from {peer} is not a procedure this AMF \
             serves. Implemented: Context Request (130) as the old node (#347), and Forward \
             Relocation Request (133) as the EPS→5GS target (#418), and Forward Relocation \
             Response / Complete Notification / Complete Acknowledge (134/135/136) (#408)."
        );
    }

    /// Handle an inbound **Forward Relocation Request** (TS 29.274 §7.3.1, type 133): the
    /// EPS→5GS handover preparation with this AMF as the initial and target AMF (#418,
    /// TS 23.502 §4.11.1.2.2.2 steps 3-7).
    ///
    /// | step | what this does |
    /// |---|---|
    /// | 3 | decode the request; map the EPS security context to a mapped 5G one (TS 33.501 §8.4.2 step 3); resolve each PDN connection's SMF+PGW-C via the NRF by its S5/S8 FQDN |
    /// | 4 | `Nsmf_PDUSession_CreateSMContext` per PDN connection, with `ueEpsPdnConnection`, `hoState: PREPARING`, the Target ID and the forwarding flags |
    /// | 7 | keep each answer's PDU session ID, S-NSSAI, SM context reference, allocated EBIs and N2 SM information |
    ///
    /// Steps 9-14 need the target gNB's NG association, which only the NGAP layer holds, so
    /// the prepared handover is queued for it ([`enqueue_eps_to_5gs_preparation`]); that is
    /// where the HandoverRequest goes out and where step 14's Forward Relocation Response is
    /// sent once the gNB answers. Every path that does NOT reach the queue answers the MME
    /// here, with a refusal: a request this AMF accepted and never answered would leave the
    /// MME waiting out its own timer while the source eNB holds the UE.
    ///
    /// # Production reachability
    ///
    /// Reached from [`Self::handle_datagram`], driven by the receive loop [`Self::open`]
    /// spawns, which [`n26_open`] installs at startup when the switch is on.
    async fn handle_forward_relocation_request(
        self: &Arc<Self>,
        msg: &Gtp2Message,
        seq: u32,
        peer: SocketAddr,
    ) {
        use crate::n26_eps_to_5gs as eps;

        let request = match eps::parse_eps_to_5gs_forward_relocation_request(msg) {
            Ok(r) => r,
            Err(refusal) => {
                // Answered at the MME's TEID when its F-TEID decoded, so the refusal lands on
                // the MME's UE context rather than TEID 0.
                let mme_teid = msg
                    .get_ie(Gtp2IeType::FTeid as u8, 0)
                    .and_then(|ie| Gtp2FTeidIe::decode(&ie.value).ok())
                    .map(|f| f.teid)
                    .unwrap_or(0);
                log::warn!(
                    "N26 Forward Relocation Request from MME {peer} (seq={seq}) refused with \
                     cause {}: {}",
                    refusal.cause,
                    refusal.reason
                );
                self.send(
                    peer,
                    &eps::build_forward_relocation_response_refusal(seq, mme_teid, refusal.cause),
                )
                .await;
                return;
            }
        };
        let mme_teid = request.mme_fteid.teid;
        let refuse =
            |cause: u8| eps::build_forward_relocation_response_refusal(seq, mme_teid, cause);
        // #592: a Relocation Cancel Request may arrive while this task waits on the SMFs.
        let supi = format!("imsi-{}", request.imsi);
        let Some(_in_progress) = PreparationGuard::start(&supi, mme_teid) else {
            // #755: a second Forward Relocation Request for a UE whose preparation is still
            // running (not a retransmission: that is answered or dropped above). TS 29.274
            // §7.3.2 names "Relocation failure" as this response's message-specific cause;
            // §8.4's cause 110 is defined for a bearer procedure initiated by the PGW.
            log::warn!(
                "N26 Forward Relocation Request from MME {peer} (seq={seq}) for \
                 {} while a preparation for it is in progress; refused",
                log_name(Some(&supi))
            );
            self.send(peer, &refuse(eps::CAUSE_RELOCATION_FAILURE))
                .await;
            return;
        };

        // Step 3: the mapped 5G security context, with the AMF's configured algorithm
        // preference -- the same masks the Security Mode Command path selects from.
        let (nia_mask, nea_mask, served_guami) = {
            let ctx = amf_self();
            let guard = ctx.read().unwrap_or_else(|e| e.into_inner());
            (
                crate::ngap_path::algorithm_order_to_mask(&guard.integrity_order, 0x0E),
                crate::ngap_path::algorithm_order_to_mask(&guard.ciphering_order, 0x0F),
                guard.served_guami.first().cloned(),
            )
        };
        let mapped = match eps::map_eps_security_context(
            &request.security,
            None,
            nia_mask,
            nea_mask,
            |alg, key, count, message| {
                crate::nas_security::nas_mac_calculate(alg, key, count, 1, 1, message)
            },
        ) {
            Ok(m) => m,
            Err(e) => {
                log::warn!(
                    "N26 Forward Relocation Request from MME {peer} (seq={seq}): the EPS \
                     security context cannot be mapped ({e}); refusing with 'Relocation \
                     failure'"
                );
                self.send(peer, &refuse(eps::CAUSE_RELOCATION_FAILURE))
                    .await;
                return;
            }
        };

        let target = request.target;
        let target_plmn = target.plmn();
        let target_id = serde_json::json!({
            "ranNodeId": {
                "plmnId": { "mcc": target_plmn.mcc(), "mnc": target_plmn.mnc() },
                "gNbId": {
                    "bitLength": target.gnb_id_len,
                    "gNBValue": format!("{:0width$x}", target.gnb_id,
                        width = usize::from(target.gnb_id_len).div_ceil(4)),
                },
            },
            "tai": {
                "plmnId": { "mcc": target_plmn.mcc(), "mnc": target_plmn.mnc() },
                "tac": format!("{:06x}", target.tac),
            },
        });
        let pei = (!request.security.mei.is_empty())
            .then(|| format!("imeisv-{}", eps::tbcd_to_digits(&request.security.mei)));
        let serving_nf_id = nextgcore_sbi::context::global_context()
            .get_self_instance()
            .await
            .map(|inst| inst.id);

        // Data forwarding (step 4: "Based on configuration and the Direct Forwarding Flag
        // received from the MME, the initial AMF determines the applicability of data
        // forwarding and indicates to the SMF whether the direct data forwarding or indirect
        // data forwarding is applicable"). #583: the MME's DFI selects direct forwarding;
        // without it, indirect forwarding through the SMF's UPF applies. Either way the SMF
        // returns the forwarding tunnels in its EPS Bearer Setup List (step 13), which this
        // AMF relays to the MME unchanged in the Forward Relocation Response (step 14).
        let direct_forwarding = request.direct_forwarding;
        log::info!(
            "N26 Forward Relocation Request (seq={seq}): MME {peer} {} direct data \
             forwarding (DFI={}); the SMF is asked for {} data forwarding",
            if direct_forwarding {
                "offers"
            } else {
                "does not offer"
            },
            u8::from(direct_forwarding),
            if direct_forwarding {
                "DIRECT"
            } else {
                "INDIRECT"
            },
        );

        // Steps 3-7, one PDN connection at a time.
        let status_key = crate::sbi_path::new_callback_token();
        let mut sessions = Vec::new();
        for pdn in &request.pdn_connections {
            let pgw_ip = pdn
                .pgw_c_fteid
                .as_ref()
                .and_then(|f| f.ipv4_addr)
                .filter(|a| *a != [0, 0, 0, 0]);
            let discovered =
                match crate::sbi_path::discover_smf_by_pgw(pdn.pgw_node_name.as_deref(), pgw_ip)
                    .await
                {
                    Ok(found) => found,
                    Err(e) => {
                        // Step 3: "If the initial AMF cannot retrieve the address of the
                        // corresponding SMF for a PDN connection, it will not move the PDN
                        // connection to 5GS."
                        log::warn!(
                            "N26 EPS→5GS (seq={seq}): the PDN connection for APN {:?} (linked \
                             EBI {}) is NOT moved -- its SMF+PGW-C cannot be resolved: {e} \
                             (TS 23.502 §4.11.1.2.2.2 step 3)",
                            pdn.apn,
                            pdn.linked_ebi
                        );
                        continue;
                    }
                };
            let (smf_host, smf_port) = discovered.endpoint.clone();
            let create = crate::sbi_path::EpsHandoverCreate {
                supi: supi.clone(),
                pei: pei.clone(),
                serving_nf_id: serving_nf_id.clone(),
                guami: served_guami.as_ref().map(crate::sbi_path::guami_json),
                serving_plmn: served_guami
                    .as_ref()
                    .map(|g| (g.plmn_id.mcc(), g.plmn_id.mnc())),
                ue_eps_pdn_connection: pdn.ie.clone(),
                target_id: target_id.clone(),
                direct_forwarding,
                indirect_forwarding: !direct_forwarding,
            };
            // The SMF says which PDU session it is only in the answer.
            let status_nonce = crate::sbi_path::new_callback_token();
            let no_psi = crate::sbi_path::NO_PSI;
            let token =
                crate::sbi_path::sm_context_status_token(&status_key, no_psi, &status_nonce);
            let status_uri = crate::sbi_path::sm_context_status_uri(&supi, no_psi, Some(&token));
            match crate::sbi_path::call_smf_create_sm_context_eps_handover(
                &smf_host,
                smf_port,
                &create,
                &status_uri,
            )
            .await
            {
                Ok(mut created) => {
                    // #2403: the instance the NRF named for the PGW-C, when the 201 and
                    // the cache name none.
                    crate::sbi_path::adopt_discovered_instance(&mut created, &discovered);
                    log::info!(
                        "N26 EPS→5GS (seq={seq}): APN {:?} (linked EBI {}) prepared on SMF \
                         {smf_host}:{smf_port} as PDU session {} (ref={}, EBIs {:?})",
                        pdn.apn,
                        pdn.linked_ebi,
                        created.pdu_session_id,
                        created.sm_context_ref,
                        created.allocated_ebis
                    );
                    sessions.push(EpsHoSession {
                        smf: eps_ho_session_smf((smf_host, smf_port), &created),
                        linked_ebi: pdn.linked_ebi,
                        dnn: crate::smf_selection::network_identifier(&pdn.apn).to_string(),
                        apn_ambr_kbps: pdn.apn_ambr_kbps,
                        created,
                        status_nonce,
                    });
                }
                Err(e) => log::warn!(
                    "N26 EPS→5GS (seq={seq}): the PDN connection for APN {:?} is NOT moved -- \
                     the SMF refused or failed CreateSMContext: {e}",
                    pdn.apn
                ),
            }
        }

        if sessions.is_empty() {
            log::warn!(
                "N26 Forward Relocation Request from MME {peer} (seq={seq}): no PDN connection \
                 could be prepared in 5GS, so there is nothing to hand over; refusing with \
                 'Relocation failure'. The UE stays on EPS."
            );
            self.send(peer, &refuse(eps::CAUSE_RELOCATION_FAILURE))
                .await;
            return;
        }

        let prep = EpsToFivegsPreparation {
            server: Arc::clone(self),
            seq,
            mme_peer: peer,
            mme_teid,
            supi,
            pei,
            security: request.security,
            mapped,
            target,
            source_to_target_container: request.source_to_target_container,
            sessions,
            status_key,
        };
        if let Some(cancelled) = hand_over_unless_cancelled(prep) {
            self.abandon_cancelled_preparation(cancelled).await;
        }
    }

    /// Handle a **Relocation Cancel Request** (TS 29.274 §7.3.16, type 139), #592: the source
    /// eNB cancelled an EPS→5GS handover this AMF is preparing as target (TS 23.502
    /// §4.11.1.2.3).
    ///
    /// A preparation still on the N26 leg is marked and answered here. It is abandoned
    /// (SMFs told CANCELLED, the Forward Relocation Request refused) when its SMF round
    /// trips finish. Any other cancel goes to the NGAP layer, which releases the target
    /// gNB's resources and the SM contexts and answers. With no IMSI and no TEID the
    /// request names no UE, and is answered "IMSI/IMEI not known".
    async fn handle_relocation_cancel_request(
        self: &Arc<Self>,
        msg: &Gtp2Message,
        seq: u32,
        peer: SocketAddr,
    ) {
        let parsed = crate::n26_eps_to_5gs::parse_relocation_cancel_request(msg);
        let supi = parsed.imsi.as_ref().map(|d| format!("imsi-{d}"));
        if supi.is_none() && parsed.amf_teid == 0 {
            log::warn!(
                "N26 Relocation Cancel Request from MME {peer} (seq={seq}) names no UE (no IMSI, \
                 TEID 0); answering 'IMSI/IMEI not known'"
            );
            self.send(
                peer,
                &crate::n26_eps_to_5gs::build_relocation_cancel_response(
                    seq,
                    0,
                    CAUSE_IMSI_IMEI_NOT_KNOWN,
                ),
            )
            .await;
            return;
        }
        let routed = route_relocation_cancel(EpsToFivegsCancel {
            server: Arc::clone(self),
            seq,
            mme_peer: peer,
            supi: supi.clone(),
            amf_teid: parsed.amf_teid,
        });
        match routed {
            CancelOnN26::MarkedInProgress { mme_teid } => {
                log::info!(
                    "N26 Relocation Cancel Request from MME {peer} (seq={seq}) for {}: the \
                     preparation is still at its SMFs and will be abandoned there",
                    log_name(supi.as_deref())
                );
                self.send(
                    peer,
                    &crate::n26_eps_to_5gs::build_relocation_cancel_response(
                        seq,
                        mme_teid,
                        crate::n26_eps_to_5gs::CAUSE_REQUEST_ACCEPTED,
                    ),
                )
                .await;
            }
            CancelOnN26::Queued => log::info!(
                "N26 Relocation Cancel Request from MME {peer} (seq={seq}) for {}: handed \
                 to the NGAP layer",
                log_name(supi.as_deref())
            ),
        }
    }

    /// Abandon a preparation the MME cancelled while it was at its SMFs (#592): each SMF is
    /// told the handover is CANCELLED and the Forward Relocation Request, which is still
    /// owed an answer, is refused.
    pub(crate) async fn abandon_cancelled_preparation(&self, prep: EpsToFivegsPreparation) {
        for sess in &prep.sessions {
            let _ = crate::sbi_path::call_smf_cancel_sm_context_handover(
                &sess.smf,
                &sess.created.sm_context_ref,
            )
            .await;
        }
        self.send(
            prep.mme_peer,
            &crate::n26_eps_to_5gs::build_forward_relocation_response_refusal(
                prep.seq,
                prep.mme_teid,
                crate::n26_eps_to_5gs::CAUSE_RELOCATION_FAILURE,
            ),
        )
        .await;
        log::info!(
            "N26 EPS→5GS (seq={}): cancelled by the MME during preparation; {} SMF \
             preparation(s) cancelled, the request refused",
            prep.seq,
            prep.sessions.len()
        );
    }

    /// Handle a **Forward Relocation Response** (TS 29.274 §7.3.2, type 134), #408.
    ///
    /// # Production reachability
    ///
    /// Reached from [`Self::handle_datagram`], driven by the receive loop [`Self::open`]
    /// spawns, which [`n26_open`] installs from `lib.rs`'s `run` at startup when the switch is
    /// on. Stated here because "correct but unreachable" is this tree's commonest defect.
    async fn handle_forward_relocation_response(
        &self,
        msg: &Gtp2Message,
        seq: u32,
        peer: SocketAddr,
    ) {
        let data = match crate::n26_build::parse_forward_relocation_response(msg) {
            Ok(data) => data,
            Err(e) => {
                log::error!(
                    "N26 Forward Relocation Response from {peer} (seq={seq}) unparsable: {e}. \
                     The handover preparation cannot be completed and the source gNB will time \
                     out its own T304."
                );
                return;
            }
        };

        // Records are TAKEN, not read: a retransmitted or duplicated response must not drive
        // the preparation twice, which would send the source gNB two HandoverCommands.
        let Some(pending) = take_pending_forward_relocation(seq, peer) else {
            log::debug!(
                "N26 Forward Relocation Response (seq={seq}) from {peer} has no pending record; \
                 nothing continued. Either this AMF did not send the request, or a first copy \
                 already consumed it."
            );
            return;
        };

        if !data.accepted() {
            log::warn!(
                "N26 Forward Relocation Response from {peer} REFUSED the relocation \
                 (cause={}) for UE {}. The handover preparation is abandoned; the UE stays \
                 registered and served on 5GS, which is the graceful outcome -- the source gNB \
                 gets a HandoverPreparationFailure rather than a command it cannot execute.",
                data.cause,
                pending.amf_ue_ngap_id
            );
            let outcome = ForwardRelocationOutcome::Refused { cause: data.cause };
            record_forward_relocation_outcome(pending.amf_ue_ngap_id, outcome.clone());
            // #476: the source gNB is told, rather than left to time out its T304.
            enqueue_fivegs_to_eps_answer(FivegsToEpsAnswer {
                amf_ue_ngap_id: pending.amf_ue_ngap_id,
                outcome,
            });
            return;
        }

        // Table 7.3.2-1: the E-UTRAN Transparent Container is present when the relocation is
        // accepted toward E-UTRAN, and the HANDOVER COMMAND cannot be built without it
        // (§9.2.3.2 makes Target to Source Transparent Container mandatory). An accept without
        // one — or with one of the wrong Container Type — cannot complete, so the source gNB is
        // answered with a preparation failure. The MME is not told, so it releases what it
        // reserved on its own timer. (A Relocation Cancel, #963, is for a handover the source
        // gNB cancels; this preparation is refused by the AMF instead.)
        if data.target_to_source_container.is_none() {
            log::warn!(
                "N26 Forward Relocation Response from {peer} (seq={seq}) accepted UE {} but \
                 carried no E-UTRAN Transparent Container (Container Type 3): the HandoverCommand \
                 has nothing to carry, so the preparation is refused to the source gNB",
                pending.amf_ue_ngap_id
            );
            let outcome = ForwardRelocationOutcome::Refused {
                cause: crate::n26_eps_to_5gs::CAUSE_CONDITIONAL_IE_MISSING,
            };
            record_forward_relocation_outcome(pending.amf_ue_ngap_id, outcome.clone());
            enqueue_fivegs_to_eps_answer(FivegsToEpsAnswer {
                amf_ue_ngap_id: pending.amf_ue_ngap_id,
                outcome,
            });
            return;
        }

        // The MME's TEID, which every later message in this procedure must be addressed to.
        // Recorded even though the response was an accept, because §7.3.2 makes the Sender's
        // F-TEID only CONDITIONAL and an accept without one leaves the Complete Acknowledge
        // with nowhere to land.
        let mme_teid = data.mme_fteid.as_ref().map(|f| f.teid);
        if mme_teid.is_none() {
            log::warn!(
                "N26 Forward Relocation Response from {peer} accepted the relocation but \
                 carried no Sender's F-TEID, which Table 7.3.2-1 requires when the Cause is \
                 'Request accepted' (29274-j60.txt:19147). The Forward Relocation Complete \
                 Acknowledge will be addressed to TEID 0 and will land on no UE context at the \
                 MME, so that MME will hold this UE's context until its own timer expires."
            );
        }

        // THE DATA-FORWARDING DECISION, recorded per bearer (#408 criterion 6).
        //
        // Table 7.3.2-2's instance-2 `SGW/UPF F-TEID for DL data forwarding` is the only
        // forwarding endpoint that applies to a 5GS→EPS move, and it is CONDITIONAL on
        // indirect forwarding applying -- which this AMF never asks for, because
        // `n26_build::forward_relocation_indication` leaves DFI clear. So the expected state
        // is `None` on every bearer, and each is NAMED rather than counted: #185's posture is
        // that a node which cannot do something says which traffic is affected and why.
        for bearer in &data.set_up_bearers {
            match &bearer.forwarding_fteid {
                None => log::info!(
                    "N26 Forward Relocation: EBI {} was admitted by MME {peer} with NO data \
                     forwarding tunnel. Downlink data in flight at the source gNB for this \
                     bearer is DISCARDED, not forwarded. Reason: this AMF does not request \
                     forwarding -- direct forwarding needs an NGAP HandoverCommandTransfer \
                     (dLForwardingUP-TNLInformation) this tree has no encoder for, and \
                     indirect forwarding needs the UPF-allocated tunnel info of TS 23.502 \
                     §4.11.1.2.1 step 10b, which this SMF's UpdateSMContext does not produce. \
                     The bearer itself transfers and the UE resumes on the target eNB.",
                    bearer.ebi
                ),
                Some(fteid) => log::warn!(
                    "N26 Forward Relocation: MME {peer} offered a data-forwarding endpoint for \
                     EBI {} (TEID {:#010x}) although this AMF did not set the Direct \
                     Forwarding Indication. It is NOT used: relaying it to the source gNB \
                     needs a HandoverCommandTransfer encoder this tree does not have, and \
                     using it while telling the gNB nothing would have the MME hold an \
                     indirect tunnel no one forwards into.",
                    bearer.ebi,
                    fteid.teid
                ),
            }
        }

        log::info!(
            "N26 Forward Relocation Response from MME {peer} (seq={seq}) ACCEPTED for UE {}: \
             {} bearer(s) set up, target-to-source container {} octets (TS 23.502 \
             §4.11.1.2.1 step 9). The HandoverCommand to the source gNB carries that container \
             and an EMPTY PDU Session Resource Handover List -- see the per-bearer notes above.",
            pending.amf_ue_ngap_id,
            data.set_up_bearers.len(),
            data.target_to_source_container.as_ref().map_or(0, Vec::len)
        );

        let outcome = ForwardRelocationOutcome::Accepted {
            mme_teid,
            peer,
            target_to_source_container: data.target_to_source_container.clone().unwrap_or_default(),
            admitted_ebis: data.set_up_bearers.iter().map(|b| b.ebi).collect(),
            // The COUNT the mapped key was derived from, carried through so the
            // HandoverCommand site can report the 8 LSB TS 33.501 §8.3.2 step 7 names.
            dl_count_used: pending.dl_count_used,
        };

        // #476: the HandoverCommand is SENT by the NGAP layer, which owns the source gNB's
        // association; this used to compute the decision and only log it, so the source gNB
        // never received a command and the UE never moved.
        record_forward_relocation_outcome(pending.amf_ue_ngap_id, outcome.clone());
        enqueue_fivegs_to_eps_answer(FivegsToEpsAnswer {
            amf_ue_ngap_id: pending.amf_ue_ngap_id,
            outcome,
        });
    }

    /// Handle a **Forward Relocation Complete Notification** (TS 29.274 §7.3.3, type 135) and
    /// answer with a **Complete Acknowledge** (§7.3.4, type 136), #408 criterion 2.
    ///
    /// §7.3.3 (`29274-j60.txt:19493-19495`): the notification is sent *"to the source
    /// MME/SGSN/AMF to indicate the handover has been successfully finished"*. This AMF is that
    /// source in a 5GS→EPS move.
    ///
    /// The acknowledge is **not a formality**. TS 23.502 §4.11.1.2.1 step 12d
    /// (`23502-k20.txt:21167-21169`) has the source AMF answer *"with Relocation Complete Ack"*
    /// and then *"A timer in AMF is started to supervise when resource in NG-RAN shall be
    /// released"*; step 21 (`:21279-21281`) is where the UE Context Release Command goes out. An
    /// AMF that never answers is an AMF whose source gNB holds radio resources for a UE that
    /// has left.
    async fn handle_forward_relocation_complete_notification(
        &self,
        msg: &Gtp2Message,
        seq: u32,
        peer: SocketAddr,
    ) {
        // Answered FIRST, before any local state is touched: the MME is waiting on this to
        // release, and a local failure must not leave it waiting. Table 7.3.4-1 makes only the
        // Cause mandatory.
        let completed = take_completed_relocation(msg.header.teid.unwrap_or(0), peer);
        let mme_teid = completed.as_ref().and_then(|c| c.mme_teid);
        if mme_teid.is_none() {
            log::warn!(
                "N26 Forward Relocation Complete Notification from {peer} (seq={seq}) matches \
                 no accepted relocation this AMF drove, so the Complete Acknowledge is \
                 addressed to TEID 0. It is still SENT: an unanswered notification leaves the \
                 MME believing the source has not confirmed, and TS 23.502 §4.11.1.2.1 step \
                 12d makes this answer what starts the source's release timer."
            );
        }
        let ack = crate::n26_build::build_forward_relocation_complete_acknowledge(
            seq,
            mme_teid.unwrap_or(0),
            CAUSE_REQUEST_ACCEPTED,
        );
        self.send(peer, &ack).await;

        log::info!(
            "N26 Forward Relocation Complete Acknowledge sent to MME {peer} (seq={seq}). The \
             UE has arrived on EPS; the source NG-RAN resources are released by the \
             supervision timer of TS 23.502 §4.11.1.2.1 step 12d, whose expiry sends the UE \
             Context Release Command (step 21)."
        );

        if let Some(completed) = completed {
            crate::n26_moved::has_moved(completed.amf_ue_ngap_id, Some(&completed.admitted_ebis));
        }
    }

    /// Answer an MME's **Context Request** (TS 29.274 §7.3.5 → §7.3.6).
    ///
    /// # Production reachability
    ///
    /// Reached from [`Self::handle_datagram`], driven by the receive loop
    /// [`Self::open`] spawns, which `n26_open` installs from `lib.rs`'s `run` at startup
    /// when the switch is on. Stated here because "correct but unreachable" is this tree's
    /// commonest defect and a reader should not have to trace it.
    async fn handle_context_request(&self, msg: &Gtp2Message, seq: u32, peer: SocketAddr) {
        // The MME's F-TEID, which the Context Response must be addressed to. Read before
        // anything else can fail, because even a rejection has to reach the MME's UE
        // context rather than TEID 0.
        let mme_fteid = msg
            .get_ie(Gtp2IeType::FTeid as u8, 0)
            .and_then(|ie| Gtp2FTeidIe::decode(&ie.value).ok());
        let mme_teid = mme_fteid.as_ref().map(|f| f.teid).unwrap_or(0);

        let Some(guti) = msg
            .get_ie(Gtp2IeType::Guti as u8, 0)
            .and_then(|ie| parse_guti_ie(&ie.value))
        else {
            // Table 7.3.5-1 makes the GUTI conditional on the IMSI's absence, and this MME
            // sent neither — so there is nothing to resolve a UE context by.
            log::warn!(
                "N26 Context Request from {peer} carries no GUTI this AMF can parse; \
                 answering 'IMSI/IMEI not known' (TS 29.274 §7.3.6)"
            );
            self.send(
                peer,
                &build_context_response_reject(seq, mme_teid, CAUSE_IMSI_IMEI_NOT_KNOWN),
            )
            .await;
            return;
        };

        // TS 23.003 §2.10.2.1.3: map the GUTI to a 5G-GUTI and compare with the stored one.
        // `amf_ue_find_by_mapped_eps_guti` is the reader #347's criterion 5 asks for, and
        // this is its production caller.
        // `amf_self()` returns an owned `Arc`, so it must be bound before `.read()` --
        // otherwise the Arc is a temporary dropped at the end of the statement while the
        // guard still borrows it.
        let ctx = amf_self();
        let ue = {
            let Ok(guard) = ctx.read() else {
                log::error!("AMF context poisoned; the N26 Context Request cannot be served");
                self.send(
                    peer,
                    &build_context_response_reject(seq, mme_teid, CAUSE_REQUEST_REJECTED),
                )
                .await;
                return;
            };
            guard.amf_ue_find_by_mapped_eps_guti(&guti)
        };

        let Some(ue) = ue else {
            log::info!(
                "N26 Context Request from {peer} names 4G-GUTI (MME GID={:#06x}, MME \
                 code={:#04x}, M-TMSI={:#010x}), which reverse-maps to no 5G-GUTI this AMF \
                 serves; answering 'IMSI/IMEI not known'",
                guti.mme_gid,
                guti.mme_code,
                guti.m_tmsi
            );
            self.send(
                peer,
                &build_context_response_reject(seq, mme_teid, CAUSE_IMSI_IMEI_NOT_KNOWN),
            )
            .await;
            return;
        };

        // TS 33.501 §8.5.2 step 4, TS 23.502 §4.11.1.3.2 step 5a: the UE's own request, as the MME
        // got it, has to pass the check with the 5G NAS security context it names. It also gives
        // the uplink NAS COUNT that K_ASME' is of (§8.6.1), so "UE validated" (the MSV flag) of the
        // MME does not replace it: that says nothing about the 5G context.
        // Checked in the pool, where one COUNT passes once.
        let request = msg.get_ie(Gtp2IeType::CompleteRequestMessage as u8, 0);
        let request = request.map(|ie| ie.value.as_ref()).unwrap_or_default();
        let verified = ctx.read().ok().and_then(|guard| {
            guard.amf_ue_with_mut(ue.id, |live| {
                crate::eps_request::verify(live, request).map(|_count| live.clone())
            })
        });
        let ue = match verified {
            Some(Ok(live)) => live,
            refused => {
                let cause = match refused {
                    Some(Err(why)) => {
                        log::warn!(
                            "N26 Context Request from {peer} (seq={seq}) for {}: the UE's request \
                             is not verified ({why:?}); answering 'User authentication failed'",
                            ue.log_name()
                        );
                        CAUSE_USER_AUTHENTICATION_FAILED
                    }
                    // The UE left in between.
                    _ => CAUSE_IMSI_IMEI_NOT_KNOWN,
                };
                self.send(peer, &build_context_response_reject(seq, mme_teid, cause))
                    .await;
                return;
            }
        };

        // Steps 5a/5c: ask each EBI-bearing session's SMF for its EPS PDN connection.
        let (psis, pdn_connections) = self.retrieve_pdn_connections(&ue).await;

        if pdn_connections.is_empty() {
            // §7.3.6 (`29274-j60.txt:19935-19936`): the source AMF *"shall reject the
            // Context Request with a cause value of 'Request Rejected'"* if *"the UE is
            // registered to the source AMF without any PDU session"*. A UE with sessions
            // that are all untransferable (no EBI) is the same case for this purpose:
            // §4.11.1.3.2 step 5a has the AMF not retrieve context for them at all.
            log::info!(
                "N26 Context Request for {}: no transferable PDU session (no EBI \
                 assigned, or every SMF retrieval failed), so TS 29.274 §7.3.6 requires \
                 'Request Rejected' rather than an accept with nothing in it",
                ue.log_name()
            );
            self.send(
                peer,
                &build_context_response_reject(seq, mme_teid, CAUSE_REQUEST_REJECTED),
            )
            .await;
            return;
        }

        let response =
            build_context_response(seq, mme_teid, &ue, self.local_addr, &pdn_connections);
        log::info!(
            "N26 Context Response to MME {peer} (seq={seq}): {} with a mapped EPS \
             security context and {} PDN connection(s) (TS 23.502 §4.11.1.3.2 step 6)",
            ue.log_name(),
            pdn_connections.len()
        );
        crate::n26_moved::offer(ue.id, &psis);
        {
            let (mut xact, now) = (self.xact.lock().await, std::time::Instant::now());
            let given = &mut xact.contexts_given;
            given.retain(|_, (_, at)| now.duration_since(*at) < CONTEXT_ACKNOWLEDGE_WAIT);
            given.insert((peer, seq), (ue.id as u32, now));
        }
        self.send(peer, &response).await;
    }

    /// Fetch each transferable session's EPS PDN connection from its SMF (steps 5a/5c).
    ///
    /// A session with **no assigned EBI is skipped**, and that is the spec's instruction
    /// rather than a shortcut: §4.11.1.3.2 step 5a (`23502-k20.txt:22040-22042`) says *"The
    /// AMF does not retrieve the context for a PDU Session that cannot be transferred to
    /// EPS due to no EBI allocated"*. Sending one anyway would name an EPS bearer identity
    /// the UE was never told about, and the MME would install a bearer the UE cannot
    /// address.
    ///
    /// Returns the PDU session IDs, and the PDN Connection IE of each.
    pub(crate) async fn retrieve_pdn_connections(
        &self,
        ue: &crate::context::AmfUe,
    ) -> (Vec<u8>, Vec<Gtp2Ie>) {
        let ctx = amf_self();
        let sessions: Vec<crate::context::AmfSess> = {
            let Ok(guard) = ctx.read() else {
                return Default::default();
            };
            guard.sess_list_for_ue(ue.id)
        };

        let mut out = Vec::new();
        for sess in sessions {
            let Some(sm_ref) = sess.sm_context_ref.as_deref() else {
                log::info!(
                    "N26: PDU session {} has no smContextRef, so its SMF cannot be asked for \
                     an EPS PDN connection; excluded from the transfer",
                    sess.psi
                );
                continue;
            };
            // The EBI the SMF asked this AMF for (#117's `assign-ebi`). Its absence is
            // exactly step 5a's "no EBI allocated".
            let has_ebi = (ue.assigned_ebis.iter()).any(|e| e.pdu_session_id == sess.psi);
            if !has_ebi {
                log::info!(
                    "N26: PDU session {} has no assigned EPS bearer identity, so TS 23.502 \
                     §4.11.1.3.2 step 5a excludes it from the transfer",
                    sess.psi
                );
                continue;
            }

            // #3405: the SMF that has the SM context. Another one is selected only for a
            // session without a record of it.
            let smf = match crate::ngap_path::named_smf(&sess) {
                Some(smf) => smf.dial().await,
                None => {
                    let service = crate::sbi_path::SbiServiceType::NsmfPdusession;
                    let Ok(at) = crate::sbi_path::resolve_nf_endpoint_async(service).await else {
                        log::warn!(
                            "N26: no SMF endpoint resolvable for PDU session {}; excluded from \
                             the transfer",
                            sess.psi
                        );
                        continue;
                    };
                    crate::sbi_path::DialledSmf::at(at)
                }
            };
            match crate::sbi_path::call_smf_retrieve_sm_context(&smf, sm_ref).await {
                Ok(Some(container)) => match pdn_connection_ie(&container) {
                    Some(pdn) => out.push((sess.psi, pdn)),
                    None => log::warn!(
                        "N26: the SMF's ueEpsPdnConnection for PDU session {} is no PDN \
                             Connection of TS 29.274 Table 7.3.6-2 that an MME could use; excluded",
                        sess.psi
                    ),
                },
                Ok(None) => log::info!(
                    "N26: the SMF has no EPS PDN connection for PDU session {}; excluded",
                    sess.psi
                ),
                Err(e) => log::warn!(
                    "N26: SmContextRetrieve for PDU session {} failed ({e}); excluded from the \
                     transfer, which TS 23.502 §4.11.1.3.2 step 15 then has the AMF release",
                    sess.psi
                ),
            }
        }
        out.into_iter().unzip()
    }
}

/// Drive a **Forward Relocation Request** toward the target MME (#408, TS 23.502
/// §4.11.1.2.1 step 3).
///
/// Returns the GTPv2-C sequence number on success. Every failure is NAMED rather than silently
/// swallowed, because the caller has to choose between continuing the preparation and refusing
/// it — and a request that was never sent must not leave the source gNB waiting out T304.
///
/// # Production caller
///
/// `crate::ngap_path::NgapServer::handle_handover_required`, reached from the NGAP receive
/// loop's `HANDOVER_PREPARATION` arm — a live SCTP path, not a test-only function. Stated here
/// because "correct but unreachable" is this tree's commonest defect.
///
/// # The downlink NAS COUNT is consumed, in this order
///
/// TS 33.501 §8.3.2 step 2: derive from the **current** count, *then* increment. Both happen
/// here, under one pool write lock, and the **pre-increment** value is what goes in the MM
/// Context and what is recorded for the UE — because step 7 has the AMF tell the UE *"the 8 LSB
/// of the downlink NAS COUNT value used in K_(ASME)' derivation in step 2"*, and step 8 has the
/// UE check the estimate exceeds its stored value. Deriving after the increment, or re-reading
/// the count later, is the nextgsim-#203 defect: the UE would compute a different key and every
/// EPS NAS message would fail its MAC with a symptom pointing nowhere near here.
///
/// The increment is also why the write-back is not optional: `amf_ue_find_by_id` returns a
/// **clone** (the defect #223/#361 found three times in this tree), so the advanced count is
/// written through `amf_ue_update` before this returns.
pub async fn send_forward_relocation_request(
    amf_ue_ngap_id: u64,
    ue_id: u64,
    source_to_target_container: &[u8],
    target_identification: &[u8],
) -> Result<u32, String> {
    if !enabled() {
        return Err(format!(
            "N26 interworking is off ({N26_ENV_VAR} unset), so no Forward Relocation Request \
             is sent"
        ));
    }
    let server = server().ok_or_else(|| {
        "no N26 socket bound: AMF_N26_ADDR is unset or the bind failed, so the AMF has no \
         source address for the MANDATORY Sender's F-TEID (TS 29.274 Table 7.3.1-1)"
            .to_string()
    })?;
    let peer = server.mme().ok_or_else(|| {
        format!("no MME has an address: {N26_MME_ENV_VAR} is unset, or its names do not resolve")
    })?;

    // Derive from the CURRENT downlink count and advance it, in that order, under one lock.
    let ctx = amf_self();
    let (ue, dl_count_used) = {
        let guard = ctx.read().map_err(|_| "AMF context poisoned".to_string())?;
        guard
            .amf_ue_with_mut(ue_id, |ue| {
                let used = ue.dl_count;
                // The advance TS 33.501 §8.3.2 step 2 requires: "and then increments its stored
                // downlink 5G NAS COUNT value by one". Not optional -- a second handover reusing the
                // count would derive the same K_ASME' twice and step 8 has the UE refuse it.
                //
                // `saturating_add` rather than wrapping: a count at u32::MAX means this UE's NAS
                // security has run out of COUNT space and must be re-keyed, and silently wrapping to 0
                // would reuse every key it ever had.
                ue.dl_count = ue.dl_count.saturating_add(1);
                (ue.clone(), used)
            })
            .ok_or_else(|| format!("UE {ue_id} is gone"))?
    };

    // The MM Context, with FC 0x74 over the PRE-increment count and {NH, NCC=2}. Built from
    // the UE as it was BEFORE the advance is irrelevant for everything except dl_count, which
    // is passed explicitly for exactly that reason.
    let mm_context = crate::n26_build::build_handover_mm_context(&ue, dl_count_used);

    // The PDN connections, from each session's SMF. The SAME retrieval #347 built for the
    // idle-mode direction -- TS 23.502 §4.11.1.2.1 step 2a-2c and §4.11.1.3.2 step 5a both
    // have the AMF fetch the mapped EPS bearer contexts from the SMF+PGW-C, so a second
    // retrieval path here would be two answers to one question.
    let (psis, pdn_connections) = server.retrieve_pdn_connections(&ue).await;
    if pdn_connections.is_empty() {
        return Err(format!(
            "UE {ue_id} has no transferable PDU session (no EBI assigned, or every SMF \
             retrieval failed). TS 29.274 §7.3.1 (29274-j60.txt:17748-17752) says the source \
             AMF 'shall not proceed with the Forward Relocation Request procedure if the UE \
             does not have any EPS bearer context(s) [...] that can be transferred', so the \
             preparation is refused rather than sent empty"
        ));
    }

    let local_fteid = match server.local_addr().ip() {
        std::net::IpAddr::V4(v4) => Gtp2FTeidIe::new_ipv4(N26_AMF_GTP_C, ue.id as u32, v4.octets()),
        std::net::IpAddr::V6(_) => {
            return Err(
                "the N26 socket is bound to an IPv6 address; TS 29.274 §8.22 allows it but \
                 this AMF builds an IPv4 F-TEID only, so the MME would be told an address it \
                 cannot reach"
                    .to_string(),
            )
        }
    };

    let selected_plmn = {
        let guard = ctx.read().map_err(|_| "AMF context poisoned".to_string())?;
        // Table 7.3.1-1's `Selected PLMN ID` (`29274-j60.txt:18082`): "The old MME/SGSN/AMF
        // shall [include this]". The served GUAMI's PLMN is this AMF's own serving PLMN, which
        // is what the clause means; falling back to the UE's TAI PLMN keeps the IE truthful
        // for a deployment that configured no GUAMI.
        crate::n26_build::selected_plmn(&guard.served_guami, &ue.nr_tai)
    };

    let seq = {
        let mut xact = server.xact.lock().await;
        xact.mgr.alloc_sequence()
    };

    let msg = crate::n26_build::build_forward_relocation_request(
        seq,
        ue.supi.as_deref().and_then(|s| s.strip_prefix("imsi-")),
        &local_fteid,
        &mm_context,
        &pdn_connections,
        source_to_target_container,
        target_identification,
        &selected_plmn,
    );

    // Recorded BEFORE the send, so a send that fails after the datagram left the socket cannot
    // lose the record of what it was for -- #359's lesson, applied the way mmed's
    // `send_context_request` applies it.
    record_pending_forward_relocation(
        seq,
        PendingForwardRelocation {
            amf_ue_ngap_id,
            dl_count_used,
            peer,
        },
    );

    crate::n26_moved::offer(ue.id, &psis);
    server.send(peer, &msg).await;
    // An MME that does not answer can have another address by now.
    tokio::spawn(async move {
        tokio::time::sleep(n26_xact_config().t3_response).await;
        let pending = pending_forward_relocations().lock();
        if pending.is_ok_and(|pending| pending.contains_key(&seq)) {
            server.peers.look_again();
        }
    });
    log::info!(
        "N26 Forward Relocation Request sent to MME {peer} (seq={seq}) for UE \
         {amf_ue_ngap_id}: {} PDN connection(s), a mapped EPS security context derived with \
         TS 33.501 Annex A.14.2 (FC 0x74) over downlink NAS COUNT {dl_count_used} (now \
         advanced to {}), and {{NH, NCC=2}}. NO Direct Forwarding Indication is set -- see \
         n26_build::forward_relocation_indication for which bearers lose in-flight data and \
         why (TS 23.502 §4.11.1.2.1 step 3).",
        pdn_connections.len(),
        dl_count_used.saturating_add(1)
    );
    Ok(seq)
}

/// The PDN Connection IE in the SMF's `ueEpsPdnConnection` (TS 29.502 §6.1.6.3.2), octet for
/// octet: the source AMF "shall transparently transfer" it (TS 29.274 Table 7.3.6-3 NOTE 5).
/// `None` when it is no such IE, or has no Linked EPS Bearer ID, PGW-C F-TEID or bearer, without
/// which the MME cannot use it.
fn pdn_connection_ie(container: &[u8]) -> Option<Gtp2Ie> {
    let ie = Gtp2PdnConnectionIe::from_container(container).ok()?;
    let pdn = Gtp2PdnConnectionIe::decode(&ie.value).ok()?;
    pdn.linked_ebi().ok()?;
    pdn.pgw_s5s8_control_fteid().ok()?;
    let has_bearer = !pdn.bearer_contexts().ok()?.is_empty();
    // Repeated PDN Connections have one instance value (§8.39).
    has_bearer.then(|| Gtp2Ie::new(Gtp2IeType::PdnConnection as u8, 0, ie.value))
}

/// Build a **Context Response** that accepts the transfer (TS 29.274 §7.3.6).
pub fn build_context_response(
    sequence_number: u32,
    mme_teid: u32,
    ue: &crate::context::AmfUe,
    local_addr: SocketAddr,
    pdn_connections: &[Gtp2Ie],
) -> Gtp2Message {
    let header = Gtp2Header::new(
        Gtp2MessageType::ContextResponse as u8,
        mme_teid,
        sequence_number,
    );
    let mut msg = Gtp2Message::new(header);

    // Cause (M).
    msg.add_ie(Gtp2CauseIe::new(CAUSE_REQUEST_ACCEPTED).to_ie(0));

    // IMSI (C): *"shall be included in the message except [...] if the UE is emergency or
    // RLOS attached and the UE is UICCless"* (`29274-j60.txt:19959-19973`). The SUPI is an
    // `imsi-<digits>` string, so the digits are what goes on the wire in TBCD.
    if let Some(imsi) = ue.supi.as_deref().and_then(|s| s.strip_prefix("imsi-")) {
        msg.add_ie(Gtp2Ie::from_slice(
            Gtp2IeType::Imsi as u8,
            0,
            &string_to_bcd(imsi),
        ));
    }

    // MM Context (C): *"shall be included if the Cause IE has the value 'Request
    // Accepted'"* (`:19975`). This is where the mapped EPS security context lives.
    msg.add_ie(build_mm_context(ue).to_ie(0));

    // The AMF's own N26 F-TEID, so the MME's Context Acknowledge is addressed to this UE
    // context rather than to TEID 0. Instance 0, the same instance the MME used for its own.
    if let std::net::IpAddr::V4(v4) = local_addr.ip() {
        msg.add_ie(Gtp2FTeidIe::new_ipv4(N26_AMF_GTP_C, ue.id as u32, v4.octets()).to_ie(0));
    }

    // PDN Connections (C), all at instance 0: §8.39 requires repeated IEs to share one
    // instance value, so they must NOT be numbered 0,1,2.
    for pdn in pdn_connections {
        msg.add_ie(pdn.clone());
    }

    msg
}

/// Build a **Context Response** that refuses the transfer.
///
/// Carries the Cause and nothing else: §7.3.6 makes the MM Context conditional on
/// *"Request Accepted"*, so a rejection with a security context attached would hand an MME
/// keys for a UE it was just told does not exist.
pub fn build_context_response_reject(
    sequence_number: u32,
    mme_teid: u32,
    cause: u8,
) -> Gtp2Message {
    let header = Gtp2Header::new(
        Gtp2MessageType::ContextResponse as u8,
        mme_teid,
        sequence_number,
    );
    let mut msg = Gtp2Message::new(header);
    msg.add_ie(Gtp2CauseIe::new(cause).to_ie(0));
    msg
}

/// Build the MM Context carrying this UE's **mapped** EPS security context.
///
/// TS 33.501 §8.6.1 (`33501-k20.txt:11740-11763`), point by point:
///
/// - `K_ASME'` is **derived** from `K_AMF` with the 5G NAS *uplink* COUNT, per Annex A.14.1
///   (FC `0x73`) — [`nextgcore_crypt::kdf::nextgcore_kdf_kasme_prime`]. Copying `K_AMF`
///   would hand the MME a key this AMF still uses for its own NAS, which is the whole thing
///   §8.6.1 exists to prevent, and it would round-trip clean through any codec test.
/// - the eKSI *"value field is taken from the ngKSI"*, so `ksi_asme` is the 5GS `ngKSI`.
/// - the EPS NAS COUNTs *"shall be set to the uplink and downlink NAS COUNT values of the
///   current 5G security context"* — carried across, not reset.
/// - the EPS NAS algorithms are the ones the AMF signalled the UE
///   ([`crate::context::AmfUe::nas_algorithms_for_mme`]).
pub fn build_mm_context(ue: &crate::context::AmfUe) -> Gtp2MmContextIe {
    let kasme = nextgcore_crypt::kdf::nextgcore_kdf_kasme_prime(&ue.kamf, ue.ul_count);

    Gtp2MmContextIe {
        // The eKSI's value field is the ngKSI's (TS 33.501 §8.6.1): the one the AMF gave the
        // context, not the one the UE named last.
        ksi_asme: ue.nas_ksi & 0x07,
        // No NH/NCC: those are AS-level keys for a target eNB, and an idle-mode move has no
        // target eNB. `OSCI` is likewise 0 -- §8.38 (`29274-j60.txt:28234-28236`) allows the
        // old EPS security context *"only in S10 Forward Relocation Request"*.
        //
        // #408's `n26_build::build_handover_mm_context` is the counterpart that DOES set them,
        // because a connected-mode move has a target eNB and TS 33.501 §8.3.2 step 2 requires
        // the {NH, NCC=2} pair. Keeping them clear here is not an omission: with NHI clear the
        // encoder emits no NH octets at all, so an MME reading this context takes the
        // capability fields from directly after K_ASME.
        nhi: false,
        nh: None,
        ncc: 0,
        used_nas_integrity_algorithm: ue.nas_algorithms_for_mme().0 & 0x07,
        used_nas_cipher: ue.nas_algorithms_for_mme().1 & MAX_NAS_ALGORITHM_ID,
        // Masked to 24 bits, which is what Figure 8.38-5's three-octet fields hold. The 5GS
        // COUNT is a u32 in this tree; its top octet is the overflow counter, and truncating
        // is what the field shape requires rather than a loss this code chooses.
        nas_downlink_count: ue.dl_count & 0x00FF_FFFF,
        nas_uplink_count: ue.ul_count & 0x00FF_FFFF,
        kasme,
        // The UE network capability, in the TS 24.301 §9.9.3.34 order the MM Context's
        // length-prefixed field carries: EEA bitmap then EIA bitmap. Only those two octets,
        // because those are the only two `AmfUe` holds -- §9.9.3.34's later octets (UEA/UIA
        // for UTRAN, and the various feature bits) describe capabilities a 5GS-only UE never
        // presented to this AMF, and §8.38 makes a shorter field legal ("If Length of UE
        // Network Capability is zero, then the UE Network Capability parameter shall not be
        // present", i.e. the length is what bounds it). Emitting zeroes for UTRAN algorithms
        // would tell the MME the UE supports NONE of them, which is a claim rather than a
        // silence.
        ue_network_capability: vec![ue.ue_network_capability.eea, ue.ue_network_capability.eia],
        // No MS network capability: that is a GSM/GPRS capability (TS 24.008 §10.5.5.12) and
        // a 5GS UE does not present one to an AMF. §8.38 makes a zero length mean absent.
        ms_network_capability: Vec::new(),
        mei: ue
            .pei
            .as_deref()
            .and_then(|p| {
                p.strip_prefix("imeisv-")
                    .or_else(|| p.strip_prefix("imei-"))
            })
            .map(string_to_bcd)
            .unwrap_or_default(),
        // No access restrictions: this AMF holds no subscribed RAT restrictions to forward,
        // and every bit of this octet means "not allowed" when set — so zero is the
        // permissive AND truthful value, not a placeholder.
        access_restriction: 0,
    }
}

/// Parse a GUTI IE (TS 29.274 §8.47, Figure 8.47-1) into an [`EpsGuti`].
///
/// | octet | field |
/// |---|---|
/// | 5-7 | MCC/MNC, TBCD |
/// | 8-9 | MME Group ID |
/// | 10 | MME Code |
/// | 11.. | M-TMSI |
///
/// Returns `None` for anything shorter than the 10 fixed octets, because a short GUTI would
/// otherwise resolve to a UE context on whatever bytes happened to follow.
pub fn parse_guti_ie(value: &bytes::Bytes) -> Option<EpsGuti> {
    if value.len() < 10 {
        return None;
    }
    let mut plmn_bytes = value.slice(0..3);
    let plmn_id = nextgcore_nas::common::types::PlmnId::read_nas_octets(&mut plmn_bytes).ok()?;
    Some(EpsGuti {
        plmn_id,
        mme_gid: u16::from_be_bytes([value[3], value[4]]),
        mme_code: value[5],
        m_tmsi: u32::from_be_bytes([value[6], value[7], value[8], value[9]]),
    })
}

/// Encode a digit string as TBCD (TS 29.274 §8.3): low nibble first, `0xF` pads.
pub fn string_to_bcd(digits: &str) -> Vec<u8> {
    let chars: Vec<char> = digits.chars().collect();
    let mut out = Vec::with_capacity(chars.len().div_ceil(2));
    for pair in chars.chunks(2) {
        let low = pair[0].to_digit(16).unwrap_or(0) as u8;
        let high = pair.get(1).and_then(|c| c.to_digit(16)).unwrap_or(0x0F) as u8;
        out.push((high << 4) | low);
    }
    out
}

/// Bind the N26 socket from configuration and install it process-wide.
///
/// Returns `Ok(())` and logs why when the leg is off or no address is configured: an AMF
/// with no N26 address is a standalone-5GC deployment, and refusing to start would break
/// every existing config that never needed the socket — #347's criterion 8.
pub async fn n26_open(bind: Option<SocketAddr>, restart_counter: u8) -> Result<(), String> {
    if !init_from_env() {
        return Ok(());
    }
    let Some(bind) = bind else {
        log::warn!(
            "{N26_ENV_VAR} is set but no amf.n26.server address is configured: the N26 \
             interface is NOT bound, and iwk_n26_posture will still advertise \
             'interworking without N26 supported'"
        );
        // The switch is forced back off, so the bit a UE is told cannot claim an N26
        // interface that has no socket. This is #347's criterion 6 at its sharpest: the
        // switch being SET is not sufficient, the leg has to actually exist.
        N26_ENABLED.store(false, Ordering::SeqCst);
        return Ok(());
    };
    let peers = mme_peers(&std::env::var(N26_MME_ENV_VAR).unwrap_or_default());
    if peers.peers().is_empty() {
        log::warn!(
            "{N26_ENV_VAR} is set, but {N26_MME_ENV_VAR} names no MME: no N26 message is taken, \
             and every UE is told IWK N26 = 1 ('interworking without N26 supported')"
        );
        N26_ENABLED.store(false, Ordering::SeqCst);
    }
    for peer in peers.peers() {
        log::info!("N26 MME peer: {peer}");
    }
    let server = N26Server::open(bind, restart_counter, peers).await?;
    if N26_SERVER.set(server).is_err() {
        log::warn!("an N26 server is already installed; this one is dropped");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use nextgcore_gtp::v2::{
        Gtp2AmbrIe, Gtp2ApnIe, Gtp2BearerContextIe, Gtp2BearerQosIe, Gtp2EbiIe,
    };

    /// Only the MMEs of the configuration are answered; without one, nobody is.
    #[tokio::test]
    async fn n26_messages_are_taken_from_the_configured_peers_3837() {
        let mme = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let types = [
            Gtp2MessageType::EchoRequest,
            Gtp2MessageType::ContextRequest,
            Gtp2MessageType::ForwardRelocationRequest,
            Gtp2MessageType::ForwardRelocationCompleteNotification,
            Gtp2MessageType::RelocationCancelRequest,
        ];
        // Another port of the peer is no other sender.
        for (list, taken) in [
            ("", false),
            ("192.0.2.1", false),
            ("192.0.2.1,127.0.0.1:9", true),
        ] {
            let any = "127.0.0.1:0".parse().unwrap();
            let server = N26Server::open(any, 1, mme_peers(list)).await.unwrap();
            for (seq, kind) in (1..).zip(types) {
                let msg = Gtp2Message::new(Gtp2Header::new(kind as u8, 0, seq)).encode();
                mme.send_to(&msg, server.local_addr()).await.unwrap();
                // A message that is not taken is counted; no answer comes after that.
                let end = std::time::Instant::now() + std::time::Duration::from_secs(20);
                while !taken && server.peers.refused() < u64::from(seq) {
                    assert!(std::time::Instant::now() < end, "{list:?}: not counted");
                    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                }
                let mut buf = [0u8; 256];
                let wait = std::time::Duration::from_millis(if taken { 20_000 } else { 100 });
                let answer = tokio::time::timeout(wait, mme.recv(&mut buf)).await;
                assert_eq!(answer.is_ok(), taken, "{list:?}, type {}", kind as u8);
            }
            let refused = if taken { 0 } else { types.len() as u64 };
            assert_eq!(server.peers.refused(), refused, "{list:?}");
        }
    }

    #[test]
    fn an_mme_entry_that_is_no_peer_does_not_take_the_others_away_3837() {
        let shown = |list| {
            let set = mme_peers(list);
            let peers: Vec<_> = set.peers().iter().map(Peer::to_string).collect();
            peers.join(" ")
        };
        assert_eq!(
            shown("10.0.0.999, mme:2124,,10.0.0.9"),
            "mme:2124 10.0.0.9:2123"
        );
        assert_eq!(shown(""), "");
    }

    #[test]
    fn a_relocation_response_is_taken_from_the_mme_that_was_asked_3837() {
        let peer = "192.0.2.1:2123".parse().unwrap();
        let pending = PendingForwardRelocation {
            amf_ue_ngap_id: 38_370_001,
            dl_count_used: 0,
            peer,
        };
        const SEQ: u32 = 0x38_3701;
        record_pending_forward_relocation(SEQ, pending);
        for other in ["192.0.2.2:2123", "192.0.2.1:2124"] {
            assert!(take_pending_forward_relocation(SEQ, other.parse().unwrap()).is_none());
        }
        assert!(take_pending_forward_relocation(SEQ, peer).is_some());
        assert!(take_pending_forward_relocation(SEQ, peer).is_none(), "once");
    }

    /// #2403 item 1: an EPS→5GS session's handover steps go to the SMF that answered its
    /// CreateSMContext, the one #2375 records, not the endpoint dialled when the SBI
    /// client failed over to another SMF; with no answering authority known, to the
    /// endpoint dialled.
    #[test]
    fn the_handover_steps_go_to_the_smf_that_answered_the_create_2403() {
        let endpoint = |d: crate::sbi_path::DialledSmf| (d.host, d.port);
        let dialled = ("10.0.0.1".to_string(), 7777);
        let answered = crate::sbi_path::EpsHandoverCreated {
            smf_authority: Some("10.0.0.2:8805".to_string()),
            ..Default::default()
        };
        assert_eq!(
            endpoint(eps_ho_session_smf(dialled.clone(), &answered)),
            ("10.0.0.2".to_string(), 8805)
        );
        let v6 = crate::sbi_path::EpsHandoverCreated {
            smf_authority: Some("[fd00::2]:7777".to_string()),
            ..Default::default()
        };
        assert_eq!(
            endpoint(eps_ho_session_smf(dialled.clone(), &v6)),
            ("fd00::2".to_string(), 7777)
        );
        for unknown in [None, Some("no-port".to_string())] {
            let created = crate::sbi_path::EpsHandoverCreated {
                smf_authority: unknown,
                ..Default::default()
            };
            assert_eq!(
                endpoint(eps_ho_session_smf(dialled.clone(), &created)),
                dialled
            );
        }
    }

    /// #2385: the steps go to the context's Location first, with the SMF that answered
    /// as the fallback and the context's Routing Binding (TS 29.500 §6.12), unverified:
    /// no cache lookup confirmed the SMF there.
    #[test]
    fn the_handover_steps_go_to_the_contexts_location_2385() {
        let located = crate::sbi_path::EpsHandoverCreated {
            smf_authority: Some("10.0.0.2:8805".to_string()),
            smf_instance_id: Some("smf-2385-eps".to_string()),
            api_root: Some(crate::sbi_path::SmContextApiRoot {
                scheme: "http".to_string(),
                host: "10.0.0.3".to_string(),
                port: 80,
                prefix: "/pfx".to_string(),
            }),
            binding: Some("bl=nf-instance; nfinst=smf-2385-eps; recoverytime=x".to_string()),
            ..Default::default()
        };
        let at = eps_ho_session_smf(("10.0.0.1".to_string(), 7777), &located);
        assert_eq!(
            at,
            crate::sbi_path::DialledSmf {
                host: "10.0.0.3".to_string(),
                port: 80,
                instance: Some("smf-2385-eps".to_string()),
                verified: false,
                prefix: "/pfx".to_string(),
                routing_binding: Some("bl=nf-instance; nfinst=smf-2385-eps".to_string()),
                fallback: Some(("10.0.0.2".to_string(), 8805)),
            }
        );
    }
    use crate::context::{AmfUe, Guti5gs};

    /// **#755 (review of #851, MINOR 5).** Only a RESPONSE is cached for retransmission
    /// answering: an AMF-initiated Forward Relocation Request or Complete Notification
    /// shares no sequence space with the MME's requests, so caching it could answer an
    /// MME retransmission with the AMF's own request. The response hold is at least the
    /// in-flight window (MINOR 4).
    #[tokio::test]
    async fn only_responses_are_cached_and_held_for_the_in_flight_window() {
        assert!(n26_xact_config().response_hold >= N26_IN_FLIGHT_TTL);
        let server = N26Server::open(
            "127.0.0.1:0".parse().unwrap(),
            1,
            "127.0.0.1".parse().unwrap(),
        )
        .await
        .expect("N26 socket");
        let sink = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = sink.local_addr().unwrap();
        for request in [
            Gtp2MessageType::ForwardRelocationRequest,
            Gtp2MessageType::ForwardRelocationCompleteNotification,
        ] {
            let msg = Gtp2Message::new(Gtp2Header::new(request as u8, 0, 0x7553));
            server.send_to_mme(peer, &msg).await;
        }
        assert_eq!(
            server.xact.lock().await.mgr.cached_response_count(),
            0,
            "an AMF-initiated request is never cached"
        );
        let rsp = Gtp2Message::new(Gtp2Header::new(
            Gtp2MessageType::ForwardRelocationResponse as u8,
            0,
            0x7554,
        ));
        server.send_to_mme(peer, &rsp).await;
        let xact = server.xact.lock().await;
        assert_eq!(xact.mgr.cached_response_count(), 1);
        assert!(xact.mgr.lookup_cached_response(peer, 0x7554).is_some());
    }

    /// The Forward Relocation Complete Notification is of the UE that its TEID names, also when
    /// the MME takes two at once. The sessions that the MME admitted are in the EPS then, and no
    /// other one (#3746).
    #[tokio::test]
    async fn the_admitted_sessions_are_in_the_eps_3746() {
        use crate::n26_moved::EpsMove;
        let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
        crate::test_support::init_context();
        clear_forward_relocation_state_for_test();
        let server = N26Server::open(
            "127.0.0.1:0".parse().unwrap(),
            1,
            "127.0.0.1".parse().unwrap(),
        )
        .await;
        let server = server.expect("N26 socket");
        let mme = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = mme.local_addr().unwrap();
        let ctx = amf_self();
        let ues = [37_460_001u64, 37_460_002];
        for ue_id in ues {
            let mut ue = AmfUe::new(ue_id, 1);
            for psi in 1..=3 {
                ue.assigned_ebis.push(crate::context::AssignedEbi {
                    revocation: None,
                    ebi: 4 + psi,
                    pdu_session_id: psi,
                    arp: crate::context::EbiArp {
                        priority_level: 8,
                        preempt_cap: "NOT_PREEMPT".into(),
                        preempt_vuln: "PREEMPTABLE".into(),
                    },
                });
            }
            {
                let ctx = ctx.read().unwrap();
                ctx.amf_ue_publish(&ue, 1, 1);
                for psi in 1..=3 {
                    ctx.sess_add(ue_id, psi).expect("a session");
                }
            }
            // Session 3 is not given to the MME, and session 2 not admitted.
            crate::n26_moved::offer(ue_id, &[1, 2]);
            let accepted = ForwardRelocationOutcome::Accepted {
                mme_teid: Some(ue_id as u32 + 100),
                peer,
                target_to_source_container: vec![1],
                admitted_ebis: vec![5, 7],
                dl_count_used: 0,
            };
            record_forward_relocation_outcome(ue_id, accepted);
        }
        let states = |ue: u64| {
            let ctx = ctx.read().unwrap();
            [1, 2, 3].map(|psi| ctx.sess_find_by_psi(ue, psi).unwrap().eps_move)
        };
        let before = [EpsMove::Offered, EpsMove::Offered, EpsMove::No];
        let after = [EpsMove::Moved, EpsMove::Offered, EpsMove::No];
        for (index, expected) in [(1, [before, after]), (0, [after, after])] {
            let kind = Gtp2MessageType::ForwardRelocationCompleteNotification as u8;
            let header = Gtp2Header::new(kind, ues[index] as u32, 20 + index as u32);
            let notification = Gtp2Message::new(header).encode();
            mme.send_to(&notification, server.local_addr())
                .await
                .unwrap();
            let mut buf = [0u8; 256];
            let len = tokio::time::timeout(std::time::Duration::from_secs(10), mme.recv(&mut buf));
            let len = len.await.expect("an acknowledge").unwrap();
            let mut answer = bytes::Bytes::copy_from_slice(&buf[..len]);
            let answer = Gtp2Message::decode(&mut answer).unwrap();
            assert_eq!(answer.header.teid, Some(ues[index] as u32 + 100));
            for _ in 0..200 {
                if ues.map(states) == expected {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            assert_eq!(ues.map(states), expected);
        }
        for ue in ues {
            ctx.read().unwrap().amf_ue_remove(ue);
        }
    }

    /// **#755 (review of #851, MINOR A).** The response cache is purged where in-flight
    /// entries expire, on every initial request: a response held past its hold is gone
    /// once the next request from any peer is handled, so the cache does not keep every
    /// response ever sent. A 200 ms hold stands in for the 30 s one: long enough that the
    /// precondition (still cached right after the send) holds on a loaded machine (#1051
    /// review), short enough to wait out.
    ///
    /// REVERT-VERIFIED: without `expire_responses` in `handle_datagram` the expired
    /// response is still cached.
    #[tokio::test]
    async fn an_expired_cached_response_is_purged_by_the_next_request() {
        let server = N26Server::open(
            "127.0.0.1:0".parse().unwrap(),
            1,
            "127.0.0.1".parse().unwrap(),
        )
        .await
        .expect("N26 socket");
        server.xact.lock().await.mgr = Gtp2XactMgr::new(Gtp2XactConfig {
            response_hold: std::time::Duration::from_millis(200),
            ..Gtp2XactConfig::default()
        });
        let sink = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = sink.local_addr().unwrap();
        let rsp = Gtp2Message::new(Gtp2Header::new(
            Gtp2MessageType::ForwardRelocationResponse as u8,
            0,
            0x7555,
        ));
        server.send_to_mme(peer, &rsp).await;
        assert!(
            server
                .xact
                .lock()
                .await
                .mgr
                .lookup_cached_response(peer, 0x7555)
                .is_some(),
            "precondition: the response is cached"
        );
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;

        // The next initial request -- an Echo Request, from another peer.
        let other = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo = Gtp2Message::new(Gtp2Header::new(
            Gtp2MessageType::EchoRequest as u8,
            0,
            0x7556,
        ));
        let other_peer = other.local_addr().unwrap();
        server.handle_datagram(&echo.encode(), other_peer).await;
        // `lookup_cached_response` already hides an expired entry, so the purge shows only
        // in what the cache still HOLDS: the Echo Response it just cached (every response
        // is), and not the expired Forward Relocation Response.
        assert_eq!(
            server.xact.lock().await.mgr.cached_response_count(),
            1,
            "the expired Forward Relocation Response is purged, not merely hidden"
        );
    }

    /// The AMF's F-TEID interface type, against Table 8.22-1 and against smfd's constant.
    #[test]
    fn n26_amf_fteid_interface_type_matches_ts29274_table_8_22_1() {
        assert_eq!(
            N26_AMF_GTP_C, 40,
            "the AMF's N26 control-plane interface type is 40, matching \
             smfd/src/gtp_build.rs:517's N26_AMF_GTP_C -- one of the two constants that \
             were the tree's whole N26 support and had no reader"
        );
    }

    /// The MM Context carries a DERIVED K_ASME', not a copied K_AMF.
    ///
    /// The single most important assertion in this module. Copying K_AMF is simpler, is
    /// invisible to every encode/decode test, and defeats TS 33.501 §8.6.1 entirely — the
    /// MME would hold a key this AMF still uses for its own NAS.
    #[test]
    fn the_mm_context_carries_a_derived_kasme_not_the_kamf() {
        let _guard = crate::test_support::CONTEXT_GUARD.blocking_lock();

        let mut ue = AmfUe::new(0x347_0001, 1);
        ue.kamf = [0x5A; 32];
        ue.ul_count = 0x11;
        ue.dl_count = 0x22;
        ue.nas_ksi = 4;
        ue.selected_enc_algorithm = 2;
        ue.selected_int_algorithm = 1;

        let ctx = build_mm_context(&ue);

        // Computed independently in the test from the FC and the COUNT, so a stubbed or
        // zeroed key fails and a copied K_AMF fails.
        let expected = nextgcore_crypt::kdf::nextgcore_kdf_kasme_prime(&[0x5A; 32], 0x11);
        assert_eq!(
            ctx.kasme, expected,
            "K_ASME' must be KDF(K_AMF, FC 0x73, uplink NAS COUNT) per TS 33.501 Annex A.14.1"
        );
        assert_ne!(
            ctx.kasme, ue.kamf,
            "K_ASME' must NOT be K_AMF: copying it hands the MME a key this AMF still uses \
             for its own NAS, which is precisely what TS 33.501 §8.6.1 exists to prevent"
        );
        assert_ne!(ctx.kasme, [0u8; 32], "and must not be all zeroes");

        // The COUNTs are carried across, not reset (§8.6.1).
        assert_eq!(
            ctx.nas_uplink_count, 0x11,
            "the EPS uplink NAS COUNT is the 5G one (TS 33.501 §8.6.1)"
        );
        assert_eq!(ctx.nas_downlink_count, 0x22);
        // The eKSI value field is the ngKSI's.
        assert_eq!(
            ctx.ksi_asme, 4,
            "the eKSI value field is taken from the ngKSI"
        );
        // And the algorithms the AMF signalled.
        assert_eq!(ctx.used_nas_cipher, 2);
        assert_eq!(ctx.used_nas_integrity_algorithm, 1);
        // NHI and OSCI are clear: no AS keys and no old context on an idle-mode move.
        assert!(
            !ctx.nhi,
            "NHI must be clear: NH/NCC are AS keys for a target eNB and an idle-mode move \
             has none"
        );

        // The derivation is bound to the UPLINK count, not the downlink one -- Annex A.14.1
        // for idle mode vs A.14.2 (FC 0x74) for handover. Swapping them would produce a key
        // the UE cannot reproduce.
        let mut swapped = ue.clone();
        swapped.ul_count = 0x22;
        assert_ne!(
            build_mm_context(&swapped).kasme,
            ctx.kasme,
            "the uplink COUNT is load-bearing: Annex A.14.1 binds idle-mode mobility to the \
             UPLINK count (A.14.2's FC 0x74 binds handover to the downlink one)"
        );
    }

    /// The Context Response's shape: accepted carries the security context, refused does not.
    #[test]
    fn a_refused_context_response_carries_no_security_context() {
        let reject = build_context_response_reject(9, 0x1234, CAUSE_IMSI_IMEI_NOT_KNOWN);
        assert_eq!(
            reject.header.message_type, 131,
            "Context Response is type 131"
        );
        assert_eq!(
            reject.header.teid,
            Some(0x1234),
            "even a rejection must be addressed to the MME's TEID, or it lands on no UE \
             context at the peer"
        );
        assert!(
            reject.get_ie(Gtp2IeType::MmContext as u8, 0).is_none(),
            "TS 29.274 §7.3.6 makes the MM Context conditional on 'Request Accepted' \
             (29274-j60.txt:19975), so a refusal carrying one would hand an MME keys for a \
             UE it was just told does not exist"
        );
        assert!(
            reject.get_ie(Gtp2IeType::PdnConnection as u8, 0).is_none(),
            "and no PDN connections either"
        );
        let cause =
            Gtp2CauseIe::decode(&reject.get_ie(Gtp2IeType::Cause as u8, 0).unwrap().value).unwrap();
        assert_eq!(cause.cause, CAUSE_IMSI_IMEI_NOT_KNOWN);
    }

    /// An accepted Context Response carries every Table 7.3.6-1 IE the AMF can supply.
    #[test]
    fn an_accepted_context_response_carries_its_table_7_3_6_1_ies() {
        let _guard = crate::test_support::CONTEXT_GUARD.blocking_lock();

        let mut ue = AmfUe::new(0x347_0002, 2);
        ue.supi = Some("imsi-001010000000002".to_string());
        ue.kamf = [0x3C; 32];
        ue.ul_count = 7;

        let mut pdn = Gtp2PdnConnectionIe::new();
        pdn.add_ie(Gtp2ApnIe::from_string("internet").to_ie(0));
        pdn.add_ie(Gtp2EbiIe::new(5).to_ie(0));
        pdn.add_ie(Gtp2PdnConnectionIe::n26_reserved_sgw_fteid().to_ie(0));
        pdn.add_ie(Gtp2AmbrIe::new(0, 0).to_ie(0));
        let mut bearer = Gtp2BearerContextIe::new();
        bearer.set_ebi(5);
        bearer.set_bearer_qos(&Gtp2BearerQosIe::new(9, 0, 0, 0, 0));
        pdn.add_ie(bearer.to_ie(0));

        let local: SocketAddr = "10.0.0.7:2123".parse().unwrap();
        let msg = build_context_response(11, 0xABCD, &ue, local, &[pdn.to_ie(0)]);

        // Cause: accepted.
        let cause =
            Gtp2CauseIe::decode(&msg.get_ie(Gtp2IeType::Cause as u8, 0).unwrap().value).unwrap();
        assert_eq!(cause.cause, CAUSE_REQUEST_ACCEPTED);

        // IMSI: the SUPI's digits, TBCD. Asserted POSITIVELY -- the MME identifies the
        // subscriber by this and nothing else at this point in the procedure.
        let imsi = msg.get_ie(Gtp2IeType::Imsi as u8, 0).expect("IMSI IE");
        assert_eq!(
            imsi.value.as_ref(),
            string_to_bcd("001010000000002").as_slice(),
            "the IMSI is the SUPI's digits in TBCD (TS 29.274 §8.3)"
        );

        // MM Context, with the derived key.
        let mm = Gtp2MmContextIe::decode(
            &msg.get_ie(Gtp2IeType::MmContext as u8, 0)
                .expect("MM Context IE")
                .value,
        )
        .expect("the MM Context this AMF built must decode");
        assert_eq!(
            mm.kasme,
            nextgcore_crypt::kdf::nextgcore_kdf_kasme_prime(&[0x3C; 32], 7)
        );

        // The AMF's own F-TEID, so the Context Acknowledge is addressable.
        let fteid =
            Gtp2FTeidIe::decode(&msg.get_ie(Gtp2IeType::FTeid as u8, 0).unwrap().value).unwrap();
        assert_eq!(fteid.interface_type, N26_AMF_GTP_C);
        assert_eq!(fteid.ipv4_addr, Some([10, 0, 0, 7]));

        // The PDN connection, recoverable through the wire.
        let pdns = msg.get_ies(Gtp2IeType::PdnConnection as u8);
        assert_eq!(pdns.len(), 1);
        let decoded = Gtp2PdnConnectionIe::decode(&pdns[0].value).unwrap();
        assert_eq!(decoded.apn().unwrap().to_string(), "internet");
        assert_eq!(decoded.linked_ebi().unwrap(), 5);
        assert_eq!(decoded.bearer_contexts().unwrap()[0].ebi().unwrap(), 5);
    }

    /// Several PDN connections share instance 0 (TS 29.274 §8.39).
    #[test]
    fn several_pdn_connections_are_all_carried_at_instance_zero() {
        let _guard = crate::test_support::CONTEXT_GUARD.blocking_lock();

        let ue = AmfUe::new(0x347_0003, 3);
        let pdns: Vec<Gtp2Ie> = [5u8, 6]
            .into_iter()
            .map(|ebi| {
                let mut p = Gtp2PdnConnectionIe::new();
                p.add_ie(Gtp2EbiIe::new(ebi).to_ie(0));
                p.to_ie(0)
            })
            .collect();
        let msg = build_context_response(1, 1, &ue, "10.0.0.7:2123".parse().unwrap(), &pdns);
        let carried = msg.get_ies(Gtp2IeType::PdnConnection as u8);
        assert_eq!(carried.len(), 2);
        assert!(
            carried.iter().all(|ie| ie.instance == 0),
            "§8.39: repeated PDN Connection IEs 'shall have exactly the same Instance \
             values' -- numbering them 0,1 would make the MME read two different members"
        );
        let ebis: Vec<u8> = carried
            .iter()
            .map(|ie| {
                Gtp2PdnConnectionIe::decode(&ie.value)
                    .unwrap()
                    .linked_ebi()
                    .unwrap()
            })
            .collect();
        assert_eq!(ebis, vec![5, 6], "and each is still its own connection");
    }

    /// The GUTI IE round-trips, so an MME's GUTI resolves to the right UE.
    #[test]
    fn a_guti_ie_from_an_mme_parses_back_to_the_4g_guti() {
        use nextgcore_nas::common::types::PlmnId;
        let guti = EpsGuti {
            plmn_id: PlmnId::new([0, 0, 1], [0, 1, 0], 2),
            mme_gid: 0xAB9B,
            mme_code: 0x6A,
            m_tmsi: 0xCAFE_BABE,
        };
        // Built the way an MME builds it: PLMN, group id, code, M-TMSI.
        let mut v = bytes::BytesMut::new();
        guti.plmn_id.put_nas_octets(&mut v);
        v.extend_from_slice(&guti.mme_gid.to_be_bytes());
        v.extend_from_slice(&[guti.mme_code]);
        v.extend_from_slice(&guti.m_tmsi.to_be_bytes());
        assert_eq!(parse_guti_ie(&v.freeze()), Some(guti));

        for len in 0..10usize {
            assert!(
                parse_guti_ie(&bytes::Bytes::from(vec![0xAAu8; len])).is_none(),
                "a {len}-octet GUTI must not resolve a UE context by accident"
            );
        }
    }

    /// The `mapped_eps_guti` reader finds a NATIVELY registered UE (criterion 5).
    ///
    /// This is the case that matters and the one a literal reading of the criterion would
    /// miss: a UE that registered on 5GS and walked into E-UTRAN has `mapped_eps_guti ==
    /// None`, so a reader that only consulted that field would find nothing and the whole
    /// procedure would answer "IMSI/IMEI not known" for every UE.
    #[test]
    fn a_natively_registered_ue_is_found_by_the_guti_an_mme_maps_from_its_5g_guti() {
        let _guard = crate::test_support::CONTEXT_GUARD.blocking_lock();
        crate::test_support::init_context();

        // A distinct 5G-TMSI, so this test cannot collide with a sibling's UE: the AMF
        // context is process-global and the store is keyed by identity, not by test.
        const TMSI: u32 = 0x3470_0011;
        let mut ue = AmfUe::new(0x347_0011, 11);
        ue.supi = Some("imsi-001010000000011".to_string());
        ue.current_guti = Guti5gs {
            plmn_id: crate::context::PlmnId::default(),
            amf_region_id: 0xAB,
            amf_set_id: 0x026D,
            amf_pointer: 0x2A,
            tmsi: TMSI,
        };
        let ue_id = ue.id;
        {
            let ctx = amf_self();
            let guard = ctx.read().expect("context");
            // `amf_ue_publish` is the SAME seam production uses (#341): a UE only in
            // `amf_ue_list` is invisible to the derived resolvers, so seeding the store any
            // other way would test a lookup against state production never produces.
            guard.amf_ue_publish(&ue, 11, 1);
        }

        // The GUTI an MME would send: the UE's own 5G-GUTI mapped per §2.10.2.1.2.
        let from_mme = nextgcore_nas::interworking::five_g_guti_to_eps_guti(
            &nextgcore_nas::fiveg::types::FiveGGuti {
                plmn_id: crate::gmm_build::to_nextgcore_plmn(&ue.current_guti.plmn_id),
                amf_region_id: 0xAB,
                amf_set_id: 0x026D,
                amf_pointer: 0x2A,
                tmsi: TMSI,
            },
        );

        let found = {
            let ctx = amf_self();
            let guard = ctx.read().expect("context");
            guard.amf_ue_find_by_mapped_eps_guti(&from_mme)
        };
        let found = found.expect(
            "a natively registered UE MUST be found by the 4G-GUTI an MME maps from its \
             5G-GUTI (TS 23.003 §2.10.2.1.3) -- mapped_eps_guti is None for such a UE, so a \
             reader consulting only that field finds nothing and the whole procedure fails",
        );
        assert_eq!(found.id, ue_id);
        assert_eq!(
            found.supi.as_deref(),
            Some("imsi-001010000000011"),
            "and the SUPI must come back, because it is what the Context Response's IMSI IE \
             carries and the only identity the MME gets"
        );

        // A one-bit-different GUTI must NOT match, or the lookup is matching on too little.
        let mut wrong = from_mme.clone();
        wrong.m_tmsi ^= 1;
        let miss = {
            let ctx = amf_self();
            let guard = ctx.read().expect("context");
            guard.amf_ue_find_by_mapped_eps_guti(&wrong)
        };
        assert!(
            miss.is_none(),
            "a GUTI differing by one M-TMSI bit must not resolve this UE"
        );

        // A zero M-TMSI never matches (the unset value).
        let zero = EpsGuti {
            m_tmsi: 0,
            ..from_mme
        };
        let miss = {
            let ctx = amf_self();
            let guard = ctx.read().expect("context");
            guard.amf_ue_find_by_mapped_eps_guti(&zero)
        };
        assert!(
            miss.is_none(),
            "a zero M-TMSI is the unset value and must not resolve every default-GUTI UE"
        );
    }

    /// The switch reads back in both directions, and nothing is bound when it is off.
    #[test]
    fn the_n26_switch_reads_back_in_both_directions() {
        let _guard = crate::test_support::CONTEXT_GUARD.blocking_lock();
        set_for_test(true);
        assert!(enabled());
        set_for_test(false);
        assert!(!enabled());
    }

    /// The IMSI's TBCD encoding, asserted octet by octet against TS 29.274 §8.3.
    ///
    /// The whole expected byte string is written out rather than checked property-wise,
    /// because the failure mode is a *swapped nibble order* and that is invisible to
    /// "the length is right" or "the filler is present": both hold either way. The
    /// expectation was computed by hand from §8.3's rule — first digit in the LOW nibble
    /// of each octet — for `001010000000001`:
    ///
    /// ```text
    /// digits: 0 0 | 1 0 | 1 0 | 0 0 | 0 0 | 0 0 | 0 0 | 1 (pad)
    /// octets: 0x00  0x01  0x01  0x00  0x00  0x00  0x00  0xF1
    /// ```
    ///
    /// Note `0x01` for the pair `1,0`: low nibble `1` is the first digit, high nibble `0`
    /// the second. A big-endian reading would give `0x10` for the same pair and would pass
    /// every weaker assertion.
    #[test]
    fn imsi_tbcd_encoding_matches_ts29274_8_3() {
        assert_eq!(
            string_to_bcd("001010000000001"),
            vec![0x00, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0xF1],
            "TS 29.274 §8.3 puts the FIRST digit of each pair in the LOW nibble, and pads an \
             odd digit count with 0xF in the final high nibble. A big-endian reading would \
             give 0x10 where this expects 0x01."
        );
        // An even digit count has no filler at all.
        assert_eq!(
            string_to_bcd("0123"),
            vec![0x10, 0x32],
            "an even digit count is fully packed: '0','1' => 0x10, '2','3' => 0x32"
        );
    }
}
