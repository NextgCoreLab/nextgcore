//! NGAP Multicast Session Procedures (TS 38.413 / TS 23.247)
//!
//! MBS (Multicast/Broadcast Service) NGAP procedures in the AMF:
//! - Multicast Session Activation: AMF -> gNB (activate MBS session)
//! - Multicast Session Deactivation: AMF -> gNB (deactivate MBS session)
//! - Multicast Session Update: AMF -> gNB (modify MBS session parameters)
//! - Multicast Group Paging: AMF -> gNB (page UEs for MBS join)
//!
//! The AMF acts as the NGAP anchor for MBS, relaying MB-SMF instructions
//! to gNBs over the N2 interface.
//!
//! # Wiring
//!
//! `namf_server.rs` drives activation, deactivation and group paging for the
//! MB-SMF, and the NGAP dispatch in `ngap_path.rs` routes the gNB's outcomes of
//! procedures 68/71-74 to `handle_mbs_outcome`, which finds the session by the
//! `MBS-SessionID` [`crate::ngap_asn1::extract_mbs_session_id`] reads. The PDUs
//! are built and decoded by the generated codec (#417).

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::RwLock;

use nextgcore_ngap_gen::generated as ngap_gen;

/// `maxnoofTAIforPaging` (38413-j30.txt:59347), the ASN.1 upper bound on
/// `MBS-AreaTAIList`.
const MAX_TAI_FOR_PAGING: usize = 16;

/// NGAP procedure codes for MBS.
///
/// The values are from the TS 38.413 `ProcedureCode` assignments:
/// `id-MulticastSessionActivation ::= 71`, `...Deactivation ::= 72`,
/// `...Update ::= 73`, `id-MulticastGroupPaging ::= 74`.
///
/// These were previously 68/69/70/71 — off by three, which is not a harmless
/// numbering slip: **68 is `id-BroadcastSessionSetup`**, so every builder in this
/// module labelled its PDU as a different elementary procedure than the one it
/// carried, and the value used for Group Paging (71) is in fact Multicast Session
/// Activation. A gNB decoding any of them would have dispatched the wrong
/// procedure or rejected the PDU outright.
pub mod mbs_procedure_code {
    /// `id-MulticastSessionActivation` (TS 38.413)
    pub const MULTICAST_SESSION_ACTIVATION: u16 = 71;
    /// `id-MulticastSessionDeactivation`
    pub const MULTICAST_SESSION_DEACTIVATION: u16 = 72;
    /// `id-MulticastSessionUpdate`
    pub const MULTICAST_SESSION_UPDATE: u16 = 73;
    /// `id-MulticastGroupPaging`
    pub const MULTICAST_GROUP_PAGING: u16 = 74;
}

/// TMGI (Temporary Mobile Group Identity) for MBS sessions
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Tmgi {
    /// MBS Service ID (3 bytes)
    pub mbs_service_id: [u8; 3],
    /// The PLMN ID, in the digit order of TS 24.008 §10.5.6.13, not of an NGAP PLMN Identity
    pub plmn_id: [u8; 3],
}

impl Tmgi {
    pub fn new(service_id: u32, plmn: [u8; 3]) -> Self {
        Self {
            mbs_service_id: [
                (service_id >> 16) as u8,
                (service_id >> 8) as u8,
                service_id as u8,
            ],
            plmn_id: plmn,
        }
    }

    pub fn service_id_u32(&self) -> u32 {
        (self.mbs_service_id[0] as u32) << 16
            | (self.mbs_service_id[1] as u32) << 8
            | (self.mbs_service_id[2] as u32)
    }
}

/// MBS session state in NGAP
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MbsSessionState {
    Inactive,
    Activating,
    Active,
    Deactivating,
}

/// Multicast transport information (DL tunnel endpoint for gNB)
#[derive(Debug, Clone)]
pub struct McastTransportInfo {
    /// GTP-U TEID for multicast DL
    pub dl_teid: u32,
    /// UPF transport layer address
    pub transport_addr: Ipv4Addr,
}

/// gNB multicast session context (per-gNB state for an MBS session)
#[derive(Debug, Clone)]
pub struct GnbMbsSessionCtx {
    /// gNB ID
    pub gnb_id: u32,
    /// Session state at this gNB
    pub state: MbsSessionState,
    /// gNB-allocated UL TEID (from activation response)
    pub gnb_ul_teid: Option<u32>,
}

/// MBS Session in AMF NGAP context
#[derive(Debug, Clone)]
pub struct NgapMbsSession {
    /// TMGI identifying the MBS session
    pub tmgi: Tmgi,
    /// MBS Session ID (AMF-allocated)
    pub mbs_session_id: u64,
    /// Overall session state
    pub state: MbsSessionState,
    /// Multicast transport info (from MB-SMF via N2)
    pub transport: Option<McastTransportInfo>,
    /// Per-gNB session contexts
    pub gnb_sessions: Vec<GnbMbsSessionCtx>,
    /// S-NSSAI SST for this MBS session
    pub sst: u8,
    /// S-NSSAI SD (optional)
    pub sd: Option<u32>,
    /// MBS Area of Interest (list of TAC values)
    pub area_tacs: Vec<u32>,
}

/// #1856: this AMF instance's epoch, the first part of every `mbsContextRef` it
/// hands out. TS 29.518 makes MbsContextRef an opaque string. A per-process random
/// epoch makes a ref unique across restarts: the counter after it restarts at 1,
/// and a pre-restart ref (another epoch) is unknown here, never another context.
fn context_ref_epoch() -> &'static str {
    static EPOCH: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    EPOCH.get_or_init(|| format!("{:08x}", uuid::Uuid::new_v4().as_u128() as u32))
}

/// #1856: the `mbsContextRef` of context `id`: `<epoch>-<id>`.
pub fn context_ref_string(id: u64) -> String {
    format!("{}-{id}", context_ref_epoch())
}

/// #1856: the context id an `mbsContextRef` names, when this AMF instance issued
/// it. A ref from another epoch (an earlier run of this AMF), or not of this form,
/// is `None`, so it is not found rather than taken for a new context.
pub fn parse_context_ref(context_ref: &str) -> Option<u64> {
    let (epoch, id) = context_ref.split_once('-')?;
    (epoch == context_ref_epoch()).then_some(())?;
    id.parse().ok()
}

/// AMF NGAP Multicast Context
pub struct NgapMcastContext {
    /// MBS sessions (session_id -> session)
    sessions: RwLock<HashMap<u64, NgapMbsSession>>,
    /// TMGI -> session_id index
    tmgi_index: RwLock<HashMap<Tmgi, u64>>,
    /// Next MBS session ID allocator
    next_session_id: AtomicU64,
    /// Broadcast MBS session contexts and their N2 procedures (#1796).
    pub(crate) broadcast: crate::mbs_broadcast::BroadcastState,
    /// N2MessageTransfers of multicast MBS sessions (#2838).
    pub(crate) transfers: crate::mbs_transfer::McastTransfers,
    /// The shared delivery of multicast MBS sessions (#3412).
    pub distribution: crate::mbs_distribution::DistributionState,
    /// The gNBs' requests for the transport of broadcast sessions (#3254).
    pub broadcast_transport: crate::mbs_broadcast_transport::TransportState,
}

impl NgapMcastContext {
    pub fn new() -> Self {
        Self {
            sessions: RwLock::new(HashMap::new()),
            tmgi_index: RwLock::new(HashMap::new()),
            next_session_id: AtomicU64::new(1),
            broadcast: crate::mbs_broadcast::BroadcastState::default(),
            transfers: crate::mbs_transfer::McastTransfers::default(),
            distribution: crate::mbs_distribution::DistributionState::default(),
            broadcast_transport: Default::default(),
        }
    }

    /// A context holding at most `capacity` broadcast MBS session contexts.
    pub fn with_broadcast_capacity(capacity: usize) -> Self {
        Self {
            broadcast: crate::mbs_broadcast::BroadcastState::new(capacity),
            ..Self::new()
        }
    }

    /// Create a new MBS session (triggered by MB-SMF via Namf)
    pub fn session_create(
        &self,
        tmgi: Tmgi,
        sst: u8,
        sd: Option<u32>,
        area_tacs: Vec<u32>,
    ) -> Option<NgapMbsSession> {
        let mut sessions = self.sessions.write().ok()?;
        let mut tmgi_index = self.tmgi_index.write().ok()?;

        let session_id = self.next_session_id.fetch_add(1, Ordering::SeqCst);

        let session = NgapMbsSession {
            tmgi: tmgi.clone(),
            mbs_session_id: session_id,
            state: MbsSessionState::Inactive,
            transport: None,
            gnb_sessions: Vec::new(),
            sst,
            sd,
            area_tacs,
        };

        tmgi_index.insert(tmgi, session_id);
        sessions.insert(session_id, session.clone());

        log::info!(
            "NGAP MBS session created: id={} tmgi_svc={:#x} sst={}",
            session_id,
            session.tmgi.service_id_u32(),
            sst,
        );

        Some(session)
    }

    /// Activate MBS session on target gNBs
    /// Returns (session_id, list of NGAP activation messages to send per gNB)
    pub fn session_activate(
        &self,
        session_id: u64,
        transport: McastTransportInfo,
        target_gnb_ids: &[u32],
    ) -> Vec<(u32, Vec<u8>)> {
        let mut sessions = match self.sessions.write().ok() {
            Some(s) => s,
            None => return vec![],
        };

        let session = match sessions.get_mut(&session_id) {
            Some(s) => s,
            None => return vec![],
        };

        session.transport = Some(transport.clone());
        session.state = MbsSessionState::Activating;

        let mut messages = Vec::new();

        for &gnb_id in target_gnb_ids {
            // Add gNB session context
            session.gnb_sessions.push(GnbMbsSessionCtx {
                gnb_id,
                state: MbsSessionState::Activating,
                gnb_ul_teid: None,
            });

            // Build NGAP Multicast Session Activation Request
            if let Some(msg) = activation_transfer(&session.tmgi)
                .and_then(|t| build_mcast_session_activation_request(&session.tmgi, t))
            {
                messages.push((gnb_id, msg));
            }
        }

        log::info!(
            "NGAP MBS session activation: id={} transport={}:{:#x} gnbs={}",
            session_id,
            transport.transport_addr,
            transport.dl_teid,
            target_gnb_ids.len(),
        );

        messages
    }

    /// Process gNB activation response
    pub fn session_activation_response(
        &self,
        session_id: u64,
        gnb_id: u32,
        gnb_ul_teid: Option<u32>,
        success: bool,
    ) -> bool {
        let mut sessions = match self.sessions.write().ok() {
            Some(s) => s,
            None => return false,
        };

        let session = match sessions.get_mut(&session_id) {
            Some(s) => s,
            None => return false,
        };

        if let Some(gnb_ctx) = session.gnb_sessions.iter_mut().find(|g| g.gnb_id == gnb_id) {
            if success {
                gnb_ctx.state = MbsSessionState::Active;
                gnb_ctx.gnb_ul_teid = gnb_ul_teid;
                log::info!(
                    "NGAP MBS gNB activated: session={session_id} gnb={gnb_id} ul_teid={gnb_ul_teid:#x?}"
                );
            } else {
                gnb_ctx.state = MbsSessionState::Inactive;
                log::warn!("NGAP MBS gNB activation failed: session={session_id} gnb={gnb_id}");
            }
        }

        // Check if all gNBs have responded
        let all_responded = session
            .gnb_sessions
            .iter()
            .all(|g| g.state != MbsSessionState::Activating);

        if all_responded {
            let any_active = session
                .gnb_sessions
                .iter()
                .any(|g| g.state == MbsSessionState::Active);
            session.state = if any_active {
                MbsSessionState::Active
            } else {
                MbsSessionState::Inactive
            };
        }

        all_responded
    }

    /// Deactivate MBS session on all gNBs
    /// Returns list of (gnb_id, deactivation_message)
    pub fn session_deactivate(&self, session_id: u64) -> Vec<(u32, Vec<u8>)> {
        let mut sessions = match self.sessions.write().ok() {
            Some(s) => s,
            None => return vec![],
        };

        let session = match sessions.get_mut(&session_id) {
            Some(s) => s,
            None => return vec![],
        };

        session.state = MbsSessionState::Deactivating;

        let mut messages = Vec::new();

        for gnb_ctx in &mut session.gnb_sessions {
            if gnb_ctx.state == MbsSessionState::Active {
                gnb_ctx.state = MbsSessionState::Deactivating;
                if let Some(msg) = deactivation_transfer(&session.tmgi)
                    .and_then(|t| build_mcast_session_deactivation_request(&session.tmgi, t))
                {
                    messages.push((gnb_ctx.gnb_id, msg));
                }
            }
        }

        log::info!(
            "NGAP MBS session deactivation: id={} gnbs={}",
            session_id,
            messages.len(),
        );

        messages
    }

    /// Process gNB deactivation response
    pub fn session_deactivation_response(&self, session_id: u64, gnb_id: u32) -> bool {
        let mut sessions = match self.sessions.write().ok() {
            Some(s) => s,
            None => return false,
        };

        let session = match sessions.get_mut(&session_id) {
            Some(s) => s,
            None => return false,
        };

        if let Some(gnb_ctx) = session.gnb_sessions.iter_mut().find(|g| g.gnb_id == gnb_id) {
            gnb_ctx.state = MbsSessionState::Inactive;
        }

        let all_inactive = session
            .gnb_sessions
            .iter()
            .all(|g| g.state == MbsSessionState::Inactive);

        if all_inactive {
            session.state = MbsSessionState::Inactive;
        }

        all_inactive
    }

    /// Remove an MBS session entirely
    pub fn session_remove(&self, session_id: u64) -> Option<NgapMbsSession> {
        let mut sessions = self.sessions.write().ok()?;
        let mut tmgi_index = self.tmgi_index.write().ok()?;

        if let Some(session) = sessions.remove(&session_id) {
            tmgi_index.remove(&session.tmgi);
            log::info!("NGAP MBS session removed: id={session_id}");
            return Some(session);
        }
        None
    }

    /// Find MBS session by ID
    pub fn session_find(&self, session_id: u64) -> Option<NgapMbsSession> {
        self.sessions.read().ok()?.get(&session_id).cloned()
    }

    /// Find MBS session by TMGI
    ///
    /// Lock order is `sessions` THEN `tmgi_index`, the order
    /// [`Self::session_create`] and [`Self::session_remove`] take their write
    /// guards in (#586). Taking `tmgi_index` first here was an ABBA deadlock: a
    /// create holding `sessions` (write) waited on `tmgi_index` while this held
    /// `tmgi_index` (read) and waited on `sessions`, wedging both threads for
    /// good. That was the amfd `mbs` test hang, and the same wedge awaits an AMF
    /// serving a ContextCreate concurrently with any TMGI lookup.
    pub fn session_find_by_tmgi(&self, tmgi: &Tmgi) -> Option<NgapMbsSession> {
        let sessions = self.sessions.read().ok()?;
        let tmgi_index = self.tmgi_index.read().ok()?;
        let session_id = tmgi_index.get(tmgi)?;
        sessions.get(session_id).cloned()
    }

    /// Build multicast group paging message for a set of TACs
    pub fn build_group_paging(&self, session_id: u64) -> Option<Vec<u8>> {
        let sessions = self.sessions.read().ok()?;
        let session = sessions.get(&session_id)?;

        build_mcast_group_paging(&session.tmgi, &session.area_tacs)
    }

    /// Get all active MBS sessions
    pub fn active_sessions(&self) -> Vec<NgapMbsSession> {
        self.sessions
            .read()
            .map(|s| {
                s.values()
                    .filter(|s| s.state == MbsSessionState::Active)
                    .cloned()
                    .collect()
            })
            .expect("value expected")
    }

    pub fn session_count(&self) -> usize {
        self.sessions.read().map(|s| s.len()).unwrap_or(0)
    }
}

impl Default for NgapMcastContext {
    fn default() -> Self {
        Self::new()
    }
}

// ============================================================================
// NGAP Message Building for MBS
// ============================================================================

/// The TMGI's six octets as `MBS-SessionID` carries them: "Encoded as defined in
/// TS 23.003" (TS 38.413 §9.3.1.206), which puts the MBS Service ID first and
/// the MCC/MNC after it (TS 23.003 §30.2; the same octet order as the NAS TMGI
/// IE, TS 24.008 §10.5.6.13).
fn tmgi_octets(tmgi: &Tmgi) -> Vec<u8> {
    let mut octets = tmgi.mbs_service_id.to_vec();
    octets.extend_from_slice(&tmgi.plmn_id);
    octets
}

/// `tmgi` as the generated `MBS-SessionID`. No NID: the AMF keeps no SNPN MBS
/// sessions.
pub(crate) fn generated_mbs_session_id(tmgi: &Tmgi) -> ngap_gen::MBS_SessionID {
    ngap_gen::MBS_SessionID {
        tmgi: ngap_gen::TMGI(tmgi_octets(tmgi)),
        nid: None,
        ie_extensions: None,
    }
}

/// The [`Tmgi`] of a received `MBS-SessionID`, the inverse of
/// [`generated_mbs_session_id`]. `None` unless the TMGI is six octets, which the
/// codec's SIZE(6) already enforces. A NID is not part of the AMF's session key.
pub(crate) fn tmgi_from_generated(id: &ngap_gen::MBS_SessionID) -> Option<Tmgi> {
    let octets: &[u8; 6] = id.tmgi.0.as_slice().try_into().ok()?;
    let mut mbs_service_id = [0u8; 3];
    let mut plmn_id = [0u8; 3];
    mbs_service_id.copy_from_slice(&octets[..3]);
    plmn_id.copy_from_slice(&octets[3..]);
    Some(Tmgi {
        mbs_service_id,
        plmn_id,
    })
}

/// Encode an AMF-initiated MBS message, logging what failed.
pub(crate) fn encode_initiating(
    procedure_code: u8,
    criticality: u8,
    value: ngap_gen::InitiatingMessageValue,
    message: &str,
) -> Option<Vec<u8>> {
    let pdu = ngap_gen::NGAP_PDU::InitiatingMessage(ngap_gen::InitiatingMessage {
        procedure_code: ngap_gen::ProcedureCode(procedure_code),
        criticality: ngap_gen::Criticality(criticality),
        value,
    });
    nextgcore_ngap_gen::encode(&pdu)
        .map_err(|e| log::error!("failed to encode {message}: {e:?}"))
        .ok()
}

/// The activation request transfer for `tmgi`: `SEQUENCE { mBS-SessionID, iE-Extensions
/// OPTIONAL, ... }`. The session id is both the outer IE and inside the transfer: the
/// spec's shape, not a duplication to collapse.
fn activation_transfer(tmgi: &Tmgi) -> Option<Vec<u8>> {
    nextgcore_ngap_gen::encode_contained(&ngap_gen::MulticastSessionActivationRequestTransfer {
        mbs_session_id: generated_mbs_session_id(tmgi),
        ie_extensions: None,
    })
    .map_err(|e| log::error!("failed to encode MulticastSessionActivationRequestTransfer: {e:?}"))
    .ok()
}

/// Build Multicast Session Activation Request (AMF -> gNB), TS 38.413 §9.2.17.6,
/// with the GENERATED codec (#417). Both IEs and the procedure are criticality
/// reject.
///
/// The `transport`, `sst` and `sd` the AMF holds are deliberately NOT sent:
/// `MulticastSessionActivationRequest` carries only `MBS-SessionID` and the
/// activation transfer (38413-j30.txt:42786). Multicast transport is set up by
/// the Distribution Setup procedures (69/70) against the MB-UPF; S-NSSAI is not
/// an IE of this message at all.
pub(crate) fn build_mcast_session_activation_request(
    tmgi: &Tmgi,
    transfer: Vec<u8>,
) -> Option<Vec<u8>> {
    use ngap_gen::{
        MulticastSessionActivationRequestProtocolIEs_Entry as Entry,
        MulticastSessionActivationRequestProtocolIEs_EntryValue as Ie, ProtocolIE_ID,
    };
    let reject = ngap_gen::Criticality(ngap_gen::Criticality::REJECT);
    encode_initiating(
        ngap_gen::ID_MULTICAST_SESSION_ACTIVATION,
        ngap_gen::Criticality::REJECT,
        ngap_gen::InitiatingMessageValue::Id_MulticastSessionActivation(
            ngap_gen::MulticastSessionActivationRequest {
                protocol_i_es: ngap_gen::MulticastSessionActivationRequestProtocolIEs(vec![
                    Entry {
                        id: ProtocolIE_ID(ngap_gen::ID_MBS_SESSION_ID),
                        criticality: reject.clone(),
                        value: Ie::Id_MBS_SessionID(generated_mbs_session_id(tmgi)),
                    },
                    Entry {
                        id: ProtocolIE_ID(
                            ngap_gen::ID_MULTICAST_SESSION_ACTIVATION_REQUEST_TRANSFER,
                        ),
                        criticality: reject,
                        value: Ie::Id_MulticastSessionActivationRequestTransfer(
                            ngap_gen::Id_MulticastSessionActivationRequestTransfer(transfer),
                        ),
                    },
                ]),
            },
        ),
        "MulticastSessionActivationRequest",
    )
}

/// The deactivation request transfer for `tmgi`: `SEQUENCE { mBS-SessionID, iE-Extensions
/// OPTIONAL, ... }`. The session id is both the outer IE and inside the transfer: the
/// spec's shape, not a duplication to collapse.
fn deactivation_transfer(tmgi: &Tmgi) -> Option<Vec<u8>> {
    nextgcore_ngap_gen::encode_contained(&ngap_gen::MulticastSessionDeactivationRequestTransfer {
        mbs_session_id: generated_mbs_session_id(tmgi),
        ie_extensions: None,
    })
    .map_err(|e| log::error!("failed to encode MulticastSessionDeactivationRequestTransfer: {e:?}"))
    .ok()
}

/// Build Multicast Session Deactivation Request (AMF -> gNB), TS 38.413 §9.2.17.9,
/// with the GENERATED codec (#417): the activation request's shape
/// (38413-j30.txt:42892) with the deactivation transfer, IE 305.
pub(crate) fn build_mcast_session_deactivation_request(
    tmgi: &Tmgi,
    transfer: Vec<u8>,
) -> Option<Vec<u8>> {
    use ngap_gen::{
        MulticastSessionDeactivationRequestProtocolIEs_Entry as Entry,
        MulticastSessionDeactivationRequestProtocolIEs_EntryValue as Ie, ProtocolIE_ID,
    };
    let reject = ngap_gen::Criticality(ngap_gen::Criticality::REJECT);
    encode_initiating(
        ngap_gen::ID_MULTICAST_SESSION_DEACTIVATION,
        ngap_gen::Criticality::REJECT,
        ngap_gen::InitiatingMessageValue::Id_MulticastSessionDeactivation(
            ngap_gen::MulticastSessionDeactivationRequest {
                protocol_i_es: ngap_gen::MulticastSessionDeactivationRequestProtocolIEs(vec![
                    Entry {
                        id: ProtocolIE_ID(ngap_gen::ID_MBS_SESSION_ID),
                        criticality: reject.clone(),
                        value: Ie::Id_MBS_SessionID(generated_mbs_session_id(tmgi)),
                    },
                    Entry {
                        id: ProtocolIE_ID(
                            ngap_gen::ID_MULTICAST_SESSION_DEACTIVATION_REQUEST_TRANSFER,
                        ),
                        criticality: reject,
                        value: Ie::Id_MulticastSessionDeactivationRequestTransfer(
                            ngap_gen::Id_MulticastSessionDeactivationRequestTransfer(transfer),
                        ),
                    },
                ]),
            },
        ),
        "MulticastSessionDeactivationRequest",
    )
}

/// Build Multicast Group Paging (AMF -> gNBs in the MBS area), TS 38.413 §9.2.4.2,
/// with the GENERATED codec (#417). The procedure and both IEs are criticality
/// ignore (38413-j30.txt:43085): a peer that cannot parse the area list still
/// pages.
///
/// The stored `area_tacs` become one `MulticastGroupPagingArea` whose
/// `MBS-AreaTAIList` is those TACs under the TMGI's PLMN. `MBS-AreaTAIList`
/// is `SEQUENCE (SIZE(1..16)) OF TAI`, so an empty area list cannot be encoded
/// and yields `None` rather than a PDU asserting an empty area.
fn build_mcast_group_paging(tmgi: &Tmgi, area_tacs: &[u32]) -> Option<Vec<u8>> {
    use ngap_gen::{
        MulticastGroupPagingProtocolIEs_Entry as Entry,
        MulticastGroupPagingProtocolIEs_EntryValue as Ie, ProtocolIE_ID,
    };

    // The encoder ALSO refuses a zero length against `SIZE(1..16)`, so this
    // early return is not what makes an empty area safe -- it is what makes the
    // REASON legible: an operator reading a constraint violation cannot tell
    // that the session simply has no service area configured.
    //
    // Deliberately NOT claimed as a revert-verified guard: removing it leaves
    // behaviour identical, which is precisely why the test pins the
    // populated/empty CONTRAST rather than the empty case alone.
    if area_tacs.is_empty() {
        log::warn!(
            "MulticastGroupPaging not built: MBS-AreaTAIList has ASN.1 lower bound 1 and the \
             session carries no service-area TAC"
        );
        return None;
    }

    if area_tacs.len() > MAX_TAI_FOR_PAGING {
        log::warn!(
            "MulticastGroupPaging area truncated to maxnoofTAIforPaging={MAX_TAI_FOR_PAGING} \
             (session carries {} TACs)",
            area_tacs.len()
        );
    }
    let plmn = crate::context::PlmnId::from_nas_octets(tmgi.plmn_id);
    let area_tai_list = area_tacs
        .iter()
        .take(MAX_TAI_FOR_PAGING)
        .map(|&tac| ngap_gen::TAI {
            plmn_identity: crate::ngap_asn1::plmn_identity(&plmn),
            tac: ngap_gen::TAC(vec![(tac >> 16) as u8, (tac >> 8) as u8, tac as u8]),
            ie_extensions: None,
        })
        .collect();

    let ignore = ngap_gen::Criticality(ngap_gen::Criticality::IGNORE);
    encode_initiating(
        ngap_gen::ID_MULTICAST_GROUP_PAGING,
        ngap_gen::Criticality::IGNORE,
        ngap_gen::InitiatingMessageValue::Id_MulticastGroupPaging(ngap_gen::MulticastGroupPaging {
            protocol_i_es: ngap_gen::MulticastGroupPagingProtocolIEs(vec![
                Entry {
                    id: ProtocolIE_ID(ngap_gen::ID_MBS_SESSION_ID),
                    criticality: ignore.clone(),
                    value: Ie::Id_MBS_SessionID(generated_mbs_session_id(tmgi)),
                },
                Entry {
                    id: ProtocolIE_ID(ngap_gen::ID_MULTICAST_GROUP_PAGING_AREA_LIST),
                    criticality: ignore,
                    value: Ie::Id_MulticastGroupPagingAreaList(
                        ngap_gen::MulticastGroupPagingAreaList(vec![
                            ngap_gen::MulticastGroupPagingAreaItem {
                                multicast_group_paging_area: ngap_gen::MulticastGroupPagingArea {
                                    mbs_area_tai_list: ngap_gen::MBS_AreaTAIList(area_tai_list),
                                    ie_extensions: None,
                                },
                                ue_paging_list: None,
                                ie_extensions: None,
                            },
                        ]),
                    ),
                },
            ]),
        }),
        "MulticastGroupPaging",
    )
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    use crate::aper_golden::{self, Bits};

    fn test_tmgi() -> Tmgi {
        Tmgi::new(0x000101, [0x00, 0xF1, 0x10])
    }

    #[test]
    fn test_tmgi_creation() {
        let tmgi = test_tmgi();
        assert_eq!(tmgi.service_id_u32(), 0x000101);
        assert_eq!(tmgi.plmn_id, [0x00, 0xF1, 0x10]);
    }

    #[test]
    fn test_context_new() {
        let ctx = NgapMcastContext::new();
        assert_eq!(ctx.session_count(), 0);
    }

    #[test]
    fn test_session_create() {
        let ctx = NgapMcastContext::new();
        let session = ctx
            .session_create(test_tmgi(), 1, None, vec![1, 2])
            .unwrap();
        assert_eq!(session.state, MbsSessionState::Inactive);
        assert_eq!(session.sst, 1);
        assert_eq!(session.area_tacs, vec![1, 2]);
        assert_eq!(ctx.session_count(), 1);
    }

    #[test]
    fn test_session_find_by_tmgi() {
        let ctx = NgapMcastContext::new();
        let tmgi = test_tmgi();
        ctx.session_create(tmgi.clone(), 1, None, vec![1]);

        let found = ctx.session_find_by_tmgi(&tmgi).unwrap();
        assert_eq!(found.tmgi, tmgi);

        let bad_tmgi = Tmgi::new(0x999999, [0x00, 0x00, 0x00]);
        assert!(ctx.session_find_by_tmgi(&bad_tmgi).is_none());
    }

    /// #586: a TMGI lookup racing a create/remove must not deadlock. Before the
    /// lookup took `sessions` before `tmgi_index` (the writers' order), this
    /// wedged within milliseconds; the watchdog turns that wedge into a failure
    /// instead of a hung test binary. The context is a local one, not the
    /// process-global store, so nothing else can perturb it.
    ///
    /// The readers look up a TMGI that stays present throughout, so every lookup
    /// takes BOTH locks -- a miss returns after the first and could never invert.
    #[test]
    fn a_tmgi_lookup_racing_a_create_does_not_deadlock() {
        use std::sync::{mpsc, Arc};

        const ROUNDS: u32 = 50_000;
        const READERS: usize = 3;
        let ctx = Arc::new(NgapMcastContext::new());
        let resident = Tmgi::new(0xFF_FFFF, [0x00, 0xF1, 0x10]);
        ctx.session_create(resident.clone(), 1, None, vec![1])
            .expect("resident session");
        let (done_tx, done_rx) = mpsc::channel::<()>();

        let mut workers = Vec::new();
        {
            let ctx = Arc::clone(&ctx);
            let done = done_tx.clone();
            workers.push(std::thread::spawn(move || {
                for i in 0..ROUNDS {
                    let tmgi = Tmgi::new(i, [0x00, 0xF1, 0x10]);
                    let s = ctx.session_create(tmgi, 1, None, vec![1]).expect("create");
                    ctx.session_remove(s.mbs_session_id).expect("remove");
                }
                let _ = done.send(());
            }));
        }
        for _ in 0..READERS {
            let ctx = Arc::clone(&ctx);
            let done = done_tx.clone();
            let resident = resident.clone();
            workers.push(std::thread::spawn(move || {
                for _ in 0..ROUNDS {
                    assert!(ctx.session_find_by_tmgi(&resident).is_some());
                }
                let _ = done.send(());
            }));
        }

        for _ in 0..workers.len() {
            done_rx
                .recv_timeout(std::time::Duration::from_secs(30))
                .expect("create/remove vs find_by_tmgi deadlocked (lock-order inversion)");
        }
        for w in workers {
            w.join().expect("worker");
        }
        assert_eq!(ctx.session_count(), 1, "only the resident session remains");
    }

    #[test]
    fn test_session_activate_deactivate() {
        let ctx = NgapMcastContext::new();
        let session = ctx
            .session_create(test_tmgi(), 1, Some(0x010203), vec![1])
            .unwrap();
        let sid = session.mbs_session_id;

        let transport = McastTransportInfo {
            dl_teid: 0x1234,
            transport_addr: Ipv4Addr::new(10, 0, 0, 1),
        };

        // Activate on 2 gNBs
        let msgs = ctx.session_activate(sid, transport, &[100, 200]);
        assert_eq!(msgs.len(), 2);
        assert_eq!(msgs[0].0, 100);
        assert_eq!(msgs[1].0, 200);

        // Verify activating state
        let s = ctx.session_find(sid).unwrap();
        assert_eq!(s.state, MbsSessionState::Activating);
        assert_eq!(s.gnb_sessions.len(), 2);

        // gNB 100 responds success
        let all = ctx.session_activation_response(sid, 100, Some(0x5001), true);
        assert!(!all); // not all responded yet

        // gNB 200 responds success
        let all = ctx.session_activation_response(sid, 200, Some(0x5002), true);
        assert!(all); // all responded

        // Session should be active
        let s = ctx.session_find(sid).unwrap();
        assert_eq!(s.state, MbsSessionState::Active);

        // Deactivate
        let deact_msgs = ctx.session_deactivate(sid);
        assert_eq!(deact_msgs.len(), 2);

        let s = ctx.session_find(sid).unwrap();
        assert_eq!(s.state, MbsSessionState::Deactivating);

        // Both gNBs respond
        ctx.session_deactivation_response(sid, 100);
        let all = ctx.session_deactivation_response(sid, 200);
        assert!(all);

        let s = ctx.session_find(sid).unwrap();
        assert_eq!(s.state, MbsSessionState::Inactive);
    }

    #[test]
    fn test_session_activation_partial_failure() {
        let ctx = NgapMcastContext::new();
        let session = ctx.session_create(test_tmgi(), 1, None, vec![1]).unwrap();
        let sid = session.mbs_session_id;

        let transport = McastTransportInfo {
            dl_teid: 0xABCD,
            transport_addr: Ipv4Addr::new(10, 0, 0, 2),
        };

        ctx.session_activate(sid, transport, &[100, 200]);

        // gNB 100 success, gNB 200 failure
        ctx.session_activation_response(sid, 100, Some(0x6001), true);
        ctx.session_activation_response(sid, 200, None, false);

        // Should still be active (at least one gNB succeeded)
        let s = ctx.session_find(sid).unwrap();
        assert_eq!(s.state, MbsSessionState::Active);
    }

    #[test]
    fn test_session_activation_all_fail() {
        let ctx = NgapMcastContext::new();
        let session = ctx.session_create(test_tmgi(), 1, None, vec![1]).unwrap();
        let sid = session.mbs_session_id;

        let transport = McastTransportInfo {
            dl_teid: 0xDEAD,
            transport_addr: Ipv4Addr::new(10, 0, 0, 3),
        };

        ctx.session_activate(sid, transport, &[100]);
        ctx.session_activation_response(sid, 100, None, false);

        // Should be inactive (all failed)
        let s = ctx.session_find(sid).unwrap();
        assert_eq!(s.state, MbsSessionState::Inactive);
    }

    #[test]
    fn test_session_remove() {
        let ctx = NgapMcastContext::new();
        let tmgi = test_tmgi();
        let session = ctx.session_create(tmgi.clone(), 1, None, vec![1]).unwrap();
        let sid = session.mbs_session_id;

        assert_eq!(ctx.session_count(), 1);
        let removed = ctx.session_remove(sid).unwrap();
        assert_eq!(removed.tmgi, tmgi);
        assert_eq!(ctx.session_count(), 0);
        assert!(ctx.session_find_by_tmgi(&tmgi).is_none());
    }

    #[test]
    fn test_active_sessions() {
        let ctx = NgapMcastContext::new();
        let s1 = ctx
            .session_create(Tmgi::new(1, [0x00, 0xF1, 0x10]), 1, None, vec![1])
            .unwrap();
        let s2 = ctx
            .session_create(Tmgi::new(2, [0x00, 0xF1, 0x10]), 1, None, vec![1])
            .unwrap();

        let transport = McastTransportInfo {
            dl_teid: 0x1111,
            transport_addr: Ipv4Addr::new(10, 0, 0, 1),
        };

        // Activate only s1
        ctx.session_activate(s1.mbs_session_id, transport, &[100]);
        ctx.session_activation_response(s1.mbs_session_id, 100, Some(0x7001), true);

        let active = ctx.active_sessions();
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].mbs_session_id, s1.mbs_session_id);

        // s2 is still inactive
        let s2_found = ctx.session_find(s2.mbs_session_id).unwrap();
        assert_eq!(s2_found.state, MbsSessionState::Inactive);
    }

    /// Decode an MBS PDU the way a real peer does, with the generated codec:
    /// its procedure code and IE ids, in order.
    ///
    /// The tests this replaces read `(msg[0] << 8) | msg[1]` as a u16 procedure
    /// code, which is what the deleted byte-writer emitted -- so they agreed
    /// with a format no gNB could parse, and compared a built PDU against the
    /// same constant it was built from. Decoding through the real codec is what
    /// makes these assertions mean something.
    fn decode_initiating(msg: &[u8]) -> (u8, Vec<u16>) {
        let ngap_gen::NGAP_PDU::InitiatingMessage(im) =
            nextgcore_ngap_gen::decode(msg).expect("MBS PDU must decode as APER")
        else {
            panic!("expected an InitiatingMessage");
        };
        assert_eq!(msg[0], 0x00, "InitiatingMessage is outer CHOICE index 0");
        let ies = match im.value {
            ngap_gen::InitiatingMessageValue::Id_MulticastSessionActivation(r) => {
                r.protocol_i_es.0.iter().map(|e| e.id.0).collect()
            }
            ngap_gen::InitiatingMessageValue::Id_MulticastSessionDeactivation(r) => {
                r.protocol_i_es.0.iter().map(|e| e.id.0).collect()
            }
            ngap_gen::InitiatingMessageValue::Id_MulticastGroupPaging(r) => {
                r.protocol_i_es.0.iter().map(|e| e.id.0).collect()
            }
            other => panic!("not an MBS message: {other:?}"),
        };
        (im.procedure_code.0, ies)
    }

    #[test]
    fn a_group_paging_pdu_decodes_as_procedure_74_with_its_area_list() {
        let ctx = NgapMcastContext::new();
        let session = ctx
            .session_create(test_tmgi(), 1, None, vec![1, 2, 3])
            .unwrap();

        let msg = ctx.build_group_paging(session.mbs_session_id).unwrap();
        let (proc_code, ies) = decode_initiating(&msg);
        assert_eq!(proc_code, ngap_gen::ID_MULTICAST_GROUP_PAGING);
        assert_eq!(proc_code, 74, "38413-j30.txt:59161");

        // The IEs are the ones TS 38.413 lists, and the area list is present
        // rather than merely the session id.
        assert!(ies.contains(&299), "id-MBS-SessionID");
        assert!(ies.contains(&307), "id-MulticastGroupPagingAreaList");
    }

    /// #3738: 310/410 is `13 00 14` in the TMGI (TS 24.008 §10.5.6.13) and `13 40 01` in the
    /// TAI (TS 38.413 §9.3.3.5) of one message.
    #[test]
    fn a_group_paging_has_both_digit_orders_3738() {
        let tmgi = Tmgi::new(0x0A_0B0C, [0x13, 0x00, 0x14]);
        let pdu = build_mcast_group_paging(&tmgi, &[0x01_0203]).expect("built");
        let has = |octets: [u8; 6]| pdu.windows(6).any(|w| w == octets);
        assert!(has([0x0A, 0x0B, 0x0C, 0x13, 0x00, 0x14]), "{pdu:02x?}");
        assert!(has([0x13, 0x40, 0x01, 0x01, 0x02, 0x03]), "{pdu:02x?}");
    }

    /// A session with no service-area TAC yields NO paging PDU, while an
    /// otherwise identical session WITH a TAC does -- `MBS-AreaTAIList` is
    /// `SEQUENCE (SIZE(1..16)) OF TAI`, so there is no such thing as a paging
    /// PDU for an empty area, and inventing a TAC would page the wrong cells.
    ///
    /// Asserted as a CONTRAST pair on purpose. The empty half alone would be a
    /// false guard: `None` is also what a constraint violation, a lookup miss or
    /// any other early return produces, so it is satisfied by paths that never
    /// reach the area list. Only the populated half proves the builder works,
    /// and only together do they show the empty case is a decision rather than a
    /// failure. (Measured: removing the explicit `is_empty` check leaves the
    /// empty half passing, because the encoder refuses length 0 anyway.)
    #[test]
    fn a_session_with_no_service_area_builds_no_group_paging() {
        let ctx = NgapMcastContext::new();

        let empty = ctx.session_create(test_tmgi(), 1, None, vec![]).unwrap();
        assert!(
            ctx.build_group_paging(empty.mbs_session_id).is_none(),
            "no service area means no paging PDU"
        );

        let populated = ctx
            .session_create(Tmgi::new(0x00AAAA, [0x00, 0xF1, 0x10]), 1, None, vec![7])
            .unwrap();
        let msg = ctx
            .build_group_paging(populated.mbs_session_id)
            .expect("one TAC is enough to page");
        let (proc_code, ies) = decode_initiating(&msg);
        assert_eq!(proc_code, ngap_gen::ID_MULTICAST_GROUP_PAGING);
        assert!(ies.contains(&307), "the area list must be on the wire");
    }

    #[test]
    fn an_activation_pdu_decodes_as_procedure_71_carrying_session_id_and_transfer() {
        let msg = build_mcast_session_activation_request(
            &test_tmgi(),
            activation_transfer(&test_tmgi()).expect("transfer"),
        )
        .unwrap();
        let (proc_code, ies) = decode_initiating(&msg);
        assert_eq!(proc_code, ngap_gen::ID_MULTICAST_SESSION_ACTIVATION);
        assert_eq!(proc_code, 71, "38413-j30.txt:59155");
        assert_eq!(
            ies,
            vec![299, 304],
            "TS 38.413 lists exactly id-MBS-SessionID and \
             id-MulticastSessionActivationRequestTransfer (38413-j30.txt:42786)"
        );
    }

    #[test]
    fn a_deactivation_pdu_decodes_as_procedure_72_with_its_own_transfer_ie() {
        let msg = build_mcast_session_deactivation_request(
            &test_tmgi(),
            deactivation_transfer(&test_tmgi()).expect("transfer"),
        )
        .unwrap();
        let (proc_code, ies) = decode_initiating(&msg);
        assert_eq!(proc_code, ngap_gen::ID_MULTICAST_SESSION_DEACTIVATION);
        assert_eq!(proc_code, 72, "38413-j30.txt:59157");
        assert_eq!(
            ies,
            vec![299, 305],
            "deactivation transfer is IE 305, not 304"
        );
    }

    /// The four MBS procedure codes are pairwise distinct AND distinct from the
    /// live neighbours they were once confused with. The pre-fix module used
    /// 68/69/70/71, so activation was labelled `id-BroadcastSessionSetup`.
    #[test]
    fn mbs_procedure_codes_are_distinct_from_the_broadcast_procedures() {
        // #417 stage B: the generated constants (the V17.9 ASN.1 constant definitions, §9.4.7), in place
        // of the hand-written asn1c table.
        let codes = [
            ngap_gen::ID_MULTICAST_SESSION_ACTIVATION,
            ngap_gen::ID_MULTICAST_SESSION_DEACTIVATION,
            ngap_gen::ID_MULTICAST_SESSION_UPDATE,
            ngap_gen::ID_MULTICAST_GROUP_PAGING,
        ];
        assert_eq!(codes, [71, 72, 73, 74]);

        // Controls: the codes an off-by-three lands on (38413-j30.txt:59145-59153).
        assert_eq!(ngap_gen::ID_BROADCAST_SESSION_MODIFICATION, 66);
        assert_eq!(ngap_gen::ID_BROADCAST_SESSION_RELEASE, 67);
        assert_eq!(ngap_gen::ID_BROADCAST_SESSION_SETUP, 68);
        assert_eq!(ngap_gen::ID_DISTRIBUTION_SETUP, 69);
        assert_eq!(ngap_gen::ID_DISTRIBUTION_RELEASE, 70);
        for code in codes {
            assert!(
                !(66..=70).contains(&code),
                "procedure {code} collides with a broadcast/distribution procedure"
            );
        }
    }

    /// The six TMGI octets as TS 23.003 §30.2 orders them: MBS Service ID first,
    /// then the PLMN. The hand-written codec had them the other way round.
    fn derived_tmgi(tmgi: &Tmgi) -> Vec<u8> {
        let mut o = tmgi.mbs_service_id.to_vec();
        o.extend_from_slice(&tmgi.plmn_id);
        o
    }

    /// MBS-SessionID (§9.3.1.206) with no NID: extension `0`, nID `0`,
    /// iE-Extensions `0`, padded `00`, then TMGI `OCTET STRING (SIZE(6))` --
    /// fixed and longer than two octets, so aligned with no length (§17.6).
    fn derived_session_id(tmgi: &Tmgi) -> Vec<u8> {
        let mut b = Bits::default();
        b.field(0, 3).octets(&derived_tmgi(tmgi));
        b.finish()
    }

    /// MULTICAST SESSION ACTIVATION / DEACTIVATION REQUEST (§9.2.17.6, §9.2.17.9):
    /// initiatingMessage, procedure 71 / 72, reject; MBS-SessionID (299,
    /// reject); the request transfer (304 / 305, reject), an unconstrained
    /// OCTET STRING holding the transfer: extension `0`, iE-Extensions `0`, then
    /// its own MBS-SessionID's three bits, padded `00`, and the TMGI.
    fn derived_activation_or_deactivation(procedure: u8, transfer_id: u16, tmgi: &Tmgi) -> Vec<u8> {
        let mut transfer = Bits::default();
        transfer.field(0, 2).field(0, 3).octets(&derived_tmgi(tmgi));
        let mut octet_string = Bits::default();
        octet_string.open(&transfer.finish());
        aper_golden::pdu(
            0,
            procedure,
            0,
            &[
                (299, 0, derived_session_id(tmgi)),
                (transfer_id, 0, octet_string.finish()),
            ],
        )
    }

    /// MULTICAST GROUP PAGING (§9.2.4.2): initiatingMessage, procedure 74,
    /// ignore; MBS-SessionID (299, ignore); MulticastGroupPagingAreaList (307,
    /// ignore): one area -- count-1 in six bits (SIZE(1..64)); the item's
    /// extension, uE-PagingList and iE-Extensions bits `000`; the area's
    /// extension and iE-Extensions `00`; MBS-AreaTAIList count-1 in four bits
    /// (SIZE(1..16)); then per TAI its extension and iE-Extensions `00` and the
    /// PLMN and TAC, both `OCTET STRING (SIZE(3))`, aligned with no length. The digits of
    /// 123/564 are `21 43 65` in the TMGI and `21 53 46` here (§9.3.3.5, #3738).
    /// More than 16 TACs are cut to the first 16 (maxnoofTAIforPaging), as the
    /// builder does.
    fn derived_group_paging(tmgi: &Tmgi, tacs: &[u32]) -> Vec<u8> {
        let tacs = &tacs[..tacs.len().min(MAX_TAI_FOR_PAGING)];
        let plmn = match tmgi.plmn_id {
            [0x21, 0x43, 0x65] => [0x21, 0x53, 0x46],
            same => same,
        };
        let mut area = Bits::default();
        area.field(0, 6).field(0, 3).field(0, 2);
        area.field(tacs.len() as u64 - 1, 4);
        for &tac in tacs {
            area.field(0, 2).octets(&plmn).octets(&[
                (tac >> 16) as u8,
                (tac >> 8) as u8,
                tac as u8,
            ]);
        }
        aper_golden::pdu(
            0,
            74,
            1,
            &[(299, 1, derived_session_id(tmgi)), (307, 1, area.finish())],
        )
    }

    fn tmgis() -> Vec<Tmgi> {
        vec![
            test_tmgi(),
            Tmgi::new(0, [0x00, 0x00, 0x00]),
            Tmgi::new(0xFF_FFFF, [0x99, 0xF9, 0x07]),
            Tmgi::new(0x12_3456, [0x21, 0x43, 0x65]),
        ]
    }

    /// The generated activation and deactivation requests are the derived
    /// octets, for every TMGI shape (#417 stage B: this compared them against
    /// the hand-written builder before).
    #[test]
    fn activation_and_deactivation_are_the_derived_octets() {
        for tmgi in tmgis() {
            assert_eq!(
                build_mcast_session_activation_request(
                    &tmgi,
                    activation_transfer(&tmgi).expect("transfer")
                )
                .expect("generated"),
                derived_activation_or_deactivation(71, 304, &tmgi),
                "{tmgi:?}"
            );
            assert_eq!(
                build_mcast_session_deactivation_request(
                    &tmgi,
                    deactivation_transfer(&tmgi).expect("transfer")
                )
                .expect("generated"),
                derived_activation_or_deactivation(72, 305, &tmgi),
                "{tmgi:?}"
            );
        }
        // The derivation reproduces the octet-by-octet golden below.
        assert_eq!(
            derived_activation_or_deactivation(71, 304, &test_tmgi()),
            ACTIVATION_REQUEST
        );
    }

    /// Group paging, for every area size up to maxnoofTAIforPaging and one
    /// past it (truncated), with TACs at every octet.
    #[test]
    fn group_paging_is_the_derived_octets() {
        for tmgi in tmgis() {
            for n in 1..=MAX_TAI_FOR_PAGING + 1 {
                let tacs: Vec<u32> = (0..n as u32)
                    .map(|i| (0x01_0203 * (i + 1)) & 0xFF_FFFF)
                    .collect();
                assert_eq!(
                    build_mcast_group_paging(&tmgi, &tacs).expect("generated"),
                    derived_group_paging(&tmgi, &tacs),
                    "{tmgi:?} with {n} TACs"
                );
            }
        }
        assert_eq!(derived_group_paging(&test_tmgi(), &[7]), GROUP_PAGING);
    }

    /// TS 38.413 §9.2.17.6, derived by hand (X.691 ALIGNED), for MBS Service ID
    /// 000101 under PLMN 00F110: initiatingMessage `00`, procedure 71 `47`,
    /// reject `00`, length 26; extension bit + 2 IEs `00 00 02`.
    /// MBS-SessionID 299 `01 2B`, reject, length 7: three preamble bits
    /// (extension, NID, iE-Extensions) padded `00`, then the fixed six-octet
    /// TMGI with no length -- service id FIRST (TS 23.003 §30.2):
    /// `00 01 01 00 F1 10`. Transfer 304 `01 30`, reject, length 8: an
    /// unconstrained OCTET STRING, length `07`, holding the transfer's two
    /// preamble bits and the session id's three, padded `00`, then the TMGI.
    const ACTIVATION_REQUEST: [u8; 30] = [
        0x00, 0x47, 0x00, 0x1A, 0x00, 0x00, 0x02, 0x01, 0x2B, 0x00, 0x07, 0x00, 0x00, 0x01, 0x01,
        0x00, 0xF1, 0x10, 0x01, 0x30, 0x00, 0x08, 0x07, 0x00, 0x00, 0x01, 0x01, 0x00, 0xF1, 0x10,
    ];

    /// TS 38.413 §9.2.4.2, by hand: procedure 74 `4A`, ignore `40`, length 27.
    /// MBS-SessionID as above but ignore. Area list 307 `01 33`, ignore, length
    /// 9: list count-1 in 6 bits, the item's 3 preamble bits, the area's 2, the
    /// TAI list count-1 in 4 bits, the TAI's 2 -- 17 bits, padded to `00 00
    /// 00` -- then PLMN `00 F1 10` and TAC 7 `00 00 07`.
    const GROUP_PAGING: [u8; 31] = [
        0x00, 0x4A, 0x40, 0x1B, 0x00, 0x00, 0x02, 0x01, 0x2B, 0x40, 0x07, 0x00, 0x00, 0x01, 0x01,
        0x00, 0xF1, 0x10, 0x01, 0x33, 0x40, 0x09, 0x00, 0x00, 0x00, 0x00, 0xF1, 0x10, 0x00, 0x00,
        0x07,
    ];

    #[test]
    fn mbs_golden_bytes() {
        assert_eq!(
            build_mcast_session_activation_request(
                &test_tmgi(),
                activation_transfer(&test_tmgi()).expect("transfer")
            )
            .expect("build"),
            ACTIVATION_REQUEST
        );
        assert_eq!(
            build_mcast_group_paging(&test_tmgi(), &[7]).expect("build"),
            GROUP_PAGING
        );
    }

    /// An outcome carrying `tmgi`, built with the generated codec.
    pub(crate) fn activation_response(tmgi: &Tmgi) -> Vec<u8> {
        use ngap_gen::MulticastSessionActivationResponseProtocolIEs_Entry as Entry;
        use ngap_gen::MulticastSessionActivationResponseProtocolIEs_EntryValue as Ie;
        nextgcore_ngap_gen::encode(&ngap_gen::NGAP_PDU::SuccessfulOutcome(
            ngap_gen::SuccessfulOutcome {
                procedure_code: ngap_gen::ProcedureCode(ngap_gen::ID_MULTICAST_SESSION_ACTIVATION),
                criticality: ngap_gen::Criticality(ngap_gen::Criticality::REJECT),
                value: ngap_gen::SuccessfulOutcomeValue::Id_MulticastSessionActivation(
                    ngap_gen::MulticastSessionActivationResponse {
                        protocol_i_es: ngap_gen::MulticastSessionActivationResponseProtocolIEs(
                            vec![Entry {
                                id: ngap_gen::ProtocolIE_ID(ngap_gen::ID_MBS_SESSION_ID),
                                criticality: ngap_gen::Criticality(ngap_gen::Criticality::IGNORE),
                                value: Ie::Id_MBS_SessionID(generated_mbs_session_id(tmgi)),
                            }],
                        ),
                    },
                ),
            },
        ))
        .expect("encode")
    }

    /// The outcome's session id reads back as the TMGI it was built from --
    /// the round trip `handle_mbs_outcome` depends on to find the session --
    /// and, by hand, the six octets follow the response's header and preamble
    /// service id first.
    #[test]
    fn an_outcome_yields_the_session_tmgi() {
        let response = activation_response(&test_tmgi());
        assert_eq!(
            response,
            [
                0x20, 0x47, 0x00, 0x0E, 0x00, 0x00, 0x01, 0x01, 0x2B, 0x40, 0x07, 0x00, 0x00, 0x01,
                0x01, 0x00, 0xF1, 0x10
            ]
        );
        for tmgi in tmgis() {
            assert_eq!(
                crate::ngap_asn1::extract_mbs_session_id(&activation_response(&tmgi)),
                Some(tmgi)
            );
        }
        // A request is not an outcome; truncations do not decode.
        let request = build_mcast_session_activation_request(
            &test_tmgi(),
            activation_transfer(&test_tmgi()).expect("transfer"),
        )
        .expect("build");
        assert_eq!(crate::ngap_asn1::extract_mbs_session_id(&request), None);
        for len in 0..response.len() {
            assert_eq!(
                crate::ngap_asn1::extract_mbs_session_id(&response[..len]),
                None,
                "prefix of {len}"
            );
        }
        // Not-comprehended IEs in a response are skipped (§10.3.4.2).
        for criticality in [0x00, 0x40, 0x80] {
            let spliced = crate::ngap_asn1::tests::with_unknown_ie(&response, 4_000, criticality);
            assert_eq!(
                crate::ngap_asn1::extract_mbs_session_id(&spliced),
                Some(test_tmgi())
            );
        }
    }

    /// The outcome builder above, against the derivation: successfulOutcome,
    /// procedure 71, reject; one MBS-SessionID IE (299, ignore). So the
    /// extraction round trip in [`an_outcome_yields_the_session_tmgi`] reads
    /// derived bytes for every TMGI shape (#417 stage B: this was an oracle
    /// against the hand-written reader before).
    #[test]
    fn the_activation_response_is_the_derived_octets() {
        for tmgi in tmgis() {
            assert_eq!(
                activation_response(&tmgi),
                aper_golden::pdu(1, 71, 0, &[(299, 1, derived_session_id(&tmgi))]),
                "{tmgi:?}"
            );
        }
    }
}
