//! A handover from 5GS, with this MME as the target (#3706, TS 23.502 §4.11.1.2.1, TS 23.401
//! §5.5.1.2.2).
//!
//! 1. The source AMF's Forward Relocation Request brings the UE's context ([`start`]).
//! 2. The Serving GW prepares every PDN connection ([`crate::moved_ue::prepare`]).
//! 3. The target eNB gets a HANDOVER REQUEST with the bearers that the Serving GW has
//!    ([`serving_gw_is_ready`]).
//! 4. Its acknowledge goes to the AMF in the Forward Relocation Response ([`target_admitted`]).
//! 5. The UE comes: `s1ap_handler::handle_handover_notify_at` tells the AMF and the Serving GW,
//!    and that one the PDN GW.
//!
//! Until step 5 the UE uses its PDN connections in 5GS, so every way in which a preparation ends
//! goes through [`end`]: nothing of it stays here, at the eNB or at the Serving GW, and the PDN GW
//! does not hear of it.
//!
//! The AMF has its answer after [`crate::s1ap_handler::HANDOVER_PREPARATION_SUPERVISION`] at the
//! latest, before its own retransmissions end. From then on the UE has [`UE_LIMIT`]. Both are the
//! `handover_prep_deadline` of the eNB's context.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use nextgcore_gtp::v2::Gtp2FTeidIe;
use nextgcore_s1ap::HandoverRequestAcknowledge;

use crate::context::{EnbUe, HandoverType, MmeContext, INVALID_UE_S1AP_ID};
use crate::n26_build::{self, ContextResponseData, EnbTarget};
use crate::n26_path::{ForwardRelocationSource, N26Server};
use crate::s1ap_handler::S1apSend;

/// How long the UE may take from the Forward Relocation Response to its HANDOVER NOTIFY. It is
/// longer than the source side waits: the AMF 30 s, the gNB its TNGRELOCoverall. It is shorter
/// than the Serving GW's own limit for a preparation (120 s), so that one ends here first.
pub const UE_LIMIT: Duration = Duration::from_secs(60);

/// A Forward Relocation Request that has no answer yet.
pub struct Request {
    /// The socket it came on.
    pub server: N26Server,
    /// The source AMF.
    pub peer: SocketAddr,
    /// Its sequence number.
    pub seq: u32,
    /// The AMF's TEID.
    pub amf_teid: u32,
    /// The source to target container, for the eNB.
    pub container: Vec<u8>,
}

impl Request {
    /// The UE stays in 5GS.
    pub fn refuse(&self) {
        self.answer(n26_build::CAUSE_RELOCATION_FAILURE, None, &[], &[]);
    }

    fn answer(&self, cause: u8, teid: Option<u32>, ebis: &[u8], container: &[u8]) {
        let fteid = match (teid, self.server.local_addr()) {
            (Some(teid), SocketAddr::V4(addr)) => Some(Gtp2FTeidIe::new_ipv4(
                n26_build::S10_N26_MME_GTP_C,
                teid,
                addr.ip().octets(),
            )),
            _ => None,
        };
        // No data forwarding (TS 29.274 Table 7.3.2-2): the source did not ask for a tunnel.
        let bearers: Vec<_> = ebis.iter().map(|ebi| (*ebi, None)).collect();
        let response = n26_build::build_forward_relocation_response(
            self.seq,
            self.amf_teid,
            cause,
            fteid.as_ref(),
            &bearers,
            container,
        );
        if let Err(e) = self.server.send_response(self.peer, &response) {
            log::error!(
                "N26 Forward Relocation Response to {} failed: {e}",
                self.peer
            );
        }
    }
}

/// By UE. Never held while another lock is taken or anything is sent.
fn unanswered() -> MutexGuard<'static, HashMap<u64, Request>> {
    static UNANSWERED: OnceLock<Mutex<HashMap<u64, Request>>> = OnceLock::new();
    UNANSWERED
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

/// Whether the Forward Relocation Request `seq` of `peer` is being worked on: a repeated one gets
/// its answer when there is one.
pub fn works_on(peer: SocketAddr, seq: u32) -> bool {
    let requests = unanswered();
    let mut requests = requests.values();
    requests.any(|r| r.peer == peer && r.seq == seq)
}

/// Whether `mme_ue_id` is to come from 5GS. The records are the process context's: the ids of a
/// test's own context overlap with its.
pub fn waits_for(ctx: &MmeContext, mme_ue_id: u64) -> bool {
    std::ptr::eq(ctx, crate::context::mme_self())
        && crate::n26_path::forward_relocation_in_flight(mme_ue_id)
}

/// Install the context that the source AMF gave, and prepare its PDN connections.
pub fn start(
    ctx: &MmeContext,
    request: Request,
    enb_id: u64,
    target: &EnbTarget,
    data: &ContextResponseData,
) {
    let enb_ue_id = ctx.enb_ue_add(enb_id, INVALID_UE_S1AP_ID);
    let mme_ue_id = ctx.mme_ue_add(enb_ue_id);
    ctx.enb_ue_associate_mme_ue(enb_ue_id, mme_ue_id);
    if let Some(enb_ue) = ctx.enb_ue_pool.write().unwrap().get_mut(&enb_ue_id) {
        enb_ue.handover_type = HandoverType::FiveGsToEps;
        enb_ue.handover_prep_deadline =
            Some(Instant::now() + crate::s1ap_handler::HANDOVER_PREPARATION_SUPERVISION);
    }
    if let Err(why) = crate::n26_path::install_transferred_context(ctx, mme_ue_id, data) {
        log::error!(
            "N26 Forward Relocation Request from {} (seq={}) refused: {why}",
            request.peer,
            request.seq
        );
        crate::network_detach::delete_pdn_connections_locally(ctx, mme_ue_id);
        ctx.enb_ue_remove(enb_ue_id);
        ctx.mme_ue_remove(mme_ue_id);
        request.refuse();
        return;
    }
    if let Some(mme_ue) = ctx.mme_ue_pool.write().unwrap().get_mut(&mme_ue_id) {
        mme_ue.tai.plmn_id = target.plmn_id.clone();
        mme_ue.tai.tac = target.tac;
    }
    log::info!(
        "UE {mme_ue_id}: the source AMF {} prepares a handover from 5GS (seq={})",
        request.peer,
        request.seq
    );
    let source = ForwardRelocationSource {
        peer: request.peer,
        amf_teid: request.amf_teid,
    };
    unanswered().insert(mme_ue_id, request);
    crate::n26_path::record_forward_relocation_source(mme_ue_id, source);
    crate::moved_ue::prepare(ctx, mme_ue_id);
}

/// The Serving GW has answered for every PDN connection of `mme_ue_id`: ask the target eNB for
/// the bearers that it has.
pub fn serving_gw_is_ready(ctx: &MmeContext, mme_ue_id: u64) {
    let container = unanswered().get(&mme_ue_id).map(|r| r.container.clone());
    let Some(container) = container else {
        return;
    };
    match crate::s1ap_handler::handover_request_from_5gs(ctx, mme_ue_id, container) {
        Some(send) => {
            crate::s1ap_path::s1ap_send(send);
        }
        None => end_and_send(ctx, mme_ue_id, Why::Refused),
    }
}

/// The target eNB acknowledged the HANDOVER REQUEST; its endpoints are in the bearers. Answer the
/// source AMF.
pub fn target_admitted(
    ctx: &MmeContext,
    target_ue: &EnbUe,
    msg: &HandoverRequestAcknowledge,
) -> Vec<S1apSend> {
    let mme_ue_id = target_ue.mme_ue_id;
    let admitted = admitted_ebis(ctx, mme_ue_id, msg);
    if admitted.is_empty() {
        log::warn!("UE {mme_ue_id}: the target eNB admitted no default bearer; it stays in 5GS");
        return end(ctx, mme_ue_id, Why::Refused);
    }
    let Some(request) = unanswered().remove(&mme_ue_id) else {
        log::info!("UE {mme_ue_id}: the HANDOVER REQUEST ACKNOWLEDGE came again");
        return Vec::new();
    };
    if let Some(enb_ue) = ctx.enb_ue_pool.write().unwrap().get_mut(&target_ue.id) {
        enb_ue.handover_prep_deadline = Some(Instant::now() + UE_LIMIT);
    }
    log::info!(
        "UE {mme_ue_id}: the target eNB admitted bearers {admitted:?}; the source AMF {} may \
         send the UE",
        request.peer
    );
    request.answer(
        n26_build::CAUSE_REQUEST_ACCEPTED,
        Some(mme_ue_id as u32),
        &admitted,
        &msg.target_to_source_container,
    );
    Vec::new()
}

/// The bearers that the target eNB admitted. Without its default bearer a PDN connection counts
/// as not admitted (TS 23.401 §5.5.1.2.2 step 15).
fn admitted_ebis(ctx: &MmeContext, mme_ue_id: u64, msg: &HandoverRequestAcknowledge) -> Vec<u8> {
    let is_admitted = |ebi: u8| {
        msg.erab_admitted_list
            .iter()
            .any(|item| item.erab_id == ebi)
    };
    let mme_ue = ctx.mme_ue_find_by_id(mme_ue_id);
    let sessions = mme_ue.iter().flat_map(|ue| &ue.sess_list);
    sessions
        .filter_map(|id| ctx.sess_find_by_id(*id))
        .filter(|sess| ctx.default_ebi(sess).is_some_and(is_admitted))
        .flat_map(|sess| sess.bearer_list)
        .filter_map(|id| Some(ctx.bearer_find_by_id(id)?.ebi))
        .filter(|ebi| is_admitted(*ebi))
        .collect()
}

/// Why a preparation ends before the UE came.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Why {
    /// The source AMF cancelled it, or the UE has a new context.
    Cancelled,
    /// The eNB, the Serving GW or this MME cannot serve the UE.
    Refused,
    /// No answer in time, or no UE.
    TooLate,
    /// The eNB released its connection for the UE.
    ConnectionLost,
}

/// End the preparation for `mme_ue_id`, if there is one: the AMF gets a refusal when it still
/// waits, the Serving GW deletes what it prepared without a word to the PDN GW, and the UE's
/// contexts go. Returns the release for the target eNB.
#[must_use]
pub fn end(ctx: &MmeContext, mme_ue_id: u64, why: Why) -> Vec<S1apSend> {
    let mme_ue = (ctx.mme_ue_find_by_id(mme_ue_id)).filter(|_| waits_for(ctx, mme_ue_id));
    let Some(mme_ue) = mme_ue else {
        return Vec::new();
    };
    // Whoever takes this record ends it. After the HANDOVER NOTIFY it is gone.
    if crate::n26_path::take_forward_relocation_source(mme_ue_id).is_none() {
        return Vec::new();
    }
    log::info!("UE {mme_ue_id}: its handover from 5GS ends before the UE came ({why:?})");
    let request = unanswered().remove(&mme_ue_id);
    if let Some(request) = request {
        request.refuse();
    }
    if let Err(e) =
        crate::gtp_path::send_delete_all_prepared_sessions(ctx, mme_ue_id, &mme_ue.imsi_bcd)
    {
        log::warn!("UE {mme_ue_id}: Delete Session Requests not all sent: {e}");
    }
    crate::network_detach::delete_pdn_connections_locally(ctx, mme_ue_id);
    let release = match why {
        Why::ConnectionLost => None,
        _ => {
            let reason = match why {
                Why::TooLate => crate::s1ap_handler::PREPARATION_TIMED_OUT,
                _ => crate::s1ap_handler::HANDOVER_IS_CANCELLED,
            };
            crate::s1ap_handler::release_prepared_target(ctx, mme_ue.enb_ue_id, reason)
        }
    };
    ctx.enb_ue_remove(mme_ue.enb_ue_id);
    ctx.mme_ue_remove(mme_ue_id);
    release.into_iter().collect()
}

/// [`end`], with the release sent.
pub fn end_and_send(ctx: &MmeContext, mme_ue_id: u64, why: Why) {
    for send in end(ctx, mme_ue_id, why) {
        crate::s1ap_path::s1ap_send(send);
    }
}

/// The context of `mme_ue_id` is gone in another way than through [`end`].
pub fn forget(mme_ue_id: u64) {
    crate::n26_path::take_forward_relocation_source(mme_ue_id);
    let request = unanswered().remove(&mme_ue_id);
    if let Some(request) = request {
        request.refuse();
    }
}

#[cfg(test)]
#[path = "handover_from_5gs_tests.rs"]
mod tests;
