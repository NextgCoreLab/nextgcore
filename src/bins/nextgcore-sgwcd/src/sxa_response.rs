//! What an Sxa response means for the S11 procedure that is waiting for it (#54).
//!
//! TS 23.401 §5.3.2.1: the Serving GW returns the Create Session Response **after** the
//! user plane has been provisioned, and TS 29.274 §7.2.2 makes `Request accepted` mean the
//! request was actually fulfilled. Before this module the S11 responses were sent from the
//! GTP-C dispatch with a hard-coded `REQUEST_ACCEPTED`, before any PFCP response existed —
//! and `sxa_handler::handle_session_establishment_response`, the function that maps the
//! PFCP cause, had no caller outside tests.
//!
//! This is the join: the PFCP transaction carries what the S11 answer needs
//! ([`crate::pfcp_path::S11Continuation`]), the response is decoded and dispatched into
//! `sxa_handler`, and the answer the MME gets is the one the SGW-U actually gave.

use bytes::Bytes;

use nextgcore_gtp::v2::header::Gtp2MessageType;
use nextgcore_pfcp::message::{SessionDeletionResponse, SessionEstablishmentResponse};

use crate::context::sgwc_self;
use crate::pfcp_path::{pfcp_msg_type, S11Continuation};
use crate::s11_handler::gtp_cause;
use crate::sxa_handler::{self, HandlerResult};
use crate::{gtp_path, s11_build};

/// Downlink Data Notifications held back by the MME's Data Notification Delay (TS
/// 29.274 §7.2.11.2), so a test can tell "throttled" from "not handled yet" (#2288).
pub(crate) static DDN_THROTTLED: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// Test-only: runs right after a Downlink Data Notification is sent, before the send
/// path goes on, as if the MME's acknowledge were handled at once (#2288).
#[cfg(test)]
pub(crate) static AFTER_DDN_SENT: std::sync::Mutex<Option<Box<dyn FnMut() + Send>>> =
    std::sync::Mutex::new(None);

/// The response type that answers PFCP session request `request_type`, if it is one.
fn response_to(request_type: u8) -> Option<u8> {
    match request_type {
        pfcp_msg_type::SESSION_ESTABLISHMENT_REQUEST => {
            Some(pfcp_msg_type::SESSION_ESTABLISHMENT_RESPONSE)
        }
        pfcp_msg_type::SESSION_MODIFICATION_REQUEST => {
            Some(pfcp_msg_type::SESSION_MODIFICATION_RESPONSE)
        }
        pfcp_msg_type::SESSION_DELETION_REQUEST => Some(pfcp_msg_type::SESSION_DELETION_RESPONSE),
        _ => None,
    }
}

/// A PFCP response landed for the request of type `request_type`, a transaction that
/// was gating an S11 procedure.
///
/// #2379: a response of another type than the request's does not answer it. The
/// transaction discards one (TS 29.244 §7.6.5, `pfcp_path::on_datagram`), so the
/// request is retransmitted and, if never answered right, given up on. What still
/// reaches here (a Version Not Supported Response, which answers any request) fails
/// the procedure as a refusal does, rather than being logged and its continuation
/// dropped: for a Create Session that left the MME unanswered and the session at
/// SEID 0, its Create Bearer Requests held until HOLD_MAX.
pub fn dispatch(
    sess_id: u64,
    continuation: S11Continuation,
    request_type: u8,
    resp_type: u8,
    body: &[u8],
) {
    if response_to(request_type) != Some(resp_type) {
        unexpected_response(sess_id, continuation, request_type, resp_type);
        return;
    }
    match resp_type {
        pfcp_msg_type::SESSION_ESTABLISHMENT_RESPONSE => {
            establishment_response(sess_id, continuation, body)
        }
        pfcp_msg_type::SESSION_DELETION_RESPONSE => deletion_response(sess_id, continuation, body),
        pfcp_msg_type::SESSION_MODIFICATION_RESPONSE => {
            let cause = find_cause(body);
            if cause != Some(sxa_handler::pfcp_cause::REQUEST_ACCEPTED) {
                log::warn!(
                    "PFCP Session Modification for session {sess_id} was REJECTED: cause={cause:?}"
                );
            }
            // #48: ONE modification now gates an S11 procedure -- the indirect
            // forwarding install. Every other modification still gates nothing, which is
            // why this dispatches on the continuation rather than on the response.
            match continuation {
                S11Continuation::IndirectForwarding { .. } => {
                    indirect_forwarding_response(continuation, cause)
                }
                S11Continuation::ModifyBearer { join, sess_id } => {
                    let outcome = if cause == Some(sxa_handler::pfcp_cause::REQUEST_ACCEPTED) {
                        None
                    } else {
                        Some(gtp_cause::SYSTEM_FAILURE)
                    };
                    // #3706: the PGW of a UE that came with a handover is told first.
                    if outcome.is_some() || !crate::moved_session::ue_arrived(join, sess_id) {
                        modify_bearer_session_done(join, sess_id, outcome);
                    }
                }
                // #607: a refusal is "System failure", as for the other installs.
                S11Continuation::CreateBearer { join } => crate::dedicated_bearer::installed(
                    join,
                    (cause != Some(sxa_handler::pfcp_cause::REQUEST_ACCEPTED))
                        .then_some(gtp_cause::SYSTEM_FAILURE),
                ),
                S11Continuation::CreateBearerAnswer { join } => {
                    crate::dedicated_bearer::answered_by_sgwu(
                        join,
                        (cause != Some(sxa_handler::pfcp_cause::REQUEST_ACCEPTED))
                            .then_some(gtp_cause::SYSTEM_FAILURE),
                    )
                }
                _ => {}
            }
        }
        other => unexpected_response(sess_id, continuation, request_type, other),
    }
}

/// The SGW-U answered request `request_type` of session `sess_id` with a response of
/// type `resp_type`, which is not its response (#2379). The procedure fails as if the
/// SGW-U had refused, with "System failure" (TS 29.274 §8.4: a generic error, as a
/// response that cannot be decoded gets): a Create Session is refused and its PDN
/// connection abandoned (#2378), and every other procedure is answered or settled
/// through [`fail_with_cause`].
fn unexpected_response(
    sess_id: u64,
    continuation: S11Continuation,
    request_type: u8,
    resp_type: u8,
) {
    log::error!(
        "PFCP response type {resp_type} for session {sess_id} does not answer its request \
         (type {request_type}); the procedure fails"
    );
    match continuation {
        S11Continuation::CreateSession { peer, seq, teid } => create_session_failed(
            sess_id,
            (peer, seq, teid),
            gtp_cause::SYSTEM_FAILURE,
            &format!("the SGW-U answered its establishment with PFCP message type {resp_type}"),
        ),
        other => fail_with_cause(other, gtp_cause::SYSTEM_FAILURE),
    }
}

/// Answer the MME's Create Indirect Data Forwarding Tunnel Request now that the SGW-U
/// has spoken (#48).
///
/// The response is built by `s11_build`, not by [`answer`], because a bare cause is not
/// enough: TS 29.274 Table 7.2.19-2 wants the per-bearer forwarding F-TEIDs, and those
/// are the whole point of the procedure. A cause-only accept is what this used to send.
fn indirect_forwarding_response(continuation: S11Continuation, pfcp_cause: Option<u8>) {
    let S11Continuation::IndirectForwarding {
        peer,
        seq,
        teid,
        sgwc_ue_id,
    } = continuation
    else {
        return;
    };

    let accepted = pfcp_cause == Some(sxa_handler::pfcp_cause::REQUEST_ACCEPTED);
    let cause = if accepted {
        gtp_cause::REQUEST_ACCEPTED
    } else {
        log::warn!(
            "Create Indirect Data Forwarding Tunnel Response to {peer} carries a failure: the \
             SGW-U refused the forwarding rules (pfcp_cause={pfcp_cause:?})"
        );
        gtp_cause::SYSTEM_FAILURE
    };

    let Some(server) = gtp_path::s11_server() else {
        log::error!("S11 server not open: cannot answer {peer}");
        return;
    };
    match s11_build::build_create_indirect_data_forwarding_tunnel_response(sgwc_ue_id, seq, cause) {
        Ok(response) => {
            if let Err(e) = server.send_response(peer, &response) {
                log::error!("Indirect tunnel response to {peer} failed: {e}");
            }
        }
        Err(e) => {
            log::error!("Failed to build indirect tunnel response: {e}");
            answer(
                peer,
                Gtp2MessageType::CreateIndirectDataForwardingTunnelResponse,
                teid,
                seq,
                gtp_cause::SYSTEM_FAILURE,
            );
        }
    }
}

/// Answer the waiting S11 procedure with a SPECIFIC cause (#52).
///
/// [`fail`] answers `REMOTE_PEER_NOT_RESPONDING`, which is right when a peer went
/// silent. When the PGW answered and REFUSED, the MME is owed the PGW's own cause: the
/// difference between "the anchor did not reply" and "the anchor said no, because the
/// APN is unknown" is the difference between a retry and a fix.
pub fn fail_with_cause(continuation: S11Continuation, cause: u8) {
    match continuation {
        S11Continuation::None => {}
        S11Continuation::Restoration { sess_id } => {
            crate::pfcp_path::restoration_failed(sess_id, &format!("cause {cause}"))
        }
        S11Continuation::ReleasePdn { sess_id } => release_pdn_unconfirmed(
            sess_id,
            None,
            &format!("the deletion failed (cause {cause})"),
        ),
        S11Continuation::CreateSession { peer, seq, teid } => {
            answer(
                peer,
                Gtp2MessageType::CreateSessionResponse,
                teid,
                seq,
                cause,
            );
        }
        S11Continuation::DeleteSession {
            peer, seq, teid, ..
        } => {
            answer(
                peer,
                Gtp2MessageType::DeleteSessionResponse,
                teid,
                seq,
                cause,
            );
        }
        S11Continuation::IndirectForwarding {
            peer, seq, teid, ..
        } => {
            answer(
                peer,
                Gtp2MessageType::CreateIndirectDataForwardingTunnelResponse,
                teid,
                seq,
                cause,
            );
        }
        S11Continuation::ModifyBearer { join, sess_id } => {
            modify_bearer_session_done(join, sess_id, Some(cause));
        }
        S11Continuation::CreateBearer { join } => {
            crate::dedicated_bearer::installed(join, Some(cause))
        }
        S11Continuation::CreateBearerAnswer { join } => {
            crate::dedicated_bearer::answered_by_sgwu(join, Some(cause))
        }
    }
}

/// The transaction never completed (T1 x N1 expiry, or a local error).
///
/// The MME is waiting. Answering now with a mapped cause is what stops the procedure
/// hanging until the MME's own GTP-C timer fires (TS 29.274 §7.6) — and
/// `REMOTE_PEER_NOT_RESPONDING` says which peer failed, rather than blaming the SGW-C.
pub fn fail(continuation: S11Continuation, reason: &str) {
    match continuation {
        S11Continuation::None => {}
        S11Continuation::Restoration { sess_id } => {
            crate::pfcp_path::restoration_failed(sess_id, &format!("no answer ({reason})"))
        }
        S11Continuation::ReleasePdn { sess_id } => release_pdn_unconfirmed(
            sess_id,
            None,
            &format!("the SGW-U never answered the deletion ({reason})"),
        ),
        S11Continuation::CreateSession { peer, seq, teid } => {
            log::error!(
                "Create Session Response to {peer} carries a failure: the SGW-U never answered \
                 ({reason})"
            );
            answer(
                peer,
                Gtp2MessageType::CreateSessionResponse,
                teid,
                seq,
                gtp_cause::REMOTE_PEER_NOT_RESPONDING,
            );
        }
        S11Continuation::DeleteSession {
            peer,
            seq,
            teid,
            sess_id,
        } => {
            // The local context is deliberately KEPT: the SGW-U may still hold the
            // session, and removing ours would strand it there with nothing left to
            // delete it by (TS 23.007 §17).
            log::error!(
                "Delete Session Response to {peer} carries a failure: the SGW-U never answered \
                 ({reason}); session {sess_id} is KEPT so a retry can still reach it"
            );
            answer(
                peer,
                Gtp2MessageType::DeleteSessionResponse,
                teid,
                seq,
                gtp_cause::REMOTE_PEER_NOT_RESPONDING,
            );
        }
        S11Continuation::IndirectForwarding {
            peer, seq, teid, ..
        } => {
            // #48: the MME is waiting to send its Handover Command. Answering a failure
            // now lets the handover proceed WITHOUT forwarding, which loses buffered
            // downlink data -- but leaving the MME to time out loses the handover.
            log::error!(
                "Create Indirect Data Forwarding Tunnel Response to {peer} carries a failure: \
                 the SGW-U never installed the forwarding rules ({reason})"
            );
            answer(
                peer,
                Gtp2MessageType::CreateIndirectDataForwardingTunnelResponse,
                teid,
                seq,
                gtp_cause::REMOTE_PEER_NOT_RESPONDING,
            );
        }
        S11Continuation::ModifyBearer { join, sess_id } => {
            log::error!(
                "Modify Bearer: the SGW-U never answered the Session Modification of session \
                 {sess_id} ({reason}); its bearers are reported not modified"
            );
            modify_bearer_session_done(join, sess_id, Some(gtp_cause::REMOTE_PEER_NOT_RESPONDING));
        }
        S11Continuation::CreateBearer { join } => {
            log::error!("Create Bearer: the SGW-U never answered the install ({reason})");
            crate::dedicated_bearer::installed(join, Some(gtp_cause::REMOTE_PEER_NOT_RESPONDING))
        }
        S11Continuation::CreateBearerAnswer { join } => {
            log::error!("Create Bearer: the SGW-U never answered the downlink switch ({reason})");
            crate::dedicated_bearer::answered_by_sgwu(
                join,
                Some(gtp_cause::REMOTE_PEER_NOT_RESPONDING),
            )
        }
    }
}

// ============================================================================
// Modify Bearer Request waiting for the SGW-U (#838)
// ============================================================================

/// A Modify Bearer Request whose answer waits for one PFCP Session Modification
/// per session it touched.
#[derive(Debug, Clone)]
pub struct PendingModifyBearer {
    /// The MME and its request.
    pub peer: std::net::SocketAddr,
    pub seq: u32,
    pub mme_teid: u32,
    /// Sessions still waiting for the SGW-U, with the bearers each switches.
    pub waiting: std::collections::BTreeMap<u64, Vec<SwitchedBearer>>,
    /// (bearer id, EBI) of the bearers already settled as modified. The EBI is
    /// kept from when the request was parked, so a bearer deleted meanwhile is
    /// still named in the answer (#839 review).
    pub modified: Vec<(u64, u8)>,
    /// (EBI, cause) of the bearers not modified.
    pub marked_for_removal: Vec<(u8, u8)>,
}

/// A bearer a parked Modify Bearer Request switches, with the downlink endpoint
/// it had before, restored if the SGW-U does not switch it (#839 review).
#[derive(Debug, Clone)]
pub struct SwitchedBearer {
    pub bearer_id: u64,
    pub ebi: u8,
    /// The DL tunnel's (remote TEID, remote IP) before the request.
    pub previous: Option<(u32, crate::context::IpAddr)>,
    /// The DL tunnel's generation after this request wrote it: the rollback
    /// restores `previous` only while the tunnel is still at it (#937, #987
    /// review), so a later writer is never undone, even one that wrote the
    /// same values.
    pub written: u64,
}

static PENDING_MODIFY_BEARER: std::sync::Mutex<
    std::collections::BTreeMap<u64, PendingModifyBearer>,
> = std::sync::Mutex::new(std::collections::BTreeMap::new());
static NEXT_MODIFY_BEARER_JOIN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

/// Park a Modify Bearer answer; returns its join id.
pub fn park_modify_bearer(pending: PendingModifyBearer) -> u64 {
    let join = NEXT_MODIFY_BEARER_JOIN.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    PENDING_MODIFY_BEARER
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(join, pending);
    join
}

/// Whether a Modify Bearer Request from `peer` at `seq` is already waiting for
/// the SGW-U: a retransmission is then not processed again (TS 29.274 §7.6).
pub fn modify_bearer_in_flight(peer: std::net::SocketAddr, seq: u32) -> bool {
    PENDING_MODIFY_BEARER
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .values()
        .any(|p| p.peer == peer && p.seq == seq)
}

/// Number of Modify Bearer answers waiting. Test/diagnostic.
pub fn modify_bearer_pending_count() -> usize {
    PENDING_MODIFY_BEARER
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .len()
}

/// One session of Modify Bearer `join` is settled: `failure` `None` means the
/// SGW-U switched its bearers, `Some(cause)` that it did not. When it is the last
/// session, the MME is answered: Request accepted when every bearer is modified,
/// Request accepted partially when some are, and the failure cause otherwise,
/// each bearer in Bearer Contexts modified or marked for removal (TS 29.274
/// Table 7.2.8-1).
pub fn modify_bearer_session_done(join: u64, sess_id: u64, failure: Option<u8>) {
    let done = {
        let mut map = PENDING_MODIFY_BEARER
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let Some(pending) = map.get_mut(&join) else {
            return;
        };
        let Some(bearers) = pending.waiting.remove(&sess_id) else {
            return;
        };
        let ctx = sgwc_self();
        match failure {
            None => {
                for b in bearers {
                    if ctx.bearer_find_by_id(b.bearer_id).is_some() {
                        pending.modified.push((b.bearer_id, b.ebi));
                    } else {
                        // Deleted while the modification was pending.
                        pending
                            .marked_for_removal
                            .push((b.ebi, gtp_cause::CONTEXT_NOT_FOUND));
                    }
                }
            }
            Some(cause) => {
                for b in bearers {
                    // #839 review: the SGW-U kept its FAR and the MME keeps the
                    // old eNB endpoint, so the SGW-C does too. Otherwise a later
                    // PFCP modification built from this tunnel would push an
                    // endpoint the MME never confirmed.
                    // #2288: the generation check and the restore are one in-place
                    // step, so a newer Modify Bearer cannot land between them and
                    // have its endpoint overwritten with this one's previous.
                    if let (Some((teid, ip)), Some(dl)) =
                        (b.previous, ctx.dl_tunnel_in_bearer(b.bearer_id))
                    {
                        crate::context::race_point("mbr_rollback");
                        let still_ours = ctx
                            .tunnel_modify(dl.id, |dl| {
                                let ours = dl.generation == b.written;
                                if ours {
                                    dl.remote_teid = teid;
                                    dl.remote_ip = ip;
                                }
                                ours
                            })
                            .unwrap_or(false);
                        if !still_ours {
                            log::info!(
                                "EBI {}: the DL endpoint changed after this Modify Bearer \
                                 Request; its refusal leaves the newer one",
                                b.ebi
                            );
                        }
                    }
                    pending.marked_for_removal.push((b.ebi, cause));
                }
            }
        }
        if pending.waiting.is_empty() {
            map.remove(&join)
        } else {
            None
        }
    };
    if let Some(pending) = done {
        answer_modify_bearer(&pending, failure);
    }
}

/// The parked Modify Bearer answer `join`, if still waiting. Test/diagnostic.
#[cfg(test)]
pub fn modify_bearer_pending(join: u64) -> Option<PendingModifyBearer> {
    PENDING_MODIFY_BEARER
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&join)
        .cloned()
}

/// Send the Modify Bearer Response for a settled request.
pub fn answer_modify_bearer(pending: &PendingModifyBearer, last_failure: Option<u8>) {
    let cause = match (
        pending.modified.is_empty(),
        pending.marked_for_removal.is_empty(),
    ) {
        (false, true) => gtp_cause::REQUEST_ACCEPTED,
        (false, false) => gtp_cause::REQUEST_ACCEPTED_PARTIALLY,
        (true, _) => pending
            .marked_for_removal
            .iter()
            .map(|(_, c)| *c)
            .find(|c| *c != gtp_cause::CONTEXT_NOT_FOUND)
            .or(last_failure)
            .unwrap_or(gtp_cause::CONTEXT_NOT_FOUND),
    };
    log::info!(
        "Modify Bearer Response to {} (seq={}): cause {cause}, modified {} bearer(s), marked for \
         removal {:?}",
        pending.peer,
        pending.seq,
        pending.modified.len(),
        pending.marked_for_removal
    );
    // #1014 review: whether an endpoint is on a failed path is decided before the
    // response goes; the release follows it.
    let modified: Vec<u64> = pending.modified.iter().map(|(b, _)| *b).collect();
    let release = crate::up_path::toward_failed(&modified);
    match gtp_path::s11_server() {
        Some(server) => {
            let response = s11_build::build_modify_bearer_response_per_bearer(
                pending.mme_teid,
                pending.seq,
                cause,
                &pending.modified,
                &pending.marked_for_removal,
            );
            if let Err(e) = server.send_response(pending.peer, &response) {
                log::error!("Modify Bearer Response to {} failed: {e}", pending.peer);
            }
        }
        None => log::error!("S11 server not open: cannot answer {}", pending.peer),
    }
    // An endpoint on a failed path is released now, not at the hold's expiry.
    if let Some((ue_id, peer)) = release {
        crate::up_path::release_toward_failed(ue_id, peer);
    }
}

fn establishment_response(sess_id: u64, continuation: S11Continuation, body: &[u8]) {
    let ctx = sgwc_self();
    let sess = ctx.sess_find_by_id(sess_id);

    let mut cursor = Bytes::copy_from_slice(body);
    let (pfcp_cause, up_f_seid) = match SessionEstablishmentResponse::decode(&mut cursor) {
        Ok(rsp) => (
            rsp.cause as u8,
            rsp.up_f_seid.as_ref().map(|f| f.seid).unwrap_or(0),
        ),
        Err(e) => {
            // A malformed response is not an accepted one. Mapping it to SYSTEM_FAILURE
            // rather than guessing keeps the "accepted means fulfilled" promise.
            log::warn!("Malformed Session Establishment Response for session {sess_id}: {e}");
            (sxa_handler::pfcp_cause::SYSTEM_FAILURE, 0)
        }
    };
    // #2379, same path: an acceptance whose UP F-SEID (TS 29.244 Table 7.5.3.1-1:
    // "the unique identifier allocated by the UP function identifying the session")
    // is SEID 0 names no session; 0 is what a header carries while the peer's SEID is
    // not known (§7.2.2.4.2). Taken as accepted, the session kept SEID 0, every later
    // Sxa message for it named none, and its Create Bearer Requests were held until
    // HOLD_MAX. (An acceptance without the IE fails to decode: handled above.)
    let accepted_without_seid =
        pfcp_cause == sxa_handler::pfcp_cause::REQUEST_ACCEPTED && up_f_seid == 0;
    let pfcp_cause = if accepted_without_seid {
        log::warn!(
            "Session Establishment Response for session {sess_id} accepts with UP SEID 0; \
             taken as a failure"
        );
        sxa_handler::pfcp_cause::SYSTEM_FAILURE
    } else {
        pfcp_cause
    };

    // The session went while the SGW-U was establishing it -- a colliding Create
    // Session Request replaced it, say. The SGW-U holds a session nothing here can
    // address any more, so it is deleted now rather than left to leak.
    if sess.is_none() && pfcp_cause == sxa_handler::pfcp_cause::REQUEST_ACCEPTED && up_f_seid != 0 {
        match crate::pfcp_path::send_session_deletion_for_seid(up_f_seid, sess_id) {
            Ok(()) => log::warn!(
                "Session {sess_id} was removed while the SGW-U established it: deleting SGW-U \
                 session {up_f_seid:#x}"
            ),
            Err(e) => log::error!(
                "Session {sess_id} was removed while the SGW-U established it, and SGW-U \
                 session {up_f_seid:#x} could not be deleted: {e}"
            ),
        }
    }

    let result =
        sxa_handler::handle_session_establishment_response(sess.as_ref(), 0, pfcp_cause, up_f_seid);

    // #1010 review: a restoration on a restarted SGW-U that it refused.
    if let S11Continuation::Restoration { sess_id } = continuation {
        if matches!(result, HandlerResult::Error(_))
            || pfcp_cause != sxa_handler::pfcp_cause::REQUEST_ACCEPTED
        {
            crate::pfcp_path::restoration_failed(
                sess_id,
                &format!("the SGW-U refused it (PFCP cause {pfcp_cause})"),
            );
        }
        return;
    }

    let S11Continuation::CreateSession { peer, seq, teid } = continuation else {
        return;
    };

    let cause = match result {
        HandlerResult::Error(cause) => cause,
        // `SendGtpToPgw` is what the handler returns on success: TS 23.401 §5.3.2.1 has
        // the SGW-C now send a Create Session Request to the PGW over S5/S8. That leg
        // does not exist in this tree (#52: no PGW client, and `pgw_addr` has no writer),
        // so the SGW-C answers the MME itself — which is the deployment shape this build
        // supports and is stated in the spec rather than left implied.
        _ => gtp_cause::REQUEST_ACCEPTED,
    };

    if cause != gtp_cause::REQUEST_ACCEPTED {
        log::warn!(
            "Create Session Response to {peer} carries cause={cause}: the SGW-U refused the \
             user plane (pfcp_cause={pfcp_cause})"
        );
        // #2378: the PDN connection goes everywhere, and (#1283) nothing held for
        // this session can be carried out.
        create_session_failed(
            sess_id,
            (peer, seq, teid),
            cause,
            &format!("the SGW-U refused its establishment (PFCP cause {pfcp_cause})"),
        );
        return;
    }

    // #3703: a session that moved here is not finished before its PGW knows of this SGW. #3706:
    // one whose handover is prepared is.
    let moved = |s: &crate::context::SgwcSess| s.moved_here && s.handover_prepared.is_none();
    if let Some(sess) = ctx.sess_find_by_id(sess_id).filter(moved) {
        crate::moved_session::tell_pgw(&sess, continuation);
        return;
    }
    log::debug!("SGW-U session {up_f_seid:#x} accepted for session {sess_id}");
    answer_created(sess_id, (peer, seq, teid));
}

/// The user plane of `sess_id` is set up: answer the MME's Create Session Request.
pub(crate) fn answer_created(sess_id: u64, (peer, seq, teid): (std::net::SocketAddr, u32, u32)) {
    let ctx = sgwc_self();
    // Re-read: `handle_session_establishment_response` stored the SGW-U's SEID.
    let Some(sess) = ctx.sess_find_by_id(sess_id) else {
        log::error!("Session {sess_id} vanished before its Create Session Response");
        crate::dedicated_bearer::on_session_failed(sess_id);
        answer(
            peer,
            Gtp2MessageType::CreateSessionResponse,
            teid,
            seq,
            gtp_cause::CONTEXT_NOT_FOUND,
        );
        return;
    };
    // #2353: after the SEID is stored, before the MME's Create Session Response.
    crate::context::race_point("csr_send");
    // #2359: every way on from here settles the session's drain mark and what is held
    // for it, as the refusals above do. Before, no S11 server and a response that
    // could not be built left both to the sweep and HOLD_MAX, and a failed send
    // relayed held requests to an MME that may not have the Create Session Response.
    let Some(server) = gtp_path::s11_server() else {
        // The MME cannot be answered, so the session is not one it will use.
        log::error!(
            "S11 server not open: cannot answer the Create Session Request; session \
             {sess_id} is abandoned"
        );
        gtp_path::abandon_established_session(sess_id, "the S11 server is not open");
        return;
    };
    match s11_build::build_create_session_response(&sess, seq, server.restart_counter()) {
        Ok(response) => match server.send_response(peer, &response) {
            Ok(()) => {
                log::info!(
                    "Create Session Response to {peer} sent after the SGW-U accepted \
                     (up_seid=0x{:x})",
                    sess.sgwu_sxa_seid
                );
                // #1283: a Create Bearer Request the PGW sent meanwhile goes on now.
                crate::dedicated_bearer::on_session_established(&server, sess_id);
            }
            Err(e) => {
                // Cached before the send: the MME's retransmission is answered, and
                // the session stays. What is held cannot be ordered after it.
                log::error!("Create Session Response to {peer} failed: {e}");
                crate::dedicated_bearer::on_session_unanswered(sess_id);
            }
        },
        Err(e) => {
            log::error!("Failed to build Create Session Response: {e}");
            answer(
                peer,
                Gtp2MessageType::CreateSessionResponse,
                teid,
                seq,
                gtp_cause::SYSTEM_FAILURE,
            );
            // The MME was refused, so the PDN connection the PGW and the SGW-U set up
            // has no use.
            gtp_path::abandon_established_session(
                sess_id,
                "its Create Session Response could not be built",
            );
        }
    }
}

/// A Create Session's Sxa establishment failed (#2378): the SGW-U refused it, or PFCP
/// gave up on it. The MME, at `(peer, seq, teid)`, is refused with `cause`, so it
/// keeps nothing of the PDN connection and will never send a Delete Session for it.
/// The SGW-C is the only node left to clean it up, as in #2359's arms 1 and 2: the
/// PDN connection is abandoned here, at the PGW (which anchored it and holds the UE's
/// address), and at the SGW-U if it has a SEID; its held Create Bearer Requests are
/// refused 64 (`gtp_path::abandon_established_session`).
///
/// After a give-up the SGW-U's SEID is unknown, because its answer never came. A
/// session it did establish cannot be named in a Session Deletion Request (TS 29.244
/// §6.3.4.2: "with the F-SEID identifying the PFCP session") and stays there until
/// the association goes.
///
/// Abandoned BEFORE the MME is answered (#2418 review R1, MINOR 1): this runs on the
/// PFCP task, and the MME's immediate retry, on the S11 thread, could otherwise find
/// the UE that is going and be refused 64, or add a session to it as it goes.
pub(crate) fn create_session_failed(
    sess_id: u64,
    (peer, seq, teid): (std::net::SocketAddr, u32, u32),
    cause: u8,
    why: &str,
) {
    gtp_path::abandon_established_session(sess_id, why);
    answer(
        peer,
        Gtp2MessageType::CreateSessionResponse,
        teid,
        seq,
        cause,
    );
}

fn deletion_response(sess_id: u64, continuation: S11Continuation, body: &[u8]) {
    let ctx = sgwc_self();
    let sess = ctx.sess_find_by_id(sess_id);

    let mut cursor = Bytes::copy_from_slice(body);
    let pfcp_cause = match SessionDeletionResponse::decode(&mut cursor) {
        Ok(rsp) => rsp.cause as u8,
        Err(e) => {
            log::warn!("Malformed Session Deletion Response for session {sess_id}: {e}");
            sxa_handler::pfcp_cause::SYSTEM_FAILURE
        }
    };

    let result = sxa_handler::handle_session_deletion_response(sess.as_ref(), 0, pfcp_cause);

    if let S11Continuation::ReleasePdn { sess_id } = continuation {
        // #1146 review: refused means the SGW-U said no. A session already gone
        // locally (a same-APN Create Session replaced it) makes the handler
        // answer Context not found, but the SGW-U's deletion still succeeded.
        release_pdn_done(
            sess_id,
            sess.as_ref().map(|s| s.sgwc_ue_id),
            pfcp_cause != sxa_handler::pfcp_cause::REQUEST_ACCEPTED,
        );
        return;
    }

    let S11Continuation::DeleteSession {
        peer,
        seq,
        teid,
        sess_id,
    } = continuation
    else {
        return;
    };

    match result {
        HandlerResult::Error(cause) => {
            // The local context is KEPT on a refusal, deliberately: removing it while the
            // SGW-U still holds the session would leak the user plane with nothing left
            // to address it by. The MME learns the truth and can retry.
            log::warn!(
                "Delete Session Response to {peer} carries cause={cause}: the SGW-U refused \
                 (pfcp_cause={pfcp_cause}); session {sess_id} is KEPT"
            );
            answer(
                peer,
                Gtp2MessageType::DeleteSessionResponse,
                teid,
                seq,
                cause,
            );
        }
        _ => {
            ctx.sess_remove(sess_id);
            log::info!(
                "Session {sess_id} removed after the SGW-U confirmed the deletion; answering \
                 {peer}"
            );
            answer(
                peer,
                Gtp2MessageType::DeleteSessionResponse,
                teid,
                seq,
                gtp_cause::REQUEST_ACCEPTED,
            );
        }
    }
}

/// The SGW-U answered the deletion of a PDN connection a Delete Bearer Response
/// released (#710). Accepted: the session goes, and the UE context with it when it
/// has no other. Refused: it goes all the same, logged and counted as unconfirmed
/// ([`release_pdn_unconfirmed`]): the PGW and the MME have both released it, so
/// nobody would ever ask to delete it again (#1146 review).
fn release_pdn_done(sess_id: u64, ue_id: Option<u64>, refused: bool) {
    if refused {
        release_pdn_unconfirmed(sess_id, ue_id, "the SGW-U refused the deletion");
        return;
    }
    let ctx = sgwc_self();
    // `handle_session_deletion_response` has removed the session already.
    ctx.sess_remove(sess_id);
    log::info!("Session {sess_id} removed after the SGW-U confirmed the deletion");
    remove_ue_if_empty(ue_id);
}

/// PDN connections released by a Delete Bearer Response whose SGW-U deletion was
/// refused or never answered (#1146 review): removed locally anyway.
pub static PDN_RELEASES_UNCONFIRMED: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// #1146 review: unlike a refused Delete Session (the MME can retry it), nobody
/// will ask again for a PDN connection the PGW and the MME have both released,
/// and keeping it would leak it (a later Create Session for the APN replaces it
/// locally without any PFCP deletion). It goes locally, as a session abandoned
/// after the PGW anchored it does (#1032), logged with its CP F-SEID and counted.
pub(crate) fn release_pdn_unconfirmed(sess_id: u64, ue_id: Option<u64>, why: &str) {
    let ctx = sgwc_self();
    let ue_id = ue_id.or_else(|| ctx.sess_find_by_id(sess_id).map(|s| s.sgwc_ue_id));
    let seid = ctx
        .sess_find_by_id(sess_id)
        .map(|s| s.sgwc_sxa_seid)
        .unwrap_or(0);
    PDN_RELEASES_UNCONFIRMED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    log::error!(
        "PDN connection session {sess_id} (CP F-SEID 0x{seid:x}) released by the PGW and the \
         MME, but {why}: removed locally; the SGW-U may still hold it"
    );
    ctx.sess_remove(sess_id);
    remove_ue_if_empty(ue_id);
}

fn remove_ue_if_empty(ue_id: Option<u64>) {
    let ctx = sgwc_self();
    if let Some(ue_id) = ue_id {
        if ctx
            .ue_find_by_id(ue_id)
            .is_some_and(|ue| ue.sess_ids.is_empty())
        {
            ctx.ue_remove(ue_id);
        }
    }
}

/// A Downlink Data Report reached the SGW-C: page the UE (TS 23.401 §5.3.4.2).
///
/// #54: `gtp_path::send_downlink_data_notification` was reachable only from `mod tests`,
/// so downlink data for an idle UE produced no paging trigger at all.
pub fn downlink_data_notification(sess_id: u64, pdr_id: Option<u16>) {
    let ctx = sgwc_self();
    let Some(sess) = ctx.sess_find_by_id(sess_id) else {
        log::warn!("Downlink Data Report for unknown session {sess_id}");
        return;
    };
    // The report names a PDR; the DDN names a bearer. Prefer the bearer that owns the
    // reported PDR, and fall back to the session's first bearer when the report carried
    // no PDR id — a DDN for the wrong bearer pages the UE for the wrong EPS bearer.
    let bearer = sess
        .bearer_ids
        .iter()
        .filter_map(|id| ctx.bearer_find_by_id(*id))
        .find(|b| match pdr_id {
            Some(pdr) => [ctx.dl_tunnel_in_bearer(b.id), ctx.ul_tunnel_in_bearer(b.id)]
                .into_iter()
                .flatten()
                .any(|t| t.pdr_id == Some(pdr)),
            None => true,
        });
    let Some(bearer) = bearer else {
        log::warn!(
            "Downlink Data Report for session {sess_id} names PDR {pdr_id:?}, which no bearer \
             holds: no Downlink Data Notification sent"
        );
        return;
    };

    // TS 29.274 §7.2.11.2: the Data Notification Delay the MME last asked for throttles
    // the next DDN. Honoured here rather than at the report, because the delay is per UE.
    if let Some(ue) = ctx.ue_find_by_id(bearer.sgwc_ue_id) {
        if let Some(remaining) = ue.ddn_delay_remaining() {
            DDN_THROTTLED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            log::info!(
                "Downlink Data Notification for bearer {} throttled for {}ms more \
                 (Data Notification Delay, TS 29.274 §7.2.11.2)",
                bearer.id,
                remaining.as_millis()
            );
            return;
        }
    }

    let Some(server) = gtp_path::s11_server() else {
        log::error!("S11 server not open: cannot send a Downlink Data Notification");
        return;
    };
    // Remember that one is outstanding, so a failure can be tied back to the session
    // whose buffered packets have to be discarded. Recorded in place and BEFORE the
    // send (#2288): the MME's acknowledge can only follow the send, and it sets the
    // Data Notification Delay. A copy of the UE written back after the send reverted
    // that delay whenever the acknowledge was handled in between, so the next DDN was
    // not throttled.
    let previous = ctx.ue_modify(bearer.sgwc_ue_id, |ue| {
        ue.ddn_outstanding_sess_id.replace(sess_id)
    });
    match server.send_downlink_data_notification(None, &bearer) {
        Ok(seq) => {
            #[cfg(test)]
            if let Some(hook) = AFTER_DDN_SENT
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .as_mut()
            {
                hook();
            }
            log::info!(
                "Downlink Data Notification sent for bearer {} (seq={seq}) after a Downlink \
                 Data Report",
                bearer.id
            );
        }
        Err(e) => {
            // Not sent, so not outstanding: put back what was.
            if let Some(previous) = previous {
                ctx.ue_modify(bearer.sgwc_ue_id, |ue| {
                    if ue.ddn_outstanding_sess_id == Some(sess_id) {
                        ue.ddn_outstanding_sess_id = previous;
                    }
                });
            }
            log::error!(
                "Downlink Data Notification for bearer {} failed: {e}",
                bearer.id
            )
        }
    }
}

/// The MME acknowledged a Downlink Data Notification (TS 29.274 §7.2.11.2). Issue #54.
///
/// Two things the handler used to drop on the floor:
///
/// - a **non-accepted cause** means the MME cannot serve the notification, and TS 23.401
///   §5.3.4.2 has the Serving GW delete the buffered packet(s) rather than hold them for a
///   UE that will not be paged;
/// - the **Data Notification Delay** throttles the next notification. It was parsed into
///   `ParsedDdnAck.data_notification_delay` and then discarded, so a busy idle UE could
///   produce a DDN per downlink packet — the storm the IE exists to suppress.
pub fn downlink_data_notification_ack(
    ue_id: Option<u64>,
    cause: u8,
    data_notification_delay: Option<u8>,
) {
    let Some(ue_id) = ue_id else { return };
    let ctx = sgwc_self();
    // In place (#2288): a whole copy written back could revert a field another task
    // set in between.
    let Some(outstanding) = ctx.ue_modify(ue_id, |ue| {
        ue.set_ddn_delay(data_notification_delay);
        ue.ddn_outstanding_sess_id.take()
    }) else {
        return;
    };

    if let Some(units) = data_notification_delay.filter(|u| *u > 0) {
        log::info!(
            "MME asked for a Data Notification Delay of {}ms: the next Downlink Data              Notification for UE {ue_id} waits that long (TS 29.274 §7.2.11.2)",
            units as u64 * 50
        );
    }

    if cause == gtp_cause::REQUEST_ACCEPTED {
        return;
    }
    discard_buffered(
        outstanding,
        ue_id,
        cause,
        "Downlink Data Notification Acknowledge",
    );
}

/// The MME sent a Downlink Data Notification Failure Indication (TS 29.274 §7.2.11.3):
/// the UE could not be reached, so the buffered packets are deleted (TS 23.401 §5.3.4.2).
pub fn downlink_data_notification_failed(ue_id: Option<u64>, cause: u8) {
    let Some(ue_id) = ue_id else { return };
    let ctx = sgwc_self();
    let Some(outstanding) = ctx.ue_modify(ue_id, |ue| ue.ddn_outstanding_sess_id.take()) else {
        return;
    };
    discard_buffered(
        outstanding,
        ue_id,
        cause,
        "Downlink Data Notification Failure Indication",
    );
}

/// Ask the SGW-U to drop what it is holding for the session the DDN was about.
fn discard_buffered(sess_id: Option<u64>, ue_id: u64, cause: u8, because: &str) {
    let ctx = sgwc_self();
    // Fall back to every session of the UE when no DDN was recorded as outstanding: the
    // MME is telling us the UE cannot be reached, and holding packets for it either way is
    // the leak. Narrower would be better; silent would be wrong.
    let sessions: Vec<_> = match sess_id.and_then(|id| ctx.sess_find_by_id(id)) {
        Some(sess) => vec![sess],
        None => ctx
            .ue_find_by_id(ue_id)
            .map(|ue| {
                ue.sess_ids
                    .iter()
                    .filter_map(|id| ctx.sess_find_by_id(*id))
                    .collect()
            })
            .unwrap_or_default(),
    };
    if sessions.is_empty() {
        log::warn!("{because} (cause={cause}) for UE {ue_id}: no session to discard buffers on");
        return;
    }
    for sess in sessions {
        log::warn!(
            "{because} carried cause={cause}: discarding the packets the SGW-U buffered for              session {} (TS 23.401 §5.3.4.2)",
            sess.id
        );
        if let Err(e) = crate::pfcp_path::send_drop_buffered_packets(&sess) {
            log::error!(
                "Could not ask the SGW-U to discard session {}'s buffered packets: {e}. They                  stay buffered.",
                sess.id
            );
        }
    }
}

/// The Cause octet of a response body, without decoding the whole message.
fn find_cause(body: &[u8]) -> Option<u8> {
    let mut i = 0usize;
    while i + 4 <= body.len() {
        let ie_type = u16::from_be_bytes([body[i], body[i + 1]]);
        let len = u16::from_be_bytes([body[i + 2], body[i + 3]]) as usize;
        let value = &body[i + 4..(i + 4 + len).min(body.len())];
        // TS 29.244 §8.2.1: Cause is IE type 19.
        if ie_type == 19 && !value.is_empty() {
            return Some(value[0]);
        }
        i += 4 + len;
    }
    None
}

fn answer(
    peer: std::net::SocketAddr,
    response_type: Gtp2MessageType,
    teid: u32,
    seq: u32,
    cause: u8,
) {
    let Some(server) = gtp_path::s11_server() else {
        log::error!("S11 server not open: cannot answer {peer}");
        return;
    };
    let msg = s11_build::build_error_response(response_type as u8, teid, seq, cause, None);
    if let Err(e) = server.send_response(peer, &msg) {
        log::error!("Failed to answer {peer}: {e}");
    }
}

#[cfg(test)]
mod modify_bearer_tests {
    use super::*;

    /// #839 review: a bearer deleted while its PFCP modification was pending is
    /// still named in the answer, by the EBI kept when the request was parked,
    /// and as not found rather than modified.
    #[test]
    fn a_bearer_deleted_while_pending_is_named_by_its_parked_ebi() {
        // Real contexts (#937 review): a bearer that existed when the request
        // was parked and was deleted before the SGW-U answered. The parked
        // map is process-wide: serialised with the tests that count it.
        let _ambient = crate::pfcp_path::process_state_test_guard_blocking();
        let ctx = sgwc_self();
        let ue = ctx.ue_add(b"001010937000001").expect("ue");
        let sess = ctx.sess_add(ue.id, "internet").expect("sess");
        let mut bearer = ctx.bearer_add(sess.id).expect("bearer");
        bearer.ebi = 7;
        ctx.bearer_update(&bearer);
        let other = ctx.sess_add(ue.id, "ims").expect("sess");
        let gone = SwitchedBearer {
            bearer_id: bearer.id,
            ebi: 7,
            previous: None,
            written: 0,
        };
        let join = park_modify_bearer(PendingModifyBearer {
            peer: "127.0.0.1:2123".parse().unwrap(),
            seq: 0x839,
            mme_teid: 1,
            waiting: [(sess.id, vec![gone]), (other.id, vec![])]
                .into_iter()
                .collect(),
            modified: Vec::new(),
            marked_for_removal: Vec::new(),
        });
        ctx.bearer_remove(bearer.id);
        modify_bearer_session_done(join, sess.id, None);
        let pending = modify_bearer_pending(join).expect("one session still waiting");
        assert!(pending.modified.is_empty(), "not reported modified");
        assert_eq!(
            pending.marked_for_removal,
            vec![(7, gtp_cause::CONTEXT_NOT_FOUND)]
        );
        modify_bearer_session_done(join, other.id, None);
        assert!(modify_bearer_pending(join).is_none());
        ctx.ue_remove(ue.id);
    }

    /// #937 review: a refusal rolls the DL endpoint back only while the tunnel
    /// still holds what this request wrote; an endpoint a later request set
    /// meanwhile stays.
    /// #991 review: a writer that advances the generation marks a write even
    /// when it writes the endpoint the tunnel already holds.
    #[test]
    fn a_same_value_write_that_advances_the_generation_is_a_new_generation() {
        let _ambient = crate::pfcp_path::process_state_test_guard_blocking();
        let ctx = sgwc_self();
        let ue = ctx.ue_add(b"001010991000001").expect("ue");
        let sess = ctx.sess_add(ue.id, "internet").expect("sess");
        let bearer = ctx.bearer_add(sess.id).expect("bearer");
        let mut dl = ctx.dl_tunnel_in_bearer(bearer.id).expect("a DL tunnel");
        dl.remote_teid = 0x991;
        ctx.tunnel_update(&dl);
        let g0 = ctx.dl_tunnel_in_bearer(bearer.id).unwrap().generation;
        // The same value, no advance: no new generation.
        ctx.tunnel_update(&ctx.dl_tunnel_in_bearer(bearer.id).unwrap());
        assert_eq!(ctx.dl_tunnel_in_bearer(bearer.id).unwrap().generation, g0);
        // The same value, advanced (a Modify Bearer write): a new one.
        let mut same = ctx.dl_tunnel_in_bearer(bearer.id).unwrap();
        same.generation = same.generation.wrapping_add(1);
        ctx.tunnel_update(&same);
        assert_eq!(
            ctx.dl_tunnel_in_bearer(bearer.id).unwrap().generation,
            g0 + 1
        );
        ctx.ue_remove(ue.id);
    }

    #[test]
    fn a_refusal_does_not_undo_a_newer_endpoint() {
        let _ambient = crate::pfcp_path::process_state_test_guard_blocking();
        let ctx = sgwc_self();
        let ue = ctx.ue_add(b"001010937000002").expect("ue");
        let sess = ctx.sess_add(ue.id, "internet").expect("sess");
        let mut bearer = ctx.bearer_add(sess.id).expect("bearer");
        bearer.ebi = 5;
        ctx.bearer_update(&bearer);
        let write = |teid: u32| {
            let mut dl = ctx.dl_tunnel_in_bearer(bearer.id).expect("a DL tunnel");
            dl.remote_teid = teid;
            ctx.tunnel_update(&dl);
            ctx.dl_tunnel_in_bearer(bearer.id).unwrap().generation
        };
        let park = |written: u64| {
            park_modify_bearer(PendingModifyBearer {
                peer: "127.0.0.1:2123".parse().unwrap(),
                seq: 0x937,
                mme_teid: 1,
                waiting: [(
                    sess.id,
                    vec![SwitchedBearer {
                        bearer_id: bearer.id,
                        ebi: 5,
                        previous: Some((0x1111, Default::default())),
                        written,
                    }],
                )]
                .into_iter()
                .collect(),
                modified: Vec::new(),
                marked_for_removal: Vec::new(),
            })
        };
        // Still ours: rolled back.
        let g = write(0x2222);
        let join = park(g);
        modify_bearer_session_done(join, sess.id, Some(gtp_cause::SYSTEM_FAILURE));
        assert_eq!(
            ctx.dl_tunnel_in_bearer(bearer.id).unwrap().remote_teid,
            0x1111
        );
        // A later writer, even one that puts the same TEID back (A-B-A): left
        // alone, because the generation moved (#987 review).
        let g = write(0x2222);
        let _ = write(0x3333);
        let _ = write(0x2222);
        let join = park(g);
        modify_bearer_session_done(join, sess.id, Some(gtp_cause::SYSTEM_FAILURE));
        assert_eq!(
            ctx.dl_tunnel_in_bearer(bearer.id).unwrap().remote_teid,
            0x2222,
            "the newer writer's endpoint stays"
        );
        ctx.ue_remove(ue.id);
    }
}

/// #2288 (R48 on #2290): the copy-then-write-back races in the SGW-C, each made
/// deterministic. A race point runs a competing writer exactly where the old code held
/// its copy (after the lookup, before the write); the in-place `*_modify` writes see
/// it, where a copy written back would overwrite it or bring back what it removed.
#[cfg(test)]
mod copy_write_back_race_tests {
    use super::*;
    use crate::context::{on_race_point, IpAddr};

    fn ip(last: u8) -> IpAddr {
        IpAddr {
            ipv4: Some(std::net::Ipv4Addr::new(10, 22, 88, last)),
            ipv6: None,
        }
    }

    type Endpoint = (u32, Option<std::net::Ipv4Addr>, Option<std::net::Ipv6Addr>);

    fn endpoint(bearer_id: u64) -> Endpoint {
        let dl = sgwc_self()
            .dl_tunnel_in_bearer(bearer_id)
            .expect("a DL tunnel");
        (dl.remote_teid, dl.remote_ip.ipv4, dl.remote_ip.ipv6)
    }

    fn at(teid: u32, last: u8) -> Endpoint {
        let ip = ip(last);
        (teid, ip.ipv4, ip.ipv6)
    }

    /// R48 MAJOR 1: a Modify Bearer refused by the SGW-U rolls its endpoint back only
    /// while the tunnel still holds its write. A newer Modify Bearer landing between
    /// the rollback's lookup and its write keeps its endpoint.
    ///
    /// Revert-verified: with the generation checked on a copy taken at the lookup and
    /// the copy written back, the newer endpoint is overwritten with the old one.
    #[test]
    fn a_rollback_never_overwrites_a_newer_modify_bearer() {
        let _ambient = crate::pfcp_path::process_state_test_guard_blocking();
        crate::context::clear_race_points();
        let ctx = sgwc_self();
        let ue = ctx.ue_add(b"001010228800001").expect("ue");
        let sess = ctx.sess_add(ue.id, "internet").expect("sess");
        let bearer = ctx.bearer_add(sess.id).expect("bearer");
        ctx.bearer_modify(bearer.id, |b| b.ebi = 5);
        let (previous, written) =
            crate::gtp_path::write_modify_bearer_endpoint(bearer.id, 0x1111, ip(1));
        let join = park_modify_bearer(PendingModifyBearer {
            peer: "127.0.0.1:2123".parse().unwrap(),
            seq: 0x2288,
            mme_teid: 1,
            waiting: [(
                sess.id,
                vec![SwitchedBearer {
                    bearer_id: bearer.id,
                    ebi: 5,
                    previous,
                    written,
                }],
            )]
            .into_iter()
            .collect(),
            modified: Vec::new(),
            marked_for_removal: Vec::new(),
        });
        let bearer_id = bearer.id;
        on_race_point("mbr_rollback", move || {
            crate::gtp_path::write_modify_bearer_endpoint(bearer_id, 0x2222, ip(2));
        });
        modify_bearer_session_done(join, sess.id, Some(gtp_cause::SYSTEM_FAILURE));
        assert_eq!(
            endpoint(bearer.id),
            at(0x2222, 2),
            "the newer Modify Bearer's endpoint stays"
        );
        assert_eq!(
            crate::context::race_points_pending(),
            0,
            "the race point was reached"
        );
        ctx.ue_remove(ue.id);
    }

    /// R48 MAJOR 2: a Modify Bearer writes the eNB's TEID and address together. A
    /// release landing just before the write leaves this request's full endpoint,
    /// never a mix of the release's TEID 0 and this request's address.
    ///
    /// Revert-verified: with the TEID written first and the address written from a
    /// fresh copy after the release, the tunnel holds TEID 0 with the new address.
    #[test]
    fn a_modify_bearer_writes_its_teid_and_address_together() {
        let _ambient = crate::pfcp_path::process_state_test_guard_blocking();
        crate::context::clear_race_points();
        let ctx = sgwc_self();
        let ue = ctx.ue_add(b"001010228800002").expect("ue");
        let sess = ctx.sess_add(ue.id, "internet").expect("sess");
        let bearer = ctx.bearer_add(sess.id).expect("bearer");
        let _ = crate::gtp_path::write_modify_bearer_endpoint(bearer.id, 0x1111, ip(1));
        let dl_id = ctx.dl_tunnel_in_bearer(bearer.id).expect("DL").id;
        on_race_point("mbr_write", move || {
            sgwc_self().tunnel_modify(dl_id, |t| {
                t.remote_teid = 0;
                t.remote_ip = IpAddr::default();
            });
        });
        let (_, written) = crate::gtp_path::write_modify_bearer_endpoint(bearer.id, 0x3333, ip(3));
        assert_eq!(
            endpoint(bearer.id),
            at(0x3333, 3),
            "one consistent endpoint"
        );
        assert_eq!(
            ctx.dl_tunnel_in_bearer(bearer.id).unwrap().generation,
            written,
            "the generation returned is the one the write left"
        );
        assert_eq!(
            crate::context::race_points_pending(),
            0,
            "the race point was reached"
        );
        ctx.ue_remove(ue.id);
    }

    /// R48 MAJOR 3: releasing the S1-U bearers changes the tunnels in place. A tunnel
    /// removed while the release was underway stays removed.
    ///
    /// Revert-verified: with the release writing back the copy it looked up, the
    /// removed tunnel is back.
    #[test]
    fn releasing_s1u_never_brings_back_a_removed_tunnel() {
        let _ambient = crate::pfcp_path::process_state_test_guard_blocking();
        crate::context::clear_race_points();
        let ctx = sgwc_self();
        let ue = ctx.ue_add(b"001010228800003").expect("ue");
        let sess = ctx.sess_add(ue.id, "internet").expect("sess");
        let bearer = ctx.bearer_add(sess.id).expect("bearer");
        let _ = crate::gtp_path::write_modify_bearer_endpoint(bearer.id, 0x1111, ip(1));
        let dl_id = ctx.dl_tunnel_in_bearer(bearer.id).expect("DL").id;
        on_race_point("release_s1u", move || {
            sgwc_self().tunnel_remove(dl_id);
        });
        let ue = ctx.ue_find_by_id(ue.id).expect("ue");
        let _ = crate::gtp_path::release_s1u_bearers(&ue, 0x2288);
        assert!(
            ctx.tunnel_find_by_id(dl_id).is_none(),
            "the removed tunnel is not resurrected"
        );
        assert_eq!(
            crate::context::race_points_pending(),
            0,
            "the race point was reached"
        );
        ctx.ue_remove(ue.id);
    }

    /// R48 MAJOR 4: the PFCP Session Establishment Response and the S5/S8 Create
    /// Session Response each set one session field in place. A session a concurrent
    /// Delete Session removed after the caller's snapshot stays removed, and the
    /// response is answered as for no context.
    ///
    /// Revert-verified: with the snapshot written back, the session is resurrected.
    #[test]
    fn a_response_never_resurrects_a_deleted_session() {
        let _ambient = crate::pfcp_path::process_state_test_guard_blocking();
        crate::context::clear_race_points();
        let ctx = sgwc_self();
        let ue = ctx.ue_add(b"001010228800004").expect("ue");
        for point in ["sess_sgwu_seid", "sess_pgw_s5c_teid"] {
            let sess = ctx.sess_add(ue.id, "internet").expect("sess");
            let snapshot = ctx.sess_find_by_id(sess.id).expect("snapshot");
            let sess_id = sess.id;
            on_race_point(point, move || {
                sgwc_self().sess_remove(sess_id);
            });
            let no_context = if point == "sess_sgwu_seid" {
                matches!(
                    crate::sxa_handler::handle_session_establishment_response(
                        Some(&snapshot),
                        0,
                        crate::sxa_handler::pfcp_cause::REQUEST_ACCEPTED,
                        0x5e1d,
                    ),
                    crate::sxa_handler::HandlerResult::Error(gtp_cause::CONTEXT_NOT_FOUND)
                )
            } else {
                matches!(
                    crate::s5c_handler::handle_create_session_response(
                        Some(&snapshot),
                        0,
                        &[],
                        gtp_cause::REQUEST_ACCEPTED,
                        0x5c,
                        0x5d,
                        IpAddr::default(),
                    ),
                    crate::s5c_handler::HandlerResult::Error(gtp_cause::CONTEXT_NOT_FOUND)
                )
            };
            assert!(
                ctx.sess_find_by_id(sess_id).is_none(),
                "{point}: the deleted session is not resurrected"
            );
            assert!(no_context, "{point}: answered as for no context");
        }
        assert_eq!(
            crate::context::race_points_pending(),
            0,
            "the race point was reached"
        );
        ctx.ue_remove(ue.id);
    }
}
