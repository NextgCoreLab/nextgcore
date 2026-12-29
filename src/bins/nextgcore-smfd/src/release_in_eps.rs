//! The end of a session that is in EPS, by the network (#3760): the PDN GW initiated bearer
//! deactivation of TS 23.401 §5.4.4.1. A UE in EPS gets no PDU SESSION RELEASE COMMAND, and the
//! SGW-C and the MME learn of the end only by the Delete Bearer Request.

use std::net::SocketAddr;
use std::time::Duration;

use crate::context::{smf_self, SmfSess};
use crate::gtp_build::{build_delete_bearer_request, gtp2_message_type, Gtp2Cause};
use crate::policy::gsm_cause::REACTIVATION_REQUESTED;
use crate::Release;

/// How long a move between the systems can hold a release. No specification gives a value: an
/// AMF or an MME that does not end a move must not keep the session.
const MOVE_LIMIT: Duration = Duration::from_secs(10);

#[cfg(test)]
pub(crate) static MOVE_LIMIT_FOR_TEST: std::sync::Mutex<Option<Duration>> =
    std::sync::Mutex::new(None);

fn move_limit() -> Duration {
    #[cfg(test)]
    if let Some(limit) = *MOVE_LIMIT_FOR_TEST.lock().unwrap() {
        return limit;
    }
    MOVE_LIMIT
}

/// Release the session of `sm_context_ref` if it is in EPS now, for the reason in `command`, the
/// PDU SESSION RELEASE COMMAND that its UE would get in 5GS. `false` when it is not in EPS: the
/// caller releases it in 5GS then.
pub(crate) async fn released(sm_context_ref: &str, command: &[u8]) -> bool {
    let id = session_of(sm_context_ref).map(|s| s.id);
    released_as(id, sm_context_ref, command).await
}

/// [`released`] for the session `id` that [`after_move`] gave. `None`: a session restored after a
/// restart has only its binding. It counts as one in 5GS, since an SGW-C learns of the restart by
/// the Recovery IE (TS 23.007).
pub(crate) async fn released_as(id: Option<u64>, sm_context_ref: &str, command: &[u8]) -> bool {
    let Some(sess) = id.and_then(session_now).filter(SmfSess::in_eps) else {
        return false;
    };
    log::info!("ref={sm_context_ref}: the session is in EPS; released there");
    if session_of(sm_context_ref).is_some() {
        crate::record_release(sm_context_ref, command);
        crate::release_context(sm_context_ref, Release::ByNetwork).await;
        return true;
    }
    // A cancelled move from EPS has taken the SM context with it, but not the PDN connection.
    if let Some(request) = Request::new(&sess, reactivation(is_reactivation(command))) {
        request.send().await;
    }
    crate::gtp_handler::delete_pdn_connection_locally(&sess, "the network releases it").await;
    true
}

/// The session of `sm_context_ref`, once a move of it has ended. A move that fails leaves the
/// session where it was, and one that nobody ends holds this for [`MOVE_LIMIT`].
pub(crate) async fn after_move(sm_context_ref: &str) -> Option<u64> {
    let id = session_of(sm_context_ref)?.id;
    let limit = move_limit();
    let deadline = tokio::time::Instant::now() + limit;
    while session_now(id).is_some_and(|s| moves_within(&s, limit)) {
        if tokio::time::Instant::now() >= deadline {
            log::warn!(
                "ref={sm_context_ref}: its move has not ended in {limit:?}; released where it is"
            );
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    Some(id)
}

/// Whether the session is on its way to the other system.
pub(crate) fn is_moving(sess: &SmfSess) -> bool {
    moves_within(sess, move_limit())
}

fn moves_within(sess: &SmfSess, limit: Duration) -> bool {
    match sess.in_eps() {
        true => sess.handover.eps_to_5gs || sess.takeover.is_moving(limit),
        false => {
            sess.asked_for_eps_at.is_some_and(|t| t.elapsed() < limit)
                || sess.takeover.is_moving(limit)
        }
    }
}

fn session_now(id: u64) -> Option<SmfSess> {
    smf_self().read().ok()?.sess_find_by_id(id)
}

/// The session that has this SM context now.
fn session_of(sm_context_ref: &str) -> Option<SmfSess> {
    let ctx = smf_self();
    let found = ctx.read().ok()?.sess_find_by_sm_context_ref(sm_context_ref);
    found
}

/// Whether the UE is to establish the session again.
fn is_reactivation(command: &[u8]) -> bool {
    command.last() == Some(&REACTIVATION_REQUESTED)
}

fn reactivation(is_reactivation: bool) -> Option<Gtp2Cause> {
    is_reactivation.then_some(Gtp2Cause::ReactivationRequested)
}

/// The Delete Bearer Request that ends a PDN connection at its SGW-C (TS 29.274 §7.2.9.2).
#[derive(Debug)]
pub(crate) struct Request {
    peer: SocketAddr,
    message: Vec<u8>,
}

impl Request {
    /// For the session of `sm_context_ref`, if it is in EPS. Taken before the session goes.
    pub(crate) fn of(sm_context_ref: &str) -> Option<Self> {
        let command = crate::lookup_policy_binding(sm_context_ref).and_then(|b| b.release_command);
        let is_reactivation = command.is_some_and(|c| is_reactivation(&c));
        Self::new(&session_of(sm_context_ref)?, reactivation(is_reactivation))
    }

    /// For `sess`, as it was in EPS: the UE has taken it to 5GS (TS 23.502 §4.11.2.3 step 10).
    pub(crate) fn after_move(sess: &SmfSess) -> Option<Self> {
        Self::new(sess, Some(Gtp2Cause::EpsTo5gsMobility))
    }

    fn new(sess: &SmfSess, cause: Option<Gtp2Cause>) -> Option<Self> {
        if !sess.in_eps() {
            return None;
        }
        let ctx = smf_self();
        let default = ctx
            .read()
            .ok()?
            .bearer_find_by_id(*sess.bearer_ids.first()?)?;
        let Some(peer) = crate::eps_bearer::sgw_peer(sess) else {
            log::warn!("session {}: its SGW-C has no known address", sess.id);
            return None;
        };
        let message = build_delete_bearer_request(sess, default.ebi, default.ebi, None, cause);
        Some(Self { peer, message })
    }

    /// The PDN connection ends here whatever the answer is, so nothing waits for it. The S5/S8 server
    /// repeats the request until it has one.
    pub(crate) async fn send(self) {
        let Some(server) = crate::gtp_path::bearer_server() else {
            log::warn!("No S5/S8 server: an SGW-C is not told that its PDN connection ends");
            return;
        };
        let kind = gtp2_message_type::DELETE_BEARER_REQUEST;
        let seq = server.send_request(self.peer, self.message, kind).await;
        log::info!(
            "S5/S8 Delete Bearer Request to {} (seq {seq}): the PDN connection ends",
            self.peer
        );
        crate::context::interleave("sgw_told");
    }
}
