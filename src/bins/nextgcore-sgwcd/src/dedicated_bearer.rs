//! #607 (Create Bearer half): the Serving GW's part of dedicated bearer activation,
//! TS 23.401 §5.4.1 steps 2-3 and 7-8.
//!
//! Before this the SGW-C relayed the PGW's Create Bearer Request to the MME verbatim. The
//! MME was told the PGW's S5/S8-U F-TEID and no S1-U SGW F-TEID, so an eNB would have had
//! nowhere to send the bearer's uplink, and the SGW-U held no rule for the bearer in either
//! direction. An accepting Create Bearer Response was not relayed at all.
//!
//! **The procedure here.**
//! 1. Create Bearer Request from the PGW. For each Bearer Context the SGW-C:
//!    - stores a bearer with EBI 0, its QoS and the PGW's S5/S8-U F-TEID (Table 7.2.3-2,
//!      instance 1);
//!    - allocates its own S1-U and S5/S8-U F-TEIDs and rule ids, as Create Session does;
//!    - installs both directions at the SGW-U: the uplink PDR (Access, on the S1-U
//!      F-TEID) with a FAR to the PGW, and the downlink PDR (Core, on the S5/S8-U F-TEID)
//!      with a FAR that buffers until the eNB's F-TEID is known.
//! 2. When the SGW-U accepts, the request goes to the MME. Each Bearer Context gains the
//!    S1-U SGW F-TEID (instance 0) and keeps the PGW's S5/S8-U F-TEID (instance 1, "sent
//!    on the S11 interface for GTP-based S5/S8"). The Recovery IE is dropped: it is the
//!    PGW's restart counter, not this node's (TS 23.007 §18).
//! 3. The MME's Create Bearer Response (Table 7.2.4-2). For each accepted bearer the EBI
//!    and the S1-U eNodeB F-TEID (instance 0) are recorded and the downlink FAR forwards
//!    to the eNB; each refused one is removed at the SGW-U and here.
//! 4. When the SGW-U confirms, the PGW is answered under its sequence number with the
//!    S5/S8-U SGW F-TEID (instance 2) and the PGW's own (instance 3) of each bearer.
//!
//! A failure anywhere removes what was installed, and the PGW gets a refusal, so it rolls
//! the bearer back too:
//! - the SGW-U refuses: "System failure";
//! - the SGW-U or the MME never answers: "Remote peer not responding";
//! - the request lacks a mandatory or conditional IE: that IE's cause.
//!
//! **Known ceiling.** If the SGW-U refuses the downlink switch after the MME has accepted
//! (step 4), the PGW is told the bearer was not created while the MME holds it. That
//! needs the SGW-U to fail between two modifications it just accepted; it is logged.

use std::collections::{BTreeSet, HashMap};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use bytes::Bytes;
use nextgcore_gtp::v2::header::Gtp2MessageType;
use nextgcore_gtp::v2::{
    Gtp2BearerContextIe, Gtp2CauseIe, Gtp2FTeidIe, Gtp2IeType, Gtp2Message, ProtocolOptions,
};

use crate::context::{sgwc_self, IpAddr as TunnelIp, SgwcSess};
use crate::gtp_path::GtpcServer;
use crate::pfcp_path::{self, S11Continuation};
use crate::s11_build::{self, f_teid_interface};
use crate::s11_handler::gtp_cause;
use crate::sxa_handler::pfcp_modify;

/// One PGW Create Bearer Request this SGW-C is serving.
#[derive(Debug, Clone)]
struct PendingCreateBearer {
    /// The PGW that sent the request, its sequence number and its S5/S8-C TEID.
    pgw_peer: SocketAddr,
    pgw_seq: u32,
    pgw_teid: u32,
    sess_id: u64,
    /// The bearers created for the request's Bearer Contexts, in their order.
    bearer_ids: Vec<u64>,
    /// The PGW's request, which goes on to the MME once the SGW-U holds the rules.
    request: Gtp2Message,
    /// When a Command this node relayed triggered the request (#591): the MME it came
    /// from, the Command's S11 sequence number (which the request then carries) and the
    /// MME's S11 TEID.
    command: Option<(SocketAddr, u32, u32)>,
    /// The S11 leg, once the request is relayed: (MME, S11 sequence number).
    s11: Option<(SocketAddr, u32)>,
    /// The MME's answer: its message cause, and the outcome of each bearer.
    answer: Option<(u8, Vec<(u64, u8, u8)>)>,
    /// The protocol configuration options of the UE in that answer, for the PGW (Table 7.2.4-1).
    options: Option<ProtocolOptions>,
}

/// What `PENDING` guards: the requests being served, by join id, and the keys of
/// those taken out of it whose answer is not cached yet.
#[derive(Default)]
struct Pending {
    requests: HashMap<u64, PendingCreateBearer>,
    /// #2377: the (PGW, sequence number) of each request [`take`] removed from
    /// `requests` and whose answer to the PGW is not in the S11 response cache yet:
    /// recorded in the critical section that takes it, and removed when its
    /// [`Leaving`] is dropped, after the answer is sent (`send_response` caches it
    /// before the socket send). Without it a request was in neither PENDING nor the
    /// cache between the take and the answer, and a retransmission arriving then was
    /// carried out a second time, as #2358 found for HELD. Bounded by `requests`:
    /// only what was taken from it, while it is being answered.
    leaving: Vec<(SocketAddr, u32)>,
}

/// The requests being served. A process-global, like `sgwc_self()`, whose tests it
/// shares the serialisation of (`pfcp_path::process_state_test_guard`).
static PENDING: Mutex<Option<Pending>> = Mutex::new(None);
static NEXT_JOIN: AtomicU64 = AtomicU64::new(1);

fn pending() -> std::sync::MutexGuard<'static, Option<Pending>> {
    PENDING.lock().unwrap_or_else(|e| e.into_inner())
}

fn with_pending<R>(f: impl FnOnce(&mut HashMap<u64, PendingCreateBearer>) -> R) -> R {
    f(&mut pending().get_or_insert_with(Pending::default).requests)
}

/// A request [`take`] removed from PENDING. Its key stays visible to [`in_flight`]
/// until this is dropped; every exit holds it until the PGW is answered (#2377).
struct Leaving(PendingCreateBearer);

impl std::ops::Deref for Leaving {
    type Target = PendingCreateBearer;
    fn deref(&self) -> &PendingCreateBearer {
        &self.0
    }
}

impl Drop for Leaving {
    fn drop(&mut self) {
        let key = (self.0.pgw_peer, self.0.pgw_seq);
        if let Some(p) = pending().as_mut() {
            if let Some(i) = p.leaving.iter().position(|k| *k == key) {
                p.leaving.swap_remove(i);
            }
        }
    }
}

/// Take request `join` out of PENDING, and record its key as leaving in the same
/// critical section (#2377). The caller holds the result until the PGW is answered.
fn take(join: u64) -> Option<Leaving> {
    let taken = {
        let mut guard = pending();
        let p = guard.get_or_insert_with(Pending::default);
        let r = p.requests.remove(&join)?;
        p.leaving.push((r.pgw_peer, r.pgw_seq));
        Leaving(r)
    };
    // #2377: for the tests, between the take and the answer.
    crate::context::race_point("create_bearer_taken");
    Some(taken)
}

/// Whether the PGW's Create Bearer Request (`pgw_peer`, `pgw_seq`) is still being
/// served. A retransmission of it is then discarded (TS 29.274 §7.6): this node's own
/// legs retransmit on their own.
///
/// #2358: HELD is looked at before PENDING. A held request goes from HELD's `list` to
/// its `taken` record in one critical section, and leaves `taken` only once it is in
/// PENDING, held again, or answered. So a request this look misses in HELD is already
/// in PENDING when PENDING is looked at, or its answer is in the S11 response cache;
/// the other order could miss it in both, and carry a retransmission out a second
/// time. The caller looked at the cache before this; on a miss here it looks at the
/// cache again (`gtp_path::handle_datagram`), since an answer cached between the two
/// is in neither HELD nor PENDING.
///
/// #2377: PENDING's exits are kept the same way. A request taken out of PENDING keeps
/// its key in `leaving` until its answer is cached, so missed here, it is cached.
pub(crate) fn in_flight(pgw_peer: SocketAddr, pgw_seq: u32) -> bool {
    let key = (pgw_peer, pgw_seq);
    {
        let holds = held();
        if holds.list.iter().any(|h| h.key() == key) || holds.taken.contains(&key) {
            return true;
        }
    }
    crate::context::race_point("create_bearer_in_flight");
    // #2377: or taken out of PENDING with its answer not cached yet. One critical
    // section, so a request leaving PENDING is found in one or the other.
    pending().as_ref().is_some_and(|p| {
        p.leaving.contains(&key)
            || p.requests
                .values()
                .any(|r| r.pgw_peer == pgw_peer && r.pgw_seq == pgw_seq)
    })
}

/// A Create Bearer Request for a session whose Sxa establishment is still in
/// flight (#1283): it has no SGW-U SEID yet, so its rules cannot be installed; or
/// the SEID is stored but the MME has not had the Create Session Response yet
/// (#2353: the establishment is awaiting its drain).
/// A PGW activating a bearer at attach (TS 23.401 §5.4.1, Annex F) sends it
/// right after its Create Session Response, which can beat the SGW-U's answer.
struct Held {
    sess_id: u64,
    /// The PGW's S5/S8-C TEID, kept for the refusal: the session may be gone.
    pgw_teid: u32,
    msg: Gtp2Message,
    pgw_peer: SocketAddr,
    command: Option<(SocketAddr, u32, u32)>,
    at: std::time::Instant,
}

impl Held {
    /// The request's identity on S5/S8-C: the PGW and its sequence number.
    fn key(&self) -> (SocketAddr, u32) {
        (self.pgw_peer, self.msg.header.sequence_number)
    }
}

/// What `HELD` guards. One lock, so that a request's hold decision and an
/// establishment's drain are one critical section each (#2353).
struct Holds {
    list: Vec<Held>,
    /// #2358: the requests taken out of `list` (by the drain, a refusal, or the
    /// HOLD_MAX pruning) whose next place does not hold them yet: PENDING, `list`
    /// again, or their answer in the S11 response cache. Recorded in the critical
    /// section that takes them, and removed by [`settled`] once that place holds
    /// them. Without it a request was in neither HELD nor PENDING while the drain
    /// carried it out, and a retransmission arriving then was carried out a second
    /// time. Bounded by `list`: only what was taken from it.
    taken: Vec<(SocketAddr, u32)>,
    /// The sessions whose Sxa establishment for a Create Session has been sent and
    /// not yet drained (#2353): from just before the PFCP request leaves until
    /// `on_session_established` drains, `on_session_failed` or
    /// `on_session_unanswered` runs, or the session goes (the sweep). The SGW-U's
    /// SEID is stored before the Create Session Response goes to the MME, so a
    /// request for one of these sessions is held even when the SEID is there; the
    /// drain, after that response, carries it out. Every arm of the establishment's
    /// answer clears its session's mark (#2359), so in normal running these are the
    /// establishments in flight; the sweep bounds them by the sessions there are.
    awaiting_drain: BTreeSet<u64>,
}

impl Holds {
    /// Take the held requests `which` selects out of `list`, and record each in
    /// `taken` in the same critical section (#2358).
    fn take_out(&mut self, which: impl Fn(&Held) -> bool) -> Vec<Held> {
        let (out, kept): (Vec<_>, Vec<_>) = self.list.drain(..).partition(which);
        self.list = kept;
        self.taken.extend(out.iter().map(Held::key));
        out
    }
}

static HELD: Mutex<Holds> = Mutex::new(Holds {
    list: Vec::new(),
    taken: Vec::new(),
    awaiting_drain: BTreeSet::new(),
});

/// How long a held request may wait for its session's establishment: well
/// within the PGW's S5/S8 transaction.
const HOLD_MAX: std::time::Duration = std::time::Duration::from_secs(10);

/// At most this many Create Bearer Requests are held for one session (#2360): as
/// many as there are EPS bearer identities (1 to 15, TS 24.301 §9.3.2). Each request
/// asks for at least one bearer, and the session's default bearer already has an
/// identity, so a PGW with more requests in flight for one PDN connection is asking
/// for bearers the UE cannot have.
const HOLD_PER_SESSION: usize = 15;

/// At most this many are held in all (#2360): a bound of its own, the size of
/// `ABANDONED_S5C_CAP` (the abandoned Creates, the other list S5/S8 fills). It does
/// not follow the session limit (set at startup since #2376, from `global.max.ue`),
/// though the two are equal by default. Each entry holds a copy of its request, and each
/// hold walks the list to prune expired entries.
const HOLD_TOTAL: usize = 4096;

/// Create Bearer Requests refused at once at `HOLD_PER_SESSION` or `HOLD_TOTAL`
/// (#2360 review R1, m4): "No resources available", or "Context not found" for a
/// session gone meanwhile.
pub static HOLD_REFUSED_TOTAL: AtomicU64 = AtomicU64::new(0);

/// At most one warning per this interval for those refusals, however fast a PGW
/// sends; the others are logged at debug.
const HOLD_REFUSED_WARN_EVERY: std::time::Duration = std::time::Duration::from_secs(10);

static HOLD_REFUSED_LAST_WARN: Mutex<Option<std::time::Instant>> = Mutex::new(None);

/// Whether a refusal at the limit, at `now`, is logged at warn: the first, then at
/// most one per [`HOLD_REFUSED_WARN_EVERY`].
fn warn_hold_refused(now: std::time::Instant) -> bool {
    let mut last = HOLD_REFUSED_LAST_WARN
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    due(&mut last, now, HOLD_REFUSED_WARN_EVERY)
}

/// Whether `now` is `every` or more after `last`, or there is no `last`; if so, `now`
/// becomes `last`.
fn due(
    last: &mut Option<std::time::Instant>,
    now: std::time::Instant,
    every: std::time::Duration,
) -> bool {
    if last.is_some_and(|at| now.saturating_duration_since(at) < every) {
        return false;
    }
    *last = Some(now);
    true
}

/// Prometheus lines for this module's counters.
pub(crate) fn render_metrics(out: &mut String) {
    use std::fmt::Write;
    let _ = writeln!(
        out,
        "# HELP sgwc_s5_create_bearer_hold_refused_total Create Bearer Requests for a \
         session being established refused at once, past the held limit\n\
         # TYPE sgwc_s5_create_bearer_hold_refused_total counter\n\
         sgwc_s5_create_bearer_hold_refused_total {}",
        HOLD_REFUSED_TOTAL.load(Ordering::Relaxed)
    );
}

/// Why a Create Bearer Request cannot be held (#2360).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HoldFull {
    /// [`HOLD_PER_SESSION`] are held for its session.
    Session,
    /// [`HOLD_TOTAL`] are held.
    Total,
}

impl std::fmt::Display for HoldFull {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HoldFull::Session => write!(
                f,
                "{HOLD_PER_SESSION} requests are held for it already, the most it can use"
            ),
            HoldFull::Total => write!(
                f,
                "{HOLD_TOTAL} requests are held already, the most this SGW-C holds"
            ),
        }
    }
}

/// Why a Create Bearer Request is held rather than carried out (#2363): the hold
/// decision tells these apart, and its log line says which applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HoldReason {
    /// The SGW-U has not given the session its SEID yet (#1283).
    NoSeid,
    /// The SEID is stored, but the session's Create Session Response has not gone
    /// out: its drain has not run (#2353).
    AwaitingDrain,
    /// The session no longer exists; the sweep refuses the request.
    Gone,
}

impl HoldReason {
    /// The session's state, without what becomes of the request.
    fn state(self) -> &'static str {
        match self {
            HoldReason::NoSeid => "is still being established (no SGW-U SEID yet)",
            HoldReason::AwaitingDrain => {
                "is still being established (SGW-U SEID stored, Create Session Response \
                 not sent yet)"
            }
            HoldReason::Gone => "no longer exists",
        }
    }
}

/// The hold's log line: the state, and for a gone session what settles the request.
impl std::fmt::Display for HoldReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.state())?;
        if *self == HoldReason::Gone {
            f.write_str(" (the sweep refuses the request)")?;
        }
        Ok(())
    }
}

/// The hold decision (#1283, #2353) on `fresh`, the session as it is now: `None` when
/// the request is carried out now, or why it is held.
fn hold_reason(fresh: Option<&SgwcSess>, awaiting_drain: &BTreeSet<u64>) -> Option<HoldReason> {
    match fresh {
        None => Some(HoldReason::Gone),
        Some(s) if s.sgwu_sxa_seid == 0 => Some(HoldReason::NoSeid),
        Some(s) if awaiting_drain.contains(&s.id) => Some(HoldReason::AwaitingDrain),
        Some(_) => None,
    }
}

/// Whether `list` has room for another request held for session `sess_id` (#2360).
fn room_for(list: &[Held], sess_id: u64) -> Result<(), HoldFull> {
    if list.len() >= HOLD_TOTAL {
        return Err(HoldFull::Total);
    }
    if list.iter().filter(|h| h.sess_id == sess_id).count() >= HOLD_PER_SESSION {
        return Err(HoldFull::Session);
    }
    Ok(())
}

fn held() -> std::sync::MutexGuard<'static, Holds> {
    HELD.lock().unwrap_or_else(|e| e.into_inner())
}

/// A PFCP Session Establishment for session `sess_id`'s Create Session is about to
/// be sent (#2353): its Create Bearer Requests wait for `on_session_established`'s
/// drain from now on.
pub(crate) fn establishment_sent(sess_id: u64) {
    held().awaiting_drain.insert(sess_id);
}

/// The establishment `establishment_sent` announced was not sent after all.
pub(crate) fn establishment_not_sent(sess_id: u64) {
    held().awaiting_drain.remove(&sess_id);
}

/// Session `sess_id`'s Sxa establishment succeeded and the MME has its Create
/// Session Response, sent on `server`: its held Create Bearer Requests are carried
/// out now (#1283), on that same server (#2359: before, the drain looked the server
/// up again, and with none it dropped what it had taken, unanswered).
pub(crate) fn on_session_established(server: &GtpcServer, sess_id: u64) {
    let ready: Vec<Held> = {
        let mut holds = held();
        holds.awaiting_drain.remove(&sess_id);
        holds.take_out(|h| h.sess_id == sess_id)
    };
    crate::context::race_point("held_drained");
    for h in ready {
        log::info!(
            "Create Bearer Request from PGW {} (seq {}): session {sess_id} is established; \
             carried out now",
            h.pgw_peer,
            h.msg.header.sequence_number
        );
        on_pgw_request(server, &h.msg, h.pgw_peer, h.command);
        // Pending, held again, or answered now (#2358).
        settled(h.key());
    }
}

/// The request `key`, taken out of `HELD`'s list, is now held by its next place:
/// PENDING, the list again, or the response cache (#2358).
fn settled(key: (SocketAddr, u32)) {
    let mut holds = held();
    if let Some(i) = holds.taken.iter().position(|k| *k == key) {
        holds.taken.swap_remove(i);
    }
}

/// Session `sess_id` failed or went before its establishment completed: its
/// held Create Bearer Requests are refused "Context not found" (#1283).
pub(crate) fn on_session_failed(sess_id: u64) {
    refuse_session(
        sess_id,
        gtp_cause::CONTEXT_NOT_FOUND,
        "was never established",
    );
}

/// Session `sess_id` is established, but its Create Session Response could not be
/// sent to the MME (#2359). The response is cached, so the MME's retransmission of
/// its request is answered and the session is kept; but nothing tells when the MME
/// has it, so a held Create Bearer Request relayed now could reach the MME first
/// (#1283). They are refused "System failure", as a failed S11 relay of one is
/// (`installed`), and the PGW can activate the bearer again later.
///
/// This orders only what is held now: the drain mark is cleared too, so a Create
/// Bearer Request that arrives later, under a new sequence number, is carried out at
/// once and can reach the MME before the cached Create Session Response does (on the
/// MME's retransmission of its request, one T3 later). The #1283 ordering lapses for
/// that T3 (review R1, m1).
pub(crate) fn on_session_unanswered(sess_id: u64) {
    refuse_session(
        sess_id,
        gtp_cause::SYSTEM_FAILURE,
        "is established, but its Create Session Response could not be sent to the MME",
    );
}

/// Forget session `sess_id`'s establishment, and refuse its held requests with
/// `cause`.
fn refuse_session(sess_id: u64, cause: u8, why: &str) {
    let gone: Vec<Held> = {
        let mut holds = held();
        holds.awaiting_drain.remove(&sess_id);
        holds.take_out(|h| h.sess_id == sess_id)
    };
    refuse_held(gone, cause, why);
}

/// Test-only: while set, [`sweep_held`] does nothing, so a test can remove a session
/// whose requests are held without the S11 loop's sweep (every 20 ms) settling them
/// first. Set only under `pfcp_path::ProcessStateGuard`, and cleared by
/// [`clear_for_test`] and by that guard's drop (#2411), so a test that panics with it
/// set does not leave the sweep paused.
#[cfg(test)]
pub(crate) static SWEEP_PAUSED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Settle what nothing else will (#1285 review), from the S11 T3 loop: a held
/// request whose session is gone (a Delete Session or a detach during the
/// establishment), or older than [`HOLD_MAX`], is refused 64.
///
/// A request whose session got its SGW-U SEID is NOT carried out from here:
/// `on_session_established` does that after the S11 Create Session Response, and
/// carrying it out earlier would put the Create Bearer Request ahead of that
/// response at the MME, the ordering #1283 exists for. If the hook never runs,
/// HOLD_MAX refuses it.
///
/// It also forgets the establishment of a session that went without a drain or a
/// failure (#2353), which keeps `awaiting_drain` bounded by the sessions there are.
pub(crate) fn sweep_held() {
    #[cfg(test)]
    if SWEEP_PAUSED.load(Ordering::SeqCst) {
        return;
    }
    let ctx = sgwc_self();
    let gone: Vec<Held> = {
        let mut holds = held();
        if holds.list.is_empty() && holds.awaiting_drain.is_empty() {
            return;
        }
        // #2362: under HELD, so an existence check, not a copy of each session.
        holds.awaiting_drain.retain(|&id| ctx.sess_exists(id));
        holds.take_out(|h| h.at.elapsed() >= HOLD_MAX || !ctx.sess_exists(h.sess_id))
    };
    refuse_held(gone, gtp_cause::CONTEXT_NOT_FOUND, "was never established");
}

/// Make every held request `by` older. Test-only.
#[cfg(test)]
pub(crate) fn age_held_for_test(by: std::time::Duration) {
    for h in held().list.iter_mut() {
        h.at -= by;
    }
}

/// The number of held requests (tests).
#[cfg(test)]
pub(crate) fn held_count() -> usize {
    held().list.len()
}

/// The number of establishments awaiting their drain (tests).
#[cfg(test)]
pub(crate) fn awaiting_drain_count() -> usize {
    held().awaiting_drain.len()
}

/// The number of requests taken out of the held list and not settled yet (tests).
#[cfg(test)]
pub(crate) fn taken_count() -> usize {
    held().taken.len()
}

/// Refuse requests taken out of `HELD` (`take_out`) with `cause`, because their
/// session `why`, and settle each once its answer is cached (#2358). With no S11
/// server nothing can be answered; they are settled all the same.
fn refuse_held(gone: Vec<Held>, cause: u8, why: &str) {
    let server = server();
    for h in gone {
        crate::context::race_point("held_refused");
        match &server {
            Some(server) => {
                log::warn!(
                    "Create Bearer Request from PGW {} (seq {}): session {} {why}; refused \
                     {cause}",
                    h.pgw_peer,
                    h.msg.header.sequence_number,
                    h.sess_id
                );
                answer_pgw(
                    server,
                    h.pgw_peer,
                    h.msg.header.sequence_number,
                    h.pgw_teid,
                    cause,
                    &[(None, 0, cause)],
                    None,
                );
                fail_command(server, h.command, &h.msg, cause);
            }
            None => log::error!(
                "Create Bearer Request from PGW {} (seq {}): session {} {why}, and with no \
                 S11 server open it cannot be refused",
                h.pgw_peer,
                h.msg.header.sequence_number,
                h.sess_id
            ),
        }
        settled(h.key());
    }
}

/// Whether the S11 Create Bearer Response (`mme_peer`, `s11_seq`) answers a request this
/// module relayed.
pub(crate) fn owns_answer(mme_peer: SocketAddr, s11_seq: u32) -> bool {
    with_pending(|p| p.values().any(|r| r.s11 == Some((mme_peer, s11_seq))))
}

/// The number of requests being served (tests).
#[cfg(test)]
pub(crate) fn pending_count() -> usize {
    with_pending(|p| p.len())
}

/// The number of requests taken out of PENDING and not answered yet (tests).
#[cfg(test)]
pub(crate) fn leaving_count() -> usize {
    pending().as_ref().map_or(0, |p| p.leaving.len())
}

/// A Bearer Context of the PGW's request, as far as this node needs it.
struct RequestedBearer {
    pgw_s5u: Gtp2FTeidIe,
    qos: nextgcore_gtp::v2::Gtp2BearerQosIe,
}

/// The Bearer Contexts (instance 0) of a Create Bearer Request, or the cause it is
/// refused with: TFT and Bearer QoS are mandatory (Table 7.2.3-2), and the S5/S8-U PGW
/// F-TEID is conditional on GTP-based S5/S8, which this is.
fn requested_bearers(msg: &Gtp2Message) -> Result<Vec<RequestedBearer>, u8> {
    let mut out = Vec::new();
    for ie in msg
        .get_ies(Gtp2IeType::BearerContext as u8)
        .into_iter()
        .filter(|ie| ie.instance == 0)
    {
        let bc = Gtp2BearerContextIe::decode(&Bytes::copy_from_slice(&ie.value))
            .map_err(|_| gtp_cause::MANDATORY_IE_INCORRECT)?;
        if bc.get_ie(Gtp2IeType::BearerTft as u8, 0).is_none() {
            return Err(gtp_cause::MANDATORY_IE_MISSING);
        }
        let qos = bc
            .bearer_qos()
            .ok()
            .flatten()
            .ok_or(gtp_cause::MANDATORY_IE_MISSING)?;
        let pgw_s5u = bc
            .fteid(1)
            .ok()
            .flatten()
            .filter(|f| f.ipv4_addr.is_some() || f.ipv6_addr.is_some())
            .ok_or(gtp_cause::CONDITIONAL_IE_MISSING)?;
        out.push(RequestedBearer { pgw_s5u, qos });
    }
    if out.is_empty() {
        return Err(gtp_cause::MANDATORY_IE_MISSING);
    }
    Ok(out)
}

/// A Create Bearer Response to the PGW (TS 29.274 §7.2.4, Table 7.2.4-2): `cause`, and
/// one Bearer Context per `(bearer, ebi, cause)`. An accepted bearer carries the S5/S8-U
/// SGW F-TEID (instance 2) and the PGW's (instance 3). `options` are the UE's.
fn answer_pgw(
    server: &GtpcServer,
    pgw_peer: SocketAddr,
    pgw_seq: u32,
    pgw_teid: u32,
    cause: u8,
    bearers: &[(Option<u64>, u8, u8)],
    options: Option<&ProtocolOptions>,
) {
    let ctx = sgwc_self();
    let mut msg = Gtp2Message::new(nextgcore_gtp::v2::Gtp2Header::new(
        Gtp2MessageType::CreateBearerResponse as u8,
        pgw_teid,
        pgw_seq,
    ));
    msg.add_ie(Gtp2CauseIe::new(cause).to_ie(0));
    for &(bearer_id, ebi, bearer_cause) in bearers {
        let mut bc = Gtp2BearerContextIe::new();
        bc.set_ebi(ebi);
        bc.set_cause(&Gtp2CauseIe::new(bearer_cause));
        if bearer_cause == gtp_cause::REQUEST_ACCEPTED {
            if let Some(id) = bearer_id {
                if let Some(dl) = ctx.dl_tunnel_in_bearer(id) {
                    if let Ok(ft) = s11_build::fteid(
                        f_teid_interface::S5_S8_SGW_GTP_U,
                        dl.local_teid,
                        dl.local_addr,
                        dl.local_addr6,
                    ) {
                        bc.set_fteid(2, &ft);
                    }
                }
                if let Some(ul) = ctx.ul_tunnel_in_bearer(id) {
                    if let Ok(ft) = s11_build::fteid(
                        f_teid_interface::S5_S8_PGW_GTP_U,
                        ul.remote_teid,
                        ul.remote_ip.ipv4,
                        ul.remote_ip.ipv6,
                    ) {
                        bc.set_fteid(3, &ft);
                    }
                }
            }
        }
        msg.add_bearer_context(0, &bc);
    }
    if let Some(options) = options {
        msg.add_ie(options.to_ie());
    }
    log::info!(
        "Create Bearer Response to PGW {pgw_peer} (seq {pgw_seq}, S5-C TEID {pgw_teid:#x}): \
         cause {cause}, bearers {:?}",
        bearers
            .iter()
            .map(|&(_, ebi, c)| (ebi, c))
            .collect::<Vec<_>>()
    );
    if let Err(e) = server.send_response(pgw_peer, &msg) {
        log::error!("Create Bearer Response to PGW {pgw_peer} failed: {e}");
    }
}

/// Refuse the whole request: every Bearer Context gets EBI 0 and `cause`.
fn refuse(server: &GtpcServer, p: &PendingCreateBearer, cause: u8) {
    let bearers: Vec<(Option<u64>, u8, u8)> = p
        .bearer_ids
        .iter()
        .map(|&id| (Some(id), 0, cause))
        .collect();
    answer_pgw(
        server, p.pgw_peer, p.pgw_seq, p.pgw_teid, cause, &bearers, None,
    );
    if p.s11.is_none() {
        fail_command(server, p.command, &p.request, cause);
    }
}

/// The MME's Bearer Resource Command whose triggered Create Bearer Request this node
/// refused before relaying it: answered with a Bearer Resource Failure Indication under
/// the Command's sequence number (TS 29.274 §7.2.6, Table 7.2.6-1: Cause, the Linked
/// EBI and the PTI), as a PGW's own refusal is relayed. Without it the MME's Command
/// would run out its N3 with no answer.
fn fail_command(
    server: &GtpcServer,
    command: Option<(SocketAddr, u32, u32)>,
    request: &Gtp2Message,
    cause: u8,
) {
    let Some((mme_peer, mme_seq, mme_teid)) = command else {
        return;
    };
    let mut bri = Gtp2Message::new(nextgcore_gtp::v2::Gtp2Header::new(
        Gtp2MessageType::BearerResourceFailureIndication as u8,
        mme_teid,
        mme_seq,
    ));
    bri.add_ie(Gtp2CauseIe::new(cause).to_ie(0));
    for ie_type in [Gtp2IeType::Ebi as u8, Gtp2IeType::Pti as u8] {
        if let Some(ie) = request.get_ie(ie_type, 0) {
            bri.add_ie(ie.clone());
        }
    }
    log::info!(
        "Bearer Resource Failure Indication to MME {mme_peer} (seq {mme_seq}): the triggered \
         Create Bearer Request was refused here, cause {cause}"
    );
    if let Err(e) = server.send_response(mme_peer, &bri) {
        log::error!("Bearer Resource Failure Indication to {mme_peer} failed: {e}");
    }
}

/// Remove `bearer_ids` at the SGW-U (best effort: nothing waits for it) and here.
fn remove_bearers(sess_id: u64, bearer_ids: &[u64]) {
    if bearer_ids.is_empty() {
        return;
    }
    let ctx = sgwc_self();
    if let Some(sess) = ctx.sess_find_by_id(sess_id) {
        if let Err(e) = pfcp_path::send_bearer_to_modify_list_gating(
            &sess,
            bearer_ids,
            pfcp_modify::REMOVE,
            S11Continuation::None,
        ) {
            log::warn!("dedicated bearer removal at the SGW-U not sent: {e}");
        }
    }
    for &id in bearer_ids {
        ctx.bearer_remove(id);
    }
}

fn server() -> Option<GtpcServer> {
    crate::gtp_path::s11_server()
}

/// Step 1: the PGW's Create Bearer Request (`msg` from `pgw_peer`).
///
/// `command` is the (MME, S11 sequence) of the Command this request is the triggered
/// message of, when it is one (#591).
pub(crate) fn on_pgw_request(
    server: &GtpcServer,
    msg: &Gtp2Message,
    pgw_peer: SocketAddr,
    command: Option<(SocketAddr, u32, u32)>,
) {
    let ctx = sgwc_self();
    let pgw_seq = msg.header.sequence_number;
    let local_teid = msg.header.teid.unwrap_or(0);
    let refuse_now = |pgw_teid: u32, cause: u8| {
        answer_pgw(
            server,
            pgw_peer,
            pgw_seq,
            pgw_teid,
            cause,
            &[(None, 0, cause)],
            None,
        );
        fail_command(server, command, msg, cause);
    };
    // The S5-C TEID is the low 32 bits of the SEID (see `forward_pgw_bearer_procedure_to_mme`).
    let Some(sess) = ctx.sess_find_by_teid(local_teid) else {
        log::warn!(
            "Create Bearer Request from {pgw_peer} for S5-C TEID {local_teid:#x}: no session"
        );
        // TS 29.274 §7.2.4: "Context not found", to TEID 0 as the session is unknown.
        refuse_now(0, gtp_cause::CONTEXT_NOT_FOUND);
        return;
    };
    let requested = match requested_bearers(msg) {
        Ok(r) => r,
        Err(cause) => {
            log::warn!("Create Bearer Request from {pgw_peer} refused: cause {cause}");
            refuse_now(sess.pgw_s5c_teid, cause);
            return;
        }
    };
    let Some(gtpu_addr) = ctx.gtpu_address() else {
        log::error!("Create Bearer Request: no GTP-U address configured");
        refuse_now(sess.pgw_s5c_teid, gtp_cause::NO_RESOURCES_AVAILABLE);
        return;
    };
    // #1283 (after the request's own checks): a session whose Sxa establishment is
    // still in flight has no SGW-U SEID, so the request is held until it completes,
    // rather than modifying SEID 0. It is carried out by `on_session_established`'s
    // drain, which runs after the MME's Create Session Response, so the Create Bearer
    // Request reaches the MME after that response.
    //
    // #2353: the decision is taken under the HELD lock, on a fresh read of the
    // session, for every request. `sess` is a copy taken before the checks above, and
    // the establishment can move on after it was taken:
    // - the drain can run before this request is in HELD, which left it there until
    //   HOLD_MAX refused it 64 (nightly 48623961822);
    // - the SEID is stored before the Create Session Response is sent, so "SEID
    //   stored" is not "drained": carried out on the SEID alone, its Create Bearer
    //   Request could overtake that response.
    // So it is carried out now only when the session has its SEID and is not awaiting
    // its drain; otherwise it is held. The drain clears `awaiting_drain` and takes the
    // held requests in one critical section, so a request decided here either finds
    // the drain done or is found by it.
    let unestablished = sess.sgwu_sxa_seid == 0;
    crate::context::race_point("create_bearer_hold");
    let (ready, expired, full) = {
        let mut holds = held();
        let fresh = ctx.sess_find_by_id(sess.id);
        match hold_reason(fresh.as_ref(), &holds.awaiting_drain) {
            None => (fresh, Vec::new(), None),
            // Still being established, or gone: held. If it went, the sweep refuses
            // the request.
            Some(reason) => {
                let old = holds.take_out(|h| h.at.elapsed() >= HOLD_MAX);
                // #2360: within the limits, after what expired is out.
                let full = room_for(&holds.list, sess.id).err();
                if full.is_none() {
                    // Logged under the lock, so it precedes the drain's "carried out
                    // now". #2363: with the case that applied.
                    log::info!(
                        "Create Bearer Request from {pgw_peer} (seq {pgw_seq}): session {} \
                         {reason}; held",
                        sess.id
                    );
                    holds.list.push(Held {
                        sess_id: sess.id,
                        pgw_teid: sess.pgw_s5c_teid,
                        msg: msg.clone(),
                        pgw_peer,
                        command,
                        at: std::time::Instant::now(),
                    });
                }
                (None, old, full.map(|full| (reason, full)))
            }
        }
    };
    refuse_held(
        expired,
        gtp_cause::CONTEXT_NOT_FOUND,
        "was never established",
    );
    if let Some((reason, full)) = full {
        // TS 29.274 §8.4: "No resources available", the temporary unavailability of
        // the resources to process the request (and §12.3.13: a reject rather than a
        // drop), as when no bearer can be added below. The requests already held are
        // kept: a flood does not push them out. A session gone meanwhile gets "Context
        // not found" instead (#2363 review R1, m3): what the sweep gives a request held
        // for it, and the cause of its refusal; the limit only makes it now. Counted,
        // and warned of at most once per HOLD_REFUSED_WARN_EVERY.
        let cause = if reason == HoldReason::Gone {
            gtp_cause::CONTEXT_NOT_FOUND
        } else {
            gtp_cause::NO_RESOURCES_AVAILABLE
        };
        let total = HOLD_REFUSED_TOTAL.fetch_add(1, Ordering::Relaxed) + 1;
        let level = if warn_hold_refused(std::time::Instant::now()) {
            log::Level::Warn
        } else {
            log::Level::Debug
        };
        log::log!(
            level,
            "Create Bearer Request from {pgw_peer} (seq {pgw_seq}): session {} {}, and \
             {full}; refused {cause} ({total} refused at the limit so far, \
             sgwc_s5_create_bearer_hold_refused_total)",
            sess.id,
            reason.state()
        );
        refuse_now(sess.pgw_s5c_teid, cause);
        return;
    }
    let Some(sess) = ready else {
        return;
    };
    if unestablished {
        log::info!(
            "Create Bearer Request from {pgw_peer} (seq {pgw_seq}): session {} was established \
             meanwhile; carried out now",
            sess.id
        );
    }

    let mut bearer_ids = Vec::new();
    for r in &requested {
        let Some(mut bearer) = ctx.bearer_add(sess.id) else {
            remove_bearers_locally(&bearer_ids);
            refuse_now(sess.pgw_s5c_teid, gtp_cause::NO_RESOURCES_AVAILABLE);
            return;
        };
        bearer.ebi = 0;
        bearer.qci = r.qos.qci;
        bearer.arp_priority_level = r.qos.pl;
        bearer.arp_pci = r.qos.pci;
        bearer.arp_pvi = r.qos.pvi;
        // As Create Session stores them: the wire values.
        bearer.mbr_ul = r.qos.mbr_ul;
        bearer.mbr_dl = r.qos.mbr_dl;
        bearer.gbr_ul = r.qos.gbr_ul;
        bearer.gbr_dl = r.qos.gbr_dl;
        // In place (#2288): the store's entry, not a copy written back.
        ctx.bearer_modify(bearer.id, |b| {
            b.ebi = bearer.ebi;
            b.qci = bearer.qci;
            b.arp_priority_level = bearer.arp_priority_level;
            b.arp_pci = bearer.arp_pci;
            b.arp_pvi = bearer.arp_pvi;
            b.mbr_ul = bearer.mbr_ul;
            b.mbr_dl = bearer.mbr_dl;
            b.gbr_ul = bearer.gbr_ul;
            b.gbr_dl = bearer.gbr_dl;
        });
        for tunnel in [
            ctx.dl_tunnel_in_bearer(bearer.id),
            ctx.ul_tunnel_in_bearer(bearer.id),
        ]
        .into_iter()
        .flatten()
        {
            let (teid, pdr, far) = (ctx.next_gtpu_teid(), ctx.next_pdr_id(), ctx.next_far_id());
            ctx.tunnel_modify(tunnel.id, |t| {
                t.local_teid = teid;
                t.pdr_id = Some(pdr);
                t.far_id = Some(far);
                t.local_addr = Some(gtpu_addr);
            });
        }
        // The uplink forwards to the PGW's S5/S8-U F-TEID. The downlink has no endpoint
        // yet, so its FAR buffers (`sxa_build::apply_action_for`).
        if let Some(ul) = ctx.ul_tunnel_in_bearer(bearer.id) {
            ctx.tunnel_modify(ul.id, |ul| {
                ul.remote_teid = r.pgw_s5u.teid;
                ul.remote_ip = TunnelIp {
                    ipv4: r.pgw_s5u.ipv4_addr.map(std::net::Ipv4Addr::from),
                    ipv6: r.pgw_s5u.ipv6_addr.map(std::net::Ipv6Addr::from),
                };
            });
        }
        bearer_ids.push(bearer.id);
    }

    let join = NEXT_JOIN.fetch_add(1, Ordering::SeqCst);
    let pending = PendingCreateBearer {
        pgw_peer,
        pgw_seq,
        pgw_teid: sess.pgw_s5c_teid,
        sess_id: sess.id,
        bearer_ids: bearer_ids.clone(),
        request: msg.clone(),
        command,
        s11: None,
        answer: None,
        options: None,
    };
    with_pending(|p| p.insert(join, pending.clone()));
    log::info!(
        "Create Bearer Request from PGW {pgw_peer} (seq {pgw_seq}): {} dedicated bearer(s) for \
         session {}; installing them at the SGW-U",
        bearer_ids.len(),
        sess.id
    );
    if let Err(e) = pfcp_path::send_bearer_to_modify_list_gating(
        &sess,
        &bearer_ids,
        pfcp_modify::CREATE,
        S11Continuation::CreateBearer { join },
    ) {
        log::error!("Create Bearer Request: the SGW-U rules were not sent: {e}");
        let _leaving = take(join);
        remove_bearers_locally(&bearer_ids);
        refuse(server, &pending, gtp_cause::NO_RESOURCES_AVAILABLE);
    }
}

fn remove_bearers_locally(bearer_ids: &[u64]) {
    let ctx = sgwc_self();
    for &id in bearer_ids {
        ctx.bearer_remove(id);
    }
}

/// Step 2: the SGW-U answered the install (`refused`: the cause it is refused with, or
/// `None` when accepted). On acceptance the request goes on to the MME.
pub(crate) fn installed(join: u64, refused: Option<u8>) {
    let Some(server) = server() else {
        // #2377: taken all the same, so the request does not stay in PENDING (where
        // it would discard every retransmission) with its bearers installed.
        log::error!("S11 server not open: Create Bearer {join} cannot continue");
        if let Some(p) = take(join) {
            remove_bearers(p.sess_id, &p.bearer_ids);
        }
        return;
    };
    let Some(mut p) = with_pending(|m| m.get(&join).cloned()) else {
        return;
    };
    if let Some(cause) = refused {
        log::error!(
            "Create Bearer Request from PGW {}: the SGW-U did not install the bearers (cause \
             {cause}); refused",
            p.pgw_peer
        );
        let _leaving = take(join);
        remove_bearers(p.sess_id, &p.bearer_ids);
        refuse(&server, &p, cause);
        return;
    }
    let ctx = sgwc_self();
    let ue = ctx
        .sess_find_by_id(p.sess_id)
        .and_then(|s| ctx.ue_find_by_id(s.sgwc_ue_id));
    let mme = p
        .command
        .map(|(peer, _, _)| peer)
        .or(ue.as_ref().and_then(|u| u.mme_addr));
    let (Some(ue), Some(mme_peer)) = (ue, mme) else {
        log::warn!("Create Bearer Request: no MME is recorded for the UE; refused");
        let _leaving = take(join);
        remove_bearers(p.sess_id, &p.bearer_ids);
        refuse(&server, &p, gtp_cause::CONTEXT_NOT_FOUND);
        return;
    };

    // The S11 request: the PGW's, re-addressed, with each Bearer Context's S1-U SGW
    // F-TEID added at instance 0.
    let mut relayed = p.request.clone();
    relayed.header.teid = Some(ue.mme_s11_teid);
    let seq = match p.command {
        Some((_, mme_seq, _)) => mme_seq,
        None => server.alloc_sequence_to(mme_peer),
    };
    relayed.header.sequence_number = seq;
    let originals: Vec<Gtp2BearerContextIe> = relayed
        .get_ies(Gtp2IeType::BearerContext as u8)
        .into_iter()
        .filter(|ie| ie.instance == 0)
        .filter_map(|ie| Gtp2BearerContextIe::decode(&Bytes::copy_from_slice(&ie.value)).ok())
        .collect();
    relayed.ies.retain(|ie| {
        !(ie.ie_type == Gtp2IeType::BearerContext as u8 && ie.instance == 0)
            && ie.ie_type != Gtp2IeType::Recovery as u8
    });
    for (mut bc, &bearer_id) in originals.into_iter().zip(p.bearer_ids.iter()) {
        bc.ies
            .retain(|ie| !(ie.ie_type == Gtp2IeType::FTeid as u8 && ie.instance == 0));
        if let Some(ul) = ctx.ul_tunnel_in_bearer(bearer_id) {
            if let Ok(ft) = s11_build::fteid(
                f_teid_interface::S1_U_SGW_GTP_U,
                ul.local_teid,
                ul.local_addr,
                ul.local_addr6,
            ) {
                bc.set_fteid(0, &ft);
            }
        }
        relayed.add_bearer_context(0, &bc);
    }

    p.s11 = Some((mme_peer, seq));
    with_pending(|m| m.insert(join, p.clone()));
    log::info!(
        "Relaying Create Bearer Request from PGW {} to MME {mme_peer} (S11 TEID {:#x}, seq \
         {seq}) with the S1-U SGW F-TEID of {} bearer(s)",
        p.pgw_peer,
        ue.mme_s11_teid,
        p.bearer_ids.len()
    );
    if let Err(e) = server.send_request(mme_peer, &relayed, p.sess_id) {
        log::error!("Create Bearer Request relay to MME {mme_peer} failed: {e}");
        let _leaving = take(join);
        remove_bearers(p.sess_id, &p.bearer_ids);
        refuse(&server, &p, gtp_cause::SYSTEM_FAILURE);
    }
}

/// Step 3: the MME's Create Bearer Response (`msg` from `mme_peer`), already matched to
/// its S11 transaction.
pub(crate) fn on_mme_answer(server: &GtpcServer, msg: &Gtp2Message, mme_peer: SocketAddr) {
    let seq = msg.header.sequence_number;
    let Some((join, mut p)) = with_pending(|m| {
        m.iter()
            .find(|(_, r)| r.s11 == Some((mme_peer, seq)))
            .map(|(j, r)| (*j, r.clone()))
    }) else {
        return;
    };
    p.options = ProtocolOptions::of(msg);
    let ctx = sgwc_self();
    let cause = msg
        .get_ie(Gtp2IeType::Cause as u8, 0)
        .and_then(|ie| ie.value.first().copied())
        .unwrap_or(gtp_cause::MANDATORY_IE_MISSING);
    let message_accepts = matches!(
        cause,
        gtp_cause::REQUEST_ACCEPTED | gtp_cause::REQUEST_ACCEPTED_PARTIALLY
    );
    let answered: Vec<Gtp2BearerContextIe> = msg
        .get_ies(Gtp2IeType::BearerContext as u8)
        .into_iter()
        .filter(|ie| ie.instance == 0)
        .filter_map(|ie| Gtp2BearerContextIe::decode(&Bytes::copy_from_slice(&ie.value)).ok())
        .collect();

    // Each of this request's bearers, matched to its answer by the S1-U SGW F-TEID the MME
    // echoes (instance 1), else by position.
    let mut outcomes: Vec<(u64, u8, u8)> = Vec::new();
    let mut accepted = Vec::new();
    let mut refused = Vec::new();
    for (n, &bearer_id) in p.bearer_ids.iter().enumerate() {
        let ul_teid = ctx.ul_tunnel_in_bearer(bearer_id).map(|t| t.local_teid);
        let bc = answered
            .iter()
            .find(|bc| {
                bc.fteid(1)
                    .ok()
                    .flatten()
                    .is_some_and(|f| Some(f.teid) == ul_teid)
            })
            .or_else(|| answered.get(n));
        let ebi = bc.and_then(|bc| bc.ebi().ok()).unwrap_or(0);
        let bearer_cause = bc
            .and_then(|bc| bc.cause().ok().flatten())
            .map(|c| c.cause)
            .unwrap_or(cause);
        let enb = bc.and_then(|bc| bc.fteid(0).ok().flatten());
        let ebi_free = ctx
            .bearer_find_by_sess_ebi(p.sess_id, ebi)
            .is_none_or(|b| b.id == bearer_id);
        match enb {
            Some(enb)
                if message_accepts
                    && bearer_cause == gtp_cause::REQUEST_ACCEPTED
                    && (5..=15).contains(&ebi)
                    && ebi_free =>
            {
                ctx.bearer_modify(bearer_id, |b| b.ebi = ebi);
                if let Some(dl) = ctx.dl_tunnel_in_bearer(bearer_id) {
                    ctx.tunnel_modify(dl.id, |dl| {
                        dl.remote_teid = enb.teid;
                        dl.remote_ip = TunnelIp {
                            ipv4: enb.ipv4_addr.map(std::net::Ipv4Addr::from),
                            ipv6: enb.ipv6_addr.map(std::net::Ipv6Addr::from),
                        };
                    });
                }
                outcomes.push((bearer_id, ebi, gtp_cause::REQUEST_ACCEPTED));
                accepted.push(bearer_id);
            }
            _ => {
                let c = if bearer_cause == gtp_cause::REQUEST_ACCEPTED {
                    // Accepted without what makes it usable: no eNB F-TEID, or an EBI
                    // that is not a free EPS bearer identity of the PDN connection.
                    gtp_cause::MANDATORY_IE_INCORRECT
                } else {
                    bearer_cause
                };
                outcomes.push((bearer_id, ebi, c));
                refused.push(bearer_id);
            }
        }
    }
    log::info!(
        "Create Bearer Response from MME {mme_peer} (seq {seq}): cause {cause}, {} accepted, {} \
         refused",
        accepted.len(),
        refused.len()
    );
    remove_bearers(p.sess_id, &refused);

    let pgw_cause = match (accepted.is_empty(), refused.is_empty()) {
        (true, _) if message_accepts => gtp_cause::REQUEST_REJECTED_REASON_NOT_SPECIFIED,
        (true, _) => cause,
        (false, true) => gtp_cause::REQUEST_ACCEPTED,
        (false, false) => gtp_cause::REQUEST_ACCEPTED_PARTIALLY,
    };
    if accepted.is_empty() {
        let _leaving = take(join);
        let bearers: Vec<(Option<u64>, u8, u8)> = outcomes
            .iter()
            .map(|&(id, e, c)| (Some(id), e, c))
            .collect();
        answer_pgw(
            server,
            p.pgw_peer,
            p.pgw_seq,
            p.pgw_teid,
            pgw_cause,
            &bearers,
            p.options.as_ref(),
        );
        return;
    }
    p.answer = Some((pgw_cause, outcomes));
    p.bearer_ids = accepted.clone();
    with_pending(|m| m.insert(join, p.clone()));
    let sent = ctx
        .sess_find_by_id(p.sess_id)
        .ok_or_else(|| "no session".to_string())
        .and_then(|sess| {
            pfcp_path::send_bearer_to_modify_list_gating(
                &sess,
                &accepted,
                pfcp_modify::ACTIVATE,
                S11Continuation::CreateBearerAnswer { join },
            )
        });
    if let Err(e) = sent {
        log::error!("Create Bearer: the downlink switch was not sent to the SGW-U: {e}");
        answered_by_sgwu(join, Some(gtp_cause::SYSTEM_FAILURE));
    }
}

/// Step 4: the SGW-U answered the downlink switch (`refused` as for [`installed`]).
pub(crate) fn answered_by_sgwu(join: u64, refused: Option<u8>) {
    // #2377: taken before the server is looked up, so with none the request does not
    // stay in PENDING.
    let Some(p) = take(join) else {
        return;
    };
    let Some(server) = server() else {
        log::error!("S11 server not open: the PGW's Create Bearer Request cannot be answered");
        return;
    };
    let Some((mut cause, mut outcomes)) = p.answer.clone() else {
        return;
    };
    if let Some(c) = refused {
        log::error!(
            "Create Bearer: the SGW-U did not switch the downlink of {} bearer(s) the MME \
             accepted (cause {c}); the PGW is told they were not created, the MME still holds \
             them",
            p.bearer_ids.len()
        );
        remove_bearers(p.sess_id, &p.bearer_ids);
        for o in outcomes.iter_mut() {
            if o.2 == gtp_cause::REQUEST_ACCEPTED {
                o.2 = c;
            }
        }
        if outcomes.iter().all(|o| o.2 != gtp_cause::REQUEST_ACCEPTED) {
            cause = c;
        }
    }
    let bearers: Vec<(Option<u64>, u8, u8)> = outcomes
        .iter()
        .map(|&(id, e, c)| (Some(id), e, c))
        .collect();
    let options = p.options.as_ref();
    answer_pgw(
        &server, p.pgw_peer, p.pgw_seq, p.pgw_teid, cause, &bearers, options,
    );
}

/// The MME never answered the relayed request (S11 N3 ran out): undo it, and tell the
/// PGW so (TS 29.274 §8.4, cause 100 "Remote peer not responding").
pub(crate) fn mme_silent(mme_peer: SocketAddr, s11_seq: u32) {
    let Some(join) = with_pending(|m| {
        m.iter()
            .find(|(_, r)| r.s11 == Some((mme_peer, s11_seq)))
            .map(|(j, _)| *j)
    }) else {
        return;
    };
    let Some(p) = take(join) else {
        return;
    };
    log::error!(
        "Create Bearer Request relayed to MME {mme_peer} (seq {s11_seq}) was never answered; \
         its bearers are removed"
    );
    remove_bearers(p.sess_id, &p.bearer_ids);
    if let Some(server) = server() {
        refuse(&server, &p, gtp_cause::REMOTE_PEER_NOT_RESPONDING);
    }
}

/// Drop every pending and held request. Test-only.
#[cfg(test)]
pub(crate) fn clear_for_test() {
    SWEEP_PAUSED.store(false, Ordering::SeqCst);
    if let Some(p) = pending().as_mut() {
        p.requests.clear();
        p.leaving.clear();
    }
    let mut holds = held();
    holds.list.clear();
    holds.taken.clear();
    holds.awaiting_drain.clear();
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A held request for session `sess_id`.
    fn held_for(sess_id: u64) -> Held {
        Held {
            sess_id,
            pgw_teid: 0,
            msg: Gtp2Message::echo_request(1),
            pgw_peer: "127.0.0.1:2123".parse().unwrap(),
            command: None,
            at: std::time::Instant::now(),
        }
    }

    /// #2411: a test that panics with the sweep paused, holding the process-state
    /// guard, does not leave it paused: the guard's drop clears it.
    #[test]
    fn a_test_that_panics_with_the_sweep_paused_leaves_it_running() {
        let paused_then_panicked = std::thread::spawn(|| {
            let _ambient = crate::pfcp_path::process_state_test_guard_blocking();
            SWEEP_PAUSED.store(true, Ordering::SeqCst);
            panic!("a test failing between the pause and its cleanup");
        })
        .join();
        assert!(paused_then_panicked.is_err(), "the thread panicked");
        let _ambient = crate::pfcp_path::process_state_test_guard_blocking();
        assert!(
            !SWEEP_PAUSED.load(Ordering::SeqCst),
            "the guard's drop resumed the sweep"
        );
    }

    /// #2360 review R1, m4: a flood past the limit is warned of once per
    /// [`HOLD_REFUSED_WARN_EVERY`], the first refusal included.
    #[test]
    fn the_refusals_at_the_limit_are_warned_of_once_per_interval() {
        let every = HOLD_REFUSED_WARN_EVERY;
        let t0 = std::time::Instant::now();
        let mut last = None;
        assert!(due(&mut last, t0, every), "the first");
        assert!(
            !due(&mut last, t0 + every / 2, every),
            "within the interval"
        );
        assert!(!due(
            &mut last,
            t0 + every - std::time::Duration::from_millis(1),
            every
        ));
        assert!(due(&mut last, t0 + every, every), "an interval later");
        assert_eq!(last, Some(t0 + every));
    }

    /// #2360: a session's requests are held up to [`HOLD_PER_SESSION`], and all
    /// requests up to [`HOLD_TOTAL`]; another session's count does not use up a
    /// session's room.
    #[test]
    fn a_hold_is_refused_at_the_session_limit_and_at_the_total_limit() {
        let mut list: Vec<Held> = (0..HOLD_PER_SESSION - 1).map(|_| held_for(1)).collect();
        assert_eq!(room_for(&list, 1), Ok(()), "one short of the session limit");
        list.push(held_for(1));
        assert_eq!(room_for(&list, 1), Err(HoldFull::Session), "at it");
        assert_eq!(room_for(&list, 2), Ok(()), "another session");

        let mut list: Vec<Held> = (0..HOLD_TOTAL as u64 - 1).map(held_for).collect();
        assert_eq!(room_for(&list, u64::MAX), Ok(()), "one short of the total");
        list.push(held_for(u64::MAX - 1));
        assert_eq!(room_for(&list, u64::MAX), Err(HoldFull::Total), "at it");
        // At the total, a session with room of its own is refused all the same.
        assert_eq!(room_for(&list, 1), Err(HoldFull::Total));
    }

    /// #2363: the hold decision's three cases, and the words its log line gives each.
    /// A session with no SEID is held whether or not it is marked (#2361: nothing else
    /// held a request for an unmarked one); one with its SEID and no mark is carried
    /// out.
    #[test]
    fn the_hold_decision_names_the_case_that_applied() {
        let mut sess = SgwcSess::default();
        sess.id = 7;
        let marked = BTreeSet::from([7]);
        let unmarked = BTreeSet::new();
        assert_eq!(hold_reason(Some(&sess), &marked), Some(HoldReason::NoSeid));
        assert_eq!(
            hold_reason(Some(&sess), &unmarked),
            Some(HoldReason::NoSeid)
        );
        sess.sgwu_sxa_seid = 0x5555_0001;
        assert_eq!(
            hold_reason(Some(&sess), &marked),
            Some(HoldReason::AwaitingDrain)
        );
        assert_eq!(hold_reason(Some(&sess), &unmarked), None, "carried out");
        assert_eq!(hold_reason(None, &marked), Some(HoldReason::Gone));
        assert_eq!(hold_reason(None, &unmarked), Some(HoldReason::Gone));

        let words: Vec<String> = [
            HoldReason::NoSeid,
            HoldReason::AwaitingDrain,
            HoldReason::Gone,
        ]
        .iter()
        .map(ToString::to_string)
        .collect();
        assert_ne!(words[0], words[1]);
        assert_ne!(words[1], words[2]);
        assert_ne!(words[0], words[2]);
        assert!(
            !words[2].contains("established"),
            "a gone session is not said to be being established: {}",
            words[2]
        );
        // The refusal at the limit (#2363 review R1, m3): nothing is left to sweep.
        assert_eq!(HoldReason::Gone.state(), "no longer exists");
        assert_eq!(HoldReason::NoSeid.state(), words[0]);
        assert_eq!(HoldReason::AwaitingDrain.state(), words[1]);
    }

    /// #2362: the sweep keeps the drain mark and the held requests of a session that
    /// exists, and forgets the mark and refuses the held requests of one that went.
    /// It now asks whether each exists without copying it; this pins what it decides.
    #[test]
    fn the_sweep_keeps_what_belongs_to_a_session_that_exists_and_settles_the_rest() {
        let _ambient = crate::pfcp_path::process_state_test_guard_blocking();
        clear_for_test();
        // No S11 server: the refusal is only logged, nothing is sent.
        crate::gtp_path::clear_s11_server_for_test();
        let ctx = sgwc_self();
        let ue = ctx.ue_add(b"001012362000002").expect("ue");
        let kept = ctx.sess_add(ue.id, "internet").expect("kept");
        let gone = ctx.sess_add(ue.id, "ims").expect("gone");
        for id in [kept.id, gone.id] {
            establishment_sent(id);
            held().list.push(held_for(id));
        }
        ctx.sess_remove(gone.id);
        sweep_held();
        let (marks, held_for_sessions, taken) = {
            let holds = held();
            (
                holds.awaiting_drain.iter().copied().collect::<Vec<_>>(),
                holds.list.iter().map(|h| h.sess_id).collect::<Vec<_>>(),
                holds.taken.len(),
            )
        };
        clear_for_test();
        ctx.ue_remove(ue.id);
        assert_eq!(marks, vec![kept.id], "the marks left");
        assert_eq!(held_for_sessions, vec![kept.id], "the requests left held");
        assert_eq!(taken, 0, "the refused one is settled");
    }
}
