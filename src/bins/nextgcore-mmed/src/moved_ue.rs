//! The PDN connections of a UE that comes from 5GS, on their way to the Serving GW.
//!
//! The old AMF gave the PDN connections. Each one is created at the Serving GW with its own
//! Create Session Request. One without a user plane is given up: nobody would carry its packets.
//!
//! - **Idle mode** (#3703, TS 23.401 §5.3.3.1 steps 8-11, TS 23.502 §4.11.1.3.2 steps 8-14). The
//!   Serving GW tells the PDN GW. The TRACKING AREA UPDATE ACCEPT waits for the answers, at most
//!   [`LIMIT`] after the TAU REQUEST, and names the bearers that have a user plane.
//! - **Handover** (#3706, TS 23.401 §5.5.1.2.2 step 4). The Serving GW only prepares. The target
//!   eNB is asked when all answers are here ([`crate::handover_from_5gs`]).
//!
//! An answer that comes when nobody waits any more (the limit passed, the UE detached or came
//! back on another S1 connection, the handover ended) is a connection that nobody has: it is
//! deleted at the Serving GW and, in idle mode, through it at the PDN GW.

use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use crate::context::{mme_self, MmeContext};
use crate::s11_build::{GtpCreateAction, GtpDeleteAction};
use crate::s11_handler::CreateSessionResponseData;

/// How long after the TAU REQUEST the UE gets its answer at the latest. The UE's T3430 is 15 s
/// (TS 24.301 Table 10.2.1).
pub const LIMIT: Duration = Duration::from_secs(10);

/// What the TAU REQUEST of a UE from 5GS asked for, until the TAU ACCEPT.
#[derive(Debug, Clone, Copy)]
pub struct MovedTau {
    /// The S1 connection the TAU REQUEST came on.
    pub enb_ue_id: u64,
    /// When it came.
    pub received: Instant,
    /// The active flag: the UE wants its user plane with the TAU ACCEPT.
    pub active_flag: bool,
    /// The UE's EPS bearer context status, bit n for EBI n.
    pub bearer_status: Option<u16>,
}

impl MovedTau {
    /// A TAU REQUEST that came now. Test-only.
    #[cfg(test)]
    pub(crate) fn for_test(enb_ue_id: u64) -> Self {
        Self {
            enb_ue_id,
            received: Instant::now(),
            active_flag: false,
            bearer_status: None,
        }
    }

    /// Whether the UE waited too long already.
    pub fn too_late(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.received) >= LIMIT
    }
}

/// What goes on when the Serving GW has answered.
#[derive(Clone, Copy)]
enum Procedure {
    TrackingAreaUpdate {
        tau: MovedTau,
        /// The uplink NAS COUNT of the TAU REQUEST, for K_eNB (TS 33.401 §7.2.6.2). Kept here
        /// since a repeated TAU REQUEST changes the UE's.
        ul_count: u32,
    },
    Handover,
}

/// A UE whose procedure waits for the Serving GW.
struct Waiting {
    procedure: Procedure,
    /// The sessions without an answer.
    unanswered: HashSet<u64>,
}

/// A Create Session Request without an answer. It outlives the session and the UE.
#[derive(Clone)]
struct Asked {
    mme_ue_id: u64,
    imsi: String,
    linked_ebi: u8,
    /// The deletion of a connection that nobody has.
    ends_with: GtpDeleteAction,
    /// The request went out. Before, it waits for the deletion of an older connection.
    sent: bool,
    /// Nobody waits for the answer any more.
    given_up: bool,
}

#[derive(Default)]
struct Book {
    /// By UE.
    waiting: HashMap<u64, Waiting>,
    /// By session.
    asked: HashMap<u64, Asked>,
}

impl Book {
    /// Nobody waits for `mme_ue_id` any more. The sessions that had no answer.
    fn give_up(&mut self, mme_ue_id: u64) -> Option<Waiting> {
        let waiting = self.waiting.remove(&mme_ue_id);
        // Without a request there is no answer to wait for.
        self.asked
            .retain(|_, asked| asked.mme_ue_id != mme_ue_id || asked.sent);
        for asked in self.asked.values_mut() {
            if asked.mme_ue_id == mme_ue_id {
                asked.given_up = true;
            }
        }
        waiting
    }
}

/// Never held while another lock is taken or anything is sent.
fn book() -> MutexGuard<'static, Book> {
    static BOOK: OnceLock<Mutex<Book>> = OnceLock::new();
    BOOK.get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

/// Whether a procedure of `mme_ue_id` waits for the Serving GW or for the HSS.
pub fn waits(mme_ue_id: u64) -> bool {
    book().waiting.contains_key(&mme_ue_id) || crate::moved_subscription::waits(mme_ue_id)
}

/// Whether the answer to a Create Session Request that was given up is still to come for the UE
/// `imsi`. A new PDN connection waits for it: the deletion that follows an accepted one could
/// otherwise reach the Serving GW after the new connection and hit that one.
pub fn late_answer_to_come(imsi: &str) -> bool {
    let book = book();
    let mut asked = book.asked.values();
    asked.any(|a| a.given_up && a.imsi == imsi)
}

/// Create every PDN connection of `mme_ue_id`, which the old AMF gave, at the Serving GW. The
/// UE is answered when all of them have an answer, or at the limit ([`expire`]).
pub fn start(ctx: &MmeContext, mme_ue_id: u64, tau: MovedTau) {
    let Some(mme_ue) = ctx.mme_ue_find_by_id(mme_ue_id) else {
        return;
    };
    let ul_count = mme_ue.ul_count;
    let procedure = Procedure::TrackingAreaUpdate { tau, ul_count };
    create_all(ctx, &mme_ue, tau.enb_ue_id, procedure);
}

/// Prepare every PDN connection of `mme_ue_id`, which the source AMF gave, at the Serving GW.
/// [`crate::handover_from_5gs`] goes on when all of them have an answer, and has the limit.
pub fn prepare(ctx: &MmeContext, mme_ue_id: u64) {
    if let Some(mme_ue) = ctx.mme_ue_find_by_id(mme_ue_id) {
        create_all(ctx, &mme_ue, mme_ue.enb_ue_id, Procedure::Handover);
    }
}

fn create_all(
    ctx: &MmeContext,
    mme_ue: &crate::context::MmeUe,
    enb_ue_id: u64,
    procedure: Procedure,
) {
    let mme_ue_id = mme_ue.id;
    let (action, ends_with) = match procedure {
        Procedure::TrackingAreaUpdate { .. } => (
            GtpCreateAction::TrackingAreaUpdate,
            GtpDeleteAction::NoAction,
        ),
        Procedure::Handover => (
            GtpCreateAction::HandoverFrom5gs,
            GtpDeleteAction::AtServingGwOnly,
        ),
    };
    // All of them before the first request: a fast answer must not look like the last one.
    let asked: Vec<(u64, Asked)> = mme_ue
        .sess_list
        .iter()
        .map(|sess_id| {
            let sess = ctx.sess_find_by_id(*sess_id);
            let asked = Asked {
                mme_ue_id,
                imsi: mme_ue.imsi_bcd.clone(),
                linked_ebi: sess.and_then(|s| ctx.default_ebi(&s)).unwrap_or_default(),
                ends_with,
                sent: false,
                given_up: false,
            };
            (*sess_id, asked)
        })
        .collect();
    let waiting = Waiting {
        procedure,
        unanswered: mme_ue.sess_list.iter().copied().collect(),
    };
    {
        let mut book = book();
        book.asked.extend(asked);
        book.waiting.insert(mme_ue_id, waiting);
    }
    for sess_id in mme_ue.sess_list.iter().copied() {
        // A deletion that is repeated after the new connection could hit that one.
        if crate::gtp_path::defer_create_while_replaced(
            &mme_ue.imsi_bcd,
            mme_ue_id,
            enb_ue_id,
            sess_id,
            action,
        ) {
            continue;
        }
        request_goes_out(sess_id);
        if let Err(e) =
            crate::gtp_path::send_create_session_request(ctx, enb_ue_id, sess_id, action)
        {
            log::error!(
                "UE {mme_ue_id}: a PDN connection from 5GS cannot go to the Serving GW ({e}); it \
                 is given up"
            );
            answered(ctx, sess_id, None);
        }
    }
}

/// The Create Session Request of `sess_id` is about to be sent.
pub fn request_goes_out(sess_id: u64) {
    if let Some(asked) = book().asked.get_mut(&sess_id) {
        asked.sent = true;
    }
}

/// The Serving GW answered the Create Session Request of `sess_id`. `None`: there is no answer
/// (the request could not go out, or its retransmissions ran out).
pub fn answered(ctx: &MmeContext, sess_id: u64, answer: Option<&CreateSessionResponseData>) {
    let accepted = answer.filter(|data| {
        data.cause == nextgcore_gtp::v2::cause::REQUEST_ACCEPTED && data.sgw_s11_teid != 0
    });
    let asked = {
        let mut book = book();
        let Some(asked) = book.asked.get(&sess_id).cloned() else {
            return;
        };
        if !asked.given_up {
            book.asked.remove(&sess_id);
        }
        asked
    };
    if asked.given_up {
        if let Some(data) = accepted {
            log::info!(
                "UE {}: the Serving GW created a PDN connection that nobody waits for; it is \
                 deleted",
                asked.mme_ue_id
            );
            end(ctx, &asked, data.sgw_s11_teid);
        }
        // Only now, so a new PDN connection waits for the answer or for the deletion.
        book().asked.remove(&sess_id);
        crate::gtp_path::send_deferred_creates(ctx, &asked.imsi);
        return;
    }
    let mme_ue_id = asked.mme_ue_id;
    if let Some(data) = accepted {
        crate::s11_handler::store_created_session(ctx, mme_ue_id, data);
        drop_bearers_without_user_plane(ctx, sess_id);
    }
    let default_works = ctx
        .sess_find_by_id(sess_id)
        .is_some_and(|sess| bearer_ebis(ctx, &sess).contains(&asked.linked_ebi));
    if accepted.is_none() || !default_works {
        log::warn!(
            "UE {mme_ue_id}: a PDN connection from 5GS (default bearer {}) has no user plane at \
             the Serving GW (cause {:?}); it is given up",
            asked.linked_ebi,
            answer.map(|data| data.cause)
        );
        remove_session(ctx, mme_ue_id, sess_id);
        // A refusal needs no deletion: the Serving GW did what is to do at the PDN GW.
        if let Some(data) = accepted {
            end(ctx, &asked, data.sgw_s11_teid);
        }
    }
    let done = {
        let mut book = book();
        let last = book.waiting.get_mut(&mme_ue_id).is_some_and(|waiting| {
            waiting.unanswered.remove(&sess_id);
            waiting.unanswered.is_empty()
        });
        last.then(|| book.waiting.remove(&mme_ue_id)).flatten()
    };
    match done.map(|waiting| waiting.procedure) {
        Some(Procedure::TrackingAreaUpdate { tau, ul_count }) => {
            answer_ue(ctx, mme_ue_id, tau, ul_count);
        }
        Some(Procedure::Handover) => crate::handover_from_5gs::serving_gw_is_ready(ctx, mme_ue_id),
        None => {}
    }
}

/// Answer every UE whose TAU REQUEST waited too long with what there is.
pub fn expire(ctx: &MmeContext, now: Instant) {
    crate::moved_subscription::expire(ctx, now);
    let late: Vec<_> = {
        let mut book = book();
        let over: Vec<_> = book
            .waiting
            .iter()
            .filter_map(|(id, waiting)| match waiting.procedure {
                Procedure::TrackingAreaUpdate { tau, ul_count } if tau.too_late(now) => {
                    Some((*id, tau, ul_count))
                }
                _ => None,
            })
            .collect();
        over.into_iter()
            .filter_map(|(id, tau, ul_count)| Some((id, tau, ul_count, book.give_up(id)?)))
            .collect()
    };
    for (mme_ue_id, tau, ul_count, waiting) in late {
        log::warn!(
            "UE {mme_ue_id}: {} PDN connection(s) from 5GS without an answer of the Serving GW \
             after {} s; given up",
            waiting.unanswered.len(),
            LIMIT.as_secs()
        );
        for sess_id in &waiting.unanswered {
            remove_session(ctx, mme_ue_id, *sess_id);
        }
        answer_ue(ctx, mme_ue_id, tau, ul_count);
    }
}

/// The PDN connections of `mme_ue_id` are about to be deleted (a detach): nobody waits any more,
/// and a connection without an answer is deleted when its answer comes.
pub fn stop(ctx: &MmeContext, mme_ue_id: u64) {
    if !std::ptr::eq(ctx, mme_self()) {
        return;
    }
    crate::moved_subscription::forget(mme_ue_id);
    let waiting = book().give_up(mme_ue_id);
    for sess_id in waiting.iter().flat_map(|w| &w.unanswered) {
        remove_session(ctx, mme_ue_id, *sess_id);
    }
}

/// The context of `mme_ue_id` is gone. Called with the UE pool locked.
pub fn forget(mme_ue_id: u64) {
    crate::moved_subscription::forget(mme_ue_id);
    book().give_up(mme_ue_id);
}

/// The old AMF gave the context of a UE that this MME has already, in `mme_ue_id`'s place: the
/// older context goes. A PDN connection that the UE still has is moved, so only one that is not
/// among `connections` (default EBI and PDN GW TEID) is deleted at the gateways. The Serving GW
/// replaces a connection with the same EBI by itself. One that moves under another EBI is deleted
/// at the Serving GW only: the PDN GW has it once.
pub fn replace_older_context(ctx: &MmeContext, mme_ue_id: u64, connections: &[(u8, u32)]) {
    let Some(imsi) = ctx
        .mme_ue_find_by_id(mme_ue_id)
        .map(|ue| ue.imsi_bcd)
        .filter(|imsi| !imsi.is_empty())
    else {
        return;
    };
    let older = ctx.mme_ue_find_by_imsi(&imsi).filter(|id| *id != mme_ue_id);
    if let Some(older) = older {
        // One that waits for the UE of a handover ends as that handover does.
        crate::handover_from_5gs::end_and_send(
            ctx,
            older,
            crate::handover_from_5gs::Why::Cancelled,
        );
    }
    if let Some(older) = older.and_then(|id| ctx.mme_ue_find_by_id(id)) {
        log::info!(
            "UE {mme_ue_id} came from 5GS; its older context {} goes",
            older.id
        );
        stop(ctx, older.id);
        for sess_id in &older.sess_list {
            let Some(sess) = ctx.sess_find_by_id(*sess_id) else {
                continue;
            };
            let ebi = ctx.default_ebi(&sess);
            let is_replaced = connections.iter().any(|(e, _)| Some(*e) == ebi);
            let moves = (connections.iter()).any(|(_, teid)| *teid == sess.pgw_s5c_teid);
            if !is_replaced {
                let action = match moves {
                    true => GtpDeleteAction::AtServingGwOnly,
                    false => GtpDeleteAction::NoAction,
                };
                if let Err(e) = crate::gtp_path::send_delete_session_request(
                    ctx,
                    None,
                    older.sgw_ue_id,
                    *sess_id,
                    action,
                ) {
                    log::warn!("UE {}: Delete Session Request not sent: {e}", older.id);
                }
            }
        }
        crate::network_detach::delete_pdn_connections_locally(ctx, older.id);
        ctx.mme_ue_remove(older.id);
        if let Some(enb_ue) = ctx.enb_ue_find_by_id(older.enb_ue_id) {
            crate::nas_dispatch::release_ue_context(ctx, &enb_ue);
        }
    }
    ctx.mme_ue_set_imsi(mme_ue_id, &imsi);
}

/// Every PDN connection has its answer, or the time is over: the HSS is next, then the UE.
fn answer_ue(ctx: &MmeContext, mme_ue_id: u64, tau: MovedTau, ul_count: u32) {
    let ue = ctx.mme_ue_find_by_id(mme_ue_id);
    let has_connections = ue.is_some_and(|ue| !ue.sess_list.is_empty());
    let held = crate::moved_subscription::Held::Moved { tau, ul_count };
    let held = Some(held).filter(|_| !tau.too_late(Instant::now()));
    if has_connections && crate::moved_subscription::ask(ctx, mme_ue_id, held) {
        return;
    }
    answer_with_what_there_is(ctx, mme_ue_id, tau, ul_count);
}

/// Answer the UE now.
pub(crate) fn answer_with_what_there_is(
    ctx: &MmeContext,
    mme_ue_id: u64,
    tau: MovedTau,
    ul_count: u32,
) {
    let Some(mme_ue) = ctx.mme_ue_find_by_id(mme_ue_id) else {
        return;
    };
    let enb_ue = ctx
        .enb_ue_find_by_id(tau.enb_ue_id)
        .filter(|_| mme_ue.enb_ue_id == tau.enb_ue_id);
    let Some(enb_ue) = enb_ue else {
        // The UE did not hear that it is in EPS, and the AMF gave its context away.
        log::warn!(
            "UE {mme_ue_id}: the S1 connection of its TAU REQUEST is gone; its {} PDN \
             connection(s) from 5GS are deleted",
            mme_ue.sess_list.len()
        );
        if let Err(e) = crate::gtp_path::send_delete_all_sessions(
            ctx,
            None,
            mme_ue_id,
            GtpDeleteAction::NoAction,
        ) {
            log::warn!("UE {mme_ue_id}: Delete Session Requests not all sent: {e}");
        }
        crate::network_detach::delete_pdn_connections_locally(ctx, mme_ue_id);
        ctx.mme_ue_remove(mme_ue_id);
        return;
    };
    crate::nas_dispatch::answer_moved_tau(ctx, &enb_ue, mme_ue_id, tau, ul_count);
}

/// Delete the connection `asked` was for, which exists under `sgw_s11_teid`.
fn end(ctx: &MmeContext, asked: &Asked, sgw_s11_teid: u32) {
    if let Err(e) = crate::gtp_path::delete_unowned_session(
        ctx,
        &asked.imsi,
        sgw_s11_teid,
        asked.linked_ebi,
        asked.ends_with,
    ) {
        log::error!(
            "UE {}: Delete Session Request not sent: {e}; the PDN connection stays at the \
             gateways",
            asked.mme_ue_id
        );
    }
}

fn bearer_ebis(ctx: &MmeContext, sess: &crate::context::MmeSess) -> Vec<u8> {
    let bearers = sess.bearer_list.iter();
    bearers
        .filter_map(|id| ctx.bearer_find_by_id(*id))
        .map(|b| b.ebi)
        .collect()
}

/// The bearers the Serving GW did not create have no S1-U endpoint: they go.
fn drop_bearers_without_user_plane(ctx: &MmeContext, sess_id: u64) {
    let Some(sess) = ctx.sess_find_by_id(sess_id) else {
        return;
    };
    for id in sess.bearer_list {
        let created = ctx
            .bearer_find_by_id(id)
            .is_some_and(|b| b.sgw_s1u_teid != 0);
        if !created {
            ctx.bearer_remove(id);
            if let Some(sess) = ctx.sess_pool.write().unwrap().get_mut(&sess_id) {
                sess.bearer_list.retain(|b| *b != id);
            }
        }
    }
}

/// Remove `sess_id` and its bearers here, without a message to anybody.
fn remove_session(ctx: &MmeContext, mme_ue_id: u64, sess_id: u64) {
    for id in ctx
        .sess_find_by_id(sess_id)
        .iter()
        .flat_map(|s| &s.bearer_list)
    {
        ctx.bearer_remove(*id);
    }
    ctx.sess_remove(sess_id);
    if let Some(ue) = ctx.mme_ue_pool.write().unwrap().get_mut(&mme_ue_id) {
        ue.sess_list.retain(|id| *id != sess_id);
    }
}

/// Nobody waits and no answer is to come. Test-only; callers hold
/// [`crate::gtp_path::S11_TEST_LOCK`].
#[cfg(test)]
pub(crate) fn clear_for_test() {
    *book() = Book::default();
}

#[cfg(test)]
#[path = "moved_ue_tests.rs"]
pub(crate) mod tests;
