//! A changed Session-AMBR or default QoS of a session that is in EPS, or on its way (#3799).
//!
//! In EPS the MME has them, for itself, the eNB and the UE, and gets a change in an Update Bearer
//! Request for the default bearer (TS 23.401 §5.4.2.1, §5.4.3, TS 29.274 §7.2.15), with the mapped
//! 5GS parameters that it changes for the UE (#3811). A UE in EPS gets no PDU SESSION MODIFICATION
//! COMMAND. While the session moves, a change waits for the end of the move, and is told where the
//! session is then. Back in 5GS, the UE and the NG-RAN are told what changed since they last had
//! the session.
//!
//! The UPF has the change already, and keeps it whatever the answer is: a session does not end
//! because an MME refuses the change, and the log says that the MME has the values of before.

use std::time::Duration;

use nextgcore_gtp::v2::{Gtp2BearerQosIe, ProtocolOptions};

use crate::context::{smf_self, Qos, SmfBearer, SmfSess};
use crate::eps_flow_changes::{self, Kept, Wanted};
use crate::eps_iwk;
use crate::gtp_build::{build_update_bearer_request, gtp2_message_type, Gtp2Cause};
use crate::release_in_eps::is_moving;
use crate::session_modification::DefaultQos;

/// The PGW-C asks again after a temporary refusal, "at expiry of the guard timer", and "up to a
/// pre-configured number of times" (TS 23.401 §5.5.1.2.1). No specification gives the values.
const GUARD: Duration = Duration::from_secs(5);
const ATTEMPTS: u32 = 5;

#[cfg(test)]
pub(crate) static GUARD_FOR_TEST: std::sync::Mutex<Option<Duration>> = std::sync::Mutex::new(None);

fn guard() -> Duration {
    #[cfg(test)]
    if let Some(guard) = *GUARD_FOR_TEST.lock().unwrap() {
        return guard;
    }
    GUARD
}

const PAUSE: Duration = Duration::from_millis(50);

/// The part of a session's QoS that an MME has.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct AtMme {
    /// Uplink and downlink, in bit/s.
    ambr: (u64, u64),
    /// That of the default bearer. `None`: the 5QI of the default flow is no QCI.
    qos: Option<Gtp2BearerQosIe>,
}

impl AtMme {
    pub(crate) fn of(qos: &DefaultQos) -> Self {
        let (five_qi, arp) = qos.five_qi_and_arp();
        Self {
            ambr: qos.ambr_ul_dl(),
            qos: crate::eps_transfer::default_bearer_qos(five_qi, arp),
        }
    }

    /// What the MME of `sess` is to have now. An SM context that a cancelled move took with it
    /// leaves the Session-AMBR of the session.
    fn wanted(sess: &SmfSess) -> Self {
        let reference = sess.sm_context_ref.as_deref();
        match reference.and_then(crate::lookup_policy_binding) {
            Some(binding) => Self::of(&DefaultQos::of(&binding)),
            None => Self {
                ambr: (sess.session_ambr.uplink, sess.session_ambr.downlink),
                qos: None,
            },
        }
    }
}

/// What a session keeps of its changes.
#[derive(Debug, Clone, Default)]
pub struct Changes {
    /// What the MME was last given: with the PDN connection, or in an Update Bearer Request that is
    /// not to be sent again, whatever the answer. `None` for one that began in EPS and has had no
    /// change.
    pub(crate) at_mme: Option<AtMme>,
    /// What was in force when the UE and the NG-RAN last had all of it in 5GS, if something
    /// changed since then.
    in_5gs: Option<Box<DefaultQos>>,
    /// The UE did not answer the last command in 5GS, so it gets one also without a change.
    unanswered: bool,
    /// One task at a time tells of the changes, and looks again when there are newer ones.
    count: u64,
    is_told: bool,
    /// Of the bearers of the other QoS flows (#3805).
    pub(crate) flows: Kept,
}

impl Changes {
    /// An MME has been given the PDN connection, and over N26 the `flows` with it.
    pub(crate) fn is_given(&mut self, at_mme: Option<AtMme>, flows: Option<Vec<Wanted>>) {
        self.at_mme = at_mme;
        self.flows = Kept::default();
        self.flows.given = flows;
    }

    /// The session is in 5GS again.
    pub(crate) fn is_back(&mut self) {
        self.flows = Kept::default();
    }
}

#[cfg(test)]
impl Changes {
    pub(crate) fn is_told_for_test(&self) -> bool {
        self.is_told
    }
}

/// The session of `sm_context_ref`, if it is not in 5GS to stay.
fn away(sm_context_ref: &str) -> Option<SmfSess> {
    let ctx = smf_self();
    let sess = ctx.read().ok()?.sess_find_by_sm_context_ref(sm_context_ref);
    sess.filter(|s| s.in_eps() || is_moving(s))
}

pub(crate) fn modify<R>(id: u64, change: impl FnOnce(&mut SmfSess) -> R) -> Option<R> {
    smf_self().read().ok()?.sess_modify(id, change)
}

fn session_now(id: u64) -> Option<SmfSess> {
    smf_self().read().ok()?.sess_find_by_id(id)
}

/// The QoS of the session has changed from `before`. `false` when it is in 5GS, where the caller
/// tells the UE and the NG-RAN.
pub(crate) fn takes(sm_context_ref: &str, before: &DefaultQos) -> bool {
    let Some(sess) = away(sm_context_ref) else {
        return false;
    };
    modify(sess.id, |s| {
        let changes = &mut s.qos_changes;
        changes.in_5gs.get_or_insert_with(|| before.clone().into());
        changes.at_mme.get_or_insert_with(|| AtMme::of(before));
    });
    tell(sess.id);
    true
}

/// Whether the UE and the NG-RAN get nothing in 5GS now.
pub(crate) fn is_away(sm_context_ref: &str) -> bool {
    away(sm_context_ref).is_some()
}

pub(crate) fn is_on_its_way(sm_context_ref: &str) -> bool {
    away(sm_context_ref).is_some_and(|s| is_moving(&s))
}

/// A modification in 5GS that the UE has not answered ends, since the session is in EPS. `before`
/// is what was in force before it, unless the NG-RAN has taken it.
pub(crate) fn unanswered(sm_context_ref: &str, before: Option<DefaultQos>) {
    let now = || crate::lookup_policy_binding(sm_context_ref).map(|b| DefaultQos::of(&b));
    let (Some(sess), Some(before)) = (away(sm_context_ref), before.or_else(now)) else {
        return;
    };
    log::info!("ref={sm_context_ref}: in EPS; the modification of before the move ends");
    modify(sess.id, |s| {
        s.qos_changes.in_5gs = Some(before.into());
        s.qos_changes.unanswered = true;
    });
    // It can be back by now.
    tell(sess.id);
}

/// The session of `sm_context_ref` may be at the end of a move.
pub(crate) fn may_have_moved(sm_context_ref: &str) {
    let ctx = smf_self();
    let found = (ctx.read().ok()).and_then(|c| c.sess_find_by_sm_context_ref(sm_context_ref));
    if let Some(sess) = found {
        tell(sess.id);
        if !crate::qos_monitoring_held_back(sm_context_ref) {
            crate::qos_mon::on_gsm_idle(sm_context_ref);
        }
    }
}

/// Tell those that are to know of the changes of session `id`, where it is.
pub(crate) fn tell(id: u64) {
    let starts = modify(id, |s| {
        let is_away = s.in_eps() || is_moving(s);
        let changes = &mut s.qos_changes;
        changes.count += 1;
        let is_needed = is_away || changes.in_5gs.is_some();
        is_needed && !std::mem::replace(&mut changes.is_told, true)
    });
    if starts == Some(true) {
        tokio::spawn(run(id));
    }
}

async fn run(id: u64) {
    let mut attempts = 0;
    loop {
        let Some(sess) = session_now(id) else {
            return;
        };
        if is_moving(&sess) {
            tokio::time::sleep(PAUSE).await;
            continue;
        }
        let seen = sess.qos_changes.count;
        if !sess.in_eps() {
            in_5gs(&sess);
        } else if attempts < ATTEMPTS {
            if let Some(outcome) = Box::pin(ask_next(&sess)).await {
                attempts = match outcome {
                    Outcome::Later => attempts + 1,
                    Outcome::Busy => attempts,
                    _ => 0,
                };
                match outcome {
                    Outcome::Later if attempts < ATTEMPTS => {
                        until_changed(id, seen, guard()).await;
                    }
                    Outcome::Busy => tokio::time::sleep(PAUSE).await,
                    _ => {}
                }
                continue;
            }
        }
        crate::context::interleave("qos_in_eps");
        let is_done = modify(id, |s| {
            let is_done = s.qos_changes.count == seen;
            s.qos_changes.is_told &= !is_done;
            is_done
        });
        if is_done.unwrap_or(true) {
            return;
        }
        attempts = 0;
    }
}

/// Ask the MME for the first thing that it does not have: the default bearer, then those of the
/// other QoS flows. `None` when it has all.
async fn ask_next(sess: &SmfSess) -> Option<Outcome> {
    let Some(update) = Update::of(sess) else {
        return Some(eps_flow_changes::next_step(sess.id)?.ask_sgw(sess).await);
    };
    let outcome = update.send(sess).await;
    if outcome != Outcome::Later {
        modify(sess.id, |s| s.qos_changes.at_mme = Some(update.to));
    }
    Some(outcome)
}

/// Wait for `limit`, or until the session changes or goes.
async fn until_changed(id: u64, seen: u64, limit: Duration) {
    let deadline = tokio::time::Instant::now() + limit;
    while tokio::time::Instant::now() < deadline
        && session_now(id).is_some_and(|s| s.qos_changes.count == seen)
    {
        tokio::time::sleep(PAUSE.min(limit)).await;
    }
}

/// The session is in 5GS: the UE and the NG-RAN get what changed since they had it.
fn in_5gs(sess: &SmfSess) {
    let Some(reference) = sess.sm_context_ref.as_deref() else {
        return;
    };
    let kept = modify(sess.id, |s| {
        let changes = &mut s.qos_changes;
        let unanswered = std::mem::take(&mut changes.unanswered);
        Some((changes.in_5gs.take()?, unanswered))
    });
    if let Some((before, unanswered)) = kept.flatten() {
        crate::signal_modification(reference, &before, unanswered);
    }
    // One that was held back in EPS.
    crate::qos_mon::on_gsm_idle(reference);
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum Outcome {
    Accepted,
    /// The MME, or the SGW-C, does not take it.
    Refused,
    /// Not now.
    Later,
    /// No answer, or nobody to ask: the MME may have it or not.
    Unknown,
    /// Nothing was asked: another procedure has the bearer, or the session has changed.
    Busy,
}

/// The answer to an Update Bearer Request.
pub(crate) struct Answer {
    pub(crate) outcome: Outcome,
    /// The cause of the bearer.
    pub(crate) of_bearer: Option<Gtp2Cause>,
    /// The UE has not refused its 5GS parameters.
    pub(crate) is_taken_by_ue: bool,
}

/// The change that the MME gets.
struct Update {
    bearer: SmfBearer,
    to: AtMme,
    has_qos: bool,
    /// The change to the mapped 5GS parameters, for the UE. The ARP is none of them.
    options: Option<ProtocolOptions>,
}

impl Update {
    /// `None` when the MME was given what is in force, or nothing has changed.
    fn of(sess: &SmfSess) -> Option<Self> {
        let had = sess.qos_changes.at_mme.as_ref()?;
        let mut to = AtMme::wanted(sess);
        let has_qos = to.qos.is_some() && to.qos != had.qos;
        if to.qos.is_none() {
            log::debug!("session {}: no QCI for its default flow", sess.id);
            // The default bearer keeps what it has.
            to.qos.clone_from(&had.qos);
        }
        if to == *had {
            return None;
        }
        let ctx = smf_self();
        let first = *sess.bearer_ids.first()?;
        let mut bearer = ctx.read().ok()?.bearer_find_by_id(first)?;
        if let Some(qos) = &to.qos {
            bearer.qos = Qos {
                index: qos.qci,
                arp_priority_level: qos.pl,
                arp_preempt_cap: qos.pci,
                arp_preempt_vuln: qos.pvi,
                ..Default::default()
            };
        }
        let ambr = (to.ambr != had.ambr).then_some((to.ambr.1, to.ambr.0));
        let five_qi = |of: &AtMme| of.qos.as_ref().map(|qos| qos.qci);
        let flow = (five_qi(&to) != five_qi(had)).then_some(&bearer);
        let containers = eps_iwk::changed_5gs_containers(ambr, flow);
        let extended = sess.extended_options;
        let options = eps_iwk::build_options(&containers, extended)
            .and_then(|contents| ProtocolOptions::new(extended, &contents));
        Some(Self {
            bearer,
            to,
            has_qos,
            options,
        })
    }

    async fn send(&self, sess: &SmfSess) -> Outcome {
        let mut changed = sess.clone();
        let ambr = &mut changed.session_ambr;
        (ambr.uplink, ambr.downlink) = self.to.ambr;
        let ebi = self.bearer.ebi;
        let (bearer, options) = (&self.bearer, self.options.as_ref());
        let request =
            build_update_bearer_request(&changed, bearer, None, None, self.has_qos, options);
        log::info!(
            "session {}: S5/S8 Update Bearer Request, EBI {ebi}: APN-AMBR UL/DL {}/{} bps, QCI {} \
             ({})",
            sess.id,
            ambr_of(&changed).0,
            ambr_of(&changed).1,
            self.bearer.qos.index,
            if self.has_qos { "changed" } else { "as before" }
        );
        request_update(sess, ebi, request).await.outcome
    }
}

/// Send the Update Bearer Request `request` for the bearer `ebi`.
pub(crate) async fn request_update(sess: &SmfSess, ebi: u8, request: Vec<u8>) -> Answer {
    let id = sess.id;
    let unknown = Answer {
        outcome: Outcome::Unknown,
        of_bearer: None,
        is_taken_by_ue: true,
    };
    let (server, peer) = (
        crate::gtp_path::bearer_server(),
        crate::eps_bearer::sgw_peer(sess),
    );
    let (Some(server), Some(peer)) = (server, peer) else {
        log::warn!("session {id}: no SGW-C to tell the changed QoS");
        return unknown;
    };
    let kind = gtp2_message_type::UPDATE_BEARER_REQUEST;
    let answer = tokio::select! {
        answer = server.request(peer, request, kind, None) => answer,
        // The MME that has the request does not have the session any more.
        () = leaves(id) => return unknown,
    };
    let mut is_taken_by_ue = true;
    let answer = answer.and_then(|raw| {
        is_taken_by_ue = !crate::eps_rules::refused_by_ue(&raw, id, ebi);
        crate::eps_bearer::parse_update_bearer_response(&raw)
    });
    let answer = match answer {
        Ok(answer) => answer,
        Err(e) => {
            log::warn!("session {id}: the MME may not have the changed QoS: {e}");
            return unknown;
        }
    };
    let bearer = (answer.bearer_context).filter(|b| b.ebi == ebi);
    let of_bearer = bearer.map(|b| b.cause);
    let causes = [Some(answer.cause), of_bearer];
    let outcome = if causes == [Some(Gtp2Cause::RequestAccepted); 2] {
        log::info!("session {id}: the MME has the changed QoS of EPS bearer {ebi}");
        Outcome::Accepted
    } else {
        log::warn!(
            "session {id}: the MME keeps the QoS of before for EPS bearer {ebi} ({causes:?}); the \
             UPF has the new one"
        );
        let mut causes = causes.into_iter().flatten();
        match causes.any(crate::eps_bearer::is_temporary) {
            true => Outcome::Later,
            false => Outcome::Refused,
        }
    };
    Answer {
        outcome,
        of_bearer,
        is_taken_by_ue,
    }
}

fn ambr_of(sess: &SmfSess) -> (u64, u64) {
    (sess.session_ambr.uplink, sess.session_ambr.downlink)
}

/// The Session-AMBR that the MME of `sess` is to have, in its requests.
pub(crate) fn set_wanted_ambr(sess: &mut SmfSess) {
    (sess.session_ambr.uplink, sess.session_ambr.downlink) = AtMme::wanted(sess).ambr;
}

pub(crate) async fn leaves(id: u64) {
    while session_now(id).is_some_and(|s| s.in_eps()) {
        tokio::time::sleep(PAUSE).await;
    }
}
