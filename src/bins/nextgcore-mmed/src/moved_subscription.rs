//! The subscription of a UE that moved here from 5GS (#3786).
//!
//! The old AMF gives the PDN connections, not the subscription. The HSS is asked for it before the
//! TAU ACCEPT (TS 23.401 §5.3.3.1 step 12, TS 23.502 §4.11.1.3.2), after a handover with the TAU
//! that ends it. The UE waits at most [`crate::moved_ue::LIMIT`] after its TAU REQUEST.
//!
//! - The HSS accepts: its APNs and the UE-AMBR are stored. The moved PDN connections stay as they
//!   are.
//! - The HSS refuses the subscriber: TAU REJECT, and the Serving GW deletes the PDN connections.
//! - Anything else is no answer: the UE keeps its connections. The next TAU REQUEST or PDN
//!   CONNECTIVITY REQUEST asks again, after 30 s at the earliest.
//!
//! An answer after the TAU ACCEPT is stored when it accepts, and only logged when it refuses.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use crate::context::{mme_self, EnbUe, MmeContext};
use crate::emm_build::EmmCause;
use crate::fd_path::{experimental_result, DiameterResult, UlaMessage};
use crate::moved_ue::{MovedTau, LIMIT};
use crate::nas_dispatch::TauAnswer;
use crate::s11_build::GtpDeleteAction;
use crate::s6a_handler::emm_cause_from_diameter;

/// The HSS is not asked more often than this for one UE.
const ASK_AGAIN: Duration = Duration::from_secs(30);

/// The TAU REQUEST that waits for the HSS.
#[derive(Clone, Copy)]
pub enum Held {
    /// The one with which the UE came in idle mode.
    Moved {
        tau: MovedTau,
        /// Its uplink NAS COUNT.
        ul_count: u32,
    },
    /// Any other one, on the S1 connection `enb_ue_id`.
    Tau {
        enb_ue_id: u64,
        received: Instant,
        answer: TauAnswer,
    },
}

impl Held {
    fn received(&self) -> Instant {
        match self {
            Held::Moved { tau, .. } => tau.received,
            Held::Tau { received, .. } => *received,
        }
    }
}

/// The last Update Location Request for a UE.
struct Question {
    /// [`crate::context::MmeUe::s6a_request`]
    number: u64,
    asked: Instant,
    /// The answer is still to come.
    open: bool,
    held: Option<Held>,
}

/// By UE. No other lock is taken and nothing is sent while it is held.
fn questions() -> MutexGuard<'static, HashMap<u64, Question>> {
    static QUESTIONS: OnceLock<Mutex<HashMap<u64, Question>>> = OnceLock::new();
    QUESTIONS
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

/// Ask the HSS for the subscription of `mme_ue_id`, if it came from 5GS and has none here.
/// Whether `held` waits for the answer now.
pub fn ask(ctx: &MmeContext, mme_ue_id: u64, held: Option<Held>) -> bool {
    if !std::ptr::eq(ctx, mme_self()) {
        return false;
    }
    let now = Instant::now();
    let number = {
        let mut pool = ctx.mme_ue_pool.write().unwrap();
        // The PDN connections that the AMF gave are counted, without a subscription.
        let moved = pool
            .get_mut(&mme_ue_id)
            .filter(|ue| ue.num_of_session != 0 && ue.session.is_empty());
        let Some(ue) = moved else {
            return false;
        };
        let mut questions = questions();
        let asked = questions.get(&mme_ue_id);
        if asked.is_some_and(|q| q.open || now.saturating_duration_since(q.asked) < ASK_AGAIN) {
            return false;
        }
        ue.s6a_request += 1;
        let question = Question {
            number: ue.s6a_request,
            asked: now,
            open: true,
            held,
        };
        questions.insert(mme_ue_id, question);
        ue.s6a_request
    };
    if !send(mme_ue_id, number) {
        questions().remove(&mme_ue_id);
        return false;
    }
    held.is_some()
}

fn send(mme_ue_id: u64, number: u64) -> bool {
    #[cfg(test)]
    if let Some(asked) = tests::hss().get_mut(&mme_ue_id) {
        asked.push(number);
        return true;
    }
    crate::fd_path::queue_moved_update_location(mme_ue_id, number)
}

/// Whether a TAU REQUEST of `mme_ue_id` waits for the HSS.
pub fn waits(mme_ue_id: u64) -> bool {
    let questions = questions();
    questions.get(&mme_ue_id).is_some_and(|q| q.held.is_some())
}

/// The PDN connections or the context of `mme_ue_id` go. Called with the UE pool locked, too.
pub fn forget(mme_ue_id: u64) {
    questions().remove(&mme_ue_id);
}

/// Accept every TAU REQUEST that waited too long.
pub fn expire(ctx: &MmeContext, now: Instant) {
    let late: Vec<(u64, Held)> = questions()
        .iter_mut()
        .filter_map(|(id, question)| {
            let is_late = |h: &mut Held| now.saturating_duration_since(h.received()) >= LIMIT;
            Some((*id, question.held.take_if(is_late)?))
        })
        .collect();
    for (mme_ue_id, held) in late {
        log::warn!("UE {mme_ue_id}: no answer of the HSS in time; the UE keeps its connections");
        go_on(ctx, mme_ue_id, held);
    }
}

/// The refusal of a subscriber as an EMM cause (TS 29.272 Table A.1). `None`: the HSS did not
/// decide about the subscriber.
fn refusal(ula: &UlaMessage) -> Option<EmmCause> {
    let experimental = ula.experimental_result_code;
    matches!(
        experimental?,
        experimental_result::DIAMETER_ERROR_USER_UNKNOWN
            | experimental_result::DIAMETER_ERROR_ROAMING_NOT_ALLOWED
            | experimental_result::DIAMETER_ERROR_UNKNOWN_EPS_SUBSCRIPTION
            | experimental_result::DIAMETER_ERROR_RAT_NOT_ALLOWED
    )
    .then(|| emm_cause_from_diameter(ula.result_code, experimental, ula.error_diagnostic))
}

/// The answer to the Update Location Request `number` of `mme_ue_id`.
pub fn on_answer(
    ctx: &MmeContext,
    mme_ue_id: u64,
    number: u64,
    answer: DiameterResult<UlaMessage>,
) {
    let held = {
        let mut questions = questions();
        let question = questions.get_mut(&mme_ue_id);
        let Some(question) = question.filter(|q| q.number == number) else {
            log::info!("UE {mme_ue_id}: ULA not used: the UE is gone, or has another request");
            return;
        };
        question.open = false;
        question.held.take()
    };
    match answer {
        Err(e) => log::warn!("UE {mme_ue_id}: no subscription from the HSS: {e}"),
        Ok(ula) => match refusal(&ula) {
            None => store(ctx, mme_ue_id, number, &ula),
            Some(cause) => {
                if let Some(held) = held {
                    log::warn!("UE {mme_ue_id}: the HSS refuses the UE: {cause:?}");
                    refuse(ctx, mme_ue_id, held, cause);
                    return;
                }
                log::warn!(
                    "UE {mme_ue_id}: the HSS refuses the UE ({cause:?}) after its TAU ACCEPT; it \
                     is asked again with the next request of the UE"
                );
            }
        },
    }
    if let Some(held) = held {
        go_on(ctx, mme_ue_id, held);
    }
}

/// Keep the subscription in `ula`, if there is one.
fn store(ctx: &MmeContext, mme_ue_id: u64, number: u64, ula: &UlaMessage) {
    let mut pool = ctx.mme_ue_pool.write().unwrap();
    let ue = pool.get_mut(&mme_ue_id);
    let Some(ue) = ue.filter(|ue| ue.s6a_request == number) else {
        return;
    };
    // An answer without a subscription must not leave a part of it.
    let mut with_subscription = ue.clone();
    match crate::s6a_handler::mme_s6a_handle_ula(&mut with_subscription, ula) {
        Ok(EmmCause::RequestAccepted) => {
            *ue = with_subscription;
            log::info!(
                "UE {mme_ue_id} from 5GS: {} subscribed APN(s) from the HSS",
                ue.num_of_session
            );
        }
        other => log::warn!("UE {mme_ue_id}: no subscription from the HSS: {other:?}"),
    }
}

/// The S1 connection of the TAU REQUEST, while the UE has it.
fn connection(ctx: &MmeContext, mme_ue_id: u64, held: &Held) -> Option<EnbUe> {
    let enb_ue_id = match held {
        Held::Moved { tau, .. } => tau.enb_ue_id,
        Held::Tau { enb_ue_id, .. } => *enb_ue_id,
    };
    ctx.mme_ue_find_by_id(mme_ue_id)
        .filter(|ue| ue.enb_ue_id == enb_ue_id)?;
    ctx.enb_ue_find_by_id(enb_ue_id)
}

/// Answer the TAU REQUEST with what there is.
fn go_on(ctx: &MmeContext, mme_ue_id: u64, held: Held) {
    match held {
        Held::Moved { tau, ul_count } => {
            crate::moved_ue::answer_with_what_there_is(ctx, mme_ue_id, tau, ul_count);
        }
        Held::Tau { answer, .. } => {
            // Without its S1 connection the UE sends another TAU REQUEST.
            if let Some(enb_ue) = connection(ctx, mme_ue_id, &held) {
                crate::nas_dispatch::accept_tau(ctx, &enb_ue, mme_ue_id, answer);
            }
        }
    }
}

/// TAU REJECT. The PDN connections go here and at the Serving GW; the PDN GW does not hear of it.
fn refuse(ctx: &MmeContext, mme_ue_id: u64, held: Held, cause: EmmCause) {
    let enb_ue = connection(ctx, mme_ue_id, &held);
    let (Some(enb_ue), Some(ue)) = (enb_ue, ctx.mme_ue_find_by_id(mme_ue_id)) else {
        go_on(ctx, mme_ue_id, held);
        return;
    };
    if let Err(e) = crate::nas_path::nas_eps_send_tau_reject(&enb_ue, &ue, cause) {
        log::error!("TAU Reject send failed: {e}");
    }
    let action = GtpDeleteAction::AtServingGwOnly;
    if let Err(e) = crate::gtp_path::send_delete_all_sessions(ctx, None, mme_ue_id, action) {
        log::warn!("UE {mme_ue_id}: Delete Session Requests not all sent: {e}");
    }
    crate::network_detach::delete_pdn_connections_locally(ctx, mme_ue_id);
    let cause = crate::s1ap_build::nas_cause::NORMAL_RELEASE;
    crate::nas_dispatch::release_ue_context_with_cause(ctx, &enb_ue, cause);
}

#[cfg(test)]
#[path = "moved_subscription_tests.rs"]
pub(crate) mod tests;
