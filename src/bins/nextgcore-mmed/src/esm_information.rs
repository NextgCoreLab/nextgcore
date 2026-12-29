//! The ESM information request procedure of an attach (#3826, TS 24.301 §6.6.1.2).
//!
//! A UE that sets the ESM information transfer flag gives its APN and its protocol configuration
//! options only when it is asked, after the security mode control. The request goes out again on
//! the first and the second expiry of T3489; on the third one the attach is rejected with the ESM
//! cause #53. Until the answer is there, `nas_dispatch::activate_attach_pdn` waits.
//!
//! The timer is with the bearer that the UE's request made ([`crate::context::MmeBearer::t3489`]).
//! It ends with the answer, and with the attach: a detach, another attach, a lost connection.
//!
//! No two pool locks are held at a time.

use std::time::{Duration, Instant};

use crate::context::{EnbUe, MmeContext, MmeUe, TimerWithRetry, UeCtxRelAction};
use crate::esm_build::{self, EsmCause};
use crate::nas_path::{self, GtpCreateAction};

/// T3489 (TS 24.301 Table 10.3.2).
pub const T3489_DURATION: Duration = Duration::from_secs(4);

/// "Retransmission on 1st and 2nd expiry only" (Table 10.3.2).
const RETRANSMISSIONS: u32 = 2;

/// The reserved PTI value (TS 24.007 §11.2.3.1a).
const PTI_RESERVED: u8 = 255;

/// The UE and its connection, unless that is being released.
fn connection(ctx: &MmeContext, mme_ue_id: u64) -> Option<(MmeUe, EnbUe)> {
    let ue = ctx.mme_ue_find_by_id(mme_ue_id)?;
    let enb_ue = ctx.enb_ue_find_by_id(ue.enb_ue_id)?;
    let here = enb_ue.mme_ue_id == mme_ue_id
        && enb_ue.ue_ctx_rel_action != UeCtxRelAction::UeContextRemove;
    here.then_some((ue, enb_ue))
}

/// [`connection`] while the attach goes on.
fn attaching(ctx: &MmeContext, mme_ue_id: u64) -> Option<(MmeUe, EnbUe)> {
    let found = connection(ctx, mme_ue_id);
    found.filter(|(ue, _)| crate::bearer_activation::attach_in_progress(ue))
}

/// Change T3489 of the bearer `bearer_id`, if there is one.
fn with_timer<T>(
    ctx: &MmeContext,
    bearer_id: u64,
    f: impl FnOnce(&mut TimerWithRetry) -> T,
) -> Option<T> {
    let mut pool = ctx.bearer_pool.write().unwrap();
    pool.get_mut(&bearer_id).map(|b| f(&mut b.t3489))
}

fn send(ctx: &MmeContext, ue: &MmeUe, enb_ue: &EnbUe, plain: &[u8], what: &str) {
    let sent = nas_path::protect_esm(ctx, ue.id, plain)
        .and_then(|esm| nas_path::nas_eps_send_to_downlink_nas_transport(enb_ue, esm));
    if let Err(e) = sent {
        log::error!("UE {}: {what} not sent: {e}", ue.id);
    }
}

/// Ask the UE for the ESM information of its PDN CONNECTIVITY REQUEST with `pti`, whose bearer is
/// `bearer_id`. A request of the UE that comes again does not begin the count again.
pub fn request(ctx: &MmeContext, enb_ue: &EnbUe, ue: &MmeUe, bearer_id: u64, pti: u8) {
    // §6.6.1.2.2: the PTI of the UE's request. The UE ignores another (§7.3.1 e).
    let plain = esm_build::build_esm_information_request(pti);
    // Before the message goes out: the UE answers to another thread.
    with_timer(ctx, bearer_id, |t| {
        if !t.is_running() {
            t.pkbuf = Some(plain.clone());
            t.retry_count = 0;
            t.start(T3489_DURATION);
        }
    });
    log::info!("UE {}: ESM INFORMATION REQUEST, PTI {pti}", ue.id);
    send(ctx, ue, enb_ue, &plain, "ESM INFORMATION REQUEST");
}

/// An ESM INFORMATION RESPONSE with `pti`: stops T3489. The session and the bearer that wait for
/// it; `None` for one that nothing waits for, such as the answer to a repeated request.
pub fn answered(ctx: &MmeContext, mme_ue_id: u64, pti: u8) -> Option<(u64, u64)> {
    if matches!(pti, esm_build::PTI_UNASSIGNED | PTI_RESERVED) {
        log::warn!("UE {mme_ue_id}: ESM INFORMATION RESPONSE with PTI {pti} ignored");
        return None; // §7.3.1 e
    }
    let Some(sess_id) = ctx.sess_find_by_pti(mme_ue_id, pti) else {
        log::warn!("UE {mme_ue_id}: ESM INFORMATION RESPONSE for PTI {pti}, which is not in use");
        if let Some((ue, enb_ue)) = connection(ctx, mme_ue_id) {
            let status = esm_build::build_esm_status(0, pti, EsmCause::InvalidPtiValue);
            send(ctx, &ue, &enb_ue, &status, "ESM STATUS");
        }
        return None;
    };
    // No ESM STATUS #81 here: the UE would abort the procedure that has this PTI (§6.7).
    let bearer_id = *ctx.sess_find_by_id(sess_id)?.bearer_list.first()?;
    attaching(ctx, mme_ue_id)?;
    let waited = with_timer(ctx, bearer_id, |t| {
        let waited = t.is_running();
        t.stop();
        waited
    });
    if waited != Some(true) {
        log::info!("UE {mme_ue_id}: ESM INFORMATION RESPONSE for PTI {pti} again; ignored");
        return None;
    }
    Some((sess_id, bearer_id))
}

/// The attach of the UE is over: nothing waits for its ESM information any more.
pub fn stop(ctx: &MmeContext, mme_ue_id: u64) {
    let waiting: Vec<(u64, u64)> = {
        let mut pool = ctx.bearer_pool.write().unwrap();
        let of_ue = pool.values_mut().filter(|b| b.mme_ue_id == mme_ue_id);
        of_ue
            .filter(|b| b.t3489.is_running())
            .map(|b| {
                b.t3489.stop();
                (b.sess_id, b.id)
            })
            .collect()
    };
    for (sess_id, bearer_id) in waiting {
        log::info!("UE {mme_ue_id}: the attach ended before the ESM INFORMATION RESPONSE");
        crate::nas_dispatch::discard_session(ctx, mme_ue_id, sess_id, bearer_id);
    }
}

/// §6.6.1.2.6 a: what expired by `now`.
pub fn sweep(ctx: &MmeContext, now: Instant) {
    let expired: Vec<(u64, u64, u64)> = {
        let pool = ctx.bearer_pool.read().unwrap();
        let expired = pool.values().filter(|b| b.t3489.is_expired(now));
        expired.map(|b| (b.mme_ue_id, b.sess_id, b.id)).collect()
    };
    for (mme_ue_id, sess_id, bearer_id) in expired {
        expiry(ctx, now, mme_ue_id, sess_id, bearer_id);
    }
}

fn expiry(ctx: &MmeContext, now: Instant, mme_ue_id: u64, sess_id: u64, bearer_id: u64) {
    let Some((ue, enb_ue)) = attaching(ctx, mme_ue_id) else {
        stop(ctx, mme_ue_id);
        return;
    };
    // `Some(Err)`: the last expiry. `None`: the answer came meanwhile.
    let next = with_timer(ctx, bearer_id, |t| {
        if !t.is_expired(now) {
            return None;
        }
        let again = t.pkbuf.clone().filter(|_| t.retry_count < RETRANSMISSIONS);
        match again {
            Some(plain) => {
                t.record_retransmission(T3489_DURATION);
                Some(Ok((plain, t.retry_count)))
            }
            None => {
                t.stop();
                Some(Err(()))
            }
        }
    });
    match next.flatten() {
        None => {}
        Some(Ok((plain, n))) => {
            log::info!("UE {mme_ue_id}: T3489 expired; ESM INFORMATION REQUEST again ({n})");
            send(ctx, &ue, &enb_ue, &plain, "ESM INFORMATION REQUEST");
        }
        Some(Err(())) => {
            log::warn!("UE {mme_ue_id}: no ESM INFORMATION RESPONSE; the attach is rejected");
            let sess = ctx.sess_find_by_id(sess_id).unwrap_or_default();
            crate::nas_dispatch::discard_session(ctx, mme_ue_id, sess_id, bearer_id);
            let (cause, action) = (
                EsmCause::EsmInformationNotReceived,
                GtpCreateAction::InAttachRequest,
            );
            if let Err(e) = nas_path::nas_eps_send_pdn_connectivity_reject(
                ctx, &sess, &ue, &enb_ue, cause, action,
            ) {
                log::error!("UE {mme_ue_id}: ATTACH REJECT not sent: {e}");
            }
        }
    }
}
