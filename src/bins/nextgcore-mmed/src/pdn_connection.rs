//! A further PDN connection of an attached UE (#3778, TS 23.401 §5.10.2, TS 24.301 §6.5.1).
//!
//! 1. [`request`]: the UE's PDN CONNECTIVITY REQUEST. The APN comes from the subscription, the
//!    default bearer gets an EBI, and the Create Session Request goes out (step 2).
//! 2. [`answered`]: the Create Session Response (step 6). An E-RAB SETUP REQUEST carries the
//!    ACTIVATE DEFAULT EPS BEARER CONTEXT REQUEST (steps 7 and 8), and T3485 runs (TS 24.301
//!    §6.4.1.2). While an S1 handover runs, this waits for its end (TS 23.401 §5.5.1.2.2).
//! 3. The eNB's S1-U endpoint and the UE's ACCEPT, in either order. With both, the Modify Bearer
//!    Request goes out (step 13), and dedicated bearers held for the connection follow.
//!
//! When it fails, the Serving GW deletes the session, the eNB releases the E-RAB, and the UE gets
//! a PDN CONNECTIVITY REJECT, or a deactivation if it has accepted the bearer already.
//!
//! Lock order: `PROCEDURES` is never held while another lock is taken.

use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::bearer_activation::{self, T3485_DURATION, T3485_RETRANSMISSIONS};
use crate::context::{EnbUe, MmeContext, MmeSess, MmeUe, SessionData};
use crate::esm_build::{self, CreateAction, EsmCause};
use crate::esm_handler::{self, EsmError, PdnConnectivityRequestData};
use crate::s11_build::{GtpCause, GtpDeleteAction};
use crate::s11_handler::CreateSessionResponseData;

/// The reserved PTI value (TS 24.007 §11.2.3.1a).
const PTI_RESERVED: u8 = 255;

/// TS 24.301 Table 9.9.4.14.1: emergency, and handover of emergency bearer services.
const REQUEST_TYPE_EMERGENCY: u8 = 4;
const REQUEST_TYPE_HANDOVER_OF_EMERGENCY: u8 = 6;

/// The longest that a procedure lasts: all of T3485, or a Serving GW that is slow to answer.
const LIMIT: Duration = Duration::from_secs(50);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    /// The Create Session Request is out.
    Create,
    /// The session is there, and a handover of the UE runs. It is tried again on another S1
    /// connection than this one, or at the time given.
    Handover(u64, Instant),
    /// The E-RAB SETUP REQUEST is out.
    Activate,
}

#[derive(Debug, Clone)]
struct Procedure {
    mme_ue_id: u64,
    pti: u8,
    sess_id: u64,
    ebi: u8,
    step: Step,
    /// The S1 connection and its eNB that got the E-RAB SETUP REQUEST.
    sent_on: (u64, u64),
    /// The UE has accepted the bearer.
    accepted: bool,
    /// T3485: how often the request went out again, and when it does next.
    retries: u32,
    deadline: Instant,
    started: Instant,
}

static PROCEDURES: Mutex<Vec<Procedure>> = Mutex::new(Vec::new());

fn procedures() -> std::sync::MutexGuard<'static, Vec<Procedure>> {
    PROCEDURES.lock().unwrap_or_else(|e| e.into_inner())
}

fn take(sess_id: u64) -> Option<Procedure> {
    let mut list = procedures();
    let i = list.iter().position(|p| p.sess_id == sess_id)?;
    Some(list.remove(i))
}

/// Change the procedure of `sess_id`, if it still runs.
fn change(sess_id: u64, f: impl FnOnce(&mut Procedure)) -> bool {
    let mut list = procedures();
    let found = list.iter_mut().find(|p| p.sess_id == sess_id);
    found.map(f).is_some()
}

/// The session whose bearer `ebi` waits for the answers of the eNB and of the UE.
fn activating_session(mme_ue_id: u64, ebi: u8) -> Option<u64> {
    procedures()
        .iter()
        .find(|p| p.mme_ue_id == mme_ue_id && p.ebi == ebi && p.step == Step::Activate)
        .map(|p| p.sess_id)
}

/// Whether the PDN connection with the default bearer `ebi` is not active yet: its dedicated
/// bearers wait.
pub fn in_progress(mme_ue_id: u64, ebi: u8) -> bool {
    procedures()
        .iter()
        .any(|p| p.mme_ue_id == mme_ue_id && p.ebi == ebi)
}

/// The S1 connection of a UE that is ECM-CONNECTED.
fn connection(ctx: &MmeContext, mme_ue_id: u64) -> Option<(MmeUe, EnbUe)> {
    let mme_ue = ctx.mme_ue_find_by_id(mme_ue_id)?;
    let enb_ue = ctx.enb_ue_find_by_id(mme_ue.enb_ue_id)?;
    (enb_ue.mme_ue_id == mme_ue_id).then_some((mme_ue, enb_ue))
}

fn send_esm(ctx: &MmeContext, mme_ue_id: u64, plain: &[u8], what: &str) {
    let Some((_, enb_ue)) = connection(ctx, mme_ue_id) else {
        log::info!("UE {mme_ue_id}: {what} not sent, the UE has no S1 connection");
        return;
    };
    let sent = crate::nas_path::protect_esm(ctx, mme_ue_id, plain)
        .and_then(|esm| crate::nas_path::nas_eps_send_to_downlink_nas_transport(&enb_ue, esm));
    if let Err(e) = sent {
        log::error!("UE {mme_ue_id}: {what} not sent: {e}");
    }
}

fn reject(ctx: &MmeContext, mme_ue_id: u64, pti: u8, cause: EsmCause) {
    log::warn!("UE {mme_ue_id}: PDN CONNECTIVITY REJECT, PTI {pti}, {cause:?}");
    let action = CreateAction::InPdnConnectivityRequest;
    let plain = esm_build::build_pdn_connectivity_reject_with_params(pti, cause, action);
    send_esm(ctx, mme_ue_id, &plain, "PDN CONNECTIVITY REJECT");
}

/// The PDN CONNECTIVITY REQUEST of an attached UE, with the IEs `body` (TS 23.401 §5.10.2
/// step 1).
pub fn request(ctx: &MmeContext, enb_ue: &EnbUe, mme_ue: &MmeUe, pti: u8, body: &[u8]) {
    if pti == esm_build::PTI_UNASSIGNED {
        // TS 24.301 §7.3.1: the UE ignores a REJECT with this PTI.
        log::warn!("UE {}: PDN CONNECTIVITY REQUEST without a PTI", mme_ue.id);
        return;
    }
    if pti == PTI_RESERVED {
        reject(ctx, mme_ue.id, pti, EsmCause::InvalidPtiValue);
        return;
    }
    let repeated = procedures()
        .iter()
        .find(|p| p.mme_ue_id == mme_ue.id && p.pti == pti)
        .cloned();
    if let Some(p) = repeated {
        // TS 24.301 §6.5.1.6 a.
        log::info!("UE {}: PDN CONNECTIVITY REQUEST repeated", mme_ue.id);
        if p.step == Step::Activate && !p.accepted {
            send_again(ctx, &p);
        }
        return;
    }
    match start(ctx, enb_ue, mme_ue, pti, body) {
        Ok(sess_id) => {
            let action = CreateAction::InPdnConnectivityRequest;
            if !crate::nas_dispatch::send_s11_create_session(
                ctx, enb_ue.id, sess_id, action, mme_ue,
            ) {
                end(ctx, sess_id, Some(EsmCause::NetworkFailure));
            }
        }
        Err(cause) => reject(ctx, mme_ue.id, pti, cause),
    }
}

/// Take the request up: the session with its default bearer, and the procedure.
fn start(
    ctx: &MmeContext,
    enb_ue: &EnbUe,
    mme_ue: &MmeUe,
    pti: u8,
    body: &[u8],
) -> Result<u64, EsmCause> {
    let none = (MmeSess::default(), Default::default());
    let action = CreateAction::InPdnConnectivityRequest;
    let asked = esm_handler::handle_pdn_connectivity_request(
        enb_ue, mme_ue, &none.0, &none.1, body, action,
    )
    .map_err(|e| match e {
        EsmError::NoSecurityContext => EsmCause::ProtocolErrorUnspecified,
        _ => EsmCause::InvalidMandatoryInformation,
    })?;
    // The ESM information transfer flag is for the attach alone (TS 24.301 §8.3.20.2).
    if mme_ue.emergency_attach {
        return Err(EsmCause::RequestRejectedUnspecified); // §6.5.1.6 d
    }
    match asked.request_type {
        REQUEST_TYPE_EMERGENCY => return Err(EsmCause::ServiceOptionNotSupported),
        REQUEST_TYPE_HANDOVER_OF_EMERGENCY => return Err(EsmCause::PdnConnectionDoesNotExist),
        _ => {}
    }
    if mme_ue.session.is_empty() {
        // The answer is for the next request of the UE.
        crate::moved_subscription::ask(ctx, mme_ue.id, None);
    }
    let subscribed = subscribed_apn(mme_ue, asked.apn.as_deref())?;
    let same_apn: Vec<MmeSess> = crate::s11_handler::sessions_of_ue(ctx, mme_ue.id)
        .into_iter()
        .filter_map(|id| ctx.sess_find_by_id(id))
        .filter(|s| s.apn.eq_ignore_ascii_case(&subscribed.name))
        .collect();
    let used = |s: &MmeSess| {
        let mut bearers = s.bearer_list.iter();
        bearers.any(|b| {
            ctx.bearer_find_by_id(*b)
                .is_some_and(|b| b.sgw_s1u_teid != 0)
        }) || procedures().iter().any(|p| p.sess_id == s.id)
    };
    if same_apn.iter().any(used) {
        // §6.5.1.6 a: this MME has one PDN connection for each APN.
        return Err(EsmCause::MultiplePdnConnectionsNotAllowed);
    }
    let sess_id = match same_apn.iter().find(|s| s.session.is_some()) {
        // The attach made it from the subscription.
        Some(s) => s.id,
        None => new_session(ctx, mme_ue.id, &subscribed)?,
    };
    let sess = take_over(ctx, mme_ue.id, sess_id, pti, asked);
    let ebi = sess.and_then(|s| ctx.default_ebi(&s));
    let now = Instant::now();
    procedures().push(Procedure {
        mme_ue_id: mme_ue.id,
        pti,
        sess_id,
        ebi: ebi.ok_or(EsmCause::NetworkFailure)?,
        step: Step::Create,
        sent_on: (0, 0),
        accepted: false,
        retries: 0,
        deadline: now,
        started: now,
    });
    Ok(sess_id)
}

/// The subscribed APN that the UE asks for, or the default one (TS 23.401 §5.10.2 step 1).
fn subscribed_apn(mme_ue: &MmeUe, asked: Option<&str>) -> Result<SessionData, EsmCause> {
    let subscription = &mme_ue.session;
    if subscription.is_empty() {
        // A UE from 5GS, and the HSS has not answered (#3786).
        log::warn!("UE {}: no subscribed APN is known here", mme_ue.id);
        return Err(EsmCause::ServiceOptionTemporarilyOutOfOrder);
    }
    let found = match asked.filter(|apn| !apn.is_empty()) {
        // As in the attach (`reconcile_requested_apn`), the first one is the default APN.
        None => subscription.first(),
        Some(apn) => subscription
            .iter()
            .find(|s| s.name.eq_ignore_ascii_case(apn)),
    };
    found
        .filter(|s| crate::s11_build::encode_apn_dns(&s.name).is_ok())
        .cloned()
        .ok_or(EsmCause::MissingOrUnknownApn)
}

fn new_session(
    ctx: &MmeContext,
    mme_ue_id: u64,
    subscribed: &SessionData,
) -> Result<u64, EsmCause> {
    let ebi = bearer_activation::free_ebi(ctx, mme_ue_id, &[])
        .ok_or(EsmCause::MaximumNumberOfEpsBearersReached)?;
    let sess_id = ctx.sess_add(mme_ue_id, 0);
    let bearer_id = ctx.bearer_add(sess_id, mme_ue_id);
    if let Some(bearer) = ctx.bearer_pool.write().unwrap().get_mut(&bearer_id) {
        bearer.ebi = ebi;
        bearer.qos = subscribed.qos.clone();
    }
    if let Some(sess) = ctx.sess_pool.write().unwrap().get_mut(&sess_id) {
        sess.apn = subscribed.name.clone();
        sess.ambr = subscribed.ambr.clone();
        sess.session = Some(subscribed.clone());
        sess.bearer_list.push(bearer_id);
    }
    if let Some(mme_ue) = ctx.mme_ue_pool.write().unwrap().get_mut(&mme_ue_id) {
        mme_ue.sess_list.push(sess_id);
    }
    Ok(sess_id)
}

/// The session `sess_id` is for the request `asked` with `pti` from now on.
fn take_over(
    ctx: &MmeContext,
    mme_ue_id: u64,
    sess_id: u64,
    pti: u8,
    asked: PdnConnectivityRequestData,
) -> Option<MmeSess> {
    let mut pool = ctx.sess_pool.write().unwrap();
    // The PTI of a procedure that is over can be used again.
    for sess in pool.values_mut() {
        if sess.mme_ue_id == mme_ue_id && sess.pti == pti {
            sess.pti = esm_build::PTI_UNASSIGNED;
        }
    }
    let sess = pool.get_mut(&sess_id)?;
    sess.pti = pti;
    sess.ue_request_type = asked.request_type;
    sess.ue_request_pdn_type = asked.pdn_type;
    sess.ue_options = crate::nas_dispatch::ue_options(asked.pco.as_deref(), asked.epco.as_deref());
    Some(sess.clone())
}

/// The Create Session Response for `sess_id` (step 6), `None` when the Serving GW is silent.
/// `local_teid` names the UE.
pub fn answered(
    ctx: &MmeContext,
    local_teid: u32,
    sess_id: u64,
    data: Option<&CreateSessionResponseData>,
) {
    let accepted = data.filter(|d| d.cause == GtpCause::RequestAccepted as u8);
    let running = procedures().iter().find(|p| p.sess_id == sess_id).cloned();
    let sess = ctx.sess_find_by_id(sess_id);
    let ue = running
        .as_ref()
        .and_then(|p| ctx.mme_ue_find_by_id(p.mme_ue_id));
    let (Some(p), Some(sess), Some(ue)) = (running, sess, ue) else {
        take(sess_id);
        if let Some(data) = accepted {
            delete_unwanted(ctx, local_teid, data);
        }
        return;
    };
    let Some(data) = accepted else {
        let cause = data.map_or(EsmCause::NetworkFailure, |d| {
            crate::without_n26::esm_cause(&sess, d.cause)
        });
        end(ctx, sess_id, Some(cause));
        return;
    };
    crate::s11_handler::store_created_session(ctx, ue.id, data);
    crate::s11_handler::store_paa(ctx, sess_id, data);
    crate::s11_handler::store_options(ctx, ue.id, sess_id, data);
    let handover = bearer_activation::s1_handover_in_progress(ctx, &ue);
    let now = Instant::now();
    // Without a handover `activate` goes on at once; the time keeps `sweep` from doing it too.
    let again = match handover {
        true => now,
        false => now + T3485_DURATION,
    };
    change(sess_id, |p| p.step = Step::Handover(ue.enb_ue_id, again));
    let has_tunnel = ctx
        .bearer_of_ue_by_ebi(ue.id, p.ebi)
        .and_then(|id| ctx.bearer_find_by_id(id))
        .is_some_and(|b| b.sgw_s1u_teid != 0);
    if !has_tunnel {
        log::error!(
            "UE {}: EBI {} has no S1-U endpoint at the SGW",
            ue.id,
            p.ebi
        );
        end(ctx, sess_id, Some(EsmCause::NetworkFailure));
    } else if !handover {
        activate(ctx, sess_id);
    }
}

/// Nobody waits for the session in `data` any more: the Serving GW deletes it.
fn delete_unwanted(ctx: &MmeContext, local_teid: u32, data: &CreateSessionResponseData) {
    let imsi = ctx
        .mme_ue_find_by_s11_local_teid(local_teid)
        .and_then(|id| ctx.mme_ue_find_by_id(id))
        .map(|ue| ue.imsi_bcd)
        .unwrap_or_default();
    let Some(ebi) = data.bearer_contexts.first().map(|b| b.ebi) else {
        return;
    };
    log::info!("Create Session Response for EBI {ebi} came too late; the session is deleted");
    let action = GtpDeleteAction::NoAction;
    if let Err(e) =
        crate::gtp_path::delete_unowned_session(ctx, &imsi, data.sgw_s11_teid, ebi, action)
    {
        log::error!("Delete Session Request for EBI {ebi} not sent: {e}");
    }
}

/// Steps 7 and 8: the E-RAB SETUP REQUEST with the NAS request, and T3485.
fn activate(ctx: &MmeContext, sess_id: u64) {
    let mut running = None;
    change(sess_id, |p| {
        p.step = Step::Activate;
        p.retries = 0;
        p.deadline = Instant::now() + T3485_DURATION;
        running = Some(p.clone());
    });
    let Some(p) = running else {
        return;
    };
    let Some((mme_ue, enb_ue)) = connection(ctx, p.mme_ue_id) else {
        // The UE repeats its request when it is back (T3482).
        end(ctx, sess_id, None);
        return;
    };
    change(sess_id, |p| p.sent_on = (enb_ue.id, enb_ue.enb_id));
    let (Some(sess), Some(bearer)) = (
        ctx.sess_find_by_id(sess_id),
        ctx.bearer_of_ue_by_ebi(p.mme_ue_id, p.ebi)
            .and_then(|id| ctx.bearer_find_by_id(id)),
    ) else {
        end(ctx, sess_id, Some(EsmCause::NetworkFailure));
        return;
    };
    match crate::nas_path::nas_eps_send_activate_default_bearer_context_request(
        ctx, &bearer, &sess, &mme_ue, &enb_ue,
    ) {
        Ok(()) => log::info!(
            "UE {}: E-RAB SETUP REQUEST with ACTIVATE DEFAULT EPS BEARER CONTEXT REQUEST, EBI {}",
            p.mme_ue_id,
            p.ebi
        ),
        Err(e) => {
            log::error!("UE {}: E-RAB SETUP REQUEST not sent: {e}", p.mme_ue_id);
            end(ctx, sess_id, Some(EsmCause::NetworkFailure));
        }
    }
}

/// The ACTIVATE DEFAULT EPS BEARER CONTEXT REQUEST once more, without the E-RAB.
fn send_again(ctx: &MmeContext, p: &Procedure) {
    let (Some(sess), Some(bearer)) = (
        ctx.sess_find_by_id(p.sess_id),
        ctx.bearer_of_ue_by_ebi(p.mme_ue_id, p.ebi)
            .and_then(|id| ctx.bearer_find_by_id(id)),
    ) else {
        return;
    };
    let action = CreateAction::InPdnConnectivityRequest;
    let plain = esm_build::build_activate_default_bearer_context_request_with_params(
        &sess, &bearer, action,
    );
    let what = "ACTIVATE DEFAULT EPS BEARER CONTEXT REQUEST";
    send_esm(ctx, p.mme_ue_id, &plain, what);
}

/// The E-RAB SETUP RESPONSE (step 10): the endpoints of `set_up` are stored already. `failed`
/// says of each E-RAB whether the eNB refused it because of a handover.
pub fn on_erab_setup(ctx: &MmeContext, mme_ue_id: u64, set_up: &[u8], failed: &[(u8, bool)]) {
    for ebi in set_up {
        if let Some(sess_id) = activating_session(mme_ue_id, *ebi) {
            finish_if_complete(ctx, sess_id);
        }
    }
    for (ebi, handover) in failed {
        let Some(sess_id) = activating_session(mme_ue_id, *ebi) else {
            continue;
        };
        if *handover {
            let on = ctx.mme_ue_find_by_id(mme_ue_id).map_or(0, |u| u.enb_ue_id);
            let again = Instant::now() + T3485_DURATION;
            change(sess_id, |p| p.step = Step::Handover(on, again));
        } else {
            end(ctx, sess_id, Some(EsmCause::NetworkFailure));
        }
    }
}

/// ACTIVATE DEFAULT EPS BEARER CONTEXT ACCEPT (step 12). Whether it was waited for.
pub fn on_accept(ctx: &MmeContext, mme_ue_id: u64, ebi: u8) -> bool {
    let Some(sess_id) = activating_session(mme_ue_id, ebi) else {
        return false;
    };
    change(sess_id, |p| p.accepted = true);
    finish_if_complete(ctx, sess_id);
    true
}

/// ACTIVATE DEFAULT EPS BEARER CONTEXT REJECT (TS 24.301 §6.4.1.4). Whether it was waited for.
pub fn on_reject(ctx: &MmeContext, mme_ue_id: u64, ebi: u8) -> bool {
    let Some(sess_id) = activating_session(mme_ue_id, ebi) else {
        return false;
    };
    end(ctx, sess_id, None);
    true
}

/// Step 13, when the eNB and the UE have answered.
fn finish_if_complete(ctx: &MmeContext, sess_id: u64) {
    let accepted = procedures()
        .iter()
        .find(|p| p.sess_id == sess_id && p.accepted)
        .cloned();
    let complete = accepted.filter(|p| {
        ctx.bearer_of_ue_by_ebi(p.mme_ue_id, p.ebi)
            .and_then(|id| ctx.bearer_find_by_id(id))
            .is_some_and(|b| b.enb_s1u_teid != 0)
    });
    // Taken, so that it is finished once.
    let Some(p) = complete.and_then(|p| take(p.sess_id)) else {
        return;
    };
    log::info!(
        "UE {}: PDN connection with EBI {} active",
        p.mme_ue_id,
        p.ebi
    );
    if let Err(e) = crate::gtp_path::send_modify_bearer_request_for_bearer(ctx, p.mme_ue_id, p.ebi)
    {
        log::error!(
            "UE {}: Modify Bearer Request for EBI {} not sent, no downlink data: {e}",
            p.mme_ue_id,
            p.ebi
        );
    }
    bearer_activation::on_pdn_active(ctx, p.mme_ue_id, p.ebi);
}

/// The procedure failed. The UE gets a REJECT with `cause`, if there is one.
fn end(ctx: &MmeContext, sess_id: u64, cause: Option<EsmCause>) {
    let Some(p) = take(sess_id) else {
        return;
    };
    log::warn!("UE {}: no PDN connection with EBI {}", p.mme_ue_id, p.ebi);
    bearer_activation::settle_for_pdn(ctx, p.mme_ue_id, p.ebi, GtpCause::ContextNotFound);
    let bearer = ctx
        .bearer_of_ue_by_ebi(p.mme_ue_id, p.ebi)
        .and_then(|id| ctx.bearer_find_by_id(id));
    if bearer.is_some_and(|b| b.enb_s1u_teid != 0) {
        bearer_activation::release_erabs(ctx, p.mme_ue_id, &[p.ebi]);
    }
    if p.accepted {
        let plain = esm_build::build_deactivate_bearer_context_request_with_params(
            p.ebi,
            esm_build::PTI_UNASSIGNED,
            EsmCause::RegularDeactivation,
        );
        let what = "DEACTIVATE EPS BEARER CONTEXT REQUEST";
        send_esm(ctx, p.mme_ue_id, &plain, what);
    } else if let Some(cause) = cause {
        reject(ctx, p.mme_ue_id, p.pti, cause);
    }
    // An answer of the UE can still come, and the EBI is not given again at once.
    bearer_activation::remember_refused(p.mme_ue_id, p.ebi);
    if p.step != Step::Create {
        let sgw_ue_id = ctx.mme_ue_find_by_id(p.mme_ue_id).map(|ue| ue.sgw_ue_id);
        let action = GtpDeleteAction::NoAction;
        if let Err(e) = crate::gtp_path::send_delete_session_request(
            ctx,
            None,
            sgw_ue_id.unwrap_or_default(),
            sess_id,
            action,
        ) {
            log::error!("UE {}: Delete Session Request not sent: {e}", p.mme_ue_id);
        }
    }
    crate::bearer_deactivation::delete_now(ctx, p.mme_ue_id, &[p.ebi], Some(sess_id));
}

/// The PDN connection `sess_id` with the default bearer `ebi`, which the UE has accepted, is of no
/// use: it ends at the UE, the eNB and the Serving GW.
pub(crate) fn undo(ctx: &MmeContext, mme_ue_id: u64, sess_id: u64, ebi: u8) {
    let now = Instant::now();
    procedures().push(Procedure {
        mme_ue_id,
        pti: esm_build::PTI_UNASSIGNED,
        sess_id,
        ebi,
        step: Step::Activate,
        sent_on: (0, 0),
        accepted: true,
        retries: 0,
        deadline: now,
        started: now,
    });
    end(ctx, sess_id, None);
}

/// The PDN GW deletes the PDN connection with the default bearer `ebi`: that procedure tells the
/// UE and the eNB, and answers the Serving GW.
pub fn stop(mme_ue_id: u64, ebi: u8) {
    procedures().retain(|p| p.mme_ue_id != mme_ue_id || p.ebi != ebi);
}

/// The UE is ECM-IDLE: a bearer that it did not get is not restored with the others.
pub fn on_idle(ctx: &MmeContext, mme_ue_id: u64) {
    let lost: Vec<u64> = procedures()
        .iter()
        .filter(|p| p.mme_ue_id == mme_ue_id && p.step != Step::Create)
        .map(|p| p.sess_id)
        .collect();
    for sess_id in lost {
        end(ctx, sess_id, None);
    }
}

/// Whether the UE is at another eNB than the one that was asked for the E-RAB, and has no E-RAB
/// there: a handover started before the answer, and moved the other bearers only.
fn left_its_enb(ctx: &MmeContext, p: &Procedure) -> bool {
    let bearer = ctx
        .bearer_of_ue_by_ebi(p.mme_ue_id, p.ebi)
        .and_then(|id| ctx.bearer_find_by_id(id));
    bearer.is_some_and(|b| b.enb_s1u_teid == 0)
        && connection(ctx, p.mme_ue_id).is_some_and(|(_, enb)| p.sent_on != (enb.id, enb.enb_id))
}

/// T3485 (TS 24.301 §6.4.1.6 a), the end of a handover, and what lasts too long.
pub fn sweep(ctx: &MmeContext, now: Instant) {
    if !std::ptr::eq(ctx, crate::context::mme_self()) {
        return;
    }
    let all = procedures().clone();
    for p in all {
        let ue = ctx.mme_ue_find_by_id(p.mme_ue_id);
        let (Some(ue), Some(_)) = (ue, ctx.sess_find_by_id(p.sess_id)) else {
            // Somebody else has ended it, with its session at the Serving GW.
            take(p.sess_id);
            continue;
        };
        if now.saturating_duration_since(p.started) >= LIMIT {
            end(ctx, p.sess_id, Some(EsmCause::NetworkFailure));
            continue;
        }
        match p.step {
            Step::Create => {}
            Step::Handover(on, at) => {
                let over = !bearer_activation::s1_handover_in_progress(ctx, &ue);
                if over && (ue.enb_ue_id != on || now >= at) {
                    activate(ctx, p.sess_id);
                }
            }
            Step::Activate if left_its_enb(ctx, &p) => activate(ctx, p.sess_id),
            Step::Activate if p.accepted => finish_if_complete(ctx, p.sess_id),
            Step::Activate if now < p.deadline => {}
            Step::Activate if p.retries >= T3485_RETRANSMISSIONS => end(ctx, p.sess_id, None),
            Step::Activate => {
                let running = change(p.sess_id, |p| {
                    p.retries += 1;
                    p.deadline = now + T3485_DURATION;
                });
                if running {
                    send_again(ctx, &p);
                }
            }
        }
    }
}

/// Every procedure of `mme_ue_id` is `by` older, and its T3485 too. Test-only.
#[cfg(test)]
pub(crate) fn age_for_test(mme_ue_id: u64, by: Duration) {
    for p in procedures().iter_mut().filter(|p| p.mme_ue_id == mme_ue_id) {
        p.started -= by;
        p.deadline -= by;
        if let Step::Handover(_, at) = &mut p.step {
            *at -= by;
        }
    }
}

/// A procedure whose Create Session Request for `sess_id` is out. Test-only.
#[cfg(test)]
pub(crate) fn asked_for_test(mme_ue_id: u64, pti: u8, sess_id: u64, ebi: u8) {
    let now = Instant::now();
    procedures().push(Procedure {
        mme_ue_id,
        pti,
        sess_id,
        ebi,
        step: Step::Create,
        sent_on: (0, 0),
        accepted: false,
        retries: 0,
        deadline: now,
        started: now,
    });
}

#[cfg(test)]
pub(crate) fn clear_for_test() {
    procedures().clear();
}
