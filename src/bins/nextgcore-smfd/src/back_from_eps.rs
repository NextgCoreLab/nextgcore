//! A session that is in EPS comes to 5GS without N26 (#3777, TS 23.502 §4.11.2.3): the UE asks for
//! it with the request type "existing PDU session".
//!
//! Until the NG-RAN has the resources, the downlink stays at the SGW and the session counts as one
//! in EPS ([`Takeover::Returning`]). Then the downlink is switched (step 9), and the SGW and the MME
//! are asked to release the PDN connection (step 10). If the NG-RAN refuses, the session goes on in
//! EPS.

use std::time::Instant;

use crate::context::{smf_self, SmfSess, UpCnxState};
use crate::eps_takeover::Takeover;
use crate::n4_build::{
    apply_action::{BUFF, NOCP},
    SessionModificationParams,
};
use crate::release_in_eps::Request;
use crate::session_modification::update_binding;
use crate::{eps_flows, eps_to_5gs, qos_in_eps};

/// The session of `sm_context_ref`, if `change` says so.
fn modify<R>(sm_context_ref: &str, change: impl FnOnce(&mut SmfSess) -> Option<R>) -> Option<R> {
    let ctx = smf_self();
    let ctx = ctx.read().ok()?;
    ctx.sess_modify_by_sm_context_ref(sm_context_ref, change)?
}

/// Whether the session is on its way, and an SGW still has it.
fn is_in_eps(sess: &SmfSess) -> bool {
    sess.in_eps() && matches!(sess.takeover, Takeover::Returning { .. })
}

/// The UE asks for the session. Nothing happens to one that is in 5GS.
pub(crate) fn begin(sm_context_ref: &str) {
    modify(sm_context_ref, |s| {
        s.in_eps().then(|| {
            s.takeover = Takeover::Returning {
                since: Instant::now(),
                is_set_up: false,
            };
        })
    });
}

/// Whether the UE is on its way back, and its downlink still at the SGW.
pub(crate) fn is_at_sgw(sm_context_ref: &str) -> bool {
    modify(sm_context_ref, |s| is_in_eps(s).then_some(())).is_some()
}

/// The NG-RAN has the resources: the UPF is asked to switch the downlink now.
pub(crate) fn is_set_up_by_ran(sm_context_ref: &str) {
    modify(sm_context_ref, |s| {
        if let Takeover::Returning { is_set_up, .. } = &mut s.takeover {
            *is_set_up = true;
        }
        Some(())
    });
}

/// The downlink is at the NG-RAN. The session is in 5GS, and its PDN connection ends. The answer of
/// the SGW is not waited for: the session goes on without one.
pub(crate) async fn end(sm_context_ref: &str) {
    let before = modify(sm_context_ref, |s| {
        if !matches!(s.takeover, Takeover::Returning { .. }) {
            return None;
        }
        let before = s.clone();
        s.is_in_5gs();
        Some(before)
    });
    let Some(before) = before else { return };
    let request = Request::after_move(&before);
    forget_bearers(sm_context_ref, &before);
    log::info!("ref={sm_context_ref}: the UE has taken the session to 5GS, without N26");
    if let Some(request) = request {
        request.send().await;
    }
}

/// The EPS bearer identities were the MME's: the AMF does not know them, and the UE has not got them
/// (TS 24.501 §6.1.4.2).
fn forget_bearers(sm_context_ref: &str, sess: &SmfSess) {
    update_binding(sm_context_ref, |b| {
        b.mapped_eps_bearer_id = None;
        b.qos_flows.iter_mut().for_each(|f| f.ebi = None);
    });
    if let Ok(ctx) = smf_self().read() {
        for bearer in eps_to_5gs::session_bearers(sess) {
            ctx.bearer_modify(bearer.id, |b| b.is_ebi_revoked = true);
        }
    }
}

/// The session does not get to 5GS and goes on in EPS. The AMF is told that its SM context is
/// released. `false` when it is not on its way, or its PDN connection has ended meanwhile.
pub(crate) fn give_up(sm_context_ref: &str) -> bool {
    let id = modify(sm_context_ref, |s| {
        if !s.in_eps() && matches!(s.takeover, Takeover::Returning { .. }) {
            s.takeover = Takeover::No;
        }
        is_in_eps(s).then(|| {
            s.takeover = Takeover::Done;
            s.up_cnx_state = UpCnxState::Deactivated;
            s.sm_context_status_uri = None;
            s.id
        })
    });
    let Some(id) = id else { return false };
    log::info!("ref={sm_context_ref}: the session does not get to 5GS; it goes on in EPS");
    let mut amf = None;
    update_binding(sm_context_ref, |b| amf = b.sm_context_status_uri.take());
    if let Some(amf) = amf {
        let running = crate::SideEffectsRunning::begin();
        tokio::spawn(async move {
            let _running = running;
            crate::send_sm_context_status_notification(Some(&amf), "RELEASED", None).await;
        });
    }
    qos_in_eps::tell(id);
    true
}

/// The PDN connection of `sess` ends while the UE is on its way to 5GS: the session stays, without a
/// place for its downlink until the NG-RAN answers. `None` when it is not on its way.
pub(crate) fn left_eps(sess: &SmfSess) -> Option<String> {
    let reference = sess.sm_context_ref.as_deref()?;
    modify(reference, |s| {
        if !is_in_eps(s) {
            return None;
        }
        let takeover = s.takeover.clone();
        s.is_in_5gs();
        s.takeover = takeover;
        Some(())
    })?;
    log::info!("ref={reference}: its PDN connection has ended; the session goes on in 5GS");
    Some(reference.to_string())
}

/// The UPF buffers the downlink of a session after [`left_eps`], unless the NG-RAN has answered.
pub(crate) async fn buffer(sm_context_ref: &str) {
    let seid = crate::smf_n4_seid_for(sm_context_ref);
    let mut params = SessionModificationParams::default();
    let back = eps_flows::back(sm_context_ref, &mut params).await;
    let _far = crate::SmContextLock::acquire(crate::dl_far_locks(), &seid.to_string()).await;
    let waits = modify(sm_context_ref, |s| {
        let is_set_up = match s.takeover {
            Takeover::Returning { is_set_up, .. } => is_set_up,
            _ => s.up_cnx_state != UpCnxState::Deactivated,
        };
        (!is_set_up && !s.in_eps()).then(|| s.clone())
    });
    let Some((sess, upf_seid)) = waits.zip(crate::lookup_upf_seid(sm_context_ref)) else {
        return;
    };
    params.update_fars_apply_action = vec![(crate::DL_FAR_ID, BUFF | NOCP)];
    match crate::pfcp_modify_with(seid, upf_seid, &params).await {
        Ok(_) => {
            if let Some(back) = back {
                back.done();
            }
            forget_bearers(sm_context_ref, &sess);
        }
        Err(e) => log::warn!("ref={sm_context_ref}: the UPF does not buffer the downlink ({e})"),
    }
}
