//! A PDU session modification that the NG-RAN refuses (#2663), and 5GSM procedures that
//! collide (#2661).

use super::*;

/// What a modification changes at the NG-RAN and the UE. Its command keeps what was in
/// force before, until the NG-RAN has taken the change.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct DefaultQos {
    ambr_ul_bps: u64,
    ambr_dl_bps: u64,
    five_qi: u8,
    arp_priority_level: u8,
    def_arp: Option<policy::Arp>,
}

impl DefaultQos {
    pub(crate) fn of(binding: &context::PolicyBinding) -> Self {
        Self {
            ambr_ul_bps: binding.ambr_ul_bps,
            ambr_dl_bps: binding.ambr_dl_bps,
            five_qi: binding.five_qi,
            arp_priority_level: binding.arp_priority_level,
            def_arp: binding.def_arp.clone(),
        }
    }
}

/// The PTI of the PDU SESSION RELEASE COMMAND of the release that runs for the session,
/// if one does: from its first step on, also before the command is sent.
pub(crate) fn release_running(sm_context_ref: &str) -> Option<u8> {
    let command = lookup_policy_binding(sm_context_ref)?.release_command?;
    Some(policy::parse_n1_sm_header(&command)?.pti)
}

/// Why a request of the UE is ignored: another procedure of the session goes on (TS
/// 24.501 §6.3.2.5 d), §6.3.3.5 b) and c)). A request that the UE sends again finds the
/// command of its own procedure, which its timer sends again.
pub(crate) fn collision(sm_context_ref: &str, message_type: u8, pti: u8) -> Option<&'static str> {
    use gsm_build::message_type as mt;
    let release = release_running(sm_context_ref);
    match message_type {
        mt::PDU_SESSION_MODIFICATION_REQUEST if release.is_some() => {
            Some("the session is being released")
        }
        mt::PDU_SESSION_MODIFICATION_REQUEST
            if gsm_timer_armed(sm_context_ref, timer::SmfTimerId::T3591) =>
        {
            Some("a modification of the session is running")
        }
        mt::PDU_SESSION_RELEASE_REQUEST
            if release.is_some_and(|in_use| in_use == PTI_UNASSIGNED || in_use == pti) =>
        {
            Some("the session is being released")
        }
        _ => None,
    }
}

/// The NG-RAN took a change (`PDU_RES_MOD_RSP`): there is nothing to go back to from it. An
/// answer does not name its request, so it is the oldest one's (NGAP keeps the order).
pub(crate) fn accepted_by_ran(sm_context_ref: &str) {
    if let Ok(mut timers) = gsm_procedure_timers().lock() {
        if let Some(n2) = timers.get_mut(sm_context_ref).and_then(|t| t.n2.as_mut()) {
            if !n2.before.is_empty() {
                n2.before.remove(0);
            }
        }
    }
}

/// The NG-RAN refused the modification (`PDU_RES_MOD_FAIL`), so it did not give the
/// command to the UE either (TS 23.502 §4.3.3.2 step 7). The procedure ends (TS 24.501
/// §6.3.2.5 e)), the UPF and the binding go back to the default QoS and Session-AMBR of
/// before, and a UE that asked for the modification gets a reject.
///
/// The PCC rules on the default flow stay. One that is on it only with the refused default
/// QoS would need a flow of its own again: the UPF removes it and the PCF is told
/// (`NO_QOS_FLOW_BOUND`).
///
/// With a later modification out as well, which carries the whole QoS, that one goes on. It
/// goes back to what was before both.
pub(crate) async fn refused_by_ran(sm_context_ref: &str) -> SbiResponse {
    let running = gsm_procedure_timers()
        .lock()
        .ok()
        .and_then(|t| t.get(sm_context_ref).cloned())
        .filter(|t| t.timer_id == timer::SmfTimerId::T3591);
    let Some(running) = running else {
        log::warn!("ref={sm_context_ref}: the NG-RAN refused a modification that has ended");
        return SbiResponse::with_status(200)
            .with_body(serde_json::json!({}).to_string(), "application/json");
    };
    if replaced_one_refused(sm_context_ref) {
        log::warn!("ref={sm_context_ref}: the NG-RAN refused a modification, the next goes on");
        return SbiResponse::with_status(200)
            .with_body(serde_json::json!({}).to_string(), "application/json");
    }
    cancel_gsm_timer(sm_context_ref, timer::SmfTimerId::T3591);
    log::warn!("ref={sm_context_ref}: the NG-RAN refused the modification, it is aborted");
    if let Some(before) = running.n2.as_ref().and_then(|n2| n2.before.first()) {
        restore(sm_context_ref, before).await;
    }
    let pti = policy::parse_n1_sm_header(&running.command).map_or(PTI_UNASSIGNED, |h| h.pti);
    if pti == PTI_UNASSIGNED {
        return SbiResponse::with_status(200)
            .with_body(serde_json::json!({}).to_string(), "application/json");
    }
    let reject = policy::build_modification_reject(
        running.psi,
        pti,
        policy::gsm_cause::REQUEST_REJECTED_UNSPECIFIED,
    );
    let body = serde_json::json!({ "n1SmMsg": { "contentId": "n1SmMsg" } });
    sbi_response_with_n1(200, body, &reject)
}

/// Whether the refused modification has been replaced by one the NG-RAN has yet to answer.
fn replaced_one_refused(sm_context_ref: &str) -> bool {
    let Ok(mut timers) = gsm_procedure_timers().lock() else {
        return false;
    };
    let n2 = timers.get_mut(sm_context_ref).and_then(|t| t.n2.as_mut());
    match n2 {
        Some(n2) if n2.before.len() > 1 => {
            // The oldest `before` stays, now as the next one's.
            n2.before.remove(1);
            true
        }
        _ => false,
    }
}

async fn restore(sm_context_ref: &str, before: &DefaultQos) {
    let _applying = SmContextLock::acquire(policy_apply_locks(), sm_context_ref).await;
    let Some(binding) = lookup_policy_binding(sm_context_ref) else {
        return;
    };
    let mut decision = enforced_policy_decision(&binding);
    decision.sess_ambr_ul_bps = before.ambr_ul_bps;
    decision.sess_ambr_dl_bps = before.ambr_dl_bps;
    decision.def_five_qi = before.five_qi;
    decision.arp_priority_level = before.arp_priority_level;
    decision.def_arp = before.def_arp.clone();

    let mut pcc_sdf = PccSdfOutcome::default();
    if let Some(seid) = lookup_upf_seid(sm_context_ref) {
        let qer = pfcp_update_session_qer(
            smf_n4_seid_for(sm_context_ref),
            seid,
            binding.qfi,
            before.ambr_ul_bps,
            before.ambr_dl_bps,
            transport_marking::changed(&binding, before.five_qi, before.arp_priority_level),
        );
        if let Err(e) = qer.await {
            // The binding keeps what the UPF has.
            log::error!("ref={sm_context_ref}: the QoS of before is not restored: {e}");
            return;
        }
        pcc_sdf = apply_pcc_sdf(sm_context_ref, &binding, &decision, seid).await;
    }
    store_decision(sm_context_ref, &decision, &mut pcc_sdf, &binding);
    if let Some(pol_id) = binding.sm_policy_id.as_deref() {
        spawn_pcc_rule_report(
            sm_context_ref,
            pol_id,
            pcc_sdf.rule_reports,
            pcc_sdf.allocated,
        );
    }
    log::info!(
        "ref={sm_context_ref}: back to Session-AMBR UL/DL {}/{} bps, 5QI {}",
        before.ambr_ul_bps,
        before.ambr_dl_bps,
        before.five_qi
    );
}

/// Record `decision`, which the UPF took as `pcc_sdf` says, in the binding and the
/// session, durably. `enforced` is the binding it was applied to.
pub(crate) fn store_decision(
    sm_context_ref: &str,
    decision: &policy::PolicyDecision,
    pcc_sdf: &mut PccSdfOutcome,
    enforced: &context::PolicyBinding,
) {
    let ctx = smf_self();
    let Ok(ctx) = ctx.read() else {
        return;
    };
    if let Ok(mut bindings) = ctx.policy_bindings.write() {
        if let Some(b) = bindings.get_mut(sm_context_ref) {
            // #1573, #1387 review M1: all of it. A re-activation rebuilds the setup
            // transfer from the binding.
            b.ambr_ul_bps = decision.sess_ambr_ul_bps;
            b.ambr_dl_bps = decision.sess_ambr_dl_bps;
            b.five_qi = decision.def_five_qi;
            b.arp_priority_level = decision.arp_priority_level;
            b.def_arp = decision.def_arp.clone();
            // #2313, #2315: the rules the UPF did not take stay as they were.
            b.pcc_decisions = pcc_sdf.held_decisions(&decision.pcc_decisions, enforced);
            if let Some(rules) = pcc_sdf.installed.take() {
                b.pcc_sdf = rules;
            }
            if let Some(u) = pcc_sdf.unconfirmed.take() {
                b.pcc_sdf_unconfirmed = u;
            }
        }
    }
    // The Retrieve and the EPS interworking encoders read the session's.
    ctx.sess_modify_by_sm_context_ref(sm_context_ref, |sess| {
        sess.session_ambr = context::SessionAmbr {
            uplink: decision.sess_ambr_ul_bps,
            downlink: decision.sess_ambr_dl_bps,
        };
    });
    // Issue #191.
    ctx.persist();
}
