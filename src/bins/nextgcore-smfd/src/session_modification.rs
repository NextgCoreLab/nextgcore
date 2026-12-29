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
    default_rates: default_flow::DefaultRates,
    /// #2665: the PCC rules, and those that were on a QoS flow besides the default one.
    pcc_decisions: policy::PccDecisions,
    pcc_sdf: Vec<pcc_sdf::SdfRule>,
    qos_flows: Vec<qos_flow::QosFlow>,
}

impl DefaultQos {
    pub(crate) fn of(binding: &context::PolicyBinding) -> Self {
        Self {
            ambr_ul_bps: binding.ambr_ul_bps,
            ambr_dl_bps: binding.ambr_dl_bps,
            five_qi: binding.five_qi,
            arp_priority_level: binding.arp_priority_level,
            def_arp: binding.def_arp.clone(),
            default_rates: binding.default_rates,
            pcc_decisions: binding.pcc_decisions.clone(),
            pcc_sdf: binding.pcc_sdf.clone(),
            qos_flows: binding.qos_flows.clone(),
        }
    }

    /// The Session-AMBR, uplink and downlink.
    pub(crate) fn ambr_ul_dl(&self) -> (u64, u64) {
        (self.ambr_ul_bps, self.ambr_dl_bps)
    }

    /// The 5QI and the ARP priority level of the default flow.
    pub(crate) fn five_qi_and_arp(&self) -> (u8, u8) {
        (self.five_qi, self.arp_priority_level)
    }

    /// Whether PCC rule `id` and its QoS decisions were as they are in `now`.
    fn had_rule_as(&self, now: &policy::PccDecisions, id: &str) -> bool {
        let of = |d: &policy::PccDecisions| Some((d.pcc_rules.get(id)?.clone(), qos_of(d, id)));
        of(&self.pcc_decisions) == of(now)
    }

    /// The PCC rules on the default flow of `now` that moved to its 5QI and ARP with it.
    fn rules_moved_with_the_default(&self, now: &context::PolicyBinding) -> Vec<String> {
        let parameters = |d: &policy::PccDecisions, id: &str| -> Vec<_> {
            qos_of(d, id)
                .iter()
                .map(|q| (q["5qi"].clone(), q["arp"].clone()))
                .collect()
        };
        let own = |id: &String| {
            now.pcc_sdf
                .iter()
                .any(|r| r.flow.is_some() && r.rule_id == *id)
        };
        self.pcc_decisions
            .pcc_rules
            .keys()
            .filter(|id| now.pcc_decisions.pcc_rules.contains_key(*id) && !own(id))
            .filter(|id| parameters(&self.pcc_decisions, id) != parameters(&now.pcc_decisions, id))
            .cloned()
            .collect()
    }

    /// The PCC rules of `now` whose QoS flow, not the default one, is not as it was.
    fn rules_on_changed_flows(&self, now: &context::PolicyBinding) -> Vec<String> {
        now.pcc_sdf
            .iter()
            .filter(|r| {
                let Some(on) = r.flow else {
                    return false;
                };
                let flow =
                    |all: &[qos_flow::QosFlow]| all.iter().find(|f| f.qfi == on.qfi).cloned();
                flow(&self.qos_flows) != flow(&now.qos_flows) || !self.pcc_sdf.contains(r)
            })
            .map(|r| r.rule_id.clone())
            .collect()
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

/// Change the entry of the modification that runs for the session, if one does.
fn of_running_modification(sm_context_ref: &str, change: impl FnOnce(&mut GsmProcedureTimer)) {
    if let Ok(mut timers) = gsm_procedure_timers().lock() {
        let running = timers.get_mut(sm_context_ref);
        if let Some(entry) = running.filter(|t| t.timer_id == timer::SmfTimerId::T3591) {
            change(entry);
        }
    }
}

/// T3591 runs from now on, as for a command that has just been sent.
fn start_again(entry: &mut GsmProcedureTimer) {
    let configs = timer::SmfTimerConfigs::default();
    let duration = configs.get(entry.timer_id).map(|c| c.duration);
    entry.attempts = 0;
    entry.deadline = std::time::Instant::now() + duration.unwrap_or_default();
}

/// The user plane is set up again while a modification runs, which that aborts (TS 24.501
/// §6.3.2.5 g), #3245). The setup has all of it for the NG-RAN. The UE may still get the
/// command, from the NG-RAN or from an AMF that kept it while it paged, and its answer counts.
/// One that does not answer is sent the command again when T3591, started again here, expires.
pub(crate) fn aborted_by_setup(sm_context_ref: &str) {
    of_running_modification(sm_context_ref, |entry| {
        // A QoS Monitoring Request is not in the setup.
        entry.in_setup = !entry.n2.as_ref().is_some_and(|n2| n2.qos_monitoring);
        start_again(entry);
        log::info!("ref={sm_context_ref}: the modification waits for the user plane");
    });
}

/// The NG-RAN has set the user plane up, so it has what an aborted modification was to tell
/// it. T3591 runs for the UE alone. A modification that began after the setup request goes on.
pub(crate) fn set_up_by_ran(sm_context_ref: &str) {
    of_running_modification(sm_context_ref, |entry| {
        if std::mem::take(&mut entry.in_setup) {
            entry.n2 = None;
            start_again(entry);
        }
    });
}

/// The UE takes the session over while a modification runs, which ends it (TS 24.501 §6.3.2.5
/// h)). One that began after the setup for it goes on.
pub(crate) fn ended_by_takeover(sm_context_ref: &str) {
    let mut ends = false;
    of_running_modification(sm_context_ref, |entry| ends = entry.in_setup);
    if ends {
        cancel_gsm_timer(sm_context_ref, timer::SmfTimerId::T3591);
    }
}

/// The NG-RAN refused the modification (`PDU_RES_MOD_FAIL`), so it did not give the
/// command to the UE either (TS 23.502 §4.3.3.2 step 7). The procedure ends (TS 24.501
/// §6.3.2.5 e)), the UPF and the binding go back to the default QoS and Session-AMBR of
/// before, and a UE that asked for the modification gets a reject.
///
/// The PCC rules on the default flow stay. One that moved with the default QoS goes back to
/// what it was, and another that is on it only with the refused QoS gets a flow of its own
/// again, in another modification. A rule on a QoS flow that the modification was to set up
/// or change goes back to what it was (`RES_ALLO_FAIL`, #2665).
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
    if running.n2.is_none() {
        // #3245: it has it from the setup. The UE did not get this command.
        log::info!("ref={sm_context_ref}: the NG-RAN refused a modification of before the setup");
        return SbiResponse::with_status(200)
            .with_body(serde_json::json!({}).to_string(), "application/json");
    }
    if replaced_one_refused(sm_context_ref) {
        log::warn!("ref={sm_context_ref}: the NG-RAN refused a modification, the next goes on");
        return SbiResponse::with_status(200)
            .with_body(serde_json::json!({}).to_string(), "application/json");
    }
    cancel_gsm_timer(sm_context_ref, timer::SmfTimerId::T3591);
    log::warn!("ref={sm_context_ref}: the NG-RAN refused the modification, it is aborted");
    if let Some(before) = running.n2.as_ref().and_then(|n2| n2.before.first()) {
        // On the heap: the future of an update is small (#3451).
        Box::pin(restore(sm_context_ref, before)).await;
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
    decision.def_rates = before.default_rates;
    // One that was the same before gets the same flow, so it goes.
    let (gone, mut kept): (Vec<String>, Vec<String>) = before
        .rules_on_changed_flows(&binding)
        .into_iter()
        .partition(|id| {
            !before.pcc_decisions.pcc_rules.contains_key(id)
                || before.had_rule_as(&binding.pcc_decisions, id)
        });
    kept.extend(before.rules_moved_with_the_default(&binding));
    decision
        .pcc_decisions
        .keep_rules_as_before(&before.pcc_decisions, &kept);
    decision
        .pcc_decisions
        .keep_rules_as_before(&policy::PccDecisions::default(), &gone);

    let mut pcc_sdf = PccSdfOutcome::default();
    if let Some(seid) = lookup_upf_seid(sm_context_ref) {
        let qer = pfcp_update_session_qos(
            smf_n4_seid_for(sm_context_ref),
            seid,
            binding.qfi,
            Some(&binding),
            &decision,
        );
        if let Err(e) = qer.await {
            // The binding keeps what the UPF has.
            log::error!("ref={sm_context_ref}: the QoS of before is not restored: {e}");
            return;
        }
        pcc_sdf = apply_pcc_sdf(sm_context_ref, &binding, &decision, seid).await;
    }
    store_decision(sm_context_ref, &decision, &mut pcc_sdf, &binding);
    crate::usage_mon::apply(sm_context_ref).await;
    if let Some(association) = binding.sm_policy() {
        let mut reports = pcc_sdf::build_rule_reports(&gone, &kept, "RES_ALLO_FAIL");
        reports.extend(pcc_sdf.rule_reports);
        spawn_pcc_rule_report(sm_context_ref, association, reports, pcc_sdf.allocated);
    }
    log::info!(
        "ref={sm_context_ref}: back to Session-AMBR UL/DL {}/{} bps, 5QI {}",
        before.ambr_ul_bps,
        before.ambr_dl_bps,
        before.five_qi
    );
    let Some(now) = lookup_policy_binding(sm_context_ref) else {
        return;
    };
    let is_new = |f: &qos_flow::QosFlow| {
        let mut others = binding.qos_flows.iter().chain(&before.qos_flows);
        !others.any(|o| o.binding == f.binding)
    };
    if now.qos_flows.iter().any(is_new) {
        let without_it = context::PolicyBinding {
            pcc_sdf: binding.pcc_sdf,
            qos_flows: binding.qos_flows,
            ..now
        };
        signal_policy_change(sm_context_ref, &without_it);
    }
}

/// The QoS decisions PCC rule `id` refers to.
fn qos_of(decisions: &policy::PccDecisions, id: &str) -> Vec<serde_json::Value> {
    let refs = decisions.pcc_rules.get(id).map(|r| &r["refQosData"]);
    refs.and_then(|r| r.as_array())
        .into_iter()
        .flatten()
        .filter_map(|q| decisions.qos_decs.get(q.as_str()?).cloned())
        .collect()
}

/// Change what is not stored of the policy binding of an SM context.
pub(crate) fn update_in_memory(
    sm_context_ref: &str,
    change: impl FnOnce(&mut context::PolicyBinding),
) {
    let ctx = smf_self();
    let Ok(ctx) = ctx.read() else {
        return;
    };
    if let Ok(mut bindings) = ctx.policy_bindings.write() {
        bindings.get_mut(sm_context_ref).map(change);
    };
}

/// Change the policy binding of an SM context and store it: the changed one, or `None` if
/// there is none.
pub(crate) fn update_binding(
    sm_context_ref: &str,
    change: impl FnOnce(&mut context::PolicyBinding),
) -> Option<context::PolicyBinding> {
    let ctx = smf_self();
    let ctx = ctx.read().ok()?;
    let changed = {
        let mut bindings = ctx.policy_bindings.write().ok()?;
        let b = bindings.get_mut(sm_context_ref)?;
        change(b);
        b.clone()
    };
    ctx.persist();
    Some(changed)
}

fn update_unsynced(sm_context_ref: &str, change: impl FnOnce(&mut qos_flow::Unsynced)) {
    if lookup_policy_binding(sm_context_ref).is_some_and(|b| !b.qos_unsynced.is_empty()) {
        update_binding(sm_context_ref, |b| change(&mut b.qos_unsynced));
    }
}

impl AnsweredModification {
    /// The QoS rules and flow descriptions the answer settles: those no later command has too.
    fn settled(&self) -> qos_flow::InCommand {
        let mut settled = qos_flow::InCommand::of(&self.command);
        for later in &self.later {
            let later = qos_flow::InCommand::of(later);
            settled.rules.retain(|id, _| !later.rules.contains_key(id));
            settled.flows.retain(|id, _| !later.flows.contains_key(id));
            settled
                .mapped
                .retain(|id, _| !later.mapped.contains_key(id));
        }
        settled
    }
}

/// The UE has the QoS rules and flow descriptions of the `answered` command (#2665). One that
/// changed since is still to be sent.
pub(crate) fn confirmed_by_ue(sm_context_ref: &str, answered: &AnsweredModification) {
    let settled = answered.settled();
    // #2664: one that the UE asked for has its PTI.
    let asked_for = policy::parse_n1_sm_header(&answered.command).is_some_and(|h| h.pti != 0);
    let binding = lookup_policy_binding(sm_context_ref);
    if asked_for && binding.is_some_and(|b| b.first_ue_modification_pending) {
        update_binding(sm_context_ref, |b| b.first_ue_modification_pending = false);
    }
    if lookup_policy_binding(sm_context_ref).is_none_or(|b| b.qos_unsynced.is_empty()) {
        return;
    }
    update_binding(sm_context_ref, |b| {
        let mut changes = qos_flow::changes_for_ue(&b.qos_unsynced, &b.pcc_sdf, &b.qos_flows);
        let default_flow = default_flow_for_ue(sm_context_ref, b);
        (changes.descriptions).extend(default_flow.map(|f| f.description(b.qfi)));
        let now = qos_flow::InCommand::with(&changes);
        // Its mapped context is always in the command with it.
        let default_flow = settled.flows.get(&b.qfi);
        let has_default_flow = default_flow.is_some() && default_flow == now.flows.get(&b.qfi);
        let u = &mut b.qos_unsynced;
        u.ue_default_flow &= !has_default_flow;
        (u.ue_rules).retain(|id| settled.rules.get(id) != now.rules.get(id));
        (u.ue_flows).retain(|id| settled.flows.get(id) != now.flows.get(id));
        (u.ue_ebis).retain(|id| settled.mapped.get(id) != now.mapped.get(id));
    });
}

/// What an N2 answer that accepts the session, `transfer`, says of its QoS flows besides the
/// default one (#2665). A flow the NG-RAN did not take is gone: "the SMF shall remove the PCC
/// rules bound to this QoS Flow and report to the PCF" (TS 23.503 §6.1.3.2.4).
pub(crate) fn note_ran_flows(sm_context_ref: &str, n2_sm_info_type: &str, transfer: &[u8]) {
    let Some(binding) = lookup_policy_binding(sm_context_ref) else {
        return;
    };
    let qfis: Vec<u8> = binding.qos_flows.iter().map(|f| f.qfi).collect();
    let mut failed = n2_transfer::failed_flows(n2_sm_info_type, transfer, &qfis);
    if n2_sm_info_type == "PATH_SWITCH_REQ" {
        // The source NG-RAN, and so the target, may not have got these yet.
        failed.retain(|qfi| !binding.qos_unsynced.ran_flows.contains(qfi));
        qos_notification::after_handover(sm_context_ref);
    } else if !modification_out(sm_context_ref) {
        update_unsynced(sm_context_ref, |u| u.ran_flows.clear());
    }
    not_taken_by_ran(sm_context_ref, failed);
}

/// The UE is on the target NG-RAN of an N2 handover, which took the QoS flows `accepted`
/// (#2665). One the source had yet to take was not asked of the target either.
pub(crate) fn handed_over(sm_context_ref: &str, accepted: &[u8]) {
    let Some(binding) = lookup_policy_binding(sm_context_ref) else {
        return;
    };
    let known = &binding.qos_unsynced.ran_flows;
    let qfis = binding.qos_flows.iter().map(|f| f.qfi);
    let failed = qfis
        .filter(|qfi| !accepted.contains(qfi) && !known.contains(qfi))
        .collect();
    not_taken_by_ran(sm_context_ref, failed);
    qos_notification::after_handover(sm_context_ref);
}

pub(crate) fn not_taken_by_ran(sm_context_ref: &str, failed: Vec<u8>) {
    if !failed.is_empty() {
        log::warn!("ref={sm_context_ref}: the NG-RAN did not take the QoS flows {failed:?}");
        spawn_flows_gone(sm_context_ref, move |r| {
            r.flow.is_some_and(|f| failed.contains(&f.qfi))
        });
    }
}

/// Take these PCC rules out and report them to the PCF.
pub(crate) fn rules_gone(sm_context_ref: &str, rules: Vec<String>) {
    if !rules.is_empty() {
        spawn_flows_gone(sm_context_ref, move |r| rules.contains(&r.rule_id));
    }
}

/// Whether the NG-RAN has yet to answer a modification.
fn modification_out(sm_context_ref: &str) -> bool {
    gsm_procedure_timers().lock().is_ok_and(|t| {
        t.get(sm_context_ref)
            .and_then(|t| t.n2.as_ref())
            .is_some_and(|n2| !n2.before.is_empty())
    })
}

/// The UE rejected the `answered` command: it has none of its QoS rules and flow descriptions
/// (TS 24.501 §6.3.2.4 NOTE 4), so their PCC rules go, also from the NG-RAN (#2665).
pub(crate) fn refused_by_ue(sm_context_ref: &str, answered: &AnsweredModification) {
    let Some(binding) = lookup_policy_binding(sm_context_ref) else {
        return;
    };
    let (settled, unsynced) = (answered.settled(), binding.qos_unsynced);
    let affected = move |r: &pcc_sdf::SdfRule| {
        r.flow.is_some_and(|f| {
            settled.flows.contains_key(&f.qfi) && unsynced.ue_flows.contains(&f.qfi)
        }) || (r.ue.as_ref()).is_some_and(|u| {
            settled.rules.contains_key(&u.qri) && unsynced.ue_rules.contains(&u.qri)
        })
    };
    if binding.pcc_sdf.iter().any(&affected) {
        spawn_flows_gone(sm_context_ref, affected);
    }
}

/// Remove the PCC rules that `affected` names, with the QoS flows only they are on: at the
/// UPF, the UE and the NG-RAN, and tell the PCF (`RES_ALLO_FAIL`, TS 29.512 §4.2.4.15).
/// Spawned: the caller is answering the AMF.
fn spawn_flows_gone(
    sm_context_ref: &str,
    affected: impl Fn(&pcc_sdf::SdfRule) -> bool + Send + 'static,
) {
    let r = sm_context_ref.to_string();
    tokio::spawn(async move {
        let _applying = SmContextLock::acquire(policy_apply_locks(), &r).await;
        let Some(binding) = lookup_policy_binding(&r) else {
            return;
        };
        let gone: Vec<String> = binding
            .pcc_sdf
            .iter()
            .filter(|rule| affected(rule))
            .map(|rule| rule.rule_id.clone())
            .collect();
        let Some(seid) = lookup_upf_seid(&r).filter(|_| !gone.is_empty()) else {
            return;
        };
        let mut decision = enforced_policy_decision(&binding);
        decision
            .pcc_decisions
            .keep_rules_as_before(&policy::PccDecisions::default(), &gone);
        let mut outcome = apply_pcc_sdf(&r, &binding, &decision, seid).await;
        store_decision(&r, &decision, &mut outcome, &binding);
        crate::usage_mon::apply(&r).await;
        signal_policy_change(&r, &binding);
        if let Some(association) = binding.sm_policy() {
            let mut reports = pcc_sdf::build_rule_reports(&gone, &[], "RES_ALLO_FAIL");
            reports.extend(outcome.rule_reports);
            spawn_pcc_rule_report(&r, association, reports, outcome.allocated);
        }
    });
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
            b.change_default_flow(|b| {
                b.ambr_ul_bps = decision.sess_ambr_ul_bps;
                b.ambr_dl_bps = decision.sess_ambr_dl_bps;
                b.five_qi = decision.def_five_qi;
                b.default_rates = decision.def_rates;
            });
            b.arp_priority_level = decision.arp_priority_level;
            b.def_arp = decision.def_arp.clone();
            b.pcc_sdf_flow = (b.pcc_sdf_flow).map(|flow| default_flow::refs_after(flow, decision));
            // #2313, #2315: the rules the UPF did not take stay as they were.
            b.pcc_decisions = pcc_sdf.held_decisions(&decision.pcc_decisions, enforced);
            pcc_sdf.store_in(b);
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
    drop(ctx);
    let before = enforced.pcc_decisions.revalidation_time.as_deref();
    crate::revalidation::decided(sm_context_ref, before);
    crate::charging::decided(sm_context_ref, &enforced.pcc_decisions);
    crate::ethernet::decided(sm_context_ref);
}
