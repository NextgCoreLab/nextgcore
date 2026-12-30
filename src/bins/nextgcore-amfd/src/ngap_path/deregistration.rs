//! The end of a registration at the other NFs, whichever way the UE is deregistered, and the
//! network-initiated deregistration of a UE in CM-IDLE (TS 23.502 §4.2.2.3).

use super::*;
use crate::operator_barring::Bar;

/// A UE to deregister that was in CM-IDLE when that was asked for, or used emergency services.
pub(super) struct HeldDeregistration {
    ue: u64,
    reregistration_required: bool,
    gmm_cause: Option<GmmCause>,
    /// The UE is paged, and has not come back since.
    paged: bool,
    /// The UE uses emergency services (#3524).
    emergency: bool,
}

/// What to do now for a [`HeldDeregistration`].
enum Next {
    Wait,
    Page(Box<AmfUe>),
    /// The page was not answered, or the UE cannot be paged.
    Unreachable,
    Send,
    /// The reason has gone meanwhile.
    Drop,
}

/// The PDU sessions that the context has for a UE. Takes the context lock.
fn sessions_of(amf_ue_ngap_id: u64) -> Vec<crate::context::AmfSess> {
    let ctx = crate::context::amf_self();
    let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
    let ran_ue = ctx.ran_ue_find_by_amf_ue_ngap_id(amf_ue_ngap_id);
    ctx.sess_list_for_ue(ran_ue.map_or(amf_ue_ngap_id, |ran_ue| ran_ue.amf_ue_id))
}

/// The IDs of the PDU sessions of a UE that went to the EPS (#3746). Takes the context lock.
pub(super) fn sessions_in_eps(amf_ue_ngap_id: u64) -> Vec<u8> {
    let sessions = sessions_of(amf_ue_ngap_id).into_iter();
    let in_eps = sessions.filter(|sess| sess.eps_move == EpsMove::Moved);
    in_eps.map(|sess| sess.psi).collect()
}

impl NgapServer {
    /// End the registration of a UE this AMF deregisters, for whatever reason: at the UDM,
    /// the PCF, the NSACF and the AUSF, for the subscribers of events, and here. Not its PDU
    /// sessions and its NG connection, which each caller releases in its own way.
    ///
    /// For a UE that another AMF serves it is [`Self::deregistered_ue_cleanup`] alone: what
    /// is at the UDM belongs to that AMF.
    pub(super) fn end_registration(&mut self, amf_ue_ngap_id: u64) {
        self.remove_unsecured_authentication_result(amf_ue_ngap_id);
        if self.purge_at_udm(amf_ue_ngap_id).is_none() {
            // It did not get as far as the UDM.
            self.remove_authentication_result(amf_ue_ngap_id);
        }
        self.deregistered_ue_cleanup(amf_ue_ngap_id);
    }

    /// Purge the UE (TS 23.502 §4.5.3): end its SDM subscription, its registration at the UDM
    /// and its authentication result. `None` when this record has not registered at the UDM.
    /// Otherwise, whether it was the last one of the subscriber here: another one keeps the
    /// registration and the result, which are the subscriber's
    /// ([`crate::ue_store::UeStore::end_udm_registration`]). Nothing here is awaited: the
    /// loss of one association can end many UEs at once.
    pub(super) fn purge_at_udm(&mut self, amf_ue_ngap_id: u64) -> Option<bool> {
        let (state, last) = self.ue_auth_state.end_udm_registration(amf_ue_ngap_id)?;
        let supi = state.amf_ue.supi.clone()?;
        let priority = state.sbi_priority();
        if let Some(subscription) = state.sdm_subscription_id {
            let udm = state.sdm_subscription_udm.or_else(|| self.pinned_udm());
            self.end_sdm_subscription(&supi, subscription, udm, priority);
        }
        if last {
            self.remove_authentication_result(amf_ue_ngap_id);
            self.spawn_udm_purge(supi, registered_uecm_guami(&state.amf_ue), priority);
        }
        Some(last)
    }

    /// Deregister a UE that cannot be reached, unless another AMF of the set has taken it
    /// over (#1185): its sessions and policy associations are then not this AMF's to release.
    pub(super) async fn deregister_unreachable_ue(&mut self, amf_ue_ngap_id: u64) {
        self.ue_auth_state
            .with_mut(amf_ue_ngap_id, |s| s.reachability = None);
        if !self.check_owner_before(
            amf_ue_ngap_id,
            ue_context_takeover::AfterOwnerCheck::ImplicitDeregistration,
        ) {
            self.implicit_deregistration(amf_ue_ngap_id).await;
        }
    }

    /// The PDU sessions of a UE that this AMF releases when the UE has no use for them: PDU
    /// session ID, SM context, and the SMF that is recorded for it. Not one that went to the
    /// EPS, as it is not this AMF's any more (#3746). Takes the context lock.
    pub(super) fn releasable_sessions(
        &self,
        amf_ue_ngap_id: u64,
    ) -> Vec<(u8, String, Option<SessionSmf>)> {
        let mut held: std::collections::BTreeMap<u8, String> = sessions_of(amf_ue_ngap_id)
            .into_iter()
            .filter_map(|sess| Some((sess.psi, sess.sm_context_ref?)))
            .collect();
        // Also one that the context has no record of. PDU session IDs: TS 24.007 §11.2.3.1b.
        for psi in 1..=15 {
            if let Some(sm_ref) = self.sm_context_refs.get(&(amf_ue_ngap_id, psi)) {
                held.insert(psi, sm_ref.clone());
            }
        }
        let in_eps = sessions_in_eps(amf_ue_ngap_id);
        held.retain(|psi, _| !in_eps.contains(psi));
        let with_smf = |(psi, sm_ref)| (psi, sm_ref, self.recorded_smf(amf_ue_ngap_id, psi));
        held.into_iter().map(with_smf).collect()
    }

    /// Release the PDU sessions of a UE, but one for emergency services, as its subscription
    /// does not allow them any more. The SMF tells the UE.
    pub(super) fn release_sessions_by_subscription(&mut self, amf_ue_ngap_id: u64) {
        self.release_some_sessions_by_subscription(amf_ue_ngap_id, |_| true);
    }

    /// [`Self::release_sessions_by_subscription`] for the ones that `ends` names.
    pub(super) fn release_some_sessions_by_subscription(
        &mut self,
        amf_ue_ngap_id: u64,
        ends: impl Fn(u8) -> bool,
    ) {
        let (_, emergency) = self.held_and_emergency_sessions(amf_ue_ngap_id);
        for (psi, sm_context_ref, owner) in self.releasable_sessions(amf_ue_ngap_id) {
            if !ends(psi) || (psi < 16 && emergency & (1 << psi) != 0) {
                continue;
            }
            self.sbi_offload
                .spawn_keyed_durable((amf_ue_ngap_id, psi), move || async move {
                    let smf = smf_or_selected(owner).await;
                    match crate::sbi_path::call_smf_release_by_subscription(&smf, &sm_context_ref)
                        .await
                    {
                        Ok(()) => log::info!(
                            "UE {amf_ue_ngap_id}: the SMF releases PSI={psi} (subscription change)"
                        ),
                        Err(e) => log::warn!(
                            "UE {amf_ue_ngap_id}: the release of PSI={psi} (subscription change) \
                             failed: {e}"
                        ),
                    }
                    None
                });
        }
    }

    /// Whether the UE has a PDU session for emergency services, or is registered for them.
    fn uses_emergency_services(&self, amf_ue_ngap_id: u64) -> bool {
        let asks = |s: &mut UeNasContext| s.is_emergency();
        self.ue_auth_state.with_mut(amf_ue_ngap_id, asks) == Some(true)
            || self.emergency.emergency_context(amf_ue_ngap_id).is_some()
            || self.held_and_emergency_sessions(amf_ue_ngap_id).1 != 0
    }

    /// The network does not deregister a UE that uses emergency services. Its other sessions
    /// are released (TS 23.502 §4.2.2.3.3, TS 24.501 §5.5.2.1), and the deregistration waits
    /// for the end of the emergency session (#3524). Whether `amf_ue_ngap_id` is such a UE.
    pub(super) fn waits_for_emergency(
        &mut self,
        amf_ue_ngap_id: u64,
        reregistration_required: bool,
        gmm_cause: Option<GmmCause>,
    ) -> bool {
        if !self.uses_emergency_services(amf_ue_ngap_id) {
            return false;
        }
        log::warn!(
            "UE {amf_ue_ngap_id}: not deregistered as long as it uses emergency services; its \
             other PDU sessions are released"
        );
        self.release_sessions_by_subscription(amf_ue_ngap_id);
        self.hold_deregistration(amf_ue_ngap_id, reregistration_required, gmm_cause);
        if let Some(held) = self.held_deregistrations.last_mut() {
            held.emergency = true;
            // It is there now, and it is paged anew after the emergency.
            held.paged = false;
        }
        true
    }

    /// The UE has registered anew: a deregistration that waited for the end of its emergency
    /// session was for the registration before.
    pub(super) fn registers_anew(&mut self, amf_ue_ngap_id: u64) {
        let moved = &self.moved_ues;
        self.held_deregistrations
            .retain(|held| !held.emergency || ue_id_now(moved, held.ue) != amf_ue_ngap_id);
    }

    /// The 5GMM cause for which the subscription of the UE does not allow its registration.
    fn refused_by_subscription(&self, amf_ue_ngap_id: u64) -> Option<GmmCause> {
        let ue = self.ue_auth_state.get(amf_ue_ngap_id)?.amf_ue.clone();
        match Bar::of(&ue, ue.am_data.as_ref()) {
            Some(Bar::Registration) => Some(crate::operator_barring::cause(&ue)),
            _ => {
                let rat = crate::sbi_path::serving_rat_type(&ue);
                crate::mobility_restrictions::refusal(&ue, rat)
            }
        }
    }

    /// Hold a deregistration until the UE, which is in CM-IDLE, has answered a page
    /// (TS 23.502 §4.2.2.3.3 step 2).
    pub(super) fn hold_deregistration(
        &mut self,
        amf_ue_ngap_id: u64,
        reregistration_required: bool,
        gmm_cause: Option<GmmCause>,
    ) {
        let paged = self
            .held_deregistrations
            .iter()
            .position(|held| held.ue == amf_ue_ngap_id)
            .is_some_and(|at| self.held_deregistrations.swap_remove(at).paged);
        self.held_deregistrations.push(HeldDeregistration {
            ue: amf_ue_ngap_id,
            reregistration_required,
            gmm_cause,
            paged,
            emergency: false,
        });
    }

    pub(super) fn deregistration_is_held(&self, amf_ue_ngap_id: u64) -> bool {
        self.held_deregistrations
            .iter()
            .any(|held| !held.emergency && self.ue_id_now(held.ue) == amf_ue_ngap_id)
    }

    /// Go on with the deregistrations that wait for their UE.
    pub(super) async fn process_held_deregistrations(&mut self) {
        for mut held in std::mem::take(&mut self.held_deregistrations) {
            held.ue = self.ue_id_now(held.ue);
            let ue = held.ue;
            let Some(next) = self.next_for_deregistration(&mut held) else {
                log::info!("UE {ue}: gone before its deregistration");
                continue;
            };
            match next {
                Next::Wait => {}
                Next::Page(amf_ue) => {
                    log::info!("UE {ue}: CM-IDLE, paged to be deregistered");
                    let _ = crate::namf_handler::page_idle_ue_and_watch(&amf_ue);
                    held.paged = true;
                }
                Next::Unreachable => {
                    log::info!("UE {ue}: not reached for its deregistration, deregistered here");
                    self.deregister_unreachable_ue(ue).await;
                    continue;
                }
                Next::Drop => {
                    log::info!("UE {ue}: its emergency session has ended, and it may stay");
                    continue;
                }
                Next::Send
                    if self.waits_for_emergency(
                        ue,
                        held.reregistration_required,
                        held.gmm_cause,
                    ) =>
                {
                    continue
                }
                Next::Send => {
                    let sent = self
                        .send_network_initiated_deregistration(
                            ue,
                            held.reregistration_required,
                            held.gmm_cause,
                        )
                        .await;
                    if let Err(e) = sent {
                        log::warn!("Network-initiated deregistration for UE {ue} failed: {e}");
                    }
                    continue;
                }
            }
            self.held_deregistrations.push(held);
        }
    }

    fn next_for_deregistration(&self, held: &mut HeldDeregistration) -> Option<Next> {
        let ue = held.ue;
        if held.emergency && self.ue_auth_state.contains(ue) {
            if self.uses_emergency_services(ue) {
                return Some(Next::Wait);
            }
            held.emergency = false;
            // With a cause it was for the subscription, which can have changed since.
            if held.gmm_cause.is_some() {
                held.gmm_cause = self.refused_by_subscription(ue);
                if held.gmm_cause.is_none() {
                    return Some(Next::Drop);
                }
            }
            log::info!("UE {ue}: its emergency session has ended, and it is deregistered now");
        }
        let idle = self.ue_auth_state.with_mut(ue, |s| s.is_cm_idle())?;
        if idle {
            let s = self.ue_auth_state.get(ue)?;
            let page_runs = crate::context::amf_self()
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .paging_find(ue)
                .is_some();
            return Some(match (held.paged, page_runs) {
                (true, true) => Next::Wait,
                (true, false) => Next::Unreachable,
                // The network pages no UE whose mobile reachable timer has expired
                // (TS 24.501 §5.3.7).
                _ if s.mobile_reachable_expired || !s.has_paging_identity() => Next::Unreachable,
                _ => Next::Page(Box::new(s.amf_ue.clone())),
            });
        }
        // It is back. The procedure that brought it back is completed first. If the
        // connection ends before that, the UE is paged again.
        held.paged = false;
        let ready = !self.handover_runs(ue)
            && !self.smf_joins.values().any(|j| j.amf_ue_ngap_id == ue)
            && self.ue_auth_state.with_mut(ue, |s| {
                s.registered
                    && s.retx.is_none()
                    && s.procedure.step.is_none()
                    && !s.waits_for_udm_purge
                    && (!s.initial_context_setup_request_sent
                        || s.initial_context_setup_response_received)
            })?;
        Some(if ready { Next::Send } else { Next::Wait })
    }
}
