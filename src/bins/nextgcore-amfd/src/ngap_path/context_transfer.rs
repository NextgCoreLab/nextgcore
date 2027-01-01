//! The PDU sessions of a UE that moves between AMFs with a mobility registration
//! (TS 23.502 §4.2.2.2.2 steps 5, 10 and 17), on both sides.
//!
//! The new AMF takes the sessions of the transferred context over: it tells each SMF that
//! it serves the UE now, and puts the session on its own record. The ones it cannot take
//! over are named to the old AMF, which releases them at their SMFs. The old AMF then drops
//! the UE without a word to it.
//!
//! When the registration at the new AMF fails, the UE stays at the old one, which tells the
//! SMFs that it serves the UE (#3301): the new AMF may have told them that it does.

use super::*;
use crate::context::AssignedEbi;
use crate::sbi_path::{SbiError, SbiResult};

/// The longest a registration waits for the SMFs to accept the new serving AMF.
const SMF_WAIT: Duration = Duration::from_secs(3);

/// The longest a NOT_TRANSFERRED waits for the end of this AMF's own updates to the SMFs. They
/// end within [`SMF_WAIT`].
pub(super) const OWN_UPDATES_WAIT: Duration = Duration::from_millis(3_500);

/// Whether this AMF tells the SMFs of a transferred context that it serves the UE (#3301).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OwnUpdate {
    None,
    Running,
    /// The move has failed: none is started any more.
    GivenUp,
}

/// What [`OwnUpdate`] a context transfer is at. The record of the UE and the completion of its
/// registration, which can outlive the record, share it.
#[derive(Debug)]
pub(super) struct OwnUpdates {
    now: tokio::sync::watch::Sender<OwnUpdate>,
    seen: tokio::sync::watch::Receiver<OwnUpdate>,
}

impl Default for OwnUpdates {
    fn default() -> Self {
        let (now, seen) = tokio::sync::watch::channel(OwnUpdate::None);
        Self { now, seen }
    }
}

/// The updates run until this is dropped.
struct UpdatesRun(Arc<OwnUpdates>);

impl Drop for UpdatesRun {
    fn drop(&mut self) {
        self.0.now.send_replace(OwnUpdate::None);
    }
}

impl OwnUpdates {
    /// The updates start now. `None` when the move has failed already.
    fn start(self: &Arc<Self>) -> Option<UpdatesRun> {
        self.now
            .send_if_modified(|now| {
                let may = *now != OwnUpdate::GivenUp;
                if may {
                    *now = OwnUpdate::Running;
                }
                may
            })
            .then(|| UpdatesRun(Arc::clone(self)))
    }

    /// The move has failed, as of this call. The answer ends when no update runs any more, or
    /// after [`OWN_UPDATES_WAIT`].
    pub(super) fn give_up(&self) -> impl std::future::Future<Output = ()> + Send + 'static {
        self.now.send_if_modified(|now| {
            let idle = *now == OwnUpdate::None;
            if idle {
                *now = OwnUpdate::GivenUp;
            }
            idle
        });
        let mut state = self.seen.clone();
        let end = tokio::time::Instant::now() + OWN_UPDATES_WAIT;
        async move {
            let ended = state.wait_for(|now| *now != OwnUpdate::Running);
            if tokio::time::timeout_at(end, ended).await.is_err() {
                log::warn!("the SMF updates of a context transfer that failed have not ended");
            }
        }
    }
}

/// Whether UE `amf_ue_ngap_id` is still here with a session.
pub(super) enum Kept {
    Yes,
    No,
    NoRecord,
}

/// Whether this AMF serves PDU session `psi` of the UE with SM context `sm_ref`: the UE has
/// not begun to move to another AMF again, and the UDM names no other one.
pub(super) fn keeps_session(amf_ue_ngap_id: u64, psi: u8, sm_ref: &str) -> Kept {
    let ctx = crate::context::amf_self();
    let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
    let here = ctx.amf_ue_with_mut(amf_ue_ngap_id, |ue| {
        if ue.moving_away.is_some() {
            // Due again when that move fails too.
            ue.smfs_to_correct |= crate::context::AmfUe::psi_bit(psi);
        }
        ue.moving_away.is_none() && !ue.served_elsewhere
    });
    let held = || {
        let session = ctx.sess_find_by_psi(amf_ue_ngap_id, psi);
        session.is_some_and(|s| s.sm_context_ref.as_deref() == Some(sm_ref))
    };
    match here {
        None => Kept::NoRecord,
        Some(true) if held() => Kept::Yes,
        Some(_) => Kept::No,
    }
}

/// The SMF of PDU session `psi` could not be told that this AMF serves the UE: it is told when
/// the next move of the UE fails.
pub(super) fn correct_later(amf_ue_ngap_id: u64, psi: u8) {
    let ctx = crate::context::amf_self();
    let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
    ctx.amf_ue_with_mut(amf_ue_ngap_id, |ue| {
        ue.smfs_to_correct |= crate::context::AmfUe::psi_bit(psi);
    });
}

/// A PDU session of the transferred context, with the SMF that holds it.
pub(super) struct TransferredSession {
    pub(super) psi: u8,
    sm_ref: String,
    smf: SessionSmf,
    pub(super) s_nssai: SNssai,
    pub(super) dnn: Option<String>,
    ebis: Vec<AssignedEbi>,
}

/// A session whose SMF has this AMF as the serving one.
struct TakenSession {
    session: TransferredSession,
    /// Of the `smContextStatusUri` the SMF was given.
    nonce: String,
}

/// What became of the sessions of the transferred context.
#[derive(Default)]
pub(super) struct SessionTakeover {
    /// What the tokens of the status URIs derive from.
    key: Option<String>,
    taken: Vec<TakenSession>,
    /// The old AMF is to release these.
    refused: Vec<u8>,
}

#[cfg(test)]
impl SessionTakeover {
    /// All the sessions in `ue_context` are taken.
    pub(super) fn of_all(ue_context: &serde_json::Value) -> Self {
        let sessions = transferred_sessions(ue_context).0.into_iter();
        let taken = sessions.map(|session| TakenSession {
            session,
            nonce: String::new(),
        });
        Self {
            taken: taken.collect(),
            ..Self::default()
        }
    }
}

/// This AMF, as the SMFs are told of it.
pub(super) struct ServingAmf {
    pub(super) instance: String,
    pub(super) guami: serde_json::Value,
    pub(super) serving_network: serde_json::Value,
}

/// The sessions in `ue_context` (TS 29.518 `sessionContextList`), and the PDU session IDs
/// of those this AMF cannot use: without an SM context or a slice, or on another access.
pub(super) fn transferred_sessions(
    ue_context: &serde_json::Value,
) -> (Vec<TransferredSession>, Vec<u8>) {
    let mut sessions: Vec<TransferredSession> = Vec::new();
    let mut unusable = Vec::new();
    let listed = ue_context["sessionContextList"].as_array();
    for context in listed.into_iter().flatten() {
        // TS 24.007 §11.2.3.1b: 1 to 15.
        let Some(psi) = context["pduSessionId"]
            .as_u64()
            .and_then(|v| u8::try_from(v).ok())
            .filter(|psi| (1..=15).contains(psi))
        else {
            log::warn!("a transferred PDU session has no usable ID: ignored");
            continue;
        };
        if sessions.iter().any(|s| s.psi == psi) || unusable.contains(&psi) {
            continue;
        }
        match transferred_session(psi, context) {
            Some(session) => sessions.push(session),
            None => unusable.push(psi),
        }
    }
    (sessions, unusable)
}

fn transferred_session(psi: u8, context: &serde_json::Value) -> Option<TransferredSession> {
    if context["accessType"]
        .as_str()
        .is_some_and(|access| access != "3GPP_ACCESS")
    {
        return None;
    }
    let text = |name: &str| context[name].as_str().map(str::to_string);
    let uri = context["smContextRef"].as_str()?;
    let (sm_ref, smf) = match crate::namf_server::transferred_sm_context_ref(uri) {
        Some(sm_ref) => (
            sm_ref,
            SessionSmf::of_transferred(uri, sm_ref, text("hsmfId"), text("smfBindingInfo"))?,
        ),
        // A bare reference names no SMF: the configured one is asked, and refuses a context
        // it does not hold.
        None if !uri.is_empty() && !uri.contains('/') => (uri, NgapServer::smf_sbi_target().into()),
        None => return None,
    };
    let s_nssai =
        crate::slice_selection::snssai_from_json(&context["sNssai"]).filter(|s| s.sst != 0)?;
    Some(TransferredSession {
        psi,
        sm_ref: sm_ref.to_string(),
        smf,
        s_nssai,
        dnn: text("dnn"),
        ebis: crate::namf_server::allocated_ebis(psi, &context["allocatedEbiList"]),
    })
}

/// Take the home S-NSSAIs of the slices from the context that the old AMF transferred for `ue`.
/// They are for the PLMN of that AMF (TS 29.518 Table 6.1.6.2.34-1).
pub(super) fn take_over_slice_mapping(ue: &mut UeNasContext) {
    let serving = &ue.amf_ue.nr_tai.plmn_id;
    let pending = ue.pending_context_transfer.as_ref().filter(|pending| {
        ue.amf_ue.supi.as_ref() == Some(&pending.supi) && pending.presented.plmn_id == *serving
    });
    let contexts = pending.and_then(|pending| pending.ue_context["mmContextList"].as_array());
    let of_3gpp = |c: &&serde_json::Value| c["accessType"] == "3GPP_ACCESS";
    if let Some(context) = contexts.and_then(|list| list.iter().find(of_3gpp)) {
        crate::slice_mapping::take_over(&mut ue.amf_ue, context);
    }
}

/// Tell the SMFs of the sessions in the context the old AMF transferred for `ue` that this
/// AMF serves the UE now (TS 23.502 §4.2.2.2.2 step 17, TS 29.502 §5.2.2.3.1). `allowed` is
/// the Allowed NSSAI of the registration.
///
/// A session on a slice the UE does not have here ends with the move (step 10), and so does
/// one whose SMF refuses or does not answer in time. `None` when no context was transferred
/// for a mobility registration: any other registration ends the sessions (step 14d).
pub(super) async fn take_over_sessions(
    ue: &UeNasContext,
    allowed: &[SNssai],
    amf: &ServingAmf,
    until: tokio::time::Instant,
) -> Option<SessionTakeover> {
    let supi = ue.amf_ue.supi.as_deref()?;
    let pending = ue
        .pending_context_transfer
        .as_ref()
        .filter(|pending| pending.supi == supi)?;
    if ue.amf_ue.registration_type != gmm_build::registration_type::MOBILITY_UPDATING {
        return None;
    }
    // Declared before the updates, so it ends after them.
    let _running = pending.own_updates.start()?;
    let (sessions, mut refused) = transferred_sessions(&pending.ue_context);
    let requested = &ue.amf_ue.requested_nssai;
    let (sessions, no_slice): (Vec<_>, Vec<_>) = sessions.into_iter().partition(|s| {
        is_emergency_dnn(s.dnn.as_deref())
            || crate::slice_selection::session_goes_on(
                &s.s_nssai,
                // One that names no slice asks for the default ones.
                if requested.is_empty() {
                    allowed
                } else {
                    requested
                },
                allowed,
            )
    });
    refused.extend(no_slice.iter().map(|s| s.psi));

    let key = ue
        .amf_ue
        .sm_context_status_key
        .clone()
        .unwrap_or_else(crate::sbi_path::new_callback_token);
    let until = until.min(tokio::time::Instant::now() + SMF_WAIT);
    let mut updates = tokio::task::JoinSet::new();
    let priority = nextgcore_sbi::message_priority::served_priority();
    for mut session in sessions {
        let nonce = crate::sbi_path::new_callback_token();
        let token = crate::sbi_path::sm_context_status_token(&key, session.psi, &nonce);
        let serving = serde_json::json!({
            "servingNfId": amf.instance,
            "guami": amf.guami,
            "servingNetwork": amf.serving_network,
            "supportedFeatures": crate::sbi_path::PDU_SESSION_FEATURES,
            "smContextStatusUri":
                crate::sbi_path::sm_context_status_uri(supi, session.psi, Some(&token)),
        });
        let priority = crate::sbi_path::higher_priority(
            priority,
            is_emergency_dnn(session.dnn.as_deref())
                .then(crate::sbi_path::emergency_message_priority),
        );
        updates.spawn(with_priority(priority, async move {
            let answer: SbiResult<bool> = tokio::time::timeout_at(until, async {
                let smf = session.smf.dial().await;
                crate::sbi_path::call_smf_update_serving_amf(&smf, &session.sm_ref, &serving).await
            })
            .await
            .unwrap_or(Err(SbiError::Timeout));
            let answer = answer.map(|takes| session.smf.amf_resynched = takes);
            (TakenSession { session, nonce }, answer)
        }));
    }
    let mut taken = Vec::new();
    while let Some(update) = updates.join_next().await {
        match update {
            Ok((session, Ok(()))) => taken.push(session),
            Ok((TakenSession { session, .. }, Err(e))) => {
                log::warn!(
                    "PDU session {} is not taken over from the old AMF: its SMF did not accept \
                     this AMF ({e})",
                    session.psi
                );
                refused.push(session.psi);
            }
            Err(e) => log::error!("an SMF update of a context transfer ended: {e}"),
        }
    }
    taken.sort_by_key(|t| t.session.psi);
    refused.sort_unstable();
    Some(SessionTakeover {
        key: Some(key),
        taken,
        refused,
    })
}

impl NgapServer {
    /// Tell the SMFs of the queued UEs that this AMF serves them still (#3301, TS 23.502
    /// §4.2.2.2.2 step 10, TS 29.502 §5.2.2.3.1).
    pub(super) fn process_smf_corrections(&mut self) {
        let queued = {
            let ctx = crate::context::amf_self();
            let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
            ctx.smf_correction_drain()
        };
        for (id, sessions) in queued {
            let id = self.ue_id_now(id);
            if let Some(state) = self.ue_auth_state.get(id) {
                let since = ue_context_takeover::ServingSince::Always(sessions);
                self.spawn_smf_serving_updates(id, &state, since);
            }
        }
    }

    /// The registration of the UE goes through: put the sessions that were taken over on its
    /// record, and tell the old AMF ([`Self::commit_context_transfer`]).
    pub(super) fn adopt_sessions(&mut self, amf_ue_ngap_id: u64, takeover: SessionTakeover) {
        let SessionTakeover {
            key,
            taken,
            mut refused,
        } = takeover;
        self.ue_auth_state.with_mut(amf_ue_ngap_id, |s| {
            if s.amf_ue.sm_context_status_key.is_none() {
                s.amf_ue.sm_context_status_key = key;
            }
        });
        let mut adopted = Vec::new();
        for TakenSession { session, nonce } in taken {
            let psi = session.psi;
            if self.record_transferred_session(amf_ue_ngap_id, session, Some(&nonce)) {
                adopted.push(psi);
            } else {
                refused.push(psi);
            }
        }
        log::info!(
            "UE {amf_ue_ngap_id}: PDU sessions taken over from the old AMF: {adopted:?}; to be \
             released: {refused:?} (TS 23.502 §4.2.2.2.2 steps 10, 17)"
        );
        self.ue_auth_state.with_mut(amf_ue_ngap_id, |s| {
            s.sessions_moved_in = Some(!refused.is_empty());
        });
        self.commit_context_transfer(amf_ue_ngap_id, refused);
    }

    /// The registration of UE `supi` has failed after SMFs were told that this AMF serves it:
    /// release the PDU sessions in `takeover` there. The UDM has named this AMF to the old one,
    /// which drops the UE (TS 23.502 §4.2.2.2.2 step 14d), and the SMFs do not take a release
    /// from that one any more.
    ///
    /// Not when the UE is here again and comes with the same context: they go on then.
    pub(super) fn release_taken_sessions(&mut self, supi: &str, takeover: SessionTakeover) {
        use gmm_build::registration_type::MOBILITY_UPDATING;
        let goes_on = self
            .ue_auth_state
            .find_all_by_supi(supi)
            .iter()
            .any(|(_, s)| {
                s.pending_context_transfer.is_some()
                    && s.amf_ue.registration_type == MOBILITY_UPDATING
            });
        if goes_on {
            return;
        }
        for TakenSession { session, .. } in takeover.taken {
            let places = Arc::clone(&self.udm_purge_permits);
            let _cleanup = tokio::spawn(async move {
                let what = format!("the release of PDU session {} of a cut move", session.psi);
                let release = || async {
                    let smf = session.smf.dial().await;
                    crate::sbi_path::call_smf_release_sm_context(&smf, &session.sm_ref).await
                };
                crate::peer_end::end_at_peer(&what, &places, release).await;
            });
            #[cfg(test)]
            self.cleanups.push(_cleanup);
        }
    }

    /// Put `session`, which another AMF had, on the record of the UE. `nonce` is of the
    /// `smContextStatusUri` its SMF has, if it has one of this AMF. False when there is no room.
    pub(super) fn record_transferred_session(
        &mut self,
        amf_ue_ngap_id: u64,
        session: TransferredSession,
        nonce: Option<&str>,
    ) -> bool {
        let TransferredSession {
            psi,
            sm_ref,
            smf,
            s_nssai,
            dnn,
            ebis,
        } = session;
        let (sst, sd) = (s_nssai.sst, s_nssai.sd);
        if !record_amf_session(amf_ue_ngap_id, psi, &sm_ref, sst, sd, dnn.as_deref()) {
            return false;
        }
        self.sm_context_refs.insert((amf_ue_ngap_id, psi), sm_ref);
        self.sm_context_smfs.insert((amf_ue_ngap_id, psi), smf);
        self.sync_session_smf((amf_ue_ngap_id, psi));
        record_status_nonce(amf_ue_ngap_id, psi, nonce);
        self.ue_auth_state.with_mut(amf_ue_ngap_id, |s| {
            let held = &mut s.amf_ue.assigned_ebis;
            held.retain(|e| e.pdu_session_id != psi);
            held.extend(ebis);
        });
        true
    }

    /// Another AMF has the UE now (TS 29.518 §5.2.2.2.2.1): end what `moved` names at the
    /// SMFs and the PCF, and drop the UE. Neither the UE nor the UDM is told anything.
    pub(super) async fn drop_moved_ue(
        &mut self,
        amf_ue_ngap_id: u64,
        moved: crate::context::MovedAway,
    ) {
        let Some(state) = self.ue_auth_state.get(amf_ue_ngap_id) else {
            return;
        };
        let held: Vec<(u8, String)> = {
            let ctx = crate::context::amf_self();
            let guard = ctx.read().unwrap_or_else(|e| e.into_inner());
            guard
                .sess_list_for_ue(amf_ue_ngap_id)
                .into_iter()
                .filter_map(|s| Some((s.psi, s.sm_context_ref?)))
                .collect()
        };
        let mut ended = Vec::new();
        for (psi, sm_ref) in held {
            let only = moved.smf_changed.contains(&psi);
            if !only && moved.taken_over.contains(&psi) {
                continue;
            }
            ended.push(psi);
            let owner = self.recorded_smf(amf_ue_ngap_id, psi);
            self.sbi_offload
                .spawn_keyed_durable((amf_ue_ngap_id, psi), move || async move {
                    let smf = smf_or_selected(owner).await;
                    let released = if only {
                        crate::sbi_path::call_smf_release_replaced_sm_context(&smf, &sm_ref).await
                    } else {
                        crate::sbi_path::call_smf_release_sm_context(&smf, &sm_ref).await
                    };
                    if let Err(e) = released {
                        log::warn!("SMF release of PSI {psi} of a UE that moved failed: {e}");
                    }
                    None
                });
        }
        log::info!(
            "UE {amf_ue_ngap_id}: another AMF serves it: its context is removed, PDU sessions \
             released at their SMFs: {ended:?} (TS 29.518 §5.2.2.2.2.1)"
        );
        if !moved.end_policies {
            // The new AMF goes on with them.
            self.ue_auth_state.with_mut(amf_ue_ngap_id, |s| {
                s.policy_association_id = None;
                s.ue_policy_association_id = None;
            });
        }
        // The UE is registered as before, elsewhere: nobody is told that it is gone.
        self.leave_sms_to_new_amf(amf_ue_ngap_id);
        self.end_ue_work(amf_ue_ngap_id);
        self.remove_ue_record(amf_ue_ngap_id);
        // The other AMF has the UE: nothing is to be given up there.
        self.departures.remove(&amf_ue_ngap_id);
        let hold = self.handover_source_hold;
        let is_held = moved.by_handover && !state.cm_idle && !hold.is_zero();
        if is_held {
            // TS 23.502 §4.9.1.3.3 step 14a: the source gNB can still forward data.
            self.pending_source_releases.push(PendingSourceRelease {
                deadline: self.now() + hold,
                amf_ue_ngap_id,
                association_id: state.association_id,
                ran_ue_ngap_id: state.ran_ue_ngap_id,
            });
        }
        self.drop_connection_and_entries(amf_ue_ngap_id, &state, !is_held)
            .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #3301: a move that has failed waits for the updates that run, but not for ever, and
    /// lets none start after it.
    #[tokio::test]
    async fn a_failed_move_waits_a_limited_time() {
        let updates = Arc::<OwnUpdates>::default();
        let started = tokio::time::Instant::now();
        let running = updates.start().expect("starts");
        updates.give_up().await;
        let waited = started.elapsed();
        assert!(waited >= OWN_UPDATES_WAIT && waited < OWN_UPDATES_WAIT * 2);
        let started = tokio::time::Instant::now();
        let waits = updates.give_up();
        drop(running);
        waits.await;
        updates.give_up().await;
        assert!(started.elapsed() < OWN_UPDATES_WAIT, "nothing runs");
        assert!(updates.start().is_none(), "the move has failed");
    }
}
