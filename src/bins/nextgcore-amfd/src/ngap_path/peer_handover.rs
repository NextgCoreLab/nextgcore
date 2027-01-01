//! The target side of an N2 handover between AMFs (TS 23.502 §4.9.1.3.2, §4.9.1.3.3, §4.9.1.4):
//! a UE of another AMF that goes to a gNB of this one.
//!
//! The steps toward the target gNB and the SMFs are those of a handover inside this AMF. What
//! differs is where the answer goes: the source gNB is the other AMF's, so its HANDOVER COMMAND
//! or HANDOVER PREPARATION FAILURE is the answer to the CreateUEContext, and the end of the
//! handover is an N2InfoNotify. The record of the UE is provisional ([`FromAmf::Prepared`]) until
//! the HANDOVER NOTIFY: nothing finds the UE by its identity here before that.
//!
//! With the HANDOVER NOTIFY this AMF serves the UE. It registers at the UDM and tells the SMFs
//! and the PCF at once, and does not wait for the UE's registration update for that: the UE sends
//! none when its registration area has the new cell.

use tokio::sync::oneshot;

use super::context_transfer::transferred_sessions;
use super::nsac_area::SlicesElsewhere;
use super::ue_context_takeover::TakeoverVia;
use super::*;
use crate::namf_server::inter_amf_handover::{
    take_asked, Arrival, Asked, ForArrival, Prepared, Refusal, PREPARATION_WAIT,
};
use crate::ngap_types::{Cause, CauseRadioNetwork, HandoverPreparationFailure};

/// How long a prepared UE has to arrive or to be released. The source gNB ends its side before
/// (TNGRELOCoverall, TS 38.413 §8.4.1.2).
const ARRIVAL_WAIT: Duration = Duration::from_secs(20);

/// How long a UE that arrived has for its registration update (TS 23.502 §4.9.1.3.3 step 12).
/// After it this AMF gives the UE a 5G-GUTI and a registration area of its own by a configuration
/// update (TS 24.501 §5.4.4).
const REGISTRATION_WAIT: Duration = Duration::from_secs(5);

/// How long after a command that could not be sent the next one is tried.
const UPDATE_AGAIN: Duration = Duration::from_secs(1);

const IN_TARGET: Cause =
    Cause::RadioNetwork(CauseRadioNetwork::HoFailureInTarget5gcNgranNodeOrTargetSystem);

/// Whether the UE of a record came from another AMF by a handover.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum FromAmf {
    No,
    /// It is on its way: the other AMF serves it.
    Prepared,
    /// It is here, and has not registered here yet. It has the 5G-GUTI of the other AMF.
    Arrived,
}

/// A UE that another AMF hands over, from the CreateUEContext to the HANDOVER NOTIFY.
pub(super) struct PeerHandover {
    ue_context_id: String,
    supi: String,
    source_amf: String,
    /// What the other AMF gave, without the keys.
    pub(super) ue_context: serde_json::Value,
    notify_uri: Option<String>,
    /// The PDU sessions that this AMF does not take: the other one releases them.
    not_taken: Vec<u8>,
    /// For the UE, in the HANDOVER REQUEST.
    pub(super) nas_container: Option<[u8; 7]>,
    /// For the target gNB in place of the next hop.
    pub(super) new_as_key: Option<super::as_rekeying::SentAsKey>,
    /// Until it the UE has to be prepared, and after that to arrive.
    deadline: Instant,
    /// Of the CreateUEContext, until it is answered.
    answer: Option<oneshot::Sender<std::result::Result<Prepared, Refusal>>>,
}

impl PeerHandover {
    fn is_over(&self, now: Instant) -> bool {
        self.deadline <= now || self.answer.as_ref().is_some_and(|a| a.is_closed())
    }
}

impl NgapServer {
    /// Take what the Namf server asks for, and end what lasts too long.
    pub(super) async fn process_peer_handovers(&mut self) {
        for asked in take_asked() {
            match asked {
                Asked::Prepare(arrival, answer) => {
                    Box::pin(self.start_peer_handover(*arrival, answer)).await;
                }
                Asked::Release {
                    ue_context_id,
                    source_amf,
                    answer,
                } => {
                    let released = self
                        .release_peer_handover(&ue_context_id, source_amf.as_deref())
                        .await;
                    let _ = answer.send(released);
                }
                Asked::RanStatus {
                    ue_context_id,
                    source_amf,
                    container,
                    answer,
                } => {
                    let relayed = self
                        .relay_status_of_peer(&ue_context_id, source_amf.as_deref(), &container)
                        .await;
                    let _ = answer.send(relayed);
                }
            }
        }
        self.end_late_peer_handovers().await;
        self.update_arrived_ues().await;
    }

    /// TS 23.502 §4.9.1.3.2 steps 3 and 4: the record of the UE, and the first question to the
    /// SMFs. What follows is [`NgapServer::start_handover_preparation`].
    async fn start_peer_handover(
        &mut self,
        arrival: Arrival,
        answer: oneshot::Sender<std::result::Result<Prepared, Refusal>>,
    ) {
        if let Err(why) = self.is_free_for(&arrival).await {
            log::warn!("Handover from another AMF refused: {why}");
            let cause = Cause::RadioNetwork(CauseRadioNetwork::HoTargetNotAllowed);
            let _ = answer.send(Err(cause.into()));
            return;
        }
        let Some(target) = self.find_association_for_target(&arrival.target).await else {
            log::warn!("Handover from another AMF refused: its target gNB is not connected here");
            let cause = Cause::RadioNetwork(CauseRadioNetwork::UnknownTargetId);
            let _ = answer.send(Err(cause.into()));
            return;
        };
        let (id, slices) = {
            let ctx = crate::context::amf_self();
            let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
            (
                ctx.next_amf_ue_ngap_id(),
                served_slices(&ctx, &arrival.ue_context, &arrival.tai.plmn_id),
            )
        };
        let (mut sessions, mut not_taken) = transferred_sessions(&arrival.ue_context);
        // A session on a slice that is not served here ends with the move.
        let allowed = slices.unwrap_or_else(|| {
            let mut of_sessions: Vec<SNssai> = Vec::new();
            for session in &sessions {
                if !of_sessions.contains(&session.s_nssai) {
                    of_sessions.push(session.s_nssai.clone());
                }
            }
            of_sessions
        });
        sessions.retain(|s| {
            let goes_on = is_emergency_dnn(s.dnn.as_deref())
                || crate::slice_selection::session_goes_on(&s.s_nssai, &allowed, &allowed);
            if !goes_on {
                not_taken.push(s.psi);
            }
            goes_on
        });
        if sessions.is_empty() || allowed.is_empty() {
            log::warn!("Handover from another AMF refused: none of its slices is served here");
            let cause = Cause::RadioNetwork(CauseRadioNetwork::SliceNotSupported);
            let _ = answer.send(Err(cause.into()));
            return;
        }

        let mut state = UeNasContext::new(id, 0, 0, crate::context::nas_security_canary());
        let ue = &mut state.amf_ue;
        ue.nr_tai = arrival.tai;
        crate::namf_server::apply_ue_context_json(ue, &arrival.ue_context);
        ue.supi = Some(arrival.supi.clone());
        let for_target = arrival.security.apply(ue);
        let new_as_key = for_target.new_as_key;
        let new_as_key = new_as_key.map(|kgnb| super::as_rekeying::SentAsKey::given(ue, kgnb));
        ue.security_context_available = true;
        ue.allowed_nssai = allowed;
        ue.ue_radio_capability = arrival.radio_capability.unwrap_or_default();
        ue.ue_radio_capability_for_paging = arrival.radio_capability_for_paging.unwrap_or_default();
        state.policy_association_id = state.amf_ue.policy_association.id.clone();
        state.ue_policy_association_id = state.amf_ue.ue_policy_association.id.clone();
        state.from_amf = FromAmf::Prepared;
        self.ue_auth_state.insert(id, state);
        for session in sessions {
            let psi = session.psi;
            if !self.record_transferred_session(id, session, None) {
                not_taken.push(psi);
            }
        }
        // A session of the request that the context does not have is not known here.
        for (psi, _) in &arrival.sessions {
            if !self.sm_context_refs.contains_key(&(id, *psi)) && !not_taken.contains(psi) {
                not_taken.push(*psi);
            }
        }
        not_taken.sort_unstable();
        log::info!(
            "UE {id}: AMF {} hands it over; PDU sessions not taken: {not_taken:?}",
            arrival.source_amf
        );
        self.peer_handovers.insert(
            id,
            PeerHandover {
                ue_context_id: arrival.ue_context_id,
                supi: arrival.supi,
                source_amf: arrival.source_amf,
                ue_context: arrival.ue_context,
                notify_uri: arrival.notify_uri,
                not_taken,
                nas_container: for_target.nas_container,
                new_as_key,
                deadline: self.now() + PREPARATION_WAIT,
                answer: Some(answer),
            },
        );
        let required = crate::ngap_types::HandoverRequired {
            amf_ue_ngap_id: id,
            ran_ue_ngap_id: 0,
            handover_type: crate::ngap_types::HandoverType::Intra5gs,
            cause: arrival.cause,
            target_id: arrival.target,
            pdu_session_list: arrival
                .sessions
                .into_iter()
                .map(
                    |(pdu_session_id, transfer)| crate::ngap_types::PduSessionResourceItemHoRqd {
                        pdu_session_id,
                        transfer,
                    },
                )
                .collect(),
            source_to_target_container: arrival.source_to_target,
            direct_forwarding_path_availability: None,
        };
        // No source gNB here: what would go to it is the answer to the other AMF.
        if let Err(e) = self.start_handover_preparation(0, target, required).await {
            log::warn!("UE {id}: the handover from another AMF could not be started: {e}");
            self.fail_peer_handover(id, IN_TARGET);
        }
    }

    /// Whether the UE of `arrival` can come: it is not connected here, and no other AMF hands it
    /// over. The same AMF may ask again: what it asked for before is over then.
    async fn is_free_for(&mut self, arrival: &Arrival) -> std::result::Result<(), &'static str> {
        let earlier = self
            .peer_handovers
            .iter()
            .find(|(_, p)| p.supi == arrival.supi)
            .map(|(id, p)| (*id, p.source_amf.clone()));
        if let Some((id, source_amf)) = earlier {
            if !nextgcore_sbi::owner_binding::same_nf_instance_id(&source_amf, &arrival.source_amf)
            {
                return Err("another AMF hands the UE over already");
            }
            self.give_up_peer_handover(id, "HO_CANCEL", CauseRadioNetwork::HandoverCancelled)
                .await;
        }
        let held = self.ue_auth_state.find_all_by_supi(&arrival.supi);
        if held.iter().any(|(_, s)| s.is_bound() && !s.cm_idle) {
            return Err("the UE is connected to this AMF");
        }
        Ok(())
    }

    /// The target gNB is ready and the SMFs have their transfers (TS 23.502 §4.9.1.3.2 step 12).
    /// An error when nobody waits for that any more.
    pub(super) fn answer_peer_amf(
        &mut self,
        id: u64,
        command: &crate::ngap_types::HandoverCommand,
    ) -> Result<()> {
        let deadline = self.now() + ARRIVAL_WAIT;
        let peer = self.peer_handovers.get_mut(&id);
        let peer = peer.ok_or_else(|| anyhow::anyhow!("the handover is over"))?;
        let prepared = Prepared {
            target_to_source: command.target_to_source_container.clone(),
            sessions: command
                .pdu_session_list
                .iter()
                .map(|s| (s.pdu_session_id, s.transfer.clone()))
                .collect(),
            failed: command
                .release_list
                .iter()
                .flatten()
                .map(|s| (s.pdu_session_id, s.transfer.clone()))
                .collect(),
        };
        let answer = peer.answer.take();
        let sent = answer.is_some_and(|answer| answer.send(Ok(prepared)).is_ok());
        if !sent {
            return Err(anyhow::anyhow!("the other AMF does not wait any more"));
        }
        peer.deadline = deadline;
        Ok(())
    }

    /// Tell the source of a handover that it is not prepared: its gNB, or the AMF that hands the
    /// UE over.
    pub(super) async fn send_preparation_failure(
        &mut self,
        source_assoc: u64,
        failure: &HandoverPreparationFailure,
    ) -> Result<()> {
        let refusal = Refusal {
            cause: failure.cause,
            container: failure.failure_container.clone(),
        };
        if self.fail_peer_handover(failure.amf_ue_ngap_id, refusal) {
            return Ok(());
        }
        if let Some(bytes) = crate::ngap_asn1::build_handover_preparation_failure_asn1(failure) {
            self.send_to_association(source_assoc, &bytes).await?;
        }
        Ok(())
    }

    /// The handover of UE `id` from another AMF is not prepared: tell that AMF, if it waits, and
    /// drop the UE. False when no other AMF hands it over. The SMFs and the target gNB were told
    /// before, by what found the failure.
    pub(super) fn fail_peer_handover(&mut self, id: u64, refusal: impl Into<Refusal>) -> bool {
        let Some(peer) = self.peer_handovers.remove(&id) else {
            return false;
        };
        let refusal = refusal.into();
        log::warn!(
            "UE {id}: the handover from another AMF has ended: {:?}",
            refusal.cause
        );
        if let Some(answer) = peer.answer {
            let _ = answer.send(Err(refusal));
        }
        // The sessions and the policy associations are the other AMF's.
        self.forget_ue(id);
        true
    }

    /// End the handover of UE `id` from another AMF, with the target gNB and the SMFs.
    async fn give_up_peer_handover(
        &mut self,
        id: u64,
        at_smfs: &'static str,
        cause: CauseRadioNetwork,
    ) {
        self.release_cancelled_handover_target(id, at_smfs).await;
        self.fail_peer_handover(id, Cause::RadioNetwork(cause));
    }

    /// TS 23.502 §4.9.1.4 steps 2 and 3.
    async fn release_peer_handover(
        &mut self,
        ue_context_id: &str,
        source_amf: Option<&str>,
    ) -> ForArrival {
        let id = match self.arrival_of(ue_context_id, source_amf) {
            Ok(id) => id,
            Err(why) => return why,
        };
        self.give_up_peer_handover(id, "HO_CANCEL", CauseRadioNetwork::HandoverCancelled)
            .await;
        ForArrival::Done
    }

    /// The UE that `source_amf` hands over under `ue_context_id`.
    fn arrival_of(
        &self,
        ue_context_id: &str,
        source_amf: Option<&str>,
    ) -> std::result::Result<u64, ForArrival> {
        let of_id = |p: &PeerHandover| p.ue_context_id == ue_context_id || p.supi == ue_context_id;
        let found = self.peer_handovers.iter().find(|(_, p)| of_id(p));
        let (id, peer) = found.ok_or(ForArrival::Unknown)?;
        let is_theirs = source_amf.is_some_and(|source_amf| {
            nextgcore_sbi::owner_binding::same_nf_instance_id(source_amf, &peer.source_amf)
        });
        is_theirs.then_some(*id).ok_or(ForArrival::NotTheirs)
    }

    /// DOWNLINK RAN STATUS TRANSFER (TS 38.413 §8.4.7) with `container` to the target gNB.
    async fn relay_status_of_peer(
        &mut self,
        ue_context_id: &str,
        source_amf: Option<&str>,
        container: &[u8],
    ) -> ForArrival {
        let id = match self.arrival_of(ue_context_id, source_amf) {
            Ok(id) => id,
            Err(why) => return why,
        };
        let target = self.handover_target_assoc.get(&id).copied();
        let (Some((target, ran_ue_ngap_id)), Ok(container)) = (
            target,
            nextgcore_ngap_gen::decode_contained::<
                nextgcore_ngap_gen::generated::RANStatusTransfer_TransparentContainer,
            >(container),
        ) else {
            log::warn!("UE {id}: no use for the RAN status that the other AMF sent");
            return ForArrival::Unknown;
        };
        let relay = crate::ngap_asn1::RanStatusRelay {
            amf_ue_ngap_id: id,
            ran_ue_ngap_id,
            container,
        };
        let pdu = crate::ngap_asn1::build_downlink_ran_status_transfer_generated(&relay);
        let Some(pdu) = pdu else {
            return ForArrival::Unknown;
        };
        match self.send_to_association(target, &pdu).await {
            Ok(()) => ForArrival::Done,
            Err(e) => {
                log::warn!("UE {id}: the RAN status did not reach the target gNB: {e}");
                ForArrival::Unknown
            }
        }
    }

    async fn end_late_peer_handovers(&mut self) {
        let now = self.now();
        let late = self.peer_handovers.iter().filter(|(_, p)| p.is_over(now));
        let late: Vec<u64> = late.map(|(id, _)| *id).collect();
        for id in late {
            self.give_up_peer_handover(id, "HO_FAILURE", CauseRadioNetwork::TngrelocprepExpiry)
                .await;
        }
    }

    /// The UE is at the target gNB (TS 23.502 §4.9.1.3.3 step 5), so it is this AMF's now. Before
    /// anything is reported about it.
    pub(super) async fn arrive_from_peer_amf(&mut self, id: u64) {
        let Some(peer) = self.peer_handovers.get_mut(&id) else {
            return;
        };
        let (supi, ue_context) = (peer.supi.clone(), std::mem::take(&mut peer.ue_context));
        let some_stayed_behind = !peer.not_taken.is_empty();
        // An older record of the UE, from before it went to the other AMF.
        for (old, state) in self.ue_auth_state.find_all_by_supi(&supi) {
            log::info!("UE {id} was UE {old} here before: that record is dropped");
            self.forget_ue(old);
            self.forget_global_ue_entries(old, &state);
        }
        self.ue_auth_state.with_mut(id, |s| {
            s.from_amf = FromAmf::Arrived;
            s.sessions_moved_in = some_stayed_behind.then_some(true);
            s.slices_elsewhere = SlicesElsewhere::of_arrival(&s.amf_ue.allowed_nssai);
            // What the HANDOVER REQUEST set up at the gNB is a UE context as after an Initial
            // Context Setup.
            s.initial_context_setup_request_sent = true;
            s.initial_context_setup_response_received = true;
            s.registered = true;
            s.taken_over = true;
        });
        let taken_over = crate::namf_server::take_over_transferred_event_subscriptions(
            &format!("UE {id}"),
            Some(&supi),
            &ue_context,
        );
        log::info!(
            "UE {id} has arrived from another AMF, with {} event subscription(s)",
            taken_over.len()
        );
    }

    /// The rest of the arrival, once the SMFs have their COMPLETED: the other AMF, the UDM, the
    /// SMFs and the PCF learn who serves the UE (TS 23.502 §4.9.1.3.3 steps 6 and 12).
    pub(super) fn finish_peer_handover(&mut self, id: u64) {
        let Some(peer) = self.peer_handovers.remove(&id) else {
            return;
        };
        match peer.notify_uri {
            Some(uri) => {
                let (ue_context_id, not_taken) = (peer.ue_context_id, peer.not_taken);
                self.sbi_offload.spawn(async move {
                    let told = crate::sbi_path::retry_peer_update("N2InfoNotify", || {
                        crate::namf_server::inter_amf_handover::notify_completed(
                            &uri,
                            &ue_context_id,
                            &not_taken,
                        )
                    });
                    if let Err(e) = told.await {
                        log::warn!("UE {id}: the AMF it came from does not know that: {e}");
                    }
                    None
                });
            }
            None => log::warn!("UE {id}: the AMF it came from gave no n2NotifyUri"),
        }
        self.complete_takeover(id, TakeoverVia::Service);
        self.arrivals.insert(id, self.now() + REGISTRATION_WAIT);
    }

    /// Give each UE that arrived and did not register a 5G-GUTI and a registration area of this
    /// AMF. It stays due until the command was sent: another NAS procedure can be running, and
    /// the sending can fail. One in CM-IDLE cannot be paged for it: it comes back with the
    /// 5G-GUTI of the other AMF, and registers then.
    async fn update_arrived_ues(&mut self) {
        let now = self.now();
        let due = self.arrivals.iter().filter(|(_, at)| **at <= now);
        let due: Vec<u64> = due.map(|(id, _)| *id).collect();
        for id in due {
            let connection = self.ue_auth_state.with_mut(id, |s| {
                let waits = s.from_amf == FromAmf::Arrived && !s.cm_idle && !s.was_given_a_guti();
                waits.then(|| {
                    // A command that could not be sent has taken it.
                    s.guti_reallocation_owed = true;
                    let is_free = s.procedure.step.is_none() && s.retx.is_none();
                    is_free.then_some((s.association_id, s.ran_ue_ngap_id))
                })
            });
            let Some(connection) = connection.flatten() else {
                self.arrivals.remove(&id);
                continue;
            };
            let Some((association_id, ran_ue_ngap_id)) = connection else {
                continue;
            };
            let sent = self
                .reallocate_guti_via_configuration_update(association_id, id, ran_ue_ngap_id)
                .await;
            if let Err(e) = sent {
                log::warn!("UE {id}: Configuration Update Command not sent: {e}");
            }
            let given = |s: &mut UeNasContext| s.was_given_a_guti();
            if self.ue_auth_state.with_mut(id, given) == Some(false) {
                self.arrivals.insert(id, now + UPDATE_AGAIN);
            } else {
                self.arrivals.remove(&id);
            }
        }
    }
}

impl UeNasContext {
    /// Whether a command with a 5G-GUTI of this AMF is on its way to the UE, or was answered.
    fn was_given_a_guti(&self) -> bool {
        let runs = |r: &NasRetx| r.timer == NasProcTimer::T3555;
        self.amf_ue.current_guti.tmsi != 0
            || (self.guti_is_pending() && self.retx.as_ref().is_some_and(runs))
    }
}

/// The Allowed NSSAI in `ue_context` as far as it is served here in `plmn`. `None` when the
/// context has none.
fn served_slices(
    ctx: &crate::context::AmfContext,
    ue_context: &serde_json::Value,
    plmn: &PlmnId,
) -> Option<Vec<SNssai>> {
    let contexts = ue_context["mmContextList"].as_array()?;
    let context = contexts.iter().find(|c| c["accessType"] == "3GPP_ACCESS")?;
    let allowed = context["allowedNssai"].as_array()?.iter();
    let allowed = allowed.filter_map(crate::slice_selection::snssai_from_json);
    Some(
        allowed
            .filter(|s| ctx.find_s_nssai(plmn, s).is_some())
            .collect(),
    )
}
