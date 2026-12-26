//! The source side of an N2 handover between AMFs (TS 23.502 §4.9.1.3.2, §4.9.1.3.3, §4.9.1.4):
//! a UE of this AMF that goes to a gNB of another one.
//!
//! This AMF asks the NRF for the AMF of the target cell, gives it the context of the UE with the
//! keys, and turns its answer into the HANDOVER COMMAND or the HANDOVER PREPARATION FAILURE for
//! the source gNB. The UE stays this AMF's until the N2InfoNotify, which the Namf server takes
//! (`namf_server::handover_to_amf`).

use super::*;
use crate::context::Tai5gs;
use crate::namf_server::handover_to_amf::{
    may_arrive, stays, HandoverAway, NotPrepared, Offer, TargetAmf, IN_TARGET,
};
use crate::namf_server::inter_amf_handover::Prepared;
use crate::ngap_types::{
    Cause, CauseRadioNetwork, HandoverCommand, HandoverPreparationFailure, HandoverRequired,
    PduSessionResourceHandoverItem, PduSessionResourceReleaseItem, TargetId,
};
use crate::sbi_offload::SbiOutcome;

/// How long the N2InfoNotify can take after the HANDOVER COMMAND. The other AMF drops a UE that
/// does not arrive within 20 s, and tells so to nobody.
const ARRIVAL_WAIT: Duration = Duration::from_secs(25);

const OTHER_PROCEDURE: CauseRadioNetwork = CauseRadioNetwork::InteractionWithOtherProcedure;

/// A UE that is handed over to another AMF.
pub(super) struct Departure {
    /// Of this handover. What comes back for another one is late.
    generation: u64,
    supi: String,
    association_id: u64,
    required: HandoverRequired,
    step: Step,
}

enum Step {
    /// The NRF is asked for the AMF.
    Search,
    /// The AMF has the context, and prepares the handover.
    Preparation(Given),
    /// The source gNB has the HANDOVER COMMAND.
    Execution(TargetAmf, Instant),
}

/// What the other AMF was given.
struct Given {
    /// The downlink NAS COUNT and the NCC after it.
    counters: (u32, u8),
    sessions: Vec<u8>,
    subscriptions: Vec<String>,
}

/// What comes back for a [`Departure`].
pub(crate) struct DepartureNews {
    ue: u64,
    generation: u64,
    what: What,
}

/// Without the SUPI and what the other AMF gave.
impl std::fmt::Debug for DepartureNews {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DepartureNews")
            .field("ue", &self.ue)
            .field("generation", &self.generation)
            .finish_non_exhaustive()
    }
}

enum What {
    Found(std::result::Result<Option<TargetAmf>, String>),
    Answered {
        amf: TargetAmf,
        supi: String,
        answer: std::result::Result<Prepared, NotPrepared>,
    },
}

/// Why UE `state` cannot be handed over to another AMF now.
fn obstacle(state: &UeNasContext) -> Option<(CauseRadioNetwork, &'static str)> {
    let ue = &state.amf_ue;
    if ue.supi.is_none() || !ue.security_context_available || !state.registered {
        return Some((
            CauseRadioNetwork::HoTargetNotAllowed,
            "it has no SUPI or no NAS security context",
        ));
    }
    if ue.as_kamf.is_some() {
        // The gNB has its keys of another K_AMF than the one that would be given, so the
        // {NH, NCC} would not belong to it (TS 33.501 §6.9.2.3.3).
        return Some((
            OTHER_PROCEDURE,
            "its gNB has no key of the K_AMF in use yet",
        ));
    }
    if state.procedure.step.is_some() || state.retx.is_some() {
        // The other AMF does not know of the procedure, and cannot end it.
        return Some((OTHER_PROCEDURE, "a NAS procedure runs"));
    }
    if ue.moving_away.is_some() {
        return Some((OTHER_PROCEDURE, "another AMF has asked for its context"));
    }
    None
}

impl Departure {
    /// Why UE `state` cannot go on with this handover.
    fn obstacle(&self, state: &UeNasContext) -> Option<(CauseRadioNetwork, &'static str)> {
        if !self.is_of_connection_of(state) {
            return Some((OTHER_PROCEDURE, "its connection has changed"));
        }
        obstacle(state)
    }

    /// The UE does not arrive in time.
    #[cfg(test)]
    pub(super) fn expire(&mut self) {
        if let Step::Execution(_, deadline) = &mut self.step {
            *deadline = Instant::now();
        }
    }

    fn is_of_connection_of(&self, state: &UeNasContext) -> bool {
        let from = (self.association_id, self.required.ran_ue_ngap_id);
        !state.cm_idle && (state.association_id, state.ran_ue_ngap_id) == from
    }
}

/// The target of `required` in JSON, and its tracking area.
fn target_of(required: &HandoverRequired) -> Option<(serde_json::Value, Tai5gs)> {
    let TargetId::TargetRanNodeId { selected_tai, .. } = &required.target_id else {
        return None;
    };
    let [a, b, c] = selected_tai.tai_tac;
    let tai = Tai5gs {
        plmn_id: crate::ngap_asn1::decode_plmn_id(&selected_tai.tai_plmn),
        tac: u32::from_be_bytes([0, a, b, c]),
    };
    Some((handover_target_id_json(&required.target_id)?, tai))
}

impl NgapServer {
    /// A HANDOVER REQUIRED for a gNB that is not connected here (TS 23.502 §4.9.1.3.2 steps 2
    /// and 3): look for the AMF that serves the target cell.
    pub(super) async fn start_departure(
        &mut self,
        association_id: u64,
        required: HandoverRequired,
    ) -> Result<()> {
        let id = required.amf_ue_ngap_id;
        let unknown_target = CauseRadioNetwork::UnknownTargetId;
        let target = target_of(&required)
            .filter(|_| crate::namf_server::inter_amf_handover::is_on())
            .zip(self.ue_auth_state.get(id));
        let Some(((_, tai), state)) = target else {
            log::warn!("UE {id}: no handover: the target gNB is not connected to this AMF");
            return self
                .refuse_handover_preparation(association_id, &required, unknown_target)
                .await;
        };
        let connection = (state.association_id, state.ran_ue_ngap_id);
        if connection != (association_id, required.ran_ue_ngap_id) {
            log::warn!("UE {id}: no handover: the gNB is not the one that serves the UE");
            // Not `refuse_handover_preparation`, which ends the handover that the right gNB may
            // have asked for.
            let cause = Cause::RadioNetwork(CauseRadioNetwork::InconsistentRemoteUeNgapId);
            let failure = failure(&required, cause);
            return self
                .send_preparation_failure(association_id, &failure)
                .await;
        }
        // First: what is left of an earlier handover is no obstacle.
        self.supersede_handover_in_progress(id).await;
        self.forget_handover_preparation(id);
        let state = self.ue_auth_state.get(id);
        let obstacle_now = |s: &UeNasContext| match s.amf_ue.handover_away {
            // It could not be given up: the other AMF has the UE.
            Some(_) => Some((OTHER_PROCEDURE, "it has arrived at another AMF")),
            None => obstacle(s),
        };
        if let Some((cause, why)) = state.as_ref().and_then(obstacle_now) {
            log::warn!("UE {id}: no handover to another AMF: {why}");
            return self
                .refuse_handover_preparation(association_id, &required, cause)
                .await;
        }
        let Some(supi) = state.and_then(|s| s.amf_ue.supi.clone()) else {
            return Ok(());
        };
        self.ho_generation += 1;
        let generation = self.ho_generation;
        self.departures.insert(
            id,
            Departure {
                generation,
                supi,
                association_id,
                required,
                step: Step::Search,
            },
        );
        #[cfg(test)]
        let nrf = self.nrf_override.clone();
        #[cfg(not(test))]
        let nrf = None;
        self.sbi_offload.spawn(async move {
            let found = crate::peer_amf::amf_of_tai(nrf, &tai).await;
            Some(SbiOutcome::Departure(Box::new(DepartureNews {
                ue: id,
                generation,
                what: What::Found(found),
            })))
        });
        Ok(())
    }

    pub(super) async fn apply_departure_news(&mut self, news: DepartureNews) {
        let DepartureNews {
            ue,
            generation,
            what,
        } = news;
        let is_current = |d: &Departure| d.generation == generation;
        let is_current = self.departures.get(&ue).is_some_and(is_current);
        match what {
            What::Found(_) if !is_current => {}
            What::Found(Ok(Some(amf))) => self.offer_ue(ue, amf).await,
            What::Found(Ok(None)) => {
                let why = "the NRF names no AMF for the target cell";
                let cause = Cause::RadioNetwork(CauseRadioNetwork::UnknownTargetId);
                self.fail_departure(ue, cause, why).await;
            }
            What::Found(Err(why)) => self.fail_departure(ue, IN_TARGET, &why).await,
            What::Answered { amf, supi, answer } => {
                if !is_current {
                    // Given up meanwhile. Only now it is certain that the other AMF has read the
                    // CreateUEContext, so that a release finds the UE.
                    if matches!(answer, Ok(_) | Err(NotPrepared::Unknown(_))) {
                        self.release_at(amf, supi);
                    }
                    return;
                }
                let id = &amf.nf_instance_id;
                match answer {
                    Ok(prepared) => self.command_departure(ue, amf, prepared).await,
                    Err(NotPrepared::Refused(cause)) => {
                        let why = format!("AMF {id} refuses the UE");
                        self.fail_departure(ue, cause, &why).await;
                    }
                    Err(NotPrepared::NotSent(why)) => {
                        let why = format!("AMF {id} was not given the UE: {why}");
                        self.fail_departure(ue, IN_TARGET, &why).await;
                    }
                    Err(NotPrepared::Unknown(why)) => {
                        let why = format!("AMF {id} has not prepared the UE: {why}");
                        self.fail_departure(ue, IN_TARGET, &why).await;
                        self.release_at(amf, supi);
                    }
                }
            }
        }
    }

    /// CreateUEContext to `amf` (TS 23.502 §4.9.1.3.2 step 3).
    async fn offer_ue(&mut self, id: u64, amf: TargetAmf) {
        // The state of the UE can have changed while the NRF was asked.
        let Some((departure, state)) = self.departures.get_mut(&id).zip(self.ue_auth_state.get(id))
        else {
            return;
        };
        if let Some((cause, why)) = departure.obstacle(&state) {
            return self
                .fail_departure(id, Cause::RadioNetwork(cause), why)
                .await;
        }
        let away = HandoverAway::to(&amf);
        // TS 33.501 §6.9.2.3.3: a fresh {NH, NCC} for each request, and the downlink NAS COUNT
        // goes on by one, whatever becomes of the handover.
        let given = self.ue_auth_state.with_mut(id, |s| {
            let ue = &mut s.amf_ue;
            ue.advance_next_hop();
            ue.handover_away = Some(Box::new(away.clone()));
            let given = ue.clone();
            ue.dl_count = ue.dl_count.wrapping_add(1);
            (given, (ue.dl_count, ue.nhcc))
        });
        let offer = given.zip(target_of(&departure.required));
        let offer = offer.and_then(|((ue, counters), (target, _))| {
            Some((
                Offer::new(&ue, &away, &departure.required, target)?,
                counters,
            ))
        });
        let Some((offer, counters)) = offer else {
            let why = "none of the PDU sessions can be handed over";
            return self.fail_departure(id, IN_TARGET, why).await;
        };
        departure.step = Step::Preparation(Given {
            counters,
            sessions: offer.sessions.clone(),
            subscriptions: offer.subscriptions.clone(),
        });
        log::info!(
            "UE {id}: handover to AMF {} asked for, PDU sessions {:?}",
            amf.nf_instance_id,
            offer.offered
        );
        let (generation, supi) = (departure.generation, departure.supi.clone());
        let wait = self.departure_answer_wait;
        self.sbi_offload.spawn(async move {
            let answer = amf.create(offer, wait).await;
            Some(SbiOutcome::Departure(Box::new(DepartureNews {
                ue: id,
                generation,
                what: What::Answered { amf, supi, answer },
            })))
        });
    }

    /// The other AMF is ready: HANDOVER COMMAND to the source gNB (TS 23.502 §4.9.1.3.3 step 1).
    async fn command_departure(&mut self, id: u64, amf: TargetAmf, prepared: Prepared) {
        let Some(departure) = self.departures.get(&id) else {
            return;
        };
        let (association_id, supi) = (departure.association_id, departure.supi.clone());
        let Step::Preparation(given) = &departure.step else {
            return;
        };
        let state = self.ue_auth_state.get(id);
        let is_as_given = state.is_some_and(|s| {
            (s.amf_ue.dl_count, s.amf_ue.nhcc) == given.counters && departure.obstacle(&s).is_none()
        });
        if !is_as_given {
            // A NAS message has used the COUNT that the other AMF goes on with, or the keys
            // were changed.
            let why = "its NAS security context was used meanwhile";
            self.fail_departure(id, Cause::RadioNetwork(OTHER_PROCEDURE), why)
                .await;
            self.release_at(amf, supi);
            return;
        }
        let command = command(&departure.required, prepared);
        let (sessions, subscriptions) = (given.sessions.clone(), given.subscriptions.clone());
        let sent = match crate::ngap_asn1::build_handover_command_generated(&command) {
            Some(pdu) => self.send_to_association(association_id, &pdu).await,
            None => Err(anyhow::anyhow!("it cannot be encoded")),
        };
        if let Err(e) = sent {
            let why = format!("the HANDOVER COMMAND was not sent: {e}");
            self.fail_departure(id, IN_TARGET, &why).await;
            self.release_at(amf, supi);
            return;
        }
        log::info!(
            "UE {id}: HANDOVER COMMAND sent: it goes to AMF {}",
            amf.nf_instance_id
        );
        may_arrive(id, sessions, subscriptions);
        let deadline = self.now() + ARRIVAL_WAIT;
        if let Some(departure) = self.departures.get_mut(&id) {
            departure.step = Step::Execution(amf, deadline);
        }
    }

    /// HANDOVER PREPARATION FAILURE: the UE stays here.
    async fn fail_departure(&mut self, id: u64, cause: Cause, why: &str) {
        let Some(departure) = self.departures.remove(&id) else {
            return;
        };
        stays(id);
        log::warn!("UE {id}: the handover to another AMF has failed: {why}");
        let failure = failure(&departure.required, cause);
        let to = departure.association_id;
        if let Err(e) = self.send_preparation_failure(to, &failure).await {
            log::warn!("UE {id}: HANDOVER PREPARATION FAILURE not sent: {e}");
        }
    }

    /// The handover of UE `id` to another AMF is given up, if there is one: that AMF releases
    /// what it has prepared (TS 23.502 §4.9.1.4). One that has not answered yet is told so after
    /// its answer ([`Self::apply_departure_news`]).
    ///
    /// Not when the UDM has another serving AMF already: the N2InfoNotify is on its way then.
    pub(super) fn give_departure_up(&mut self, id: u64) {
        if !self.departures.contains_key(&id) || self.is_elsewhere(id) {
            return;
        }
        log::info!("UE {id}: the handover to another AMF is given up");
        self.end_departure(id);
        stays(id);
    }

    /// Whether the other AMF or the UDM has said that UE `id` is there.
    fn is_elsewhere(&self, id: u64) -> bool {
        let is_elsewhere = |s: &mut UeNasContext| {
            let ue = &s.amf_ue;
            let moving = ue.moving_away.as_ref();
            moving.is_some_and(|m| m.other_amf_registered.is_some())
                || ue.handover_away.as_ref().is_some_and(|away| away.arrived())
        };
        self.ue_auth_state.with_mut(id, is_elsewhere) == Some(true)
    }

    /// The record of UE `id` ends, or its handover to another AMF does: that AMF drops the UE,
    /// unless it serves it already.
    pub(super) fn end_departure(&mut self, id: u64) {
        let is_elsewhere = self.is_elsewhere(id);
        let Some(departure) = self.departures.remove(&id).filter(|_| !is_elsewhere) else {
            return;
        };
        if let Step::Execution(amf, _) = departure.step {
            self.release_at(amf, departure.supi);
        }
    }

    fn release_at(&self, amf: TargetAmf, supi: String) {
        self.sbi_offload.spawn(async move {
            amf.release(&supi).await;
            None
        });
    }

    /// The RAN status of a UE that goes to another AMF (TS 23.502 §4.9.1.3.3 steps 2a and 2b).
    /// False when the UE does not.
    pub(super) fn relay_status_of_departure(
        &self,
        association_id: u64,
        transfer: &crate::ngap_asn1::RanStatusRelay,
    ) -> bool {
        let id = transfer.amf_ue_ngap_id;
        let Some(departure) = self.departures.get(&id) else {
            return false;
        };
        let Step::Execution(amf, _) = &departure.step else {
            return false;
        };
        if departure.association_id != association_id {
            return false;
        }
        match nextgcore_ngap_gen::encode_contained(&transfer.container) {
            Ok(container) => {
                let (amf, supi) = (amf.clone(), departure.supi.clone());
                self.sbi_offload.spawn(async move {
                    amf.ran_status(&supi, container).await;
                    None
                });
            }
            Err(e) => log::warn!("UE {id}: the RAN status cannot be encoded: {e}"),
        }
        true
    }

    /// Give up the handovers that last too long, and those of a UE that is not on the connection
    /// any more that the handover started from.
    pub(super) fn end_late_departures(&mut self) {
        if self.departures.is_empty() {
            return;
        }
        let now = self.now();
        let is_over = |(id, departure): &(&u64, &Departure)| {
            let is_there = |s: &mut UeNasContext| departure.is_of_connection_of(s);
            let is_late = matches!(departure.step, Step::Execution(_, end) if end <= now);
            is_late || self.ue_auth_state.with_mut(**id, is_there) != Some(true)
        };
        let over: Vec<u64> = self
            .departures
            .iter()
            .filter(is_over)
            .map(|(id, _)| *id)
            .collect();
        for id in over {
            self.give_departure_up(id);
        }
    }
}

fn failure(required: &HandoverRequired, cause: Cause) -> HandoverPreparationFailure {
    HandoverPreparationFailure {
        amf_ue_ngap_id: required.amf_ue_ngap_id,
        ran_ue_ngap_id: required.ran_ue_ngap_id,
        cause,
        criticality_diagnostics: None,
    }
}

/// The HANDOVER COMMAND with what the other AMF has `prepared`. Every PDU session of `required`
/// that does not go along is in the release list (TS 38.413 §9.2.3.2).
fn command(required: &HandoverRequired, prepared: Prepared) -> HandoverCommand {
    let Prepared {
        target_to_source,
        sessions,
        mut failed,
    } = prepared;
    let mut release_list = Vec::new();
    for item in &required.pdu_session_list {
        let psi = item.pdu_session_id;
        let is_listed = release_list
            .iter()
            .any(|r: &PduSessionResourceReleaseItem| r.pdu_session_id == psi);
        if is_listed || sessions.iter().any(|(p, _)| *p == psi) {
            continue;
        }
        let given = failed.iter().position(|(p, _)| *p == psi);
        let transfer = given.map(|at| failed.swap_remove(at).1);
        let own = || crate::ngap_asn1::handover_preparation_unsuccessful_transfer(IN_TARGET);
        if let Some(transfer) = transfer.or_else(own) {
            release_list.push(PduSessionResourceReleaseItem {
                pdu_session_id: psi,
                transfer,
            });
        }
    }
    HandoverCommand {
        amf_ue_ngap_id: required.amf_ue_ngap_id,
        ran_ue_ngap_id: required.ran_ue_ngap_id,
        handover_type: crate::ngap_types::HandoverType::Intra5gs,
        nas_security_parameters_from_ngran: None,
        pdu_session_list: sessions
            .into_iter()
            .map(
                |(pdu_session_id, transfer)| PduSessionResourceHandoverItem {
                    pdu_session_id,
                    transfer,
                },
            )
            .collect(),
        release_list: (!release_list.is_empty()).then_some(release_list),
        target_to_source_container: target_to_source,
    }
}
