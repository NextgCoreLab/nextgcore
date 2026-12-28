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
    derives_kamf, is_elsewhere, may_arrive, stays, HandedKeys, HandoverAway, NotPrepared, Offer,
    TargetAmf, IN_TARGET,
};
use crate::namf_server::inter_amf_handover::{Prepared, Refusal};
use crate::ngap_types::{
    Cause, CauseRadioNetwork, HandoverCommand, HandoverPreparationFailure, HandoverRequired,
    PduSessionResourceHandoverItem, PduSessionResourceReleaseItem, TargetId,
};
use crate::sbi_offload::SbiOutcome;

/// How long the N2InfoNotify can take after the HANDOVER COMMAND. The other AMF drops a UE that
/// does not arrive within 20 s, and tells so to nobody.
const ARRIVAL_WAIT: Duration = Duration::from_secs(25);

/// How many NAS messages of a UE wait for the end of its handover.
const MOST_UPLINKS: usize = 16;

const AWAITS_SMF: &str = "the answer of an SMF is open";

const OTHER_PROCEDURE: CauseRadioNetwork = CauseRadioNetwork::InteractionWithOtherProcedure;

/// A UE that is handed over to another AMF.
pub(super) struct Departure {
    /// Of this handover. What comes back for another one is late.
    generation: u64,
    supi: String,
    association_id: u64,
    required: HandoverRequired,
    step: Step,
    /// What waits for the end of [`Step::Execution`].
    held: Vec<Held>,
}

/// What this AMF does not do while the UE can be at the other AMF.
pub(super) enum Held {
    /// An UPLINK NAS TRANSPORT.
    Uplink(Vec<u8>),
    Deregistration(Box<crate::context::PendingNetworkDereg>),
    Downlink(Box<crate::context::PendingConnectedDownlink>),
    Positioning(Box<crate::context::PendingPositioningDl>),
    /// A CONFIGURATION UPDATE COMMAND: the record of the UE says what for.
    Update,
}

/// What was held back for a UE that stays.
pub(super) struct GivenBack {
    ue: u64,
    /// The association and the RAN UE NGAP ID of the handover.
    from: (u64, u32),
    what: Held,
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
            "it is not registered, or has no SUPI or no NAS security context",
        ));
    }
    if ue.as_kamf.is_some() && !derives_kamf() && state.as_key_for_next_gnb().is_none() {
        // The gNB has its keys of another K_AMF than the one that would be given, so the
        // {NH, NCC} would not belong to it, and there is no K_gNB to give in its place (TS
        // 33.501 §6.9.2.3.3).
        return Some((
            OTHER_PROCEDURE,
            "its gNB has no key of the K_AMF in use yet",
        ));
    }
    if state.procedure.step.is_some() || state.retx.is_some() {
        // The other AMF does not know of the procedure, and cannot end it.
        return Some((OTHER_PROCEDURE, "a NAS procedure runs"));
    }
    if is_elsewhere(ue) {
        return Some((OTHER_PROCEDURE, "another AMF serves it"));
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

    #[cfg(test)]
    pub(super) fn held(&self) -> usize {
        self.held.len()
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
pub(super) fn target_of(required: &HandoverRequired) -> Option<(serde_json::Value, Tai5gs)> {
    let TargetId::TargetRanNodeId { selected_tai, .. } = &required.target_id else {
        return None;
    };
    let [a, b, c] = selected_tai.tai_tac;
    let tai = Tai5gs {
        plmn_id: PlmnId::from_ran_octets(selected_tai.tai_plmn),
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
        let from = (association_id, required.ran_ue_ngap_id);
        let is_from = |s: UeNasContext| (s.association_id, s.ran_ue_ngap_id) == from;
        if !self.ue_auth_state.get(id).is_some_and(is_from) {
            log::warn!("UE {id}: no handover: the gNB is not the one that serves the UE");
            // Not `refuse_handover_preparation`, which ends the handover that the right gNB may
            // have asked for.
            let cause = Cause::RadioNetwork(CauseRadioNetwork::InconsistentRemoteUeNgapId);
            let failure = failure(&required, cause.into());
            return self
                .send_preparation_failure(association_id, &failure)
                .await;
        }
        let is_on = |_: &_| crate::namf_server::inter_amf_handover::is_on();
        let Some((_, tai)) = target_of(&required).filter(is_on) else {
            log::warn!("UE {id}: no handover: the target gNB is not connected to this AMF");
            return self
                .refuse_handover_preparation(association_id, &required, unknown_target)
                .await;
        };
        // Not that the SMFs are told of the end of an earlier handover, just below.
        let awaits_smf = self.awaits_smf(id);
        // First: what is left of an earlier handover is no obstacle.
        self.supersede_handover_in_progress(id).await;
        self.forget_handover_preparation(id);
        let state = self.ue_auth_state.get(id);
        let obstacle_now = |s: &UeNasContext| match awaits_smf {
            true => Some((OTHER_PROCEDURE, AWAITS_SMF)),
            false => obstacle(s),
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
                held: Vec::new(),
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
                    Err(NotPrepared::Refused(refusal)) => {
                        let why = format!("AMF {id} refuses the UE");
                        self.fail_departure(ue, refusal, &why).await;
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
        // TS 33.501 §6.9.2.3.3: a fresh {NH, NCC} for each request, or a K_gNB when the gNB has
        // no key of the K_AMF that is given. The downlink NAS COUNT goes on by one, whatever
        // becomes of the handover. The keys of the UE here stay: it has no others when the
        // handover fails.
        let derives = derives_kamf();
        let given = self.ue_auth_state.with_mut(id, |s| {
            let new_as_key = s.as_key_for_next_gnb();
            let ue = &mut s.amf_ue;
            let keys = match new_as_key {
                _ if derives => HandedKeys::derived(ue),
                Some(key) => HandedKeys::NewAsKey(*key.kgnb),
                None => {
                    ue.advance_next_hop();
                    HandedKeys::InUse
                }
            };
            ue.handover_away = Some(Box::new(away.clone()));
            let given = ue.clone();
            ue.dl_count = ue.dl_count.wrapping_add(1);
            ((given, keys), (ue.dl_count, ue.nhcc))
        });
        let offer = given.zip(target_of(&departure.required));
        let offer = offer.and_then(|(((ue, keys), counters), (target, _))| {
            Some((
                Offer::new(&ue, &keys, &away, &departure.required, target)?,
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
        // The answer of an SMF can be a NAS message for the UE.
        let awaits_smf = self.awaits_smf(id);
        if !is_as_given || awaits_smf {
            // A NAS message has used the COUNT that the other AMF goes on with, or the keys
            // were changed.
            let why = match awaits_smf {
                true => AWAITS_SMF,
                false => "its NAS security context was used meanwhile",
            };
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
    async fn fail_departure(&mut self, id: u64, refusal: impl Into<Refusal>, why: &str) {
        let refusal = refusal.into();
        let Some(departure) = self.departures.remove(&id) else {
            return;
        };
        stays(id);
        log::warn!("UE {id}: the handover to another AMF has failed: {why}");
        let failure = failure(&departure.required, refusal);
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
        if !self.departures.contains_key(&id) || !stays(id) {
            return;
        }
        log::info!("UE {id}: the handover to another AMF is given up");
        let Some(departure) = self.departures.remove(&id) else {
            return;
        };
        let from = (departure.association_id, departure.required.ran_ue_ngap_id);
        let held = departure.held.into_iter();
        self.given_back
            .extend(held.map(|what| GivenBack { ue: id, from, what }));
        if let Step::Execution(amf, _) = departure.step {
            self.release_at(amf, departure.supi);
        }
    }

    /// [`Self::give_departure_up`] for UE `id`, whose record goes on as `copy`.
    pub(super) fn give_departure_up_of(&mut self, id: u64, copy: &mut UeNasContext) {
        self.give_departure_up(id);
        self.ue_auth_state.with_mut(id, |held| {
            let (held, copy) = (&held.amf_ue, &mut copy.amf_ue);
            copy.handover_away.clone_from(&held.handover_away);
            copy.moving_away.clone_from(&held.moving_away);
            copy.handed_over_event_subscriptions
                .clone_from(&held.handed_over_event_subscriptions);
            copy.amf_ue_context_transfer_state = held.amf_ue_context_transfer_state;
            copy.smfs_to_correct = held.smfs_to_correct;
        });
    }

    /// The record of UE `id` ends: the other AMF drops the UE, unless it serves it already.
    pub(super) fn end_departure(&mut self, id: u64) {
        let is_elsewhere = |s: &mut UeNasContext| is_elsewhere(&s.amf_ue);
        let is_elsewhere = self.ue_auth_state.with_mut(id, is_elsewhere) == Some(true);
        let Some(departure) = self.departures.remove(&id).filter(|_| !is_elsewhere) else {
            return;
        };
        if let Step::Execution(amf, _) = departure.step {
            self.release_at(amf, departure.supi);
        }
    }

    /// Whether an answer of an SMF is open for UE `id`.
    fn awaits_smf(&self, id: u64) -> bool {
        self.sbi_offload.ue_busy(id)
            || self.pending_establishments.keys().any(|(ue, _)| *ue == id)
            || self.smf_joins.values().any(|j| j.amf_ue_ngap_id == id)
    }

    /// The handover of UE `id` when its gNB has the HANDOVER COMMAND: no NAS message is sent to
    /// the UE then, because the other AMF goes on with the downlink NAS COUNT it was given. What
    /// is held here is done when the UE stays ([`Self::give_back`]). When it has arrived it goes
    /// with the record: the other AMF reads the subscription itself.
    fn commanded(&mut self, id: u64) -> Option<&mut Departure> {
        let departure = self.departures.get_mut(&id)?;
        matches!(departure.step, Step::Execution(..)).then_some(departure)
    }

    /// `item` for UE `id`, unless it is held back as `held`.
    pub(super) fn unless_away<X>(
        &mut self,
        id: u64,
        item: X,
        held: impl FnOnce(Box<X>) -> Held,
    ) -> Option<X> {
        let Some(departure) = self.commanded(id) else {
            return Some(item);
        };
        log::info!("UE {id}: a message for it waits for the end of its handover");
        departure.held.push(held(Box::new(item)));
        None
    }

    /// Whether a configuration update of UE `id` is held back.
    pub(super) fn hold_update(&mut self, id: u64) -> bool {
        let Some(departure) = self.commanded(id) else {
            return false;
        };
        if !departure.held.iter().any(|h| matches!(h, Held::Update)) {
            departure.held.push(Held::Update);
        }
        true
    }

    /// Whether the UPLINK NAS TRANSPORT `pdu` of UE `id` is held back: it was on its way when
    /// the UE was sent to the other AMF, and an answer would be a NAS message.
    pub(super) fn hold_uplink(&mut self, id: u64, from: (u64, u32), pdu: &[u8]) -> bool {
        let Some(departure) = self.commanded(id) else {
            return false;
        };
        if from != (departure.association_id, departure.required.ran_ue_ngap_id) {
            return false;
        }
        let is_uplink = |h: &&Held| matches!(h, Held::Uplink(_));
        if departure.held.iter().filter(is_uplink).count() < MOST_UPLINKS {
            log::info!("UE {id}: its NAS message waits for the end of its handover");
            departure.held.push(Held::Uplink(pdu.to_vec()));
        } else {
            log::warn!("UE {id}: too many NAS messages during its handover: one is discarded");
        }
        true
    }

    /// Do what was held back for the UEs that stay.
    async fn give_back(&mut self) {
        for GivenBack { ue, from, what } in std::mem::take(&mut self.given_back) {
            let id = self.ue_id_now(ue);
            let connection = |s: &mut UeNasContext| (s.association_id, s.ran_ue_ngap_id);
            let Some(connection) = self.ue_auth_state.with_mut(id, connection) else {
                continue;
            };
            let ctx = crate::context::amf_self();
            let done = match what {
                Held::Uplink(pdu) if connection == from => {
                    Box::pin(self.handle_uplink_nas_transport(from.0, &pdu)).await
                }
                // The UE has begun anew since.
                Held::Uplink(_) => Ok(()),
                Held::Deregistration(item) => {
                    let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
                    ctx.network_dereg_add(*item);
                    Ok(())
                }
                Held::Downlink(item) => {
                    let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
                    ctx.connected_downlink_add(*item);
                    Ok(())
                }
                Held::Positioning(mut item) => {
                    item.amf_ue_ngap_id = id;
                    self.held_positioning.push(*item);
                    Ok(())
                }
                Held::Update => self.update_after_departure(id, connection).await,
            };
            if let Err(e) = done {
                log::warn!("UE {id}: what waited for the end of its handover has failed: {e}");
            }
        }
    }

    async fn update_after_departure(&mut self, id: u64, (to, ran_ue): (u64, u32)) -> Result<()> {
        if self.ue_auth_state.with_mut(id, |s| s.is_cm_idle()) != Some(false) {
            // It stays due, and goes with the next connection.
            return Ok(());
        }
        self.reallocate_guti_via_configuration_update(to, id, ran_ue)
            .await?;
        self.send_racs_configuration_update(to, id, ran_ue).await
    }

    pub(super) async fn process_departures(&mut self) {
        self.end_late_departures();
        self.give_back().await;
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
    fn end_late_departures(&mut self) {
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

fn failure(required: &HandoverRequired, refusal: Refusal) -> HandoverPreparationFailure {
    HandoverPreparationFailure {
        amf_ue_ngap_id: required.amf_ue_ngap_id,
        ran_ue_ngap_id: required.ran_ue_ngap_id,
        cause: refusal.cause,
        failure_container: refusal.container,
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
