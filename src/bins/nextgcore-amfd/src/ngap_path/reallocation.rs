//! AMF re-allocation at a registration (TS 23.502 §4.2.2.2.3), on the NGAP task: the decision of
//! the first AMF, and the UE at the other one. The messages between them are in
//! [`crate::namf_server::amf_reallocation`].
//!
//! The first AMF decides after the SECURITY MODE COMPLETE and before it registers at the UDM, so
//! nothing is to be undone at a peer when the UE goes. Until the other AMF answers, the UE gets
//! no message from here, and nothing that it sends is handled. Then
//! - the other AMF has it: the record is dropped, and the gNB is told nothing: it learns from the
//!   first message of the other AMF, which has the Old AMF IE, that the UE is there;
//! - the other AMF does not take it, or was not reached: the registration goes on here, with the
//!   NAS COUNTs it had;
//! - nobody knows: the other AMF can have sent a message with the next downlink NAS COUNT. The
//!   connection is released and the keys are dropped here, and the UE registers again.

use super::peer_handover::FromAmf;
use super::*;
use crate::namf_server::amf_reallocation::{self, Passed, PassedOn, PassedWith, Received};
use crate::namf_server::handover_to_amf::{HandoverAway, TargetAmf};
use crate::peer_amf::Wanted;
use crate::slice_selection::{NssfAnswer, Subscription};
use nextgcore_sbi::owner_binding::same_nf_instance_id;

/// The registration has to be this young for the question: the UE gives up after T3510 (15 s),
/// and the other AMF needs time for it too.
const LATEST: Duration = Duration::from_secs(3);
/// The limit of the questions to the UDM, the NSSF and the NRF.
pub(super) const PLACEMENT_LIMIT: Duration = Duration::from_secs(3);
/// How much of [`registration_steps::REGISTRATION_LIMIT`] is over when the UE gets to the other
/// AMF, at the most: what the first one takes until then.
const USED_BEFORE: Duration = Duration::from_secs(6);

/// How long an AMF gets no registration after one that it did not answer, or answered with a
/// `5xx`. The UE of that one has to register again, and would come to the same AMF each time.
pub(super) const SILENT_FOR: Duration = Duration::from_secs(60);
/// How many of them are remembered. Above that the oldest one is forgotten.
const MOST_SILENT: usize = 64;

/// The AMFs that did not answer to a registration, by their NF instance ID, with the time until
/// which they get none.
#[derive(Default)]
pub(super) struct SilentAmfs(Vec<(String, Instant)>);

impl SilentAmfs {
    /// The ones that get no registration at `now`.
    pub(super) fn at(&self, now: Instant) -> Vec<String> {
        let paused = self.0.iter().filter(|(_, until)| now < *until);
        paused.map(|(id, _)| id.clone()).collect()
    }

    /// What `amf` made of a registration.
    pub(super) fn note(&mut self, amf: &str, outcome: &PassedOn, now: Instant) {
        self.0.retain(|(_, until)| now < *until);
        match outcome {
            // It says nothing about what the AMF does with one that it gets.
            PassedOn::NotSent(_) => {}
            PassedOn::Taken | PassedOn::Refused(_) => self.forget(amf),
            PassedOn::Unknown(_) => {
                self.forget(amf);
                if self.0.len() >= MOST_SILENT {
                    self.0.remove(0);
                }
                self.0.push((amf.to_string(), now + SILENT_FOR));
            }
        }
    }

    fn forget(&mut self, amf: &str) {
        self.0.retain(|(id, _)| !same_nf_instance_id(id, amf));
    }

    #[cfg(test)]
    pub(super) fn time_passes(&mut self, time: Duration) {
        for (_, until) in &mut self.0 {
            *until -= time;
        }
    }
}

/// A registration that is on its way to another AMF.
pub(super) struct OnItsWay {
    /// The NF instance ID of that AMF.
    amf: String,
    /// The context that the old AMF of the UE gave.
    pending: Option<Box<PendingContextTransfer>>,
}

/// Which AMF a registration goes on at. It is asked once in a registration.
#[derive(Clone, Default)]
pub(super) struct Placement {
    /// The complete REGISTRATION REQUEST in clear text (TS 24.501 §4.4.6), of the SECURITY MODE
    /// COMPLETE.
    pub(super) registration_request: Vec<u8>,
    /// It goes on here.
    is_decided: bool,
    /// What the NSSF selected on the way.
    pub(super) nssf: Option<NssfAnswer>,
}

impl Placement {
    pub(super) fn of(registration_request: Vec<u8>) -> Box<Self> {
        Box::new(Self {
            registration_request,
            ..Self::default()
        })
    }
}

/// The answer to the question for the AMF.
#[derive(Default)]
pub(super) struct Placed {
    nssf: Option<NssfAnswer>,
    /// The AMF that serves all slices that the NSSF allows, and the path of its `callbackUri`.
    /// `None`: the registration stays here.
    amf: Option<(TargetAmf, String)>,
}

/// What the question is asked with.
struct Question {
    ue: Box<AmfUe>,
    supi: String,
    udm: Option<(String, u16)>,
    supported: Vec<SNssai>,
    add_subscribed: bool,
    nrf: Option<String>,
    /// The AMFs that did not answer lately.
    silent: Vec<String>,
}

/// The 5G-GUTI that the UE names in its REGISTRATION REQUEST. `None` for one that no AMF gave it.
pub(crate) fn guti_of_registration(nas: &[u8]) -> Option<Guti5gs> {
    let request = parse_registration_request_pdu(nas)?;
    // Next to a GUTI that is mapped from EPS, a native one is the Additional GUTI (TS 24.501
    // §5.5.1.2.2).
    match request.guti_is_mapped_from_eps() {
        true => request.additional_guti,
        false => request.guti,
    }
}

/// Whether `wanted` has a slice that is not in `served`.
fn is_missing(wanted: &[SNssai], served: &[SNssai]) -> bool {
    use crate::slice_selection::normal;
    let is_served = |s: &SNssai| served.iter().any(|x| normal(x) == normal(s));
    !wanted.iter().all(is_served)
}

/// Ask the UDM for the subscribed slices, the NSSF for the ones of the UE, and the NRF for an AMF
/// that serves them (TS 23.502 §4.2.2.2.3 steps 2 to 4).
async fn place(question: Question, until: tokio::time::Instant) -> Placed {
    let mut placed = Placed::default();
    let answer = tokio::time::timeout_at(until, ask(&question, &mut placed)).await;
    if let Err(why) = answer.unwrap_or_else(|_| Err("no answer in time".to_string())) {
        log::warn!("No other AMF for a registration ({why}): it stays here");
    }
    placed
}

async fn ask(question: &Question, placed: &mut Placed) -> std::result::Result<(), String> {
    use crate::sbi_path::SbiServiceType::{NnssfNsselection, NudmSdm};
    let Question {
        ue,
        supi,
        udm,
        supported,
        add_subscribed,
        nrf,
        silent,
    } = question;
    let udm = udm_or_selected(udm.clone(), NudmSdm, supi).await;
    let subscription: Subscription = crate::sbi_path::call_udm_sdm_get_nssai(&udm, supi)
        .await
        // The error can name the SUPI.
        .map_err(|_| "the UDM does not give the subscribed slices")?;
    let requested = &ue.requested_nssai;
    let here =
        crate::slice_selection::select(requested, &subscription.slices, supported, *add_subscribed);
    if here.rejected_in_area.is_empty() {
        return Ok(());
    }
    let nssf = crate::sbi_path::producer(NnssfNsselection).await;
    let nssf = nssf.map_err(|e| e.to_string())?;
    let own = amf_instance_id();
    let answer = crate::slice_selection::ask_nssf(&nssf, &own, ue, &subscription);
    let answer = &*placed.nssf.insert(answer.await.map_err(|e| e.to_string())?);
    let names_amfs = !answer.candidate_amfs.is_empty() || answer.target_amf_set.is_some();
    if !names_amfs || !is_missing(&answer.allowed, supported) {
        return Ok(());
    }
    let nrf_uri = match nrf {
        Some(uri) => Some(uri.clone()),
        None => {
            let ctx = nextgcore_sbi::context::global_context();
            ctx.get_nrf_uri().await
        }
    };
    let nrf_uri = nrf_uri.ok_or("no NRF is configured to find the AMF")?;
    let wanted = Wanted {
        candidates: &answer.candidate_amfs,
        set: answer.target_amf_set.as_deref(),
        slices: &answer.allowed,
        tai: &ue.nr_tai,
        passed_over: silent,
    };
    let plmns = crate::peer_amf::own_plmns();
    placed.amf =
        crate::peer_amf::amf_for_registration(&nrf_uri, &wanted, &plmns, Some(&own)).await?;
    Ok(())
}

impl NgapServer {
    /// Ask whether the registration `state` of `supi` goes on at another AMF, before anything of
    /// it is done at a peer. False when that is not asked: it goes on here.
    ///
    /// It has to be one that the other AMF can finish: the UE is new here, with a security context
    /// of this connection, and its last message is the SECURITY MODE COMPLETE, whose NAS COUNT the
    /// K_gNB is made of. A UE that was asked for its PEI after that stays, and so does one of an
    /// SNPN and a RedCap UE: the message has no place for that.
    pub(super) fn begin_placement(
        &mut self,
        amf_ue_ngap_id: u64,
        supi: &str,
        state: &UeNasContext,
    ) -> bool {
        use gmm_build::registration_type::{INITIAL, MOBILITY_UPDATING};
        let ue = &state.amf_ue;
        let procedure = &state.procedure;
        let is_asked = procedure.placement.as_ref().is_some_and(|p| !p.is_decided);
        let is_young = |started: Instant| started.elapsed() <= LATEST;
        let can_go = is_asked
            && matches!(ue.registration_type, INITIAL | MOBILITY_UPDATING)
            && !state.registered
            && state.reauth_rollback.is_none()
            && !state.initial_context_setup_request_sent
            && ue.supi.as_deref() == Some(supi)
            && ue.security_context_available
            && ue.selected_int_algorithm != 0
            && state.smc_complete_ul_count == Some(ue.ul_count)
            && ue.snpn_nid.is_none()
            && !ue.redcap_indication;
        if !can_go || !amf_reallocation::may_pass_on() {
            return false;
        }
        let (supported, add_subscribed) = {
            let ctx = crate::context::amf_self();
            let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
            let supported = crate::slice_selection::supported_in(&ctx, &ue.nr_tai.plmn_id);
            (supported, ctx.allow_all_subscribed_nssai)
        };
        if supported.is_empty() || !is_missing(&ue.requested_nssai, &supported) {
            return false;
        }
        let others = self.ue_auth_state.find_all_by_supi(supi);
        if others.iter().any(|(id, _)| *id != amf_ue_ngap_id) {
            return false;
        }
        if !procedure.started.is_some_and(is_young) {
            log::info!(
                "UE {amf_ue_ngap_id}: its registration stays here: it is older than {} s, too late to \
                 ask for an AMF that serves all its slices",
                LATEST.as_secs()
            );
            return false;
        }
        #[cfg(test)]
        let nrf = self.nrf_override.clone();
        #[cfg(not(test))]
        let nrf = None;
        let question = Question {
            ue: Box::new(ue.clone()),
            supi: supi.to_string(),
            udm: self.pinned_udm(),
            supported,
            add_subscribed,
            nrf,
            silent: self.silent_amfs.at(Instant::now()),
        };
        self.ue_auth_state.insert(amf_ue_ngap_id, state.clone());
        self.begin_step(
            amf_ue_ngap_id,
            registration_steps::StepKind::Placement,
            move |deadline| async move {
                let placed = place(question, deadline.into()).await;
                registration_steps::StepResult::Placement(Box::new(placed))
            },
        );
        true
    }

    /// Pass the registration on to the AMF that was found, or go on with it here.
    pub(super) async fn apply_placement(
        &mut self,
        association_id: u64,
        amf_ue_ngap_id: u64,
        ran_ue_ngap_id: u32,
        placed: Placed,
    ) -> Result<()> {
        self.ue_auth_state.with_mut(amf_ue_ngap_id, |s| {
            let placement = s.procedure.placement.get_or_insert_default();
            placement.is_decided = true;
            placement.nssf = placed.nssf;
        });
        if let Some((amf, path)) = placed.amf {
            if self.pass_on(amf_ue_ngap_id, amf, &path).await {
                return Ok(());
            }
        }
        self.complete_registration(association_id, amf_ue_ngap_id, ran_ue_ngap_id)
            .await
    }

    /// Send the registration of the UE to `amf`. False when that cannot be: nothing is changed.
    async fn pass_on(&mut self, amf_ue_ngap_id: u64, amf: TargetAmf, path: &str) -> bool {
        let Some(state) = self.ue_auth_state.get(amf_ue_ngap_id) else {
            return false;
        };
        // It has left another registration without an answer since it was selected.
        let silent = self.silent_amfs.at(Instant::now());
        if silent
            .iter()
            .any(|id| same_nf_instance_id(id, &amf.nf_instance_id))
        {
            return false;
        }
        let Some(ran_node) = self.ran_node_json(state.association_id).await else {
            return false;
        };
        // A NAS message was exchanged since.
        if state.retx.is_some() || state.smc_complete_ul_count != Some(state.amf_ue.ul_count) {
            return false;
        }
        let Some(placement) = &state.procedure.placement else {
            return false;
        };
        let Some(nssf) = &placement.nssf else {
            return false;
        };
        let from_old_amf = state.pending_context_transfer.as_ref();
        let with = PassedWith {
            registration_request: &placement.registration_request,
            ran_ue_ngap_id: state.ran_ue_ngap_id,
            ran_node,
            nssf,
            from_old_amf: from_old_amf.map(|pending| &pending.ue_context),
        };
        let away = HandoverAway::with_registration(&amf);
        log::info!(
            "UE {amf_ue_ngap_id}: AMF {} serves its slices [{}]: its registration goes on there",
            amf.nf_instance_id,
            crate::slice_selection::shown(&nssf.allowed),
        );
        let to = amf.nf_instance_id.clone();
        let Some(passed) = Passed::new(amf, path, &state.amf_ue, &with) else {
            return false;
        };
        let pending = self
            .ue_auth_state
            .with_mut(amf_ue_ngap_id, |s| {
                s.amf_ue.handover_away = Some(Box::new(away));
                s.pending_context_transfer.take()
            })
            .flatten();
        let step = self.next_registration_step;
        self.passed_on.insert(step, OnItsWay { amf: to, pending });
        self.begin_step(
            amf_ue_ngap_id,
            registration_steps::StepKind::Reallocation,
            move |_| async move {
                registration_steps::StepResult::Reallocation(passed.send().await)
            },
        );
        true
    }

    /// The `GlobalRanNodeId` of the node on `association_id`.
    async fn ran_node_json(&self, association_id: u64) -> Option<serde_json::Value> {
        use crate::namf_server::{global_ran_node_id_json, ng_enb_id_json};
        let sessions = self.sessions.read().await;
        let gnb = &sessions.get(&association_id)?.gnb;
        if let Some(id) = &gnb.ng_enb_id {
            return Some(ng_enb_id_json(&gnb.plmn_id, id));
        }
        gnb.gnb_id_presence
            .then(|| global_ran_node_id_json(&gnb.plmn_id, gnb.gnb_id, gnb.gnb_id_len))
    }

    /// Whether the registration of the UE is on its way to another AMF. A message from the UE is
    /// not handled then: an answer to it could use a NAS COUNT that the other AMF uses too.
    pub(super) fn is_passed_on(&self, amf_ue_ngap_id: u64) -> bool {
        let step = self
            .ue_auth_state
            .with_mut(amf_ue_ngap_id, |s| s.procedure.step);
        step.flatten()
            .is_some_and(|step| self.passed_on.contains_key(&step))
    }

    /// What the other AMF answered to the registration that was passed on in `step`. `connection`
    /// is the one of the UE, `None` when its record is gone.
    pub(super) async fn apply_reallocation(
        &mut self,
        step: u64,
        amf_ue_ngap_id: u64,
        connection: Option<(u64, u32)>,
        outcome: PassedOn,
    ) -> Result<()> {
        let on_its_way = self.passed_on.remove(&step);
        if let Some(OnItsWay { amf, .. }) = &on_its_way {
            self.silent_amfs.note(amf, &outcome, Instant::now());
            if let PassedOn::Unknown(why) = &outcome {
                log::warn!(
                    "AMF {amf} leaves open what became of a registration ({why}): it gets no \
                     other one for {} s",
                    SILENT_FOR.as_secs()
                );
            }
        }
        let pending = on_its_way.and_then(|on_its_way| on_its_way.pending);
        let give_back = |pending: Option<Box<PendingContextTransfer>>| {
            if let Some(pending) = pending {
                spawn_registration_status_update(*pending, false);
            }
        };
        let Some((association_id, ran_ue_ngap_id)) = connection else {
            if outcome != PassedOn::Taken {
                give_back(pending);
            }
            return Ok(());
        };
        match outcome {
            PassedOn::Taken => {
                log::info!("UE {amf_ue_ngap_id}: its registration goes on at the other AMF");
                // The other AMF tells the old one.
                self.forget_ue(amf_ue_ngap_id);
                Ok(())
            }
            PassedOn::Refused(why) | PassedOn::NotSent(why) => {
                log::warn!("UE {amf_ue_ngap_id}: the other AMF does not take it: {why}");
                crate::namf_server::handover_to_amf::stays(amf_ue_ngap_id);
                self.ue_auth_state
                    .with_mut(amf_ue_ngap_id, |s| s.pending_context_transfer = pending);
                self.complete_registration(association_id, amf_ue_ngap_id, ran_ue_ngap_id)
                    .await
            }
            PassedOn::Unknown(why) => {
                log::warn!(
                    "UE {amf_ue_ngap_id}: whether the other AMF has it is not known ({why}): its \
                     connection is released, and it has to register again"
                );
                give_back(pending);
                const UNSPECIFIED: u8 = 3; // CauseNas, TS 38.413 §9.3.1.2
                self.release_ue(association_id, amf_ue_ngap_id, ran_ue_ngap_id, UNSPECIFIED)
                    .await
            }
        }
    }

    /// Take the registrations that other AMFs pass on.
    pub(super) async fn process_reallocations(&mut self) {
        for (received, answer) in amf_reallocation::take_asked() {
            match self.record_of(*received).await {
                Err(why) => {
                    let _ = answer.send(Err(why));
                }
                Ok(state) => {
                    let (id, association_id) = (state.amf_ue.id, state.association_id);
                    let ran_ue_ngap_id = state.ran_ue_ngap_id;
                    // Nothing was sent to the UE yet. Without somebody who waits, the first AMF
                    // does not know that the UE is here.
                    if answer.send(Ok(())).is_err() {
                        continue;
                    }
                    if let Err(e) = Box::pin(self.go_on(*state)).await {
                        log::warn!(
                            "UE {id}: the registration that another AMF passed on failed: {e} \
                             (association {association_id}, RAN UE NGAP ID {ran_ue_ngap_id})"
                        );
                    }
                }
            }
        }
    }

    /// The record of a UE whose registration goes on here, or why it does not.
    async fn record_of(
        &mut self,
        received: Received,
    ) -> std::result::Result<Box<UeNasContext>, &'static str> {
        use gmm_build::registration_type::{INITIAL, MOBILITY_UPDATING};
        let nas = &received.registration_request;
        let request = parse_registration_request_pdu(nas)
            .filter(|request| request.not_comprehended.is_none())
            .ok_or("the REGISTRATION REQUEST cannot be read")?;
        let kind = request.registration_type;
        if !matches!(kind, INITIAL | MOBILITY_UPDATING) {
            return Err("this type of registration stays at its AMF");
        }
        let cause = received.rrc_establishment_cause;
        let exempt = cause.and_then(exempt_establishment_cause).is_some();
        if self.nas_congestion_backoff().is_some() && !exempt {
            return Err("this AMF is congested");
        }
        let association_id = {
            let sessions = self.sessions.read().await;
            let mut found = sessions.iter();
            let found = found.find(|(_, s)| session_is_ran_node(s, &received.ran_node));
            *found.ok_or("the gNB of the UE is not connected here")?.0
        };
        // A connection that the gNB has with this AMF already.
        let of_the_gnb = |s: &UeNasContext| {
            s.association_id == association_id && s.ran_ue_ngap_id == received.ran_ue_ngap_id
        };
        if !self.ue_auth_state.ids_matching(of_the_gnb).is_empty() {
            return Err("the RAN UE NGAP ID is in use");
        }
        let supi = received.supi.as_str();
        let held = self.ue_auth_state.find_all_by_supi(supi);
        if held
            .iter()
            .any(|(_, s)| s.amf_ue.handover_away.is_some() || s.from_amf == FromAmf::Prepared)
        {
            return Err("a handover of the UE runs here");
        }
        // Its PDU sessions are here, and not in what the first AMF has.
        if kind == MOBILITY_UPDATING && held.iter().any(|(_, s)| s.registered) {
            return Err("the UE is registered here already");
        }

        let id = {
            let ctx = crate::context::amf_self();
            let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
            ctx.next_amf_ue_ngap_id()
        };
        let canary = crate::context::nas_security_canary();
        let mut state = UeNasContext::new(id, received.ran_ue_ngap_id, association_id, canary);
        let ue = &mut state.amf_ue;
        ue.access_type = ACCESS_TYPE_3GPP;
        ue.supi = Some(received.supi.clone());
        ue.imeisv = received
            .pei
            .as_deref()
            .and_then(|pei| pei.strip_prefix("imeisv-"))
            .map(str::to_string);
        ue.pei = received.pei;
        received.security.apply(ue);
        ue.security_context_available = true;
        ue.nr_tai = received.tai;
        ue.nr_cgi = received.cell;
        ue.stamp_location_now();
        if let Some(cause) = received.rrc_establishment_cause {
            set_establishment_cause(ue, cause);
        }
        ue.ue_context_request = received.ue_context_request;
        ue.registration_type = kind;
        ue.nas_ue_tsc = request.tsc;
        ue.nas_ue_ksi = request.ksi;
        ue.disaster_roaming = request.disaster_roaming;
        ue.requested_nssai = request.requested_nssai.clone();
        crate::slice_mapping::request_names(ue, request.requested_mapping.clone());
        if let Some(suci) = &request.suci {
            ue.suci = Some(suci.clone());
            if let Some(plmn) = &request.plmn {
                ue.home_plmn_id = plmn.clone();
            }
        }
        if let Some(caa_id) = &request.uav_indication {
            let name = request.suci.as_deref().unwrap_or(supi);
            authorize_uav(ue, caa_id, name);
        }
        // The SECURITY MODE COMPLETE has come, and passed the integrity check at the first AMF.
        state.smc_complete_ul_count = Some(ue.ul_count);
        state.secure_exchange = true;
        state.suci = request.suci.clone().unwrap_or_default();
        request.store_ies(&mut state);
        state.registration_session_ies = registration_update_session_ies(nas);
        if let Some(guti) = guti_of_registration(nas) {
            state.guti_was_used(guti.tmsi);
            state.amf_ue.old_guti = guti;
        }
        state.pending_context_transfer = received.old_amf.map(|old| {
            Box::new(PendingContextTransfer {
                peer_host: old.host,
                peer_port: old.port,
                presented: old.guti,
                supi: received.supi.clone(),
                ue_context: received.ue_context,
                to_release: Vec::new(),
                own_updates: Arc::default(),
            })
        });
        state.first_amf = Some(received.first_amf_name.into());
        let now = Instant::now();
        state.procedure = RegistrationProcedure {
            started: Some(now.checked_sub(USED_BEFORE).unwrap_or(now)),
            request: nas.clone(),
            placement: Some(Box::new(Placement {
                registration_request: Vec::new(),
                // Not passed on again.
                is_decided: true,
                nssf: received.nssf,
            })),
            ..Default::default()
        };
        Ok(Box::new(state))
    }

    /// Go on with the registration of `state` after its SECURITY MODE COMPLETE.
    async fn go_on(&mut self, state: UeNasContext) -> Result<()> {
        let (id, association_id) = (state.amf_ue.id, state.association_id);
        let ran_ue_ngap_id = state.ran_ue_ngap_id;
        let supi = state.amf_ue.supi.clone().unwrap_or_default();
        let kind = state.amf_ue.registration_type;
        self.ue_auth_state.insert(id, state);
        log::info!("UE {id}: its registration goes on here");
        if kind == gmm_build::registration_type::INITIAL {
            self.supersede_earlier_registration(association_id, id, ran_ue_ngap_id, &supi)
                .await;
        }
        self.complete_registration(association_id, id, ran_ue_ngap_id)
            .await
    }

    /// `pdu`, a message to the gNB for the UE, with the Old AMF IE when it is the first one after
    /// a re-allocation (TS 38.413 §8.6.2.2, §8.3.1.2): the gNB takes the connection as one with
    /// this AMF then.
    pub(super) fn naming_first_amf(&self, amf_ue_ngap_id: u64, pdu: Vec<u8>) -> Vec<u8> {
        let first_amf = self
            .ue_auth_state
            .with_mut(amf_ue_ngap_id, |s| s.first_amf.take())
            .flatten();
        match first_amf {
            Some(name) => crate::ngap_asn1::with_old_amf(pdu, &name),
            None => pdu,
        }
    }
}
