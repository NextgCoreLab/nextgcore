//! The SBI calls of a registration, off the NGAP task (#2797).
//!
//! The NGAP task serves every gNB, so it waits for no peer. A registration goes on in
//! steps: a step is a job of [`NgapServer::registration_offload`], and
//! [`NgapServer::process_registration_answers`] goes on with the procedure when its answer
//! is there. The UE record names the step it waits for
//! ([`RegistrationProcedure::step`]). The answer to any other step is stale: the procedure
//! was replaced, or ended with the connection or the record.
//!
//! The steps of one registration have one time limit ([`REGISTRATION_LIMIT`]). A step that
//! has no answer by then has failed.

use super::reallocation::{Placed, Placement, PLACEMENT_LIMIT};
use super::*;
use crate::configured_nssai::ConfiguredNssai;
use crate::namf_server::amf_reallocation::{PassedOn, ANSWER_WAIT};
use crate::sbi_offload::SbiOutcome;
use crate::sbi_path::{
    AusfAuthentication, AusfConfirmResponse, EapSessionAnswer, SbiError, SbiResult,
};
use nextgcore_sbi::log_redact::log_ue;

/// How long the steps of a registration take together, from its REGISTRATION REQUEST. The
/// UE gives up after T3510, 15 s (TS 24.501 §10.2): it is to get the reject before that.
pub(super) const REGISTRATION_LIMIT: Duration = Duration::from_secs(12);
/// The same for a SERVICE REQUEST for emergency services fallback, whose T3517 is 5 s
/// (TS 24.501 Table 10.2.1). That of any other one is 15 s, as T3510.
const FALLBACK_LIMIT: Duration = Duration::from_secs(4);
/// The limit of the context transfer. The registration goes on without one, so it leaves
/// time for the rest (TS 23.502 §4.2.2.2.2 step 4: "may").
const TRANSFER_LIMIT: Duration = Duration::from_secs(5);
/// How long the AMF's shutdown waits for the registrations that are being completed.
pub(super) const SHUTDOWN_LIMIT: Duration = Duration::from_secs(5);
/// How long after its deadline the answer of a completion is waited for. It ends at its
/// deadline, so one without an answer by then is lost.
const ANSWER_GRACE: Duration = Duration::from_secs(5);
/// How many steps run at once. They have their own permits: a silent AUSF or UDM does not
/// hold up the exchanges with the SMFs.
pub(super) const MAX_REGISTRATION_STEPS: usize = 64;

/// The registration (or the SERVICE REQUEST to be authenticated) that runs for a UE.
#[derive(Clone, Default)]
pub(super) struct RegistrationProcedure {
    pub(super) started: Option<Instant>,
    /// It is a SERVICE REQUEST for emergency services fallback.
    pub(super) fallback: bool,
    /// The REGISTRATION REQUEST, to tell a repeated one from a new one.
    pub(super) request: Vec<u8>,
    /// The step whose answer the procedure waits for.
    pub(super) step: Option<u64>,
    /// The REGISTRATION REQUEST passed the integrity check under the 5G NAS security context
    /// that the registered UE uses, and with an integrity algorithm: under 5G-IA0 every
    /// message passes. A context mapped from what the request itself brings would not count;
    /// the AMF makes none.
    pub(super) verified: bool,
    /// The authentication whose result the procedure waits for.
    pub(super) authentication: Option<RunningAuthentication>,
    /// The AUTHENTICATION FAILUREs of the UE since it was identified.
    pub(super) failures: u8,
    /// The EAP exchange that authenticates the UE. It ends with the procedure, so that a
    /// message or an answer of an earlier one finds nothing.
    pub(super) eap: Option<EapExchange>,
    /// Which AMF the registration goes on at. From the SECURITY MODE COMPLETE on.
    pub(super) placement: Option<Box<Placement>>,
}

/// A step that has no answer yet ([`NgapServer::registration_steps`]).
pub(super) struct RunningStep {
    ue: u64,
    kind: StepKind,
    deadline: Instant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum StepKind {
    /// The context transfer from the old AMF.
    Transfer,
    /// An authentication vector from the AUSF.
    Authentication,
    /// The AUSF's confirmation of RES*.
    Confirmation,
    /// The AUSF's answer to an EAP-Response.
    EapSession,
    /// What the UDM, the PCF and the NSACF do for the registration.
    Completion,
    /// The slices of a registration update that asks for other ones.
    Slices,
    /// What the NSSF says about the slices of a UE in a new tracking area.
    SliceInformation,
    /// Which AMF serves the slices of the UE.
    Placement,
    /// The registration goes on at another AMF.
    Reallocation,
    /// The SMSF activates SMS over NAS for the UE.
    Sms,
}

/// The answer to a step, applied on the NGAP task.
pub(crate) struct StepAnswer {
    step: u64,
    ue: u64,
    result: StepResult,
}

/// Names the kind of answer only: some hold keys.
impl std::fmt::Debug for StepAnswer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let kind = match self.result {
            StepResult::Transfer(_) => StepKind::Transfer,
            StepResult::Authentication(_) => StepKind::Authentication,
            StepResult::Confirmation(_) => StepKind::Confirmation,
            StepResult::EapSession(_) => StepKind::EapSession,
            StepResult::Completion(_) => StepKind::Completion,
            StepResult::Slices(_) => StepKind::Slices,
            StepResult::SliceInformation(_) => StepKind::SliceInformation,
            StepResult::Placement(_) => StepKind::Placement,
            StepResult::Reallocation(_) => StepKind::Reallocation,
            StepResult::Sms(_) => StepKind::Sms,
        };
        f.debug_struct("StepAnswer")
            .field("step", &self.step)
            .field("ue", &self.ue)
            .field("kind", &kind)
            .finish_non_exhaustive()
    }
}

pub(super) enum StepResult {
    /// `None`: there is no context to go on with.
    Transfer(Option<Box<TransferredContext>>),
    Authentication(SbiResult<(RunningAuthentication, AusfAuthentication)>),
    Confirmation(SbiResult<AusfConfirmResponse>),
    EapSession(SbiResult<EapSessionAnswer>),
    Completion(Box<Completed>),
    /// `None`: nothing could be selected, and the UE keeps its slices.
    Slices(Option<Box<Reselected>>),
    /// `None`: the NSSF did not answer, and the UE keeps what it has.
    SliceInformation(Option<Box<InNewArea>>),
    Placement(Box<Placed>),
    Reallocation(PassedOn),
    Sms(crate::sms::Outcome),
}

/// What the old AMF answered, and what is needed to tell it the outcome.
pub(super) struct TransferredContext {
    pub(super) pending: PendingContextTransfer,
    pub(super) pei: Option<String>,
    pub(super) sessions: usize,
}

impl NgapServer {
    /// Start a step of the registration of UE `amf_ue_ngap_id`. It replaces the one its
    /// record waits for, if any. `work` gets the time by which it must have ended.
    pub(super) fn begin_step<W, F>(&mut self, amf_ue_ngap_id: u64, kind: StepKind, work: W)
    where
        W: FnOnce(Instant) -> F + Send + 'static,
        F: std::future::Future<Output = StepResult> + Send + 'static,
    {
        let step = self.next_registration_step;
        let now = Instant::now();
        let Some((started, limit, priority)) = self.ue_auth_state.with_mut(amf_ue_ngap_id, |s| {
            s.procedure.step = Some(step);
            let limit = match s.procedure.fallback {
                true => FALLBACK_LIMIT,
                false => REGISTRATION_LIMIT,
            };
            (
                *s.procedure.started.get_or_insert(now),
                limit,
                s.sbi_priority(),
            )
        }) else {
            return;
        };
        self.next_registration_step += 1;
        // When the UE's own answers took long, the step still gets a part of it.
        let mut deadline = (started + limit).max(now + limit / 4);
        if kind == StepKind::Transfer {
            deadline = deadline.min(now + TRANSFER_LIMIT);
        }
        if kind == StepKind::Placement {
            deadline = deadline.min(now + PLACEMENT_LIMIT);
        }
        if kind == StepKind::Reallocation {
            deadline = now + ANSWER_WAIT;
        }
        if kind == StepKind::Sms {
            // It keeps to its limit itself.
            deadline = now + 2 * crate::sms::ACTIVATION_WAIT;
        }
        let ue = amf_ue_ngap_id;
        self.registration_steps
            .insert(step, RunningStep { ue, kind, deadline });
        // Keyed by the step, to be cancelled alone.
        self.registration_offload
            .spawn_keyed((step, 0), move || async move {
                Some(SbiOutcome::Registration(Box::new(StepAnswer {
                    step,
                    ue,
                    result: with_priority(priority, work(deadline)).await,
                })))
            });
    }

    /// Whether the registration of the UE waits for a peer.
    pub(super) fn step_runs(&self, amf_ue_ngap_id: u64) -> bool {
        self.ue_auth_state
            .with_mut(amf_ue_ngap_id, |s| s.procedure.step.is_some())
            .unwrap_or(false)
    }

    /// Go on with the registrations whose step has an answer or is out of time.
    pub(super) async fn process_registration_answers(&mut self) {
        while let Some(outcome) = self.registration_offload.try_recv() {
            match outcome {
                SbiOutcome::Registration(answer) => {
                    self.registration_steps.remove(&answer.step);
                    self.apply_step_answer(*answer).await;
                }
                SbiOutcome::UePolicyCreated(created) => self.apply_ue_policy_created(*created),
                _ => {}
            }
        }
        let now = Instant::now();
        let over: Vec<u64> = self
            .registration_steps
            .iter()
            .filter(|(step, s)| now >= s.deadline || !self.waits_for(s.ue, **step))
            .map(|(step, _)| *step)
            .collect();
        for step in over {
            let Some(RunningStep { ue, kind, deadline }) = self.registration_steps.remove(&step)
            else {
                continue;
            };
            let result = match kind {
                // Once it has started, the old AMF may have done it: the answer is waited
                // for, and the old AMF is then told that the context is not taken.
                StepKind::Transfer => {
                    self.registration_offload.supersede_key((step, 0));
                    StepResult::Transfer(None)
                }
                StepKind::Authentication => {
                    self.registration_offload.cancel_ue(step);
                    StepResult::Authentication(Err(SbiError::Timeout))
                }
                StepKind::Confirmation => {
                    self.registration_offload.cancel_ue(step);
                    StepResult::Confirmation(Err(SbiError::Timeout))
                }
                StepKind::EapSession => {
                    self.registration_offload.cancel_ue(step);
                    StepResult::EapSession(Err(SbiError::Timeout))
                }
                StepKind::SliceInformation => {
                    self.registration_offload.cancel_ue(step);
                    StepResult::SliceInformation(None)
                }
                StepKind::Sms => {
                    self.registration_offload.cancel_ue(step);
                    StepResult::Sms(crate::sms::Outcome::NotAllowed)
                }
                StepKind::Placement => {
                    self.registration_offload.cancel_ue(step);
                    StepResult::Placement(Box::default())
                }
                StepKind::Reallocation => {
                    // One that has started ends by itself, and says then what is known.
                    if self.registration_offload.supersede_key((step, 0)) {
                        StepResult::Reallocation(PassedOn::NotSent("it was not asked".into()))
                    } else if now < deadline + ANSWER_GRACE {
                        self.registration_steps
                            .insert(step, RunningStep { ue, kind, deadline });
                        continue;
                    } else {
                        StepResult::Reallocation(PassedOn::Unknown("no answer".into()))
                    }
                }
                StepKind::Completion | StepKind::Slices => {
                    // One that has started keeps to its deadline itself. What it did is
                    // known when it answers.
                    if !self.registration_offload.supersede_key((step, 0))
                        && now < deadline + ANSWER_GRACE
                    {
                        self.registration_steps
                            .insert(step, RunningStep { ue, kind, deadline });
                        continue;
                    }
                    if kind == StepKind::Slices {
                        self.apply_step_answer(StepAnswer {
                            step,
                            ue,
                            result: StepResult::Slices(None),
                        })
                        .await;
                        continue;
                    }
                    let supi = self
                        .completions
                        .iter()
                        .find(|(_, c)| c.step == step)
                        .map(|(supi, _)| supi.clone())
                        .unwrap_or_default();
                    StepResult::Completion(Box::new(Completed::nothing(supi)))
                }
            };
            self.apply_step_answer(StepAnswer { step, ue, result })
                .await;
        }
    }

    /// Whether the record of the UE a step was started for still waits for it.
    fn waits_for(&self, ue: u64, step: u64) -> bool {
        self.ue_auth_state
            .with_mut(self.ue_id_now(ue), |s| s.procedure.step == Some(step))
            .unwrap_or(false)
    }

    async fn apply_step_answer(&mut self, answer: StepAnswer) {
        let StepAnswer { step, ue, result } = answer;
        let ue = self.ue_id_now(ue);
        let completed = match &result {
            StepResult::Completion(done) => Some(done.supi.clone()),
            _ => None,
        };
        self.apply_to_record(step, ue, result).await;
        if let Some(supi) = completed {
            if self.completion_ended(&supi, step) {
                self.continue_waiting_registrations(&supi).await;
            }
        }
    }

    async fn apply_to_record(&mut self, step: u64, ue: u64, result: StepResult) {
        // The connection as it is now: a handover can have moved it.
        let connection = self
            .ue_auth_state
            .with_mut(ue, |s| {
                (s.procedure.step == Some(step)).then(|| {
                    s.procedure.step = None;
                    (s.association_id, s.ran_ue_ngap_id)
                })
            })
            .flatten();
        let Some((association_id, ran_ue_ngap_id)) = connection else {
            match result {
                StepResult::Transfer(Some(context)) => {
                    spawn_registration_status_update(context.pending, false);
                }
                StepResult::Completion(done) => self.undo_completion(*done),
                StepResult::Slices(Some(done)) => self.undo_slice_selection(&done),
                StepResult::Reallocation(outcome) => {
                    let _ = self.apply_reallocation(step, ue, None, outcome).await;
                }
                _ => {}
            }
            return;
        };
        let applied = match result {
            StepResult::Transfer(context) => {
                let identified =
                    context.is_some_and(|context| self.take_transferred_context(ue, *context));
                if identified {
                    self.start_authentication(ue, None);
                    Ok(())
                } else {
                    self.request_suci(association_id, ue, ran_ue_ngap_id).await
                }
            }
            StepResult::Authentication(answer) => {
                self.apply_authentication_vector(association_id, ue, ran_ue_ngap_id, answer)
                    .await
            }
            StepResult::Confirmation(answer) => {
                Box::pin(self.apply_authentication_result(
                    association_id,
                    ue,
                    ran_ue_ngap_id,
                    answer,
                ))
                .await
            }
            StepResult::EapSession(answer) => {
                Box::pin(self.apply_eap_answer(association_id, ue, ran_ue_ngap_id, answer)).await
            }
            StepResult::Completion(done) => {
                Box::pin(self.apply_completion(association_id, ue, ran_ue_ngap_id, *done)).await
            }
            StepResult::Slices(done) => {
                Box::pin(self.apply_slice_selection(association_id, ue, ran_ue_ngap_id, done)).await
            }
            StepResult::SliceInformation(done) => {
                if let Some(done) = done {
                    self.ue_auth_state.with_mut(ue, |state| {
                        crate::slice_information::put(&mut state.amf_ue, Some(done.information));
                        state.amf_ue.configured_nssai = done.configured;
                    });
                }
                Box::pin(self.send_registration_accept(association_id, ue, ran_ue_ngap_id)).await
            }
            StepResult::Placement(placed) => {
                Box::pin(self.apply_placement(association_id, ue, ran_ue_ngap_id, *placed)).await
            }
            StepResult::Sms(outcome) => {
                Box::pin(self.apply_sms(association_id, ue, ran_ue_ngap_id, outcome)).await
            }
            StepResult::Reallocation(outcome) => {
                let connection = Some((association_id, ran_ue_ngap_id));
                Box::pin(self.apply_reallocation(step, ue, connection, outcome)).await
            }
        };
        if let Err(e) = applied {
            log::warn!("UE {ue}: its registration could not go on: {e}");
        }
    }

    /// The AMF is about to stop: end what runs at the peers for registrations, for at most
    /// `limit`. The answers are applied as ever, so a registration the UDM has made is
    /// either accepted and stored, or undone.
    pub(super) async fn finish_registrations(&mut self, limit: Duration) {
        let end = Instant::now() + limit;
        loop {
            self.process_registration_answers().await;
            self.process_udm_purges().await;
            if self.completions.is_empty()
                && self.ue_policy_creates.is_empty()
                && self.udm_purges.is_empty()
            {
                return;
            }
            if Instant::now() >= end {
                log::warn!(
                    "shutdown: {} registrations, {} UE policy associations and {} updates at \
                     the UDM have not ended within {limit:?}",
                    self.completions.len(),
                    self.ue_policy_creates.len(),
                    self.udm_purges.len()
                );
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// Unit tests of a handler look at what the whole exchange gives: every step the
    /// handler started is waited for and applied, as `poll` does it. A test of the steps
    /// themselves sets `steps_run_free`.
    #[cfg(test)]
    pub(super) async fn settle_steps(&mut self) {
        if self.steps_run_free {
            return;
        }
        while !self.registration_steps.is_empty() || !self.ue_policy_creates.is_empty() {
            self.registration_offload.settle().await;
            self.process_registration_answers().await;
        }
        for cleanup in std::mem::take(&mut self.cleanups) {
            let _ = cleanup.await;
        }
    }

    /// The running steps are out of time, those that have started too.
    #[cfg(test)]
    pub(super) fn steps_are_overdue(&mut self) {
        for step in self.registration_steps.values_mut() {
            step.deadline = Instant::now() - ANSWER_GRACE;
        }
    }

    /// The deadline of the step the registration of the UE waits for.
    #[cfg(test)]
    pub(super) fn step_deadline(&self, amf_ue_ngap_id: u64) -> Option<Instant> {
        self.registration_steps
            .values()
            .find(|s| s.ue == amf_ue_ngap_id)
            .map(|s| s.deadline)
    }

    /// [`Self::identify_by_guti`] alone, with the answer of the old AMF, if it is asked.
    #[cfg(test)]
    pub(super) async fn resolve_registration_by_guti(
        &mut self,
        amf_ue_ngap_id: u64,
        registration_request: &[u8],
        registration_type: u8,
    ) -> bool {
        match self.identify_by_guti(amf_ue_ngap_id, registration_request, registration_type) {
            Identified::Yes => true,
            Identified::No => false,
            Identified::AsksOldAmf => {
                self.registration_offload.settle().await;
                self.registration_steps.clear();
                self.ue_auth_state
                    .with_mut(amf_ue_ngap_id, |s| s.procedure.step = None);
                match self.registration_offload.try_recv() {
                    Some(SbiOutcome::Registration(answer)) => match answer.result {
                        StepResult::Transfer(Some(context)) => {
                            self.take_transferred_context(amf_ue_ngap_id, *context)
                        }
                        _ => false,
                    },
                    _ => false,
                }
            }
        }
    }
}

/// Whether a 5G-GUTI identified the UE ([`NgapServer::identify_by_guti`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Identified {
    Yes,
    /// It is to be asked for its SUCI.
    No,
    /// The AMF that issued the 5G-GUTI is being asked; the registration goes on with its
    /// answer.
    AsksOldAmf,
}

/// The completion of a registration that runs for a subscriber
/// ([`NgapServer::completions`]).
pub(super) struct RunningCompletion {
    step: u64,
    /// Another registration of the subscriber waits for its end.
    waited: bool,
}

/// What the completion of a registration did at the peers. It is on no record yet: the
/// answer is applied in one go, or all of it is undone.
pub(super) struct Completed {
    supi: String,
    access_type: &'static str,
    uecm: UecmRegistration,
    sdm: Option<SdmSubscription>,
    am_policy: Option<AmPolicyAssociation>,
    /// The allowed and rejected slices, before the NSACF's answer.
    slices: crate::slice_selection::Selection,
    /// What the registration goes on with, or the 5GMM cause to refuse it with.
    outcome: std::result::Result<Admission, GmmCause>,
}

enum UecmRegistration {
    /// The UDM has not registered this AMF.
    No,
    /// It has, with this callback token.
    Yes {
        token: Option<String>,
        guami: crate::context::UecmGuami,
    },
    /// It gave no answer: it may have.
    Unsure { guami: crate::context::UecmGuami },
}

struct SdmSubscription {
    id: String,
    /// The UDM that has it, if known.
    udm: Option<(String, u16)>,
    token: Option<String>,
}

struct AmPolicyAssociation {
    id: String,
    pcf: (String, u16),
    token: String,
    policy: Box<crate::am_policy::AmPolicy>,
}

struct Admission {
    am_data: crate::sbi_path::AmDataResponse,
    smf_select_data: Option<Box<serde_json::Value>>,
    admitted: crate::nsac::Admitted,
    /// Of the UE context another AMF transferred.
    sessions: Option<context_transfer::SessionTakeover>,
}

impl Completed {
    /// Of a completion that made no call: its time was over before it could start.
    fn nothing(supi: String) -> Self {
        Self {
            supi,
            access_type: nsac_access_type(0),
            uecm: UecmRegistration::No,
            sdm: None,
            am_policy: None,
            slices: crate::slice_selection::Selection::default(),
            outcome: Err(gmm_cause_from_sbi_error(&SbiError::Timeout)),
        }
    }
}

/// The longest a registration waits for the SDM subscription, without which it goes on. The
/// UDM answers within 3 s, also when its UDR does not: a subscription that it makes is
/// known here then, and no second one is asked for.
const SDM_SUBSCRIBE_WAIT: Duration = Duration::from_secs(4);

/// The longest a registration waits for the NSSF.
const NSSF_WAIT: Duration = Duration::from_secs(2);

/// `call`, given up at `until`.
pub(super) async fn within<T>(
    until: tokio::time::Instant,
    call: impl std::future::Future<Output = SbiResult<T>>,
) -> SbiResult<T> {
    tokio::time::timeout_at(until, call)
        .await
        .unwrap_or(Err(SbiError::Timeout))
}

/// [`udm_or_selected`], or the default when none is found by `until`.
pub(super) async fn udm_by(
    until: tokio::time::Instant,
    udm: Option<(String, u16)>,
    service: crate::sbi_path::SbiServiceType,
    supi: &str,
) -> Producer {
    tokio::time::timeout_at(until, udm_or_selected(udm, service, supi))
        .await
        .unwrap_or_else(|_| default_producer())
}

/// The endpoint of `service`, or the default when none is found by `until`.
async fn endpoint(
    until: tokio::time::Instant,
    service: crate::sbi_path::SbiServiceType,
) -> (String, u16) {
    within(until, crate::sbi_path::resolve_nf_endpoint_async(service))
        .await
        .unwrap_or_else(|_| ("127.0.0.1".to_string(), 7777))
}

/// The NG-RAN node gets the RFSP index and the UE-AMBR in use, which are not the ones it has.
fn queue_ue_context_modification(amf_ue_ngap_id: u64) {
    let ctx = crate::context::amf_self();
    let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
    ctx.ue_ambr_modification_add(amf_ue_ngap_id);
}

/// What a completion has to know of the emergency services.
struct Emergency {
    /// The registration is, or updates, one for emergency services.
    registered: bool,
}

/// The calls that complete the registration of `ue`, a copy of its record (TS 23.502
/// §4.2.2.2.2 steps 14a to 14c and 16, §4.2.11.2). It ends by `deadline`, and says what it
/// did at the peers also when a call failed.
async fn complete_at_peers(
    mut ue: Box<UeNasContext>,
    supi: String,
    udm: Option<(String, u16)>,
    emergency: Emergency,
    deadline: Instant,
) -> Completed {
    let mut done = Completed::nothing(supi);
    done.access_type = nsac_access_type(ue.amf_ue.access_type);
    if Instant::now() < deadline {
        let calls = make_completion_calls(&mut done, &mut ue, udm, &emergency, deadline.into());
        // Boxed, as the steps below: together they need much of a stack (#3451).
        let outcome = Box::pin(calls).await;
        done.outcome = outcome;
    }
    done
}

/// The longest a registration waits for the SMF Selection Subscription data, without which it
/// goes on.
const SMF_SELECT_DATA_WAIT: Duration = Duration::from_secs(2);

/// The SMF Selection Subscription data of `supi` (TS 23.502 §4.2.2.2.2 step 14). Without it
/// the SMF decides on the DNN of a PDU session.
async fn smf_select_data(
    until: tokio::time::Instant,
    udm: &Producer,
    supi: &str,
) -> Option<Box<serde_json::Value>> {
    let until = until.min(tokio::time::Instant::now() + SMF_SELECT_DATA_WAIT);
    let asked = crate::sbi_path::call_udm_sdm_get_smf_select_data(udm, supi);
    match within(until, asked).await {
        Ok(data) => Some(Box::new(data)),
        Err(e) => {
            log::warn!("registration goes on without SMF Selection Subscription data: {e}");
            None
        }
    }
}

async fn make_completion_calls(
    done: &mut Completed,
    ue: &mut UeNasContext,
    udm: Option<(String, u16)>,
    emergency: &Emergency,
    until: tokio::time::Instant,
) -> std::result::Result<Admission, GmmCause> {
    let supi = done.supi.clone();
    let failed = |what: &str, e: SbiError| {
        log::error!("[{ue}] {what} failed: {e}", ue = log_ue(&supi));
        gmm_cause_from_sbi_error(&e)
    };
    let (guami_plmn, own_amf_id) = own_guami(&ue.amf_ue);
    let guami = uecm_guami(&guami_plmn, &own_amf_id);
    let served = guami.clone();
    let udm = udm_by(until, udm, crate::sbi_path::SbiServiceType::NudmUecm, &supi).await;

    // 1) Nudm_UECM_Registration (amf-3gpp-access), under this AMF's pinnable
    // nfInstanceId and a fresh deregCallbackUri token (#753).
    let registered = within(
        until,
        Box::pin(register_with_udm_uecm(
            &mut ue.amf_ue,
            &udm,
            &supi,
            &guami.mcc,
            &guami.mnc,
            &guami.amf_id,
        )),
    )
    .await;
    if let Err(e) = registered {
        if !answered_by_the_peer(&e) {
            done.uecm = UecmRegistration::Unsure { guami };
        }
        return Err(failed("Nudm_UECM_Registration", e));
    }
    done.uecm = UecmRegistration::Yes {
        token: ue.amf_ue.uecm_dereg_token.clone(),
        guami,
    };

    // 2) Nudm_SDM_Get (am-data and smf-select-data) + Nudm_SDM_Subscribe
    let udm = crate::sbi_path::same_udm(&udm, crate::sbi_path::SbiServiceType::NudmSdm, &supi);
    let (am_data, smf_select_data) = tokio::join!(
        within(
            until,
            Box::pin(crate::sbi_path::call_udm_sdm_get_am_data(&udm, &supi)),
        ),
        Box::pin(smf_select_data(until, &udm, &supi)),
    );
    let am_data = am_data.map_err(|e| failed("Nudm_SDM_Get", e))?;
    ue.amf_ue.smf_select_data = smf_select_data;
    // The subscription can be what makes the UE a priority one (TS 29.500 §6.8.4).
    ue.amf_ue.priority_subscription = am_data.priority_subscription;
    let priority = ue.sbi_priority();
    let subscribed = with_priority(
        priority,
        within(
            until.min(tokio::time::Instant::now() + SDM_SUBSCRIBE_WAIT),
            subscribe_to_udm_sdm(ue, &udm, &supi),
        ),
    )
    .await;
    match subscribed {
        Ok(()) => {
            done.sdm = ue.sdm_subscription_id.clone().map(|id| SdmSubscription {
                id,
                udm: ue.sdm_subscription_udm.clone(),
                token: ue.amf_ue.sdm_notify_token.clone(),
            });
        }
        // The UE is served with the data that was read ([`super::sdm_subscription`]).
        Err(e) => log::warn!("registration goes on without Nudm_SDM_Subscribe: {e}"),
    }

    with_priority(
        priority,
        complete_with_subscription(done, ue, am_data, emergency, &served, until),
    )
    .await
}

/// The rest of [`make_completion_calls`], with what the UDM has for the subscriber.
async fn complete_with_subscription(
    done: &mut Completed,
    ue: &mut UeNasContext,
    am_data: crate::sbi_path::AmDataResponse,
    emergency: &Emergency,
    served: &crate::context::UecmGuami,
    until: tokio::time::Instant,
) -> std::result::Result<Admission, GmmCause> {
    let supi = done.supi.clone();
    let (serving_mcc, serving_mnc) = plmn_mcc_mnc_strings(&ue.amf_ue.nr_tai.plmn_id);

    // TS 23.501 §5.3.4.1.1. The update of a registered UE is asked about before its Accept
    // ([`NgapServer::refuse_update_here`]). An initial registration ends the one the UE had
    // (TS 24.501 §5.5.1.2.8 f)), so nothing is left of it when this one is refused.
    let is_initial = ue.amf_ue.registration_type == gmm_build::registration_type::INITIAL;
    if (is_initial || !ue.registered) && !ue.is_emergency() {
        if let Some(cause) = area_restrictions::refusal(&ue.amf_ue, Some(&am_data.document)) {
            return Err(cause);
        }
    }

    // 3) Npcf_AMPolicyControl_Create. TS 29.507 §4.2.2.1: "it does not apply for Emergency
    // Registered UEs".
    if !emergency.registered {
        #[cfg(test)]
        crate::test_support::assert_pcf_env_lock_held();
        let service = crate::sbi_path::SbiServiceType::NpcfAmPolicyControl;
        let pcf = match crate::sbi_path::found_by_the_scp(service) {
            Some(found) => found,
            None => {
                let (host, port) = endpoint(until, service).await;
                Producer::At(host, port)
            }
        };
        // #1518: the association's own token for its notificationUri.
        let token = crate::sbi_path::new_callback_token();
        let request = crate::am_policy::create_request(
            &ue.amf_ue,
            &supi,
            &am_data,
            (&serving_mcc, &serving_mnc),
            served,
            &crate::sbi_path::am_policy_notification_uri(&supi, Some(&token)),
        );
        let (id, answer, pcf) = within(
            until,
            crate::sbi_path::call_pcf_am_policy_create(&pcf, &request),
        )
        .await
        .map_err(|e| {
            log::error!("Npcf_AMPolicyControl_Create failed: {e}");
            gmm_cause_from_sbi_error(&e)
        })?;
        let policy = crate::am_policy::AmPolicy::of_answer(&answer, &ue.amf_ue.nr_tai);
        done.am_policy = Some(AmPolicyAssociation {
            id,
            pcf,
            token,
            policy: Box::new(policy),
        });
    }
    // The UE policy association is created after the Registration Accept
    // ([`NgapServer::create_ue_policy_association`], #91).

    context_transfer::take_over_slice_mapping(ue);
    let known = ue.procedure.placement.as_ref();
    let known = known.and_then(|placement| placement.nssf.as_ref());
    let admitted = select_slices(
        &ue.amf_ue,
        &supi,
        &am_data.nssai,
        known,
        &nsac_area::slices_elsewhere(ue, &supi),
        until,
        &mut done.slices,
    )
    .await?;

    // The sessions of a UE that comes from another AMF, on the slices it has now.
    let allowed: Vec<SNssai> = done
        .slices
        .allowed
        .iter()
        .filter(|s| !admitted.rejected.contains(s))
        .cloned()
        .collect();
    let serving = context_transfer::ServingAmf {
        instance: amf_instance_id(),
        guami: serde_json::json!({
            "plmnId": { "mcc": served.mcc, "mnc": served.mnc },
            "amfId": served.amf_id,
        }),
        serving_network: serde_json::json!({ "mcc": serving_mcc, "mnc": serving_mnc }),
    };
    let sessions = context_transfer::take_over_sessions(ue, &allowed, &serving, until).await;
    Ok(Admission {
        am_data,
        smf_select_data: ue.amf_ue.smf_select_data.take(),
        admitted,
        sessions,
    })
}

/// Select the slices of the registration, or registration update, of `ue`, whose record names
/// what it requested: `slices` is what is allowed and rejected, and the answer what the NSACF
/// admitted of it. `known` is what the NSSF has answered in this registration already, and
/// `elsewhere` the slices that the UE had at another AMF.
async fn select_slices(
    ue: &crate::context::AmfUe,
    supi: &str,
    subscription: &crate::slice_selection::Subscription,
    known: Option<&crate::slice_selection::NssfAnswer>,
    elsewhere: &[SNssai],
    until: tokio::time::Instant,
    slices: &mut crate::slice_selection::Selection,
) -> std::result::Result<crate::nsac::Admitted, GmmCause> {
    // Allowed NSSAI (#2794, TS 23.501 §5.15.5.2.1): the Requested NSSAI chooses among the
    // Subscribed S-NSSAIs this AMF serves, and allows nothing by itself. With no S-NSSAI
    // left the registration is rejected with 5GMM cause #62 (No network slices available).
    let (supported, add_subscribed, emergency_slice, always_ask) = {
        let ctx_arc = crate::context::amf_self();
        // Read THROUGH the poison: this replaced a `tokio::sync::RwLock`,
        // which cannot poison, so bailing here would be a new failure mode
        // rather than a preserved one (#363).
        let ctx = ctx_arc.read().unwrap_or_else(|e| e.into_inner());
        (
            crate::slice_selection::supported_in(&ctx, &ue.nr_tai.plmn_id),
            ctx.allow_all_subscribed_nssai,
            ctx.emergency_s_nssai(),
            ctx.always_ask_nssf,
        )
    };
    let nf_id = amf_instance_id();
    let requested = &ue.requested_nssai;
    *slices = subscription.select(requested, &supported, add_subscribed);
    slices.mapping = crate::slice_mapping::given(ue);
    let knows_groups = ue.gmm_capability.nssrg;
    // #2815, TS 23.501 §5.15.5.2.1 (B): a requested and subscribed slice this AMF does not
    // serve is the NSSF's to decide.
    // #4003: so are the slices of a UE of another PLMN. It requests those of this PLMN, and is
    // subscribed to those of its own.
    let is_mapped = ue.registration_type != gmm_build::registration_type::EMERGENCY
        && !subscription.slices.is_empty()
        && crate::operator_barring::is_roaming(ue);
    let is_needed = known.is_some()
        || !slices.rejected_in_area.is_empty()
        || (is_mapped
            && (ue.nssai_from_default
                || !slices.rejected_in_plmn.is_empty()
                || slices.allowed.is_empty()
                || crate::slice_mapping::requests_another(ue)));
    // `amf.ask_nssf`: for the rest that it says. #4041: and which slice at home each one of a
    // roamer stands for, as the same value can be another slice there. An answer that another
    // AMF passed on has said it.
    let is_asked = (is_mapped && known.is_none())
        || (always_ask
            && !subscription.has_none
            && match ue.registration_type {
                gmm_build::registration_type::EMERGENCY => false,
                gmm_build::registration_type::INITIAL => true,
                _ => crate::slice_information::is_in_a_new_area(ue),
            });
    if is_needed || is_asked {
        let until = until.min(tokio::time::Instant::now() + NSSF_WAIT);
        let answer = within(until, async {
            if let Some(known) = known.filter(|k| !is_asked || k.nsag_infos.is_some()) {
                return Ok(known.clone());
            }
            let service = crate::sbi_path::SbiServiceType::NnssfNsselection;
            let nssf = crate::sbi_path::producer(service).await?;
            crate::slice_selection::ask_nssf(&nssf, &nf_id, ue, subscription).await
        })
        .await;
        // The slices are the ones of the answer that another AMF passed on.
        let answer = match (answer, known) {
            (Ok(asked), Some(known)) => {
                let mut answer = known.clone();
                answer.nsag_infos = asked.nsag_infos;
                if answer.instances.is_empty() {
                    answer.instances = asked.instances;
                }
                Ok(answer)
            }
            (Err(_), Some(known)) => Ok(known.clone()),
            (answer, None) => answer,
        };
        match answer {
            Ok(answer) => {
                use crate::slice_selection::{apply_nssf, apply_nssf_to_roamer, needs_configured};
                let mut own = std::mem::take(slices);
                // Those of `amf.allow_all_subscribed_nssai`: the question does not name them.
                let mut added = own.allowed.clone();
                added.retain(|s| add_subscribed && !crate::slice_selection::holds(requested, s));
                let mut mapping = answer.mapping();
                if mapping.is_empty() {
                    mapping = std::mem::take(&mut own.mapping);
                }
                *slices = match is_mapped {
                    true => apply_nssf_to_roamer(own, &answer, subscription, &supported, &added),
                    false => apply_nssf(own, &answer),
                };
                slices.mapping = mapping;
                slices.information = answer.information(ue, subscription);
                let information = slices.information.as_deref();
                let without_groups = answer.without_groups(ue, subscription, information);
                // §5.15.5.2.1: the AMF provides the UE with the Configured NSSAI that the
                // NSSF returns. Not at each registration when it is asked at each: only when
                // the UE has groups to delete, its subscribed slices changed, or it has none.
                slices.configured = if is_needed || needs_configured(ue) {
                    let configured = match is_mapped {
                        true => {
                            let known = crate::slice_mapping::subscribed_only(ue, subscription);
                            answer.configured_for_roamer(&slices.allowed, &known)
                        }
                        false => answer.configured,
                    };
                    ConfiguredNssai::for_ue(configured, subscription, knows_groups)
                        .or(without_groups)
                } else {
                    without_groups
                };
            }
            Err(e) if !is_needed => log::warn!(
                "No answer from the NSSF ({e}): the registration goes on without it, and the UE \
                 keeps the slice groups and the slice instances it has"
            ),
            Err(e) => {
                log::warn!(
                    "No slice selection from the NSSF ({e}): the requested S-NSSAIs that are \
                     not served here are rejected for the registration area, and the \
                     registration goes on"
                );
                // Whether these are subscribed is not known without the mapping.
                if is_mapped {
                    let unknown = std::mem::take(&mut slices.rejected_in_plmn);
                    slices.rejected_in_area.extend(unknown);
                }
            }
        }
    }
    // §5.15.12.2: "the AMF assumes the UE configuration is not up-to-date". Not of a UE that
    // does not support the groups and has every slice all the same, as the UDM wants (TS
    // 24.501 §5.5.1.2.4 and §5.5.1.3.4).
    let up_to_date = !knows_groups && subscription.suppress_groups;
    let is_outdated = !slices.no_common_group.is_empty() && !up_to_date;
    // #4033: nor has one that uses the default configured NSSAI. The subscription of a UE of
    // another PLMN does not say which slices it has in this one.
    let has_none = ue.nssai_from_default
        && ue.registration_type != gmm_build::registration_type::EMERGENCY
        && !crate::operator_barring::is_roaming(ue);
    if slices.configured.is_none() && (is_outdated || has_none) {
        slices.configured = ConfiguredNssai::of_subscription(subscription, knows_groups);
    }
    // TS 23.502 §4.12.2.3: an Emergency Registration is not subject to subscription
    // restrictions, so it is not refused for want of a subscribed slice.
    if slices.allowed.is_empty() && ue.registration_type == gmm_build::registration_type::EMERGENCY
    {
        slices.allow_for_emergency(emergency_slice);
    }
    let allowed = &slices.allowed;
    if allowed.is_empty() {
        log::warn!(
            "No S-NSSAI of the subscription is served here (requested {requested:?}): \
             rejecting the registration with 5GMM #62"
        );
        return Err(GmmCause::NoNetworkSlicesAvailable);
    }

    // Network Slice Admission Control (TS 29.536 / TS 23.501 §5.15.11): the NSACF is
    // asked for each Allowed S-NSSAI. An NSACF that does not answer in time blocks no
    // registration, as one that is not reachable does not.
    let mut asked = nsac_area::asked(allowed, &ue.nr_tai.plmn_id, elsewhere, until).await;
    nsac_area::count_at_home(&mut asked, ue, supi, slices, subscription);
    // #1876: counted in, and on a denial counted out again; an S-NSSAI the UE no longer has
    // in its Allowed NSSAI is counted out too.
    let admitted = tokio::time::timeout_at(
        until,
        crate::nsac::admit_registration(supi, nsac_access_type(ue.access_type), &asked, &nf_id),
    )
    .await
    .unwrap_or_else(|_| {
        log::warn!(
            "[{ue}] the NSACF did not answer in time: the registration goes on",
            ue = log_ue(&supi)
        );
        crate::nsac::Admitted {
            granted: true,
            rejected: Vec::new(),
        }
    });
    Ok(admitted)
}

/// The slices of a registration update ([`NgapServer::begin_slice_selection`]).
pub(super) struct Reselected {
    pub(super) supi: String,
    pub(super) access_type: &'static str,
    requested: Vec<SNssai>,
    /// What the UDM answered, when the record had no Access and Mobility data.
    am_data: Option<serde_json::Value>,
    /// As `am_data`.
    smf_select_data: Option<Box<serde_json::Value>>,
    pub(super) slices: crate::slice_selection::Selection,
    pub(super) outcome: std::result::Result<crate::nsac::Admitted, GmmCause>,
}

/// Select the slices of a registration update. `ue` is a copy of its record with what it
/// requests now, and `elsewhere` the slices it had at another AMF. `None` when its subscribed
/// slices are not known.
pub(super) async fn reselect_slices(
    ue: Box<crate::context::AmfUe>,
    supi: String,
    udm: Option<(String, u16)>,
    elsewhere: Vec<SNssai>,
    until: tokio::time::Instant,
) -> Option<Box<Reselected>> {
    let (subscription, am_data, smf_select_data) = match &ue.am_data {
        Some(held) => (
            crate::slice_selection::Subscription::from_json(&held["nssai"]),
            None,
            None,
        ),
        None => {
            let udm = udm_by(until, udm, crate::sbi_path::SbiServiceType::NudmSdm, &supi).await;
            let asked = crate::sbi_path::call_udm_sdm_get_am_data(&udm, &supi);
            let (asked, smf_select_data) =
                tokio::join!(within(until, asked), smf_select_data(until, &udm, &supi));
            match asked {
                Ok(answer) => (answer.nssai, Some(answer.document), smf_select_data),
                Err(e) => {
                    log::warn!("No subscribed slices for a registration update ({e})");
                    return None;
                }
            }
        }
    };
    let mut slices = crate::slice_selection::Selection::default();
    let selected = select_slices(
        &ue,
        &supi,
        &subscription,
        None,
        &elsewhere,
        until,
        &mut slices,
    );
    let outcome = selected.await;
    Some(Box::new(Reselected {
        supi,
        access_type: nsac_access_type(ue.access_type),
        requested: ue.requested_nssai.clone(),
        am_data: am_data.filter(serde_json::Value::is_object),
        smf_select_data,
        slices,
        outcome,
    }))
}

/// What the NSSF said about the slices of a UE that is in a new tracking area.
pub(super) struct InNewArea {
    pub(super) information: Box<crate::slice_information::SliceInformation>,
    /// For a UE that has slice groups to delete.
    pub(super) configured: Option<Box<ConfiguredNssai>>,
}

/// Ask the NSSF about the slices of `ue` where it is now.
pub(super) async fn ask_in_area(
    ue: &crate::context::AmfUe,
    subscription: &crate::slice_selection::Subscription,
) -> crate::sbi_path::SbiResult<Option<Box<InNewArea>>> {
    let until = tokio::time::Instant::now() + NSSF_WAIT;
    let answer = within(until, async {
        let service = crate::sbi_path::SbiServiceType::NnssfNsselection;
        let nssf = crate::sbi_path::producer(service).await?;
        crate::slice_selection::ask_nssf(&nssf, &amf_instance_id(), ue, subscription).await
    })
    .await?;
    Ok(answer.information(ue, subscription).map(|information| {
        let configured = answer.without_groups(ue, subscription, Some(&information));
        Box::new(InNewArea {
            information,
            configured,
        })
    }))
}

impl NgapServer {
    /// The record of a UE, and its subscribed slices, to ask the NSSF about it. `None` for a UE
    /// that is not asked about.
    pub(super) fn slices_to_ask_about(
        &self,
        amf_ue_ngap_id: u64,
    ) -> Option<(crate::context::AmfUe, crate::slice_selection::Subscription)> {
        let ue = self.ue_auth_state.get(amf_ue_ngap_id)?.amf_ue;
        let nssai = &ue.am_data.as_ref()?["nssai"];
        let subscription = crate::slice_selection::Subscription::from_json(nssai);
        let is_asked_about = ue.supi.is_some()
            && !ue.unauthenticated_emergency
            && self.emergency.emergency_context(amf_ue_ngap_id).is_none();
        is_asked_about.then_some((ue, subscription))
    }

    /// With `amf.ask_nssf: always`, ask the NSSF for a UE whose verified mobility registration
    /// update comes from another tracking area than the last question was for. The slices of the
    /// UE stay as they are: it asked for no other ones. False when there is nothing to ask.
    pub(super) fn begin_slice_information(&mut self, amf_ue_ngap_id: u64) -> bool {
        let always_ask = {
            let ctx = crate::context::amf_self();
            let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
            ctx.always_ask_nssf
        };
        if !always_ask {
            return false;
        }
        let asked = self.slices_to_ask_about(amf_ue_ngap_id);
        let is_new = |(ue, _): &(_, _)| crate::slice_information::is_in_a_new_area(ue);
        let Some((ue, subscription)) = asked.filter(is_new) else {
            return false;
        };
        let kind = StepKind::SliceInformation;
        self.begin_step(amf_ue_ngap_id, kind, move |deadline| async move {
            let done = within(deadline.into(), ask_in_area(&ue, &subscription)).await;
            StepResult::SliceInformation(done.unwrap_or_else(|e| {
                log::warn!(
                    "No answer from the NSSF for a UE in a new tracking area ({e}): it keeps the \
                     slice groups and the slice instances it has"
                );
                None
            }))
        });
        true
    }

    /// Select the slices of a verified mobility registration update that asks for other ones
    /// than the current Allowed NSSAI was made from (TS 24.501 §5.5.1.3.2, TS 23.501
    /// §5.15.5.2.2). False when there is nothing to select: the update names no slice or the
    /// same ones, or the UE is registered for emergency services, whose slice is the
    /// emergency one.
    pub(super) fn begin_slice_selection(
        &mut self,
        amf_ue_ngap_id: u64,
        requested: &[SNssai],
    ) -> bool {
        let Some(state) = self.ue_auth_state.get(amf_ue_ngap_id) else {
            return false;
        };
        let Some(supi) = state.amf_ue.supi.clone() else {
            return false;
        };
        // #3912: a UE without a slice gets one, or none, as it is subscribed now.
        let names_no_other = requested.is_empty()
            || crate::slice_selection::same_slices(requested, &state.amf_ue.requested_nssai);
        let is_as_before =
            names_no_other && !state.amf_ue.no_slice_left && !state.amf_ue.nssai_from_default;
        if is_as_before
            || state.amf_ue.unauthenticated_emergency
            || self.emergency.emergency_context(amf_ue_ngap_id).is_some()
        {
            return false;
        }
        let elsewhere = nsac_area::slices_elsewhere(&state, &supi);
        let mut ue = Box::new(state.amf_ue);
        ue.requested_nssai = requested.to_vec();
        let udm = self.pinned_udm();
        self.begin_step(
            amf_ue_ngap_id,
            StepKind::Slices,
            move |deadline| async move {
                StepResult::Slices(reselect_slices(ue, supi, udm, elsewhere, deadline.into()).await)
            },
        );
        true
    }

    /// Put the slices of a registration update on the record, and send the REGISTRATION
    /// ACCEPT, or the reject when the UE is left with none.
    async fn apply_slice_selection(
        &mut self,
        association_id: u64,
        amf_ue_ngap_id: u64,
        ran_ue_ngap_id: u32,
        done: Option<Box<Reselected>>,
    ) -> Result<()> {
        let Some(done) = done else {
            log::warn!(
                "UE {amf_ue_ngap_id}: no slice selection for its registration update: it keeps \
                 its Allowed NSSAI"
            );
            return self
                .send_registration_accept(association_id, amf_ue_ngap_id, ran_ue_ngap_id)
                .await;
        };
        let (emergency_slice, sessions) = {
            let ctx = crate::context::amf_self();
            let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
            (
                ctx.emergency_s_nssai(),
                ctx.sess_list_for_ue(amf_ue_ngap_id),
            )
        };
        // An emergency session is subject to no slice of the UE.
        let (for_emergency, sessions): (Vec<_>, Vec<_>) = sessions
            .into_iter()
            .partition(|s| is_emergency_dnn(s.dnn.as_deref()));
        let Some(mut state) = self.ue_auth_state.remove(amf_ue_ngap_id) else {
            return Ok(());
        };
        let Reselected {
            requested,
            am_data,
            smf_select_data,
            slices,
            outcome,
            ..
        } = *done;
        let ue = &mut state.amf_ue;
        ue.allowed_nssai = slices.allowed;
        ue.rejected_nssai = slices.rejected_in_area;
        ue.rejected_nssai_in_plmn = slices.rejected_in_plmn;
        ue.configured_nssai = slices.configured;
        crate::slice_information::put(ue, slices.information);
        crate::slice_mapping::put(ue, slices.mapping);
        let reject = match outcome {
            Ok(admitted) => {
                ue.slice_admission_granted = admitted.granted;
                apply_nsac_outcome(ue, &admitted)
            }
            Err(cause) => Some(gmm_build::build_registration_reject_with_rejected_nssai(
                cause,
                &ue.rejected_nssai_in_plmn,
                &ue.rejected_nssai,
            )),
        };
        if let Some(reject) = reject {
            // TS 24.501 §5.5.1.3.5 c): not a UE that has an emergency PDU session.
            if for_emergency.is_empty() {
                log::warn!(
                    "UE {amf_ue_ngap_id}: no slice is left for its registration update: \
                     rejecting it with 5GMM #62"
                );
                self.ue_auth_state.insert(amf_ue_ngap_id, state);
                return self
                    .reject_and_release(association_id, amf_ue_ngap_id, ran_ue_ngap_id, &reject, 1)
                    .await;
            }
            let mut left = crate::slice_selection::Selection {
                allowed: Vec::new(),
                rejected_in_plmn: std::mem::take(&mut ue.rejected_nssai_in_plmn),
                rejected_in_area: std::mem::take(&mut ue.rejected_nssai),
                ..Default::default()
            };
            left.allow_for_emergency(emergency_slice);
            ue.allowed_nssai = left.allowed;
            ue.rejected_nssai_in_plmn = left.rejected_in_plmn;
            ue.rejected_nssai = left.rejected_in_area;
        }
        if let Some(mut am_data) = am_data {
            crate::steering::take_from(&mut am_data, ue);
            ue.am_data = Some(am_data);
            ue.smf_select_data = smf_select_data;
        }
        let ended: Vec<u8> = sessions
            .iter()
            .filter(|s| {
                !crate::slice_selection::session_goes_on(&s.s_nssai, &requested, &ue.allowed_nssai)
            })
            .map(|s| s.psi)
            .collect();
        ue.requested_nssai = requested;
        state.registration_selected_the_slices();
        let ue = &state.amf_ue;
        log::info!(
            "UE {amf_ue_ngap_id}: registration update, Allowed NSSAI [{}], rejected for the PLMN \
             [{}], for the registration area [{}]; PDU sessions that end: {ended:?}",
            crate::slice_selection::shown(&ue.allowed_nssai),
            crate::slice_selection::shown(&ue.rejected_nssai_in_plmn),
            crate::slice_selection::shown(&ue.rejected_nssai),
        );
        state.slices_reselected = Some(ended);
        state.gnb_owes_slices = true;
        self.ue_auth_state.insert(amf_ue_ngap_id, state);
        self.send_registration_accept(association_id, amf_ue_ngap_id, ran_ue_ngap_id)
            .await
    }

    /// The registration update was replaced, or ended with the connection or the record: the
    /// NSACF counts the UE on the slices it has. The slice selection of a procedure that runs
    /// now settles that itself.
    pub(super) fn undo_slice_selection(&mut self, done: &Reselected) {
        let records = self.ue_auth_state.find_all_by_supi(&done.supi);
        if records.iter().any(|(_, s)| s.procedure.step.is_some())
            || self.completions.contains_key(&done.supi)
        {
            return;
        }
        let keep = records
            .into_iter()
            .find(|(_, s)| s.registered)
            .map(|(_, s)| s.amf_ue.allowed_nssai.clone())
            .unwrap_or_default();
        crate::nsac::spawn_decreases(crate::nsac::take(&done.supi, done.access_type, &keep));
    }
}

impl NgapServer {
    /// Make the calls that complete the registration of `supi`, whose record is `state`.
    pub(super) fn begin_completion(
        &mut self,
        amf_ue_ngap_id: u64,
        supi: String,
        mut state: UeNasContext,
    ) {
        state.amf_ue.uecm_registration_running = true;
        let copy = Box::new(state.clone());
        self.ue_auth_state.insert(amf_ue_ngap_id, state);
        self.completions.insert(
            supi.clone(),
            RunningCompletion {
                step: self.next_registration_step,
                waited: false,
            },
        );
        let udm = self.pinned_udm();
        let emergency = Emergency {
            registered: self.is_emergency_registered(amf_ue_ngap_id, copy.amf_ue.registration_type),
        };
        self.begin_step(
            amf_ue_ngap_id,
            StepKind::Completion,
            move |deadline| async move {
                StepResult::Completion(Box::new(
                    complete_at_peers(copy, supi, udm, emergency, deadline).await,
                ))
            },
        );
    }

    /// Whether a completion for `supi` runs. The registration that asks waits for its end
    /// ([`UeNasContext::waits_for_udm_purge`]), so that the UDM gets the calls of the two in
    /// order.
    pub(super) fn await_completion(&mut self, supi: &str) -> bool {
        self.completions
            .get_mut(supi)
            .map(|c| c.waited = true)
            .is_some()
    }

    /// The completion `step` for `supi` has ended. True when another registration waits for
    /// that.
    fn completion_ended(&mut self, supi: &str, step: u64) -> bool {
        if self.completions.get(supi).is_none_or(|c| c.step != step) {
            return false;
        }
        for (id, _) in self.ue_auth_state.find_all_by_supi(supi) {
            self.ue_auth_state
                .with_mut(id, |s| s.amf_ue.uecm_registration_running = false);
        }
        self.completions.remove(supi).is_some_and(|c| c.waited)
    }

    /// Put what the completion did on the record of the UE, and send the REGISTRATION ACCEPT
    /// or the reject.
    async fn apply_completion(
        &mut self,
        association_id: u64,
        amf_ue_ngap_id: u64,
        ran_ue_ngap_id: u32,
        done: Completed,
    ) -> Result<()> {
        if let Err(cause) = done.outcome {
            let refused = done.slices.clone();
            self.undo_completion(done);
            let registered = self
                .ue_auth_state
                .with_mut(amf_ue_ngap_id, |s| s.registered)
                .unwrap_or(false);
            // #62 names the slices asked for and refused (TS 24.501 §5.5.1.2.5).
            let reject = if cause == GmmCause::NoNetworkSlicesAvailable {
                gmm_build::build_registration_reject_with_rejected_nssai(
                    cause,
                    &refused.rejected_in_plmn,
                    &refused.rejected_in_area,
                )
            } else {
                gmm_build::build_registration_reject(cause)
            };
            // A failure of the network ends no registration the UE has: it stays reachable
            // and tries again. A refusal does.
            return if registered && cause == GmmCause::PayloadWasNotForwarded {
                self.reject_registration(association_id, amf_ue_ngap_id, ran_ue_ngap_id, &reject)
                    .await
            } else {
                self.reject_and_release(association_id, amf_ue_ngap_id, ran_ue_ngap_id, &reject, 1)
                    .await
            };
        }
        let Completed {
            supi,
            access_type: _,
            uecm,
            sdm,
            am_policy,
            slices,
            outcome,
        } = done;
        let (Ok(admission), Some(mut state)) = (outcome, self.ue_auth_state.remove(amf_ue_ngap_id))
        else {
            return Ok(());
        };
        self.claim_stored_context(&supi);
        let gnb_has = crate::am_policy::for_gnb(&state.amf_ue);
        if let UecmRegistration::Yes { token, guami } = uecm {
            state.amf_ue.uecm_dereg_token = token;
            state.amf_ue.uecm_guami = Some(guami);
            state.amf_ue.udm_synchronization = crate::context::UdmSynchronization::now();
            let stay = std::mem::take(&mut state.amf_ue.eps_stay);
            // The UDM may have ended the subscription of before with that registration.
            if stay != Default::default() && sdm.is_none() {
                if let Some(old) = state.sdm_subscription_id.take() {
                    let udm = state.sdm_subscription_udm.take();
                    self.end_sdm_subscription(&supi, old, udm, None);
                }
            }
        }
        // #2370 review: a UE registering again holds the SDM subscription and the AM policy
        // association of its previous registration. The new ones replace them, and the old
        // ones are ended now that the new ones are in place, at the NF that holds them
        // (R2 M2).
        if let Some(SdmSubscription { id, udm, token }) = sdm {
            state.amf_ue.sdm_notify_token = token;
            let old_udm = std::mem::replace(&mut state.sdm_subscription_udm, udm.clone());
            let old = state.sdm_subscription_id.replace(id.clone());
            if let Some(old) = old.filter(|old| *old != id) {
                self.end_sdm_subscription(&supi, old, old_udm.or(udm), None);
            }
        }
        // One of the registration before stands.
        state.sdm_subscription_due = state.sdm_subscription_id.is_none();
        if let Some(AmPolicyAssociation {
            id,
            pcf,
            token,
            policy,
        }) = am_policy
        {
            state.amf_ue.am_policy = Some(policy);
            let held = &mut state.amf_ue.policy_association;
            held.id = Some(id.clone());
            held.notify_token = Some(token);
            let old_pcf = held.pcf.replace(pcf.clone());
            let old = state.policy_association_id.replace(id.clone());
            if let Some(old) = old.filter(|old| *old != id) {
                self.end_policy_association(PolicyKind::Am, old, old_pcf.unwrap_or(pcf));
            }
        }
        let Admission {
            am_data,
            smf_select_data,
            admitted,
            sessions,
        } = admission;
        state.amf_ue.allowed_nssai = slices.allowed;
        state.amf_ue.rejected_nssai = slices.rejected_in_area;
        state.amf_ue.rejected_nssai_in_plmn = slices.rejected_in_plmn;
        state.amf_ue.configured_nssai = slices.configured;
        crate::slice_information::put(&mut state.amf_ue, slices.information);
        crate::slice_mapping::put(&mut state.amf_ue, slices.mapping);
        state.amf_ue.slice_admission_granted = admitted.granted;
        // #1942, TS 23.502 §4.2.11.2 / TS 24.501 §5.5.1.2.4: an S-NSSAI whose
        // maximum number of UEs is reached is rejected, and the registration goes
        // on with the others. This AMF does not offer the Extended rejected NSSAI
        // (it does not read the UE's ER-NSSAI bit), so the cause is the one §5.5.1.2.4
        // gives a UE without it: "S-NSSAI not available in the current registration
        // area", in the Rejected NSSAI IE. It used to reject the whole registration
        // on the first denial.
        if let Some(reject) = apply_nsac_outcome(&mut state.amf_ue, &admitted) {
            log::warn!(
                "[{ue}] NSACF admitted no S-NSSAI of the Allowed NSSAI; rejecting the \
                 registration with 5GMM #62",
                ue = log_ue(&supi)
            );
            self.ue_auth_state.insert(amf_ue_ngap_id, state);
            self.reject_and_release(association_id, amf_ue_ngap_id, ran_ue_ngap_id, &reject, 1)
                .await?;
            return Ok(());
        }
        if !admitted.rejected.is_empty() {
            log::warn!(
                "[{ue}] NSACF denied {:?}; they are rejected and the registration goes on \
                 with the rest of the Allowed NSSAI",
                admitted.rejected,
                ue = log_ue(&supi)
            );
        }

        log::info!(
            "UE {amf_ue_ngap_id}: Allowed NSSAI [{}], rejected for the PLMN [{}], for the \
             registration area [{}]",
            crate::slice_selection::shown(&state.amf_ue.allowed_nssai),
            crate::slice_selection::shown(&state.amf_ue.rejected_nssai_in_plmn),
            crate::slice_selection::shown(&state.amf_ue.rejected_nssai),
        );

        // Subscribed UE-AMBR (UDM am-data, TS 29.571 BitRate strings) — carried
        // to the gNB in the Initial Context Setup Request (TS 38.413 §9.3.1.58).
        if let Some(dl) = am_data
            .ue_ambr_downlink
            .as_deref()
            .and_then(parse_bitrate_bps)
        {
            state.amf_ue.ue_ambr.downlink = dl;
        }
        if let Some(ul) = am_data
            .ue_ambr_uplink
            .as_deref()
            .and_then(parse_bitrate_bps)
        {
            state.amf_ue.ue_ambr.uplink = ul;
        }
        // #1776 review: the subscribed value replaced the RedCap cap the Registration
        // Request set; a RedCap UE stays capped.
        state.amf_ue.cap_ue_ambr_for_redcap();
        crate::am_policy::enforce_ue_ambr(&mut state.amf_ue);

        // GPSI (UDM am-data `gpsis`, TS 29.503 §5.2.2.2.1) — the UE's external
        // identity, conveyed onward on N11 (issue #205). Assigned unconditionally
        // from the response so that a subscription which STOPS carrying a GPSI
        // clears the stale one on re-registration rather than keeping it; the
        // parser has already dropped any entry that is not a well-formed
        // TS 29.571 `Gpsi`, so this is never a placeholder.
        state.amf_ue.gpsi = am_data.gpsi.clone();
        // #1222: likewise for an MPS/MCX subscription that is withdrawn.
        state.amf_ue.priority_subscription = am_data.priority_subscription;
        // #1748: what a data change notification is applied to.
        let mut document = am_data.document.clone();
        crate::steering::take_from(&mut document, &mut state.amf_ue);
        state.amf_ue.am_data = Some(document).filter(serde_json::Value::is_object);
        state.amf_ue.smf_select_data = smf_select_data;
        state.registration_selected_the_slices();
        // TS 23.501 §5.3.4.1.2: "The AMF deletes the list of TAs that have been used up under
        // the maximum allowed number of Tracking Areas quota at every Initial Registration."
        if state.amf_ue.registration_type == gmm_build::registration_type::INITIAL {
            state.amf_ue.assigned_tacs.clear();
        }

        // New 5G-GUTI: GUAMI of this AMF + CSPRNG 5G-TMSI (TS 23.003 2.10.1)
        state.amf_ue.generate_new_guti();
        let (guami_plmn, own_amf_id) = own_guami(&state.amf_ue);
        state.amf_ue.next_guti.plmn_id = guami_plmn;
        state.amf_ue.next_guti.amf_region_id = own_amf_id.region;
        state.amf_ue.next_guti.amf_set_id = own_amf_id.set;
        state.amf_ue.next_guti.amf_pointer = own_amf_id.pointer;

        if state.initial_context_setup_request_sent
            && gnb_has != crate::am_policy::for_gnb(&state.amf_ue)
        {
            queue_ue_context_modification(amf_ue_ngap_id);
        }
        if !self.is_emergency_registered(amf_ue_ngap_id, state.amf_ue.registration_type) {
            // The UE was registered for emergency services before.
            self.emergency.release_emergency(amf_ue_ngap_id);
        }
        self.ue_auth_state.insert(amf_ue_ngap_id, state);
        match sessions {
            Some(sessions) => self.adopt_sessions(amf_ue_ngap_id, sessions),
            None => self.commit_context_transfer(amf_ue_ngap_id, Vec::new()),
        }
        self.send_registration_accept(association_id, amf_ue_ngap_id, ran_ue_ngap_id)
            .await
    }

    /// Undo what a completion did that failed, or whose registration was replaced or ended
    /// with its record or its connection. Only that: what the UE had before stays.
    ///
    /// The UE can still be registered by an earlier registration, on this or on another
    /// record. The UDM has one registration for it, which is not purged then: its token goes
    /// to that record, or, when it is not known which one the UDM has, the earlier one is
    /// made again.
    fn undo_completion(&mut self, done: Completed) {
        let Completed {
            supi,
            access_type,
            uecm,
            sdm,
            am_policy,
            slices: _,
            outcome,
        } = done;
        if let Some(SdmSubscription { id, udm, .. }) = sdm {
            self.end_sdm_subscription(&supi, id, udm, None);
        }
        if let Some(AmPolicyAssociation { id, pcf, .. }) = am_policy {
            self.end_policy_association(PolicyKind::Am, id, pcf);
        }
        let registered = self
            .ue_auth_state
            .find_all_by_supi(&supi)
            .into_iter()
            .find(|(_, s)| s.registered || s.amf_ue.uecm_dereg_token.is_some());
        let keep = registered
            .as_ref()
            .map(|(_, s)| s.amf_ue.allowed_nssai.clone())
            .unwrap_or_default();
        if let Ok(admission) = outcome {
            crate::nsac::spawn_decreases(crate::nsac::take(&supi, access_type, &keep));
            if let Some(takeover) = admission.sessions {
                self.release_taken_sessions(&supi, takeover);
            }
        }
        match (uecm, registered) {
            (UecmRegistration::Yes { token, guami }, Some((id, _))) => {
                self.ue_auth_state.with_mut(id, |s| {
                    s.amf_ue.uecm_dereg_token = token;
                    s.amf_ue.uecm_guami = Some(guami);
                    s.amf_ue.udm_synchronization = crate::context::UdmSynchronization::now();
                    s.amf_ue.eps_stay = Default::default();
                });
            }
            (UecmRegistration::Yes { guami, .. } | UecmRegistration::Unsure { guami }, None) => {
                self.spawn_udm_purge(supi, guami, None);
            }
            (UecmRegistration::Unsure { .. }, Some((id, s))) => {
                let held = s.amf_ue.uecm_dereg_token.clone();
                let token = held.unwrap_or_else(crate::sbi_path::new_dereg_callback_token);
                self.ue_auth_state
                    .with_mut(id, |s| s.amf_ue.uecm_dereg_token = Some(token.clone()));
                let guami = registered_uecm_guami(&s.amf_ue);
                self.spawn_udm_restore(
                    supi,
                    guami,
                    token,
                    crate::sbi_path::ServedAccess::of(&s.amf_ue),
                );
            }
            (UecmRegistration::No, _) => {}
        }
    }

    /// End an SDM subscription at `udm`, which holds it, or at a selected one if that is not
    /// known. As many tries at once as purges, together with them.
    pub(super) fn end_sdm_subscription(
        &mut self,
        supi: &str,
        id: String,
        udm: Option<(String, u16)>,
        priority: Option<u8>,
    ) {
        let _cleanup = spawn_sdm_unsubscribe(
            Arc::clone(&self.udm_purge_permits),
            priority,
            udm.map(|(host, port)| Producer::At(host, port)),
            supi.to_string(),
            id,
        );
        #[cfg(test)]
        self.cleanups.push(_cleanup);
    }

    /// Whether a UE whose latest registration is of type `kind` is registered for emergency
    /// services. An update leaves it so; an initial registration does not.
    pub(super) fn is_emergency_registered(&self, amf_ue_ngap_id: u64, kind: u8) -> bool {
        use gmm_build::registration_type::{EMERGENCY, INITIAL};
        let held = || self.emergency.emergency_context(amf_ue_ngap_id).is_some();
        kind == EMERGENCY || (kind != INITIAL && held())
    }

    /// End the policy associations that a UE has from a normal registration, when it is
    /// registered for emergency services now. An AM policy association "only applies for
    /// normally registered UEs" (TS 29.507 §4.2.2.1), and "AM and UE policy for the UE are
    /// not required for Emergency Registration" (TS 23.502 §4.12.2.3).
    pub(super) fn end_policies_of_emergency_registered(&mut self, amf_ue_ngap_id: u64) {
        let kind = self
            .ue_auth_state
            .with_mut(amf_ue_ngap_id, |s| s.amf_ue.registration_type);
        if !kind.is_some_and(|kind| self.is_emergency_registered(amf_ue_ngap_id, kind)) {
            return;
        }
        let ended = self.ue_auth_state.with_mut(amf_ue_ngap_id, |s| {
            let before = crate::am_policy::for_gnb(&s.amf_ue);
            let am = s.policy_association_id.take();
            let am = am.map(|id| (PolicyKind::Am, id, s.amf_ue.policy_association.pcf.take()));
            let ue = s.ue_policy_association_id.take();
            let ue = ue.map(|id| {
                (
                    PolicyKind::Ue,
                    id,
                    s.amf_ue.ue_policy_association.pcf.take(),
                )
            });
            s.amf_ue.pcf_am_policy_clear();
            s.amf_ue.pcf_ue_policy_clear();
            // Else the INITIAL CONTEXT SETUP REQUEST that follows has the values.
            let tell_gnb = s.initial_context_setup_request_sent
                && before != crate::am_policy::for_gnb(&s.amf_ue);
            (am.into_iter().chain(ue), s.sbi_priority(), tell_gnb)
        });
        let Some((ended, priority, tell_gnb)) = ended else {
            return;
        };
        for (kind, id, pcf) in ended {
            let _cleanup = spawn_policy_end(kind, id, pcf, priority);
            #[cfg(test)]
            self.cleanups.extend(_cleanup);
        }
        if tell_gnb {
            queue_ue_context_modification(amf_ue_ngap_id);
        }
    }

    /// Delete a policy association at the PCF that holds it, off the NGAP task.
    pub(super) fn end_policy_association(
        &mut self,
        kind: PolicyKind,
        id: String,
        pcf: (String, u16),
    ) {
        let _cleanup = spawn_policy_end(kind, id, Some(pcf), None);
        #[cfg(test)]
        self.cleanups.extend(_cleanup);
    }
}

/// The PCF's answer to the creation of a UE policy association.
pub(crate) struct UePolicyCreated {
    ue: u64,
    supi: String,
    /// The association and its PCF; `None` when none was created.
    created: Option<UePolicyAssociation>,
}

struct UePolicyAssociation {
    id: String,
    pcf: (String, u16),
    token: String,
}

#[cfg(test)]
impl UePolicyCreated {
    /// The PCF of the association that was created.
    pub(super) fn pcf(&self) -> Option<&(String, u16)> {
        self.created.as_ref().map(|made| &made.pcf)
    }
}

impl std::fmt::Debug for UePolicyCreated {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UePolicyCreated")
            .field("ue", &self.ue)
            .field("created", &self.created.is_some())
            .finish_non_exhaustive()
    }
}

/// What a UE policy association is created with.
pub(super) struct UePolicyJob {
    pub(super) ue: u64,
    pub(super) supi: String,
    /// The PCF, if recorded, of the association the UE holds, if any.
    pub(super) held_at: Option<Option<(String, u16)>>,
    pub(super) serving: (String, String),
    pub(super) guami: (String, String),
    pub(super) amf_id_hex: String,
    pub(super) container: Option<Vec<u8>>,
    /// The PCF of the AM policy association.
    pub(super) am_pcf: Option<(String, u16)>,
}

pub(super) async fn create_ue_policy_at_pcf(job: UePolicyJob) -> Option<SbiOutcome> {
    let mut answer = UePolicyCreated {
        ue: job.ue,
        supi: job.supi.clone(),
        created: None,
    };
    let pcf = crate::sbi_path::ue_policy_pcf(job.am_pcf).await;
    // #2370 review R2 M2: kept only where it is held. On a PCF change the new PCF gets one,
    // and the old one is deleted at its PCF once the new one exists, so a failed create
    // leaves the UE the association it had. One whose PCF was not recorded is taken to be
    // at the PCF selected now. #2919: another PCF being selected is no change while the one
    // that holds it is there. With the SCP that is the PCF of the AM policy association, which
    // is known to be there. Without one nothing says that the other is gone.
    let kept = match (job.held_at, &pcf) {
        (None, _) => false,
        (Some(None), _) | (_, Producer::Delegated(_)) => true,
        (Some(Some(held_at)), Producer::At(host, port)) => {
            (&held_at.0, &held_at.1) == (host, port)
                || !nextgcore_sbi::delegated::delegates()
                    && crate::sbi_path::pcf_is_usable(&held_at).await
        }
    };
    if !kept {
        // #1518: the association's own notificationUri token.
        let token = crate::sbi_path::new_callback_token();
        match crate::sbi_path::call_pcf_ue_policy_create(
            &pcf,
            &job.supi,
            &job.serving.0,
            &job.serving.1,
            &job.guami.0,
            &job.guami.1,
            &job.amf_id_hex,
            job.container.as_deref(),
            &token,
        )
        .await
        {
            Ok((id, pcf)) => answer.created = Some(UePolicyAssociation { id, pcf, token }),
            Err(e) => log::warn!(
                "[{}] Npcf_UEPolicyControl_Create failed ({e}); the registration is not affected",
                log_ue(&job.supi)
            ),
        }
    }
    Some(SbiOutcome::UePolicyCreated(Box::new(answer)))
}

impl NgapServer {
    /// Record the UE policy association the PCF created. That of a UE that left meanwhile is
    /// deleted, and so is the one it replaces.
    fn apply_ue_policy_created(&mut self, answer: UePolicyCreated) {
        let UePolicyCreated { ue, supi, created } = answer;
        self.ue_policy_creates.remove(&ue);
        let Some(UePolicyAssociation { id, pcf, token }) = created else {
            return;
        };
        let recorded = self
            .ue_auth_state
            .with_mut(self.ue_id_now(ue), |s| {
                (s.amf_ue.supi.as_deref() == Some(supi.as_str())).then(|| {
                    let held = &mut s.amf_ue.ue_policy_association;
                    held.id = Some(id.clone());
                    held.notify_token = Some(token);
                    let old_pcf = held.pcf.replace(pcf.clone());
                    let old = s.ue_policy_association_id.replace(id.clone());
                    old.filter(|old| *old != id)
                        .map(|old| (old, old_pcf.unwrap_or_else(|| pcf.clone())))
                })
            })
            .flatten();
        let ended = match recorded {
            Some(replaced) => {
                log::info!(
                    "[{ue}] UE policy association created after Registration Accept \
                     (polAssoId={id})",
                    ue = log_ue(&supi)
                );
                replaced
            }
            None => Some((id, pcf)),
        };
        if let Some((id, pcf)) = ended {
            self.end_policy_association(PolicyKind::Ue, id, pcf);
        }
    }
}

/// The size of the future that completes the registration of `ue`, and of that of its calls.
#[cfg(test)]
pub(super) fn completion_sizes(ue: Box<UeNasContext>) -> (usize, usize) {
    let emergency = || Emergency { registered: false };
    let now = Instant::now();
    let all = complete_at_peers(ue.clone(), String::new(), None, emergency(), now);
    let (mut done, mut ue, emergency) = (Completed::nothing(String::new()), ue, emergency());
    let calls = make_completion_calls(&mut done, &mut ue, None, &emergency, now.into());
    (std::mem::size_of_val(&all), std::mem::size_of_val(&calls))
}
