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

use super::*;
use crate::sbi_offload::SbiOutcome;
use crate::sbi_path::{AusfAuthResponse, AusfConfirmResponse, SbiError, SbiResult};

/// How long the steps of a registration take together, from its REGISTRATION REQUEST. The
/// UE gives up after T3510, 15 s (TS 24.501 §10.2): it is to get the reject before that.
pub(super) const REGISTRATION_LIMIT: Duration = Duration::from_secs(12);
/// The same for a SERVICE REQUEST for emergency services fallback, whose T3517 is 5 s
/// (TS 24.501 Table 10.2.1). That of any other one is 15 s, as T3510.
const FALLBACK_LIMIT: Duration = Duration::from_secs(4);
/// The limit of the context transfer. The registration goes on without one, so it leaves
/// time for the rest (TS 23.502 §4.2.2.2.2 step 4: "may").
const TRANSFER_LIMIT: Duration = Duration::from_secs(5);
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
    Authentication(SbiResult<AusfAuthResponse>),
    Confirmation(SbiResult<AusfConfirmResponse>),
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
        let Some((started, limit)) = self.ue_auth_state.with_mut(amf_ue_ngap_id, |s| {
            s.procedure.step = Some(step);
            let limit = match s.procedure.fallback {
                true => FALLBACK_LIMIT,
                false => REGISTRATION_LIMIT,
            };
            (*s.procedure.started.get_or_insert(now), limit)
        }) else {
            return;
        };
        self.next_registration_step += 1;
        // When the UE's own answers took long, the step still gets a part of it.
        let mut deadline = (started + limit).max(now + limit / 4);
        if kind == StepKind::Transfer {
            deadline = deadline.min(now + TRANSFER_LIMIT);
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
                    result: work(deadline).await,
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
            if let SbiOutcome::Registration(answer) = outcome {
                self.registration_steps.remove(&answer.step);
                self.apply_step_answer(*answer).await;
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
            let Some(RunningStep { ue, kind, .. }) = self.registration_steps.remove(&step) else {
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
            if let StepResult::Transfer(Some(context)) = result {
                spawn_registration_status_update(context.pending, false);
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
        };
        if let Err(e) = applied {
            log::warn!("UE {ue}: its registration could not go on: {e}");
        }
    }

    /// Unit tests of a handler look at what the whole exchange gives: every step the
    /// handler started is waited for and applied, as `poll` does it. A test of the steps
    /// themselves sets `steps_run_free`.
    #[cfg(test)]
    pub(super) async fn settle_steps(&mut self) {
        while !self.steps_run_free && !self.registration_steps.is_empty() {
            self.registration_offload.settle().await;
            self.process_registration_answers().await;
        }
    }

    /// The running steps are out of time.
    #[cfg(test)]
    pub(super) fn steps_are_overdue(&mut self) {
        for step in self.registration_steps.values_mut() {
            step.deadline = Instant::now();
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
