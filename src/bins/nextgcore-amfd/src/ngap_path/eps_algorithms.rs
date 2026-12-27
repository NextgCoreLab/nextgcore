//! The EPS NAS algorithms that a UE gets for a move to EPS over N26.
//!
//! TS 33.501 §6.7.2: with N26 the AMF selects them, tells the UE in a SECURITY MODE COMMAND and
//! stores them in the UE context. The MME gets the same ones (§8.5.2, §8.6.1).
//!
//! The UE says that it has S1 mode in an IE that is not a cleartext IE (TS 24.501 §4.4.6), so at a
//! first registration the AMF learns it with the SECURITY MODE COMPLETE and starts another NAS
//! security mode control for them (§5.4.2.4). One control is enough when the request before it was
//! read whole under a 5G NAS security context.

use super::*;
use crate::context::{EpsNasAlgorithms, UeNetworkCapability};

/// How long a UE that did not take the algorithms is not asked again.
const REFUSAL_LASTS: Duration = Duration::from_secs(3600);

/// The number of UEs of which a refusal is remembered.
const MAX_REFUSALS: usize = 4096;

/// What the NAS security mode controls of a UE do about the EPS NAS algorithms.
#[derive(Clone, Default)]
pub(super) struct EpsAlgorithmsControl {
    /// The UE network capability and the S1 mode bit came in a message that the UE protected.
    pub(super) proved: bool,
    /// The algorithms in the SECURITY MODE COMMAND that is unanswered.
    offered: Option<EpsNasAlgorithms>,
    /// The control that runs is the one for the algorithms alone. Boxed: few UEs have one at a
    /// time, and every UE has this record.
    second: Option<Box<SecondControl>>,
    /// A control for the algorithms alone was ended without the answer, which can still come.
    unanswered: bool,
}

#[derive(Clone)]
struct SecondControl {
    then: AfterControl,
    /// The number of SECURITY MODE COMPLETEs that can still come for the control before.
    late_answers: u32,
    /// The control before was one for the algorithms too, and was ended while its command was on
    /// the way. The UE answers that one first. The K_gNB is of the last answer.
    late_same: bool,
}

/// What goes on when the UE has the algorithms.
#[derive(Clone)]
pub(super) enum AfterControl {
    /// The registration whose UE was authenticated. The SECURITY MODE COMMAND before was
    /// retransmitted so many times.
    Registration { retransmissions: u32 },
    /// The registration update under the current 5G NAS security context, which asks for these
    /// slices.
    Update { requested: Vec<SNssai> },
}

impl EpsAlgorithmsControl {
    /// The control that ran is over, or another one takes its place.
    pub(super) fn end(&mut self) {
        self.offered = None;
        self.unanswered = self.second.take().is_some();
    }

    /// The UE answered the control for the 5G NAS security context, whose command had these
    /// algorithms.
    pub(super) fn accepted_with_the_first(&mut self) -> Option<EpsNasAlgorithms> {
        self.offered.take()
    }

    pub(super) fn second_runs(&self) -> bool {
        self.second.is_some()
    }

    /// Whether the UE can answer the command for the algorithms alone, which is under the 5G NAS
    /// security context in use.
    pub(super) fn answer_can_come(&self) -> bool {
        self.second_runs() || self.unanswered
    }

    /// Whether the SECURITY MODE COMPLETE `nas` is one for the control before.
    ///
    /// The command before asked for the IMEISV and for the registration request, and the one for
    /// the algorithms asks for nothing. A UE answers each copy of a command, so there can be as
    /// many late answers as there were retransmissions, and not more.
    fn is_late_answer(&mut self, nas: &[u8]) -> bool {
        let Some(second) = self.second.as_mut() else {
            return false;
        };
        if nas.len() <= 3 {
            return std::mem::take(&mut second.late_same);
        }
        let late = second.late_answers > 0;
        second.late_answers -= u32::from(late);
        late
    }
}

/// The UEs that did not take the algorithms, by subscriber. Without this their every registration
/// would end the same way.
#[derive(Default)]
pub(crate) struct Refusals(HashMap<String, Refusal>);

struct Refusal {
    at: Instant,
    /// The command that takes a 5G NAS security context into use failed with the algorithms in it.
    /// Otherwise only the control for the algorithms alone is left out.
    of_first: bool,
}

impl Refusals {
    fn note(&mut self, supi: &str, of_first: bool, now: Instant) {
        self.0
            .retain(|_, refusal| now.saturating_duration_since(refusal.at) < REFUSAL_LASTS);
        if self.0.len() >= MAX_REFUSALS && !self.0.contains_key(supi) {
            let oldest = self.0.iter().min_by_key(|(_, refusal)| refusal.at);
            if let Some(oldest) = oldest.map(|(supi, _)| supi.clone()) {
                self.0.remove(&oldest);
            }
        }
        let refusal = Refusal { at: now, of_first };
        self.0.insert(supi.to_string(), refusal);
    }

    /// Whether the UE is not to be told now: with the command that takes a 5G NAS security context
    /// into use (`first`), or in a control for the algorithms alone.
    fn has(&self, supi: &str, first: bool, now: Instant) -> bool {
        self.0.get(supi).is_some_and(|refusal| {
            (refusal.of_first || !first)
                && now.saturating_duration_since(refusal.at) < REFUSAL_LASTS
        })
    }

    fn end(&mut self, supi: &str) {
        self.0.remove(supi);
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.0.len()
    }
}

/// The value part of the Replayed S1 UE security capabilities IE (TS 24.301 §9.9.3.36): what the
/// UE sent in its S1 UE network capability IE. The UMTS octets only if it supports one of them.
fn replayed(capability: &UeNetworkCapability) -> Vec<u8> {
    let mut value = vec![capability.eea, capability.eia];
    if (capability.uea, capability.uia) != (0, 0) {
        value.extend([capability.uea, capability.uia]);
    }
    value
}

/// Whether the UE said which EPS algorithms it has.
fn is_known(capability: &UeNetworkCapability) -> bool {
    (capability.eea, capability.eia) != (0, 0)
}

/// Select from what the UE supports in EPS and from what is configured for 5GS, whose algorithms
/// have the same numbers (TS 33.501 §5.11.1). `None` when there is no EIA for the UE. EIA0 is for
/// the unauthenticated emergency UE only, which gets EIA0 and EEA0 (TS 24.501 §5.4.2.2).
fn select(ue: &AmfUe, integrity: &[u8], ciphering: &[u8]) -> Option<EpsNasAlgorithms> {
    if ue.unauthenticated_emergency {
        return Some(EpsNasAlgorithms {
            integrity: 0,
            ciphering: 0,
        });
    }
    let of_ue = &ue.ue_network_capability;
    let eia = wire_caps_to_mask(of_ue.eia) & 0x0E;
    let eea = wire_caps_to_mask(of_ue.eea) & 0x0F;
    Some(EpsNasAlgorithms {
        integrity: nas_security::select_integrity_algorithm(
            eia,
            algorithm_order_to_mask(integrity, 0x0E),
        )?,
        ciphering: nas_security::select_encryption_algorithm(
            eea,
            algorithm_order_to_mask(ciphering, 0x0F),
        ),
    })
}

/// Whether the UE has algorithms that it still supports: it can come with another capability.
fn has_algorithms(ue: &AmfUe) -> bool {
    let of_ue = &ue.ue_network_capability;
    ue.eps_nas_algorithms.is_some_and(|eps| {
        ue.unauthenticated_emergency
            || !is_known(of_ue)
            || (wire_caps_to_mask(of_ue.eia) & (1 << eps.integrity) != 0
                && (eps.ciphering == 0 || wire_caps_to_mask(of_ue.eea) & (1 << eps.ciphering) != 0))
    })
}

impl NgapServer {
    /// The algorithms that this UE has to be told now, if any. `first`: with the command that takes
    /// its 5G NAS security context into use, which is sent anyway.
    fn eps_algorithms_due(&self, state: &UeNasContext, first: bool) -> Option<EpsNasAlgorithms> {
        let ue = &state.amf_ue;
        if !crate::n26_path::enabled()
            || !ue.gmm_capability.s1_mode
            || !state.eps_algorithms.proved
            || !is_known(&ue.ue_network_capability)
            || has_algorithms(ue)
        {
            return None;
        }
        let now = Instant::now();
        if state
            .subscriber()
            .is_some_and(|supi| self.eps_algorithms_refused.has(supi, first, now))
        {
            log::debug!("UE {}: it did not take EPS NAS algorithms before", ue.id);
            return None;
        }
        let ctx = crate::context::amf_self();
        let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
        let selected = select(ue, &ctx.integrity_order, &ctx.ciphering_order);
        if selected.is_none() {
            log::warn!(
                "UE {}: no EPS NAS integrity algorithm in common (UE EIA {:#04x}); it gets none \
                 for a move to EPS",
                ue.id,
                ue.ue_network_capability.eia
            );
        }
        selected
    }

    /// The SECURITY MODE COMMAND that takes the 5G NAS security context of `state` into use. It
    /// has the EPS NAS algorithms when the AMF knows already that the UE needs them.
    pub(super) fn first_security_mode_command(
        &self,
        state: &mut UeNasContext,
        eap_success: Option<&[u8]>,
    ) -> Option<Vec<u8>> {
        state.eps_algorithms.end();
        // The next answer is under the new context.
        state.eps_algorithms.unanswered = false;
        // Those of the security context before.
        state.amf_ue.eps_nas_algorithms = None;
        let due = self.eps_algorithms_due(state, true);
        state.eps_algorithms.offered = due;
        let ue = &state.amf_ue;
        let eps = due.map(|eps| (eps, replayed(&ue.ue_network_capability)));
        gmm_build::build_security_mode_command_with(ue, eap_success, eps)
    }

    /// Start the NAS security mode control that tells the UE its EPS NAS algorithms, if it has to
    /// be told. False when there is nothing to do; the caller goes on then, and
    /// [`Self::second_control_completed`] does otherwise.
    pub(super) async fn begin_second_control(
        &mut self,
        amf_ue_ngap_id: u64,
        then: AfterControl,
    ) -> Result<bool> {
        let due = self
            .ue_auth_state
            .get(amf_ue_ngap_id)
            .and_then(|state| self.eps_algorithms_due(&state, false));
        let Some(due) = due else {
            return Ok(false);
        };
        // When it fails, a UE that is registered stays so with its security context, which is the
        // one in use (TS 24.501 §5.4.2.5).
        self.keep_context_for_reauthentication(amf_ue_ngap_id);
        let Some(mut state) = self.ue_auth_state.get(amf_ue_ngap_id) else {
            return Ok(false);
        };
        let late_answers = match &then {
            AfterControl::Registration { retransmissions } => *retransmissions,
            AfterControl::Update { .. } => 0,
        };
        let capability = replayed(&state.amf_ue.ue_network_capability);
        let command = gmm_build::build_eps_algorithms_command(&state.amf_ue, due, capability);
        state.eps_algorithms.offered = Some(due);
        let late_same = std::mem::take(&mut state.eps_algorithms.unanswered);
        state.eps_algorithms.second = Some(Box::new(SecondControl {
            then,
            late_answers,
            late_same,
        }));
        log::info!(
            "UE {amf_ue_ngap_id}: NAS security mode control for the EPS NAS algorithms EIA{} and \
             EEA{}",
            due.integrity,
            due.ciphering
        );
        self.start_security_mode_control(amf_ue_ngap_id, state, command)
            .await?;
        Ok(true)
    }

    /// The SECURITY MODE COMPLETE `nas` while the control for the algorithms runs. False when none
    /// runs, and the message is for the control of a 5G NAS security context.
    pub(super) async fn second_control_completed(
        &mut self,
        association_id: u64,
        amf_ue_ngap_id: u64,
        ran_ue_ngap_id: u32,
        nas: &[u8],
    ) -> Result<bool> {
        // An answer to a command whose control is over. It tells that the UE takes the algorithms,
        // and has no other effect.
        let too_late = |s: &mut UeNasContext| {
            let control = &mut s.eps_algorithms;
            let is_late = control.unanswered && !control.second_runs();
            let of_second = is_late && nas.len() <= 3;
            control.unanswered &= !of_second;
            (is_late, of_second)
        };
        let too_late = self.ue_auth_state.with_mut(amf_ue_ngap_id, too_late);
        if let Some((true, of_second)) = too_late {
            log::info!(
                "UE {amf_ue_ngap_id}: a SECURITY MODE COMPLETE after its control: discarded"
            );
            if of_second {
                self.end_eps_algorithms_pause(amf_ue_ngap_id);
            }
            return Ok(true);
        }
        let done = self.ue_auth_state.with_mut(amf_ue_ngap_id, |s| {
            if !s.eps_algorithms.second_runs() {
                return None;
            }
            // Before the command is sent there is nothing it could answer.
            if !s.awaits_security_mode_complete() || s.eps_algorithms.is_late_answer(nas) {
                return Some(None);
            }
            s.amf_ue.eps_nas_algorithms = s.eps_algorithms.offered.take();
            // The K_gNB is of the most recent SECURITY MODE COMPLETE (TS 33.501 §6.8.1.1.2.2).
            s.smc_complete_ul_count = Some(s.amf_ue.ul_count);
            s.reauth_rollback = None;
            s.retx = None;
            Some(s.eps_algorithms.second.take().map(|second| second.then))
        });
        let then = match done.flatten() {
            None => return Ok(false),
            Some(None) => {
                log::info!(
                    "UE {amf_ue_ngap_id}: a SECURITY MODE COMPLETE for the control before: \
                     discarded"
                );
                return Ok(true);
            }
            Some(Some(then)) => then,
        };
        self.eps_algorithms_taken(amf_ue_ngap_id);
        match then {
            AfterControl::Registration { .. } => {
                self.registration_is_secured(association_id, amf_ue_ngap_id, ran_ue_ngap_id)
                    .await?;
            }
            AfterControl::Update { requested } => {
                self.as_key_after_security_mode(amf_ue_ngap_id).await;
                self.accept_update(association_id, amf_ue_ngap_id, ran_ue_ngap_id, &requested)
                    .await?;
            }
        }
        Ok(true)
    }

    /// A SERVICE REQUEST ends the control for the algorithms, and the registration that it was a
    /// part of (TS 24.501 §5.4.2.7 c). The UE is told at the next one. The gNB gets the key of the
    /// SECURITY MODE COMPLETE before, if that one is due.
    pub(super) async fn end_second_control(&mut self, amf_ue_ngap_id: u64) {
        let runs = |s: &mut UeNasContext| s.eps_algorithms.second_runs();
        if self.ue_auth_state.with_mut(amf_ue_ngap_id, runs) != Some(true) {
            return;
        }
        self.drop_unverified_request(amf_ue_ngap_id);
        self.ue_auth_state.with_mut(amf_ue_ngap_id, |s| {
            s.retx = None;
            s.eps_algorithms.end();
        });
        self.as_key_after_security_mode(amf_ue_ngap_id).await;
    }

    /// The UE answered the command that had the algorithms.
    pub(super) fn eps_algorithms_taken(&mut self, amf_ue_ngap_id: u64) {
        log::info!("UE {amf_ue_ngap_id}: it has the EPS NAS algorithms");
        self.end_eps_algorithms_pause(amf_ue_ngap_id);
    }

    fn end_eps_algorithms_pause(&mut self, amf_ue_ngap_id: u64) {
        let state = self.ue_auth_state.get(amf_ue_ngap_id);
        if let Some(supi) = state.as_ref().and_then(UeNasContext::subscriber) {
            self.eps_algorithms_refused.end(supi);
        }
    }

    /// The UE rejected the SECURITY MODE COMMAND that runs, or (`silent`) T3560 ran out. When that
    /// command had the algorithms, the UE is not told for [`REFUSAL_LASTS`].
    ///
    /// The first expiry counts already: a UE gives up its registration when T3510 (15 s) runs out,
    /// before the AMF has sent the command for the last time. An answer after that ends it.
    ///
    /// The UE was authenticated: the command follows a message that it protected
    /// ([`EpsAlgorithmsControl::proved`]). An emergency registration without authentication, whose
    /// identity is only claimed, sets nothing.
    pub(super) fn eps_algorithms_not_taken(&mut self, state: &UeNasContext, silent: bool) {
        let control = &state.eps_algorithms;
        if control.offered.is_none()
            || state.amf_ue.unauthenticated_emergency
            || state.claimed_identity.is_some()
        {
            return;
        }
        let Some(supi) = state.subscriber() else {
            return;
        };
        let now = Instant::now();
        let first = !control.second_runs();
        // Any command can be lost. One that takes a 5G NAS security context into use counts only
        // for a UE that did not take the algorithms alone either.
        if self.eps_algorithms_refused.has(supi, first, now)
            || (silent && first && !self.eps_algorithms_refused.has(supi, false, now))
        {
            return;
        }
        log::warn!(
            "UE {}: it did not take the EPS NAS algorithms; it is not asked again for {} s",
            state.amf_ue.id,
            REFUSAL_LASTS.as_secs()
        );
        self.eps_algorithms_refused.note(supi, first, now);
    }
}

#[cfg(test)]
#[path = "eps_algorithms_tests.rs"]
mod tests;
