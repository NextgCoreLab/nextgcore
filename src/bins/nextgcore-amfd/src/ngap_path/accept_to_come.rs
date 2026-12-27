//! PDU sessions that an SMF has made and not accepted yet.
//!
//! An SMF answers a CreateSMContext before it has decided on the session (TS 23.502
//! §4.3.2.2.1 step 5). It can then exchange messages with the UE, for one the secondary
//! authentication by a DN-AAA server (§4.3.2.3). The PDU SESSION ESTABLISHMENT ACCEPT comes
//! with the N2 SM information in an N1N2MessageTransfer (step 11), a reject in one with the N1
//! alone. What the UE sends meanwhile goes to the SMF as for any session.

use super::*;

/// How long an SMF can take. The UE gives its request up after 80 s: T3580 of 16 s runs out
/// five times (TS 24.501 §6.4.1.6 a)).
pub(super) const ACCEPT_LIMIT: Duration = Duration::from_secs(90);

/// A session that an SMF has made and not accepted yet.
pub(super) struct AcceptToCome {
    /// Of the SM context. With another one under the same PDU session ID this is over.
    sm_context_ref: String,
    since: Instant,
    /// The UL NAS TRANSPORT with the PDU SESSION ESTABLISHMENT REQUEST, from the payload
    /// container type on: the 5GSM message, and beside it the request type, the S-NSSAI and
    /// the DNN. `None` when it is not known which one the SMF has.
    request: Option<Vec<u8>>,
}

#[cfg(test)]
impl AcceptToCome {
    pub(super) fn set_since(&mut self, since: Instant) {
        self.since = since;
    }

    pub(super) fn waited(&self) -> Duration {
        self.since.elapsed()
    }
}

impl NgapServer {
    /// The SMF made `sm_context_ref` for `request` and sent neither N1 nor N2.
    pub(super) fn await_accept(
        &mut self,
        key: (u64, u8),
        sm_context_ref: &str,
        request: Option<Vec<u8>>,
    ) {
        log::info!(
            "UE {} PSI {}: the SMF has not accepted the session yet",
            key.0,
            key.1
        );
        self.accepts_to_come.insert(
            key,
            AcceptToCome {
                sm_context_ref: sm_context_ref.to_string(),
                since: Instant::now(),
                request,
            },
        );
    }

    /// The session `key` that waits for its accept, if its SM context is still there.
    fn accept_to_come(&self, key: (u64, u8)) -> Option<&AcceptToCome> {
        let waits = self.accepts_to_come.get(&key)?;
        let ctx = crate::context::amf_self();
        let guard = ctx.read().unwrap_or_else(|e| e.into_inner());
        let held = guard.sess_find_by_psi(key.0, key.1)?.sm_context_ref;
        (held.as_deref() == Some(waits.sm_context_ref.as_str())).then_some(waits)
    }

    /// Whether `transport` is the one that the session waits for, sent again by the UE
    /// (T3580): the same 5GSM message with its PTI, and the same information beside it. The
    /// SMF has it.
    pub(super) fn is_request_of_waiting(&self, key: (u64, u8), transport: &[u8]) -> bool {
        self.accept_to_come(key)
            .is_some_and(|w| w.request.as_deref() == Some(transport))
    }

    /// `ies` with the waiting sessions as active ones: for the UE they are not, before the
    /// accept, and that is no reason to release them.
    pub(super) fn with_waiting_sessions(
        &self,
        amf_ue_ngap_id: u64,
        ies: ServiceRequestSessionIes,
    ) -> ServiceRequestSessionIes {
        // Such a UE keeps its emergency session alone.
        if self.emergency.emergency_context(amf_ue_ngap_id).is_some() {
            return ies;
        }
        let waiting = (1..=15u8)
            .filter(|psi| self.accept_to_come((amf_ue_ngap_id, *psi)).is_some())
            .fold(0, |bits, psi| bits | (1u16 << psi));
        ServiceRequestSessionIes {
            pdu_session_status: ies.pdu_session_status.map(|status| status | waiting),
            ..ies
        }
    }

    /// Release the sessions whose SMF took longer than [`ACCEPT_LIMIT`]. The UE has given up.
    pub(super) fn end_late_accepts(&mut self) {
        let keys: Vec<(u64, u8)> = self.accepts_to_come.keys().copied().collect();
        for key in keys {
            let Some(waits) = self.accept_to_come(key) else {
                self.accepts_to_come.remove(&key);
                continue;
            };
            if waits.since.elapsed() < ACCEPT_LIMIT {
                continue;
            }
            let (amf_ue_ngap_id, psi) = key;
            log::warn!(
                "UE {amf_ue_ngap_id} PSI {psi}: the SMF did not accept or reject the session \
                 within {} s; it is released",
                ACCEPT_LIMIT.as_secs()
            );
            let sm_context_ref = waits.sm_context_ref.clone();
            let smf = self.smf_target_for(amf_ue_ngap_id, psi);
            self.sbi_offload
                .spawn_keyed_durable(key, move || async move {
                    let at = smf.dial().await;
                    if let Err(e) =
                        crate::sbi_path::call_smf_release_sm_context(&at, &sm_context_ref).await
                    {
                        log::warn!(
                            "UE {amf_ue_ngap_id} PSI {psi}: the release at the SMF failed: {e}"
                        );
                    }
                    None
                });
            self.accepts_to_come.remove(&key);
            self.forget_session(amf_ue_ngap_id, psi);
        }
    }
}
