//! The AS key of a UE that got a new K_AMF while its gNB has a UE context (TS 33.501
//! §6.9.4.4).
//!
//! After the SECURITY MODE COMPLETE the AMF gives the gNB a K_gNB of the new K_AMF in a UE
//! CONTEXT MODIFICATION REQUEST. When the UE goes to another gNB first, that one gets the key,
//! as {NH, NCC} with a New Security Context Indicator (§6.9.2.3.2, §6.9.2.3.3). Until a gNB has
//! it, the AS keys, and with them the NH of a handover, stay on the K_AMF of before
//! ([`AmfUe::replace_kamf`]).

use super::*;
use zeroize::Zeroizing;

/// An AS key that a gNB was sent, or is about to be.
#[derive(Clone)]
pub(super) struct SentAsKey {
    kamf: Zeroizing<[u8; 32]>,
    pub(super) kgnb: Zeroizing<[u8; 32]>,
    ul_count: u32,
    /// Another K_AMF is in use since.
    superseded: bool,
}

impl SentAsKey {
    /// The initial K_gNB of the K_AMF of `ue` and the uplink NAS COUNT `ul_count` (Annex A.9).
    fn of(ue: &AmfUe, ul_count: u32) -> Self {
        let access_type = match ue.access_type {
            0 => ACCESS_TYPE_3GPP,
            other => other,
        };
        let kgnb =
            nextgcore_crypt::kdf::nextgcore_kdf_kgnb_and_kn3iwf(&ue.kamf, ul_count, access_type);
        Self {
            kamf: Zeroizing::new(ue.kamf),
            kgnb: Zeroizing::new(kgnb),
            ul_count,
            superseded: false,
        }
    }

    /// The K_gNB of the K_AMF of `ue` that another AMF gave with the UE.
    pub(super) fn given(ue: &AmfUe, kgnb: [u8; 32]) -> Self {
        Self {
            kamf: Zeroizing::new(ue.kamf),
            kgnb: Zeroizing::new(kgnb),
            // Only for a key that has to be sent again. This one is in no such list.
            ul_count: 0,
            superseded: false,
        }
    }
}

/// What this NG connection still has to do about the AS key. Dropped with the connection.
#[derive(Clone, Default)]
pub(super) struct AsRekeying {
    /// The uplink NAS COUNT of the SECURITY MODE COMPLETE that took the new K_AMF into use,
    /// while the gNB was not sent the new key.
    pub(super) due: Option<u32>,
    /// The same COUNT, when the gNB refused the key: the next gNB gets it.
    not_taken: Option<u32>,
    /// The UE CONTEXT MODIFICATION REQUESTs without an answer, in the order they were sent,
    /// each with the AS key it carried. The answer does not say which request it is for.
    unanswered: std::collections::VecDeque<Option<SentAsKey>>,
    /// The key that the target gNB of the handover was given.
    at_target: Option<Box<SentAsKey>>,
}

impl AsRekeying {
    /// A UE CONTEXT MODIFICATION REQUEST without a key was sent.
    pub(super) fn modification_sent(&mut self) {
        self.unanswered.push_back(None);
    }

    /// Another authentication gave another K_AMF. A COUNT of before does not belong to it.
    pub(super) fn new_kamf(&mut self) {
        self.due = None;
        self.not_taken = None;
        for key in self.unanswered.iter_mut().flatten() {
            key.superseded = true;
        }
    }

    /// Whether the gNB has not answered a request with a key.
    fn key_is_open(&self) -> bool {
        self.unanswered.iter().any(Option::is_some)
    }

    /// The uplink NAS COUNT of the key that no gNB has confirmed.
    fn not_confirmed(&self) -> Option<u32> {
        let open = self.unanswered.iter().flatten();
        let open = open.rev().find(|key| !key.superseded);
        self.due.or(open.map(|key| key.ul_count)).or(self.not_taken)
    }

    /// The target gNB is given `key` as its {NH, NCC}, or the next hop of the chain.
    pub(super) fn target_is_given(&mut self, key: Option<SentAsKey>) {
        self.at_target = key.map(Box::new);
    }
}

impl UeNasContext {
    /// The K_gNB that the next gNB of the UE has to get in place of the next hop: the UE has
    /// taken a new K_AMF into use, and its gNB has not confirmed the key of it (§6.9.2.3.2,
    /// §6.9.2.3.3). Not while a NAS security mode control runs (§6.9.5.1 rule 1): the gNB gets
    /// the next hop then, and the key after the control.
    pub(super) fn as_key_for_next_gnb(&self) -> Option<SentAsKey> {
        self.amf_ue.as_kamf?;
        let ul_count = self.as_rekeying.not_confirmed()?;
        (!self.awaits_security_mode_complete()).then(|| SentAsKey::of(&self.amf_ue, ul_count))
    }

    /// The UE is at another gNB. The gNB before does not answer any more. The new one has the
    /// key it was given; when that was the next hop, a key that was not confirmed is due.
    pub(super) fn as_keys_at_new_gnb(&mut self) {
        let before = std::mem::take(&mut self.as_rekeying);
        match &before.at_target {
            Some(key) => self.amf_ue.take_as_key(&key.kamf, &key.kgnb),
            None => self.as_rekeying.due = before.not_confirmed(),
        }
    }
}

impl NgapServer {
    /// Whether a PATH SWITCH REQUEST of the UE waits for its SMFs.
    fn path_switch_runs(&self, amf_ue_ngap_id: u64) -> bool {
        self.smf_joins.values().any(|join| {
            join.amf_ue_ngap_id == amf_ue_ngap_id && matches!(join.then, JoinThen::PathSwitch(_))
        })
    }

    /// The SECURITY MODE COMPLETE of the UE arrived. When it took a new K_AMF into use, the
    /// gNB needs a key of it, if it has a UE context.
    pub(super) async fn as_key_after_security_mode(&mut self, amf_ue_ngap_id: u64) {
        self.ue_auth_state.with_mut(amf_ue_ngap_id, |s| {
            let due = s.initial_context_setup_request_sent && s.amf_ue.as_kamf.is_some();
            s.as_rekeying.due = due.then_some(s.smc_complete_ul_count.unwrap_or(s.amf_ue.ul_count));
            s.as_rekeying.not_taken = None;
        });
        self.send_due_as_key(amf_ue_ngap_id).await;
    }

    /// The AS keys and the SECURITY MODE COMMANDs that had to wait. Called when messages were
    /// handled.
    pub(crate) async fn process_waiting_as_keys(&mut self) {
        for amf_ue_ngap_id in std::mem::take(&mut self.waiting_as_keys) {
            let amf_ue_ngap_id = self.ue_id_now(amf_ue_ngap_id);
            self.send_waiting_security_mode_command(amf_ue_ngap_id)
                .await;
            self.send_due_as_key(amf_ue_ngap_id).await;
        }
    }

    /// Take the NAS security context of `state`, whose K_AMF is new, into use with the SECURITY
    /// MODE COMMAND `plain`. Not while an N2 procedure with a key runs for the UE (§6.9.5.1
    /// rule 2): the INITIAL CONTEXT SETUP, a handover, a path switch, or a UE CONTEXT
    /// MODIFICATION with a K_gNB. The command waits for its end then, as long as a command that
    /// the UE does not answer lasts: all runs of T3560. After that the procedure is aborted
    /// like that one, which releases the connection.
    pub(super) async fn start_security_mode_control(
        &mut self,
        amf_ue_ngap_id: u64,
        mut state: UeNasContext,
        plain: Vec<u8>,
    ) -> Result<()> {
        // The one for the EPS NAS algorithms is a part of the procedure that runs.
        if !state.eps_algorithms.second_runs() {
            state.gmm_fsm.transition_to_security_mode();
        }
        self.ue_auth_state.insert(amf_ue_ngap_id, state);
        // No NGAP PDU: it was not sent yet.
        self.arm_retx(
            amf_ue_ngap_id,
            NasProcTimer::T3560,
            Vec::new(),
            RetxNas::Protected {
                plain,
                sht: security_header::INTEGRITY_PROTECTED_WITH_NEW_5G_NAS_SECURITY_CONTEXT,
            },
        );
        let (retransmissions, _) = NasProcTimer::T3560.config(&self.timer_configs);
        self.ue_auth_state.with_mut(amf_ue_ngap_id, |s| {
            if let Some(retx) = s.retx.as_mut() {
                let one_run = retx.deadline.saturating_duration_since(Instant::now());
                retx.deadline += one_run * retransmissions;
                retx.retries = u32::MAX;
            }
        });
        self.send_waiting_security_mode_command(amf_ue_ngap_id)
            .await;
        Ok(())
    }

    /// Send the SECURITY MODE COMMAND that waits for UE `amf_ue_ngap_id`, if there is one and
    /// no N2 procedure with a key runs any more.
    async fn send_waiting_security_mode_command(&mut self, amf_ue_ngap_id: u64) {
        let Some(state) = self.ue_auth_state.get(amf_ue_ngap_id) else {
            return;
        };
        let (nas, association_id, ran_ue_ngap_id) = match &state.retx {
            Some(NasRetx {
                timer: NasProcTimer::T3560,
                ngap_pdu,
                nas: nas @ RetxNas::Protected { .. },
                ..
            }) if ngap_pdu.is_empty() => (nas.clone(), state.association_id, state.ran_ue_ngap_id),
            _ => return,
        };
        let being_set_up = state.initial_context_setup_request_sent
            && !state.initial_context_setup_response_received;
        if being_set_up
            || state.as_rekeying.key_is_open()
            || self.handover_runs(amf_ue_ngap_id)
            || self.path_switch_runs(amf_ue_ngap_id)
        {
            if self.waiting_as_keys.insert(amf_ue_ngap_id) {
                log::debug!("UE {amf_ue_ngap_id}: the Security Mode Command waits for the gNB");
            }
            return;
        }
        let RetxNas::Protected { plain, sht } = &nas else {
            return;
        };
        let protected = self.ue_auth_state.with_mut(amf_ue_ngap_id, |s| {
            if s.eps_algorithms.second_runs() {
                // The context is in use, so its COUNTs go on.
                return nas_security::encode_in_current_context(&mut s.amf_ue, plain, *sht);
            }
            nas_security::nas_5gs_security_encode(&mut s.amf_ue, plain, *sht)
        });
        let Some(protected) = protected.flatten() else {
            log::error!("UE {amf_ue_ngap_id}: the Security Mode Command could not be protected");
            return;
        };
        let sent = self
            .send_nas_pdu(association_id, amf_ue_ngap_id, ran_ue_ngap_id, &protected)
            .await;
        match sent {
            Ok(ngap_pdu) => {
                self.arm_retx(amf_ue_ngap_id, NasProcTimer::T3560, ngap_pdu, nas);
                log::info!("Security Mode Command sent to UE {amf_ue_ngap_id} (protected)");
            }
            Err(e) => {
                log::warn!("UE {amf_ue_ngap_id}: the Security Mode Command was not sent: {e}")
            }
        }
    }

    /// Send the gNB the AS key that is due. Not while the UE context is being set up, the UE
    /// is on its way to another gNB or a NAS security mode control runs (§6.9.5.1 rule 1):
    /// then it waits until that has ended.
    async fn send_due_as_key(&mut self, amf_ue_ngap_id: u64) {
        let wait = match self.ue_auth_state.get(amf_ue_ngap_id) {
            Some(s) if s.as_rekeying.due.is_some() => {
                !s.initial_context_setup_response_received || s.awaits_security_mode_complete()
            }
            _ => return,
        };
        if wait || self.handover_runs(amf_ue_ngap_id) || self.path_switch_runs(amf_ue_ngap_id) {
            self.waiting_as_keys.insert(amf_ue_ngap_id);
            return;
        }
        let sent = self.ue_auth_state.with_mut(amf_ue_ngap_id, |s| {
            let ul_count = s.as_rekeying.due.take()?;
            if s.is_cm_idle() || !s.is_bound() {
                return None;
            }
            let key = SentAsKey::of(&s.amf_ue, ul_count);
            let capabilities = ue_caps_to_ngap_for_ue(&s.amf_ue);
            let pdu = crate::ngap_asn1::build_ue_context_modification_request_asn1(
                amf_ue_ngap_id,
                s.ran_ue_ngap_id,
                &crate::ngap_asn1::UeContextChange::AsKey(&key.kgnb, &capabilities),
            )?;
            s.as_rekeying.unanswered.push_back(Some(key));
            Some((s.association_id, pdu))
        });
        let Some(Some((association_id, pdu))) = sent else {
            return;
        };
        match self.send_to_association(association_id, &pdu).await {
            Ok(()) => log::info!(
                "UE {amf_ue_ngap_id}: UE Context Modification Request sent with a K_gNB of the \
                 new K_AMF (TS 33.501 §6.9.4.4)"
            ),
            Err(e) => log::warn!("UE {amf_ue_ngap_id}: the new K_gNB was not sent: {e}"),
        }
    }

    /// The gNB on `association_id` answered the oldest open UE CONTEXT MODIFICATION REQUEST
    /// for the UE. With a key in it, that key is the AS key from here on when the gNB took
    /// it. When it did not, the UE and the gNB stay on the old one, and so does the AMF, until
    /// the UE is at another gNB or a NAS security mode control ran again.
    pub(super) fn as_key_answered(
        &mut self,
        association_id: u64,
        amf_ue_ngap_id: u64,
        taken: bool,
    ) {
        self.ue_auth_state.with_mut(amf_ue_ngap_id, |s| {
            if s.association_id != association_id {
                return;
            }
            let Some(Some(key)) = s.as_rekeying.unanswered.pop_front() else {
                return;
            };
            if taken {
                s.amf_ue.take_as_key(&key.kamf, &key.kgnb);
                log::info!("UE {amf_ue_ngap_id}: the gNB has the K_gNB of the new K_AMF");
            } else {
                if !key.superseded {
                    s.as_rekeying.not_taken = Some(key.ul_count);
                }
                log::warn!(
                    "UE {amf_ue_ngap_id}: the gNB did not take the K_gNB of the new K_AMF; its \
                     AS keys stay on the K_AMF of before"
                );
            }
        });
    }
}
