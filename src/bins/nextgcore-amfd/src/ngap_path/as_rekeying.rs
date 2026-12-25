//! The AS key of a UE that got a new K_AMF while its gNB has a UE context (TS 33.501
//! §6.9.4.4).
//!
//! After the SECURITY MODE COMPLETE the AMF gives the gNB a K_gNB of the new K_AMF in a UE
//! CONTEXT MODIFICATION REQUEST. Until the gNB confirms it, the AS keys, and with them the
//! NH of a handover, stay on the K_AMF of before ([`AmfUe::replace_kamf`]).

use super::*;
use zeroize::Zeroizing;

/// An AS key the gNB was sent and has not confirmed.
#[derive(Clone)]
struct SentAsKey {
    kamf: Zeroizing<[u8; 32]>,
    kgnb: Zeroizing<[u8; 32]>,
    ul_count: u32,
    /// Another K_AMF is in use since.
    superseded: bool,
}

/// What this NG connection still has to do about the AS key. Dropped with the connection.
#[derive(Clone, Default)]
pub(super) struct AsRekeying {
    /// The uplink NAS COUNT of the SECURITY MODE COMPLETE that took the new K_AMF into use,
    /// while the gNB was not sent the new key.
    due: Option<u32>,
    /// The same COUNT, when the gNB refused the key: the next gNB gets it.
    not_taken: Option<u32>,
    /// The UE CONTEXT MODIFICATION REQUESTs without an answer, in the order they were sent,
    /// each with the AS key it carried. The answer does not say which request it is for.
    unanswered: std::collections::VecDeque<Option<SentAsKey>>,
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

    /// The UE is at another gNB, on the AS keys of the handover. The gNB before does not
    /// answer any more, and a key it did not take is due again.
    pub(super) fn gnb_changed(&mut self) {
        let mut open = self
            .unanswered
            .drain(..)
            .flatten()
            .filter(|key| !key.superseded);
        let open = open.next_back().map(|key| key.ul_count);
        let not_taken = self.not_taken.take();
        self.due = self.due.or(open).or(not_taken);
    }
}

impl NgapServer {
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

    /// The AS keys that had to wait. Called when messages were handled.
    pub(crate) async fn process_waiting_as_keys(&mut self) {
        for amf_ue_ngap_id in std::mem::take(&mut self.waiting_as_keys) {
            self.send_due_as_key(self.ue_id_now(amf_ue_ngap_id)).await;
        }
    }

    /// Send the gNB the AS key that is due. Not while the UE context is being set up, the UE
    /// is being handed over or a NAS security mode control runs (§6.9.5.1 rule 1): then it
    /// waits until that has ended.
    async fn send_due_as_key(&mut self, amf_ue_ngap_id: u64) {
        let wait = match self.ue_auth_state.get(amf_ue_ngap_id) {
            Some(s) if s.as_rekeying.due.is_some() => {
                !s.initial_context_setup_response_received || s.awaits_security_mode_complete()
            }
            _ => return,
        };
        if wait
            || self.ho_preparations.contains_key(&amf_ue_ngap_id)
            || self.ho_commands.contains_key(&amf_ue_ngap_id)
            || self.handover_pending_target.contains_key(&amf_ue_ngap_id)
            || self.handover_target_assoc.contains_key(&amf_ue_ngap_id)
        {
            self.waiting_as_keys.insert(amf_ue_ngap_id);
            return;
        }
        let sent = self.ue_auth_state.with_mut(amf_ue_ngap_id, |s| {
            let ul_count = s.as_rekeying.due.take()?;
            if s.is_cm_idle() || !s.is_bound() {
                return None;
            }
            let access_type = match s.amf_ue.access_type {
                0 => ACCESS_TYPE_3GPP,
                other => other,
            };
            let kgnb = Zeroizing::new(nextgcore_crypt::kdf::nextgcore_kdf_kgnb_and_kn3iwf(
                &s.amf_ue.kamf,
                ul_count,
                access_type,
            ));
            let capabilities = ue_caps_to_ngap_for_ue(&s.amf_ue);
            let pdu = crate::ngap_asn1::build_ue_context_modification_request_asn1(
                amf_ue_ngap_id,
                s.ran_ue_ngap_id,
                &crate::ngap_asn1::UeContextChange::AsKey(&kgnb, &capabilities),
            )?;
            s.as_rekeying.unanswered.push_back(Some(SentAsKey {
                kamf: Zeroizing::new(s.amf_ue.kamf),
                kgnb,
                ul_count,
                superseded: false,
            }));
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
