//! SMS over NAS in the procedures of a UE (#3865): the activation with a registration, and the
//! messages of the UE. What goes to the SMSF is in [`crate::sms`].

use super::registration_steps::{StepKind, StepResult};
use super::*;
use crate::sms::{self, Outcome};

/// What a REGISTRATION REQUEST says about SMS over NAS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Asked {
    /// The SMS requested bit (TS 24.501 §9.11.3.9A).
    is_wanted: bool,
    /// It is a mobility or periodic registration update.
    is_update: bool,
}

impl ParsedRegistrationRequest {
    pub(super) fn sms_asked(&self) -> Asked {
        use gmm_build::registration_type::{MOBILITY_UPDATING, PERIODIC_UPDATING};
        let updates = [MOBILITY_UPDATING, PERIODIC_UPDATING];
        Asked {
            is_wanted: self.sms_requested,
            is_update: updates.contains(&self.registration_type),
        }
    }
}

impl UeNasContext {
    pub(crate) fn sms_mut(&mut self) -> &mut sms::SmsOverNas {
        &mut self.amf_ue.sms
    }

    pub(crate) fn smsf(&self) -> Option<&sms::Smsf> {
        self.amf_ue.sms.smsf.as_deref()
    }

    /// The UDM says whether the UE is subscribed to SMS now (TS 24.501 §5.4.4.2). True when the
    /// UE is to be told. One that did not ask for SMS is not told that it is available. After
    /// that the UE asks for it in a registration update.
    pub(crate) fn sms_subscription_changed(&mut self, is_subscribed: bool) -> bool {
        let has_smsf = self.amf_ue.sms.smsf.is_some();
        let is_news = match is_subscribed {
            true => !has_smsf && self.amf_ue.sms.is_wanted,
            false => has_smsf || self.amf_ue.sms.owed == Some(true),
        };
        if !is_subscribed {
            self.end_sms();
        }
        if is_news {
            self.amf_ue.sms.owed = Some(is_subscribed);
        }
        is_news
    }

    /// A registration of the UE has not ended: its Registration Accept is still to come, or to
    /// be acknowledged.
    pub(crate) fn registration_runs(&self) -> bool {
        let waits = self.retx.as_ref().map(|r| r.timer) == Some(NasProcTimer::T3550);
        !self.registered || self.procedure.step.is_some() || waits
    }

    /// The SMSF of the UE has no reason to keep it any more.
    fn end_sms(&mut self) {
        let priority = self.sbi_priority();
        self.amf_ue.sms.named = None;
        if let (Some(smsf), Some(supi)) = (self.amf_ue.sms.smsf.take(), &self.amf_ue.supi) {
            sms::deactivate(supi, *smsf, priority);
        }
    }
}

/// What the SMSF gets to know of the UE.
fn context_data(ue: &AmfUe) -> serde_json::Value {
    let (plmn_id, amf_id) = own_guami(ue);
    let guami = crate::sbi_path::guami_json(&crate::context::Guami { plmn_id, amf_id });
    sms::context_data(ue, &amf_instance_id(), guami)
}

impl NgapServer {
    /// Settle SMS over NAS before the Registration Accept that says whether it is allowed (TS
    /// 24.501 §5.5.1.2.4, §5.5.1.3.4). True when the Accept follows the answer of the SMSF. A UE
    /// that does not ask for SMS causes no request, unless it did before.
    pub(super) fn begin_sms(&mut self, amf_ue_ngap_id: u64) -> bool {
        let is_emergency = self.emergency.emergency_context(amf_ue_ngap_id).is_some();
        let udm = self.pinned_udm();
        let asked = self.ue_auth_state.with_mut(amf_ue_ngap_id, |state| {
            let asked = state.sms_asked.take()?;
            let ue = &state.amf_ue;
            let for_emergency =
                is_emergency || state.is_emergency() || ue.unauthenticated_emergency;
            state.amf_ue.sms.is_wanted = asked.is_wanted && !for_emergency;
            // The Accept says it.
            state.amf_ue.sms.owed = None;
            let ue = &state.amf_ue;
            let Some(supi) = ue
                .supi
                .clone()
                .filter(|_| asked.is_wanted && !for_emergency)
            else {
                state.end_sms();
                return None;
            };
            let is_update = state.registered && asked.is_update && ue.sms.named.is_none();
            let held = ue.sms.smsf.as_deref();
            Some((
                supi,
                held.filter(|_| is_update).cloned(),
                held.map(|smsf| smsf.instance.clone())
                    .or(ue.sms.named.clone()),
                context_data(ue),
                state.sbi_priority(),
            ))
        });
        let Some((supi, active, preferred, context, priority)) = asked.flatten() else {
            return false;
        };
        self.begin_step(amf_ue_ngap_id, StepKind::Sms, move |_| async move {
            let service = crate::sbi_path::SbiServiceType::NudmSdm;
            let until = tokio::time::Instant::now() + sms::ACTIVATION_WAIT;
            let request = sms::Request {
                udm: registration_steps::udm_by(until, udm, service, &supi).await,
                supi,
                active,
                preferred,
                context,
                priority,
            };
            StepResult::Sms(sms::activate(request, until - tokio::time::Instant::now()).await)
        });
        true
    }

    /// Put the answer of the SMSF on the record, and send the Registration Accept.
    pub(super) async fn apply_sms(
        &mut self,
        association_id: u64,
        amf_ue_ngap_id: u64,
        ran_ue_ngap_id: u32,
        outcome: Outcome,
    ) -> Result<()> {
        self.ue_auth_state.with_mut(amf_ue_ngap_id, |state| {
            let smsf = match outcome {
                Outcome::NotAllowed => return state.end_sms(),
                Outcome::Active(smsf) => smsf,
                Outcome::Activated(made) => made.take(),
            };
            state.amf_ue.sms.smsf = Some(Box::new(smsf));
            state.amf_ue.sms.named = None;
        });
        self.send_registration_accept(association_id, amf_ue_ngap_id, ran_ue_ngap_id)
            .await
    }

    /// The UE is deregistered: its SMSF is told.
    pub(super) fn end_sms_of(&self, amf_ue_ngap_id: u64) {
        self.ue_auth_state
            .with_mut(amf_ue_ngap_id, UeNasContext::end_sms);
    }

    /// Another AMF serves the UE, and the context at the SMSF is its.
    pub(super) fn leave_sms_to_new_amf(&self, amf_ue_ngap_id: u64) {
        self.ue_auth_state.with_mut(amf_ue_ngap_id, |state| {
            let held = std::mem::take(state.sms_mut());
            if let (Some(smsf), Some(supi)) = (held.smsf, &state.amf_ue.supi) {
                sms::leave(supi, &smsf);
            }
        });
    }

    /// This AMF has the UE from another one: its SMSF gets to know the new AMF. A registration
    /// does that before its Accept, and for any other UE it is done here.
    pub(super) fn bring_sms_here(&self, amf_ue_ngap_id: u64, registers: bool) {
        let moved = self.ue_auth_state.with_mut(amf_ue_ngap_id, |state| {
            let sms = &mut state.amf_ue.sms;
            if registers {
                // Named is one that is not active for this AMF: `begin_sms` activates it.
                if let Some(smsf) = &sms.smsf {
                    sms.named = Some(smsf.instance.clone());
                }
                return None;
            }
            let before = sms.smsf.as_deref().cloned();
            let held = before.as_ref().map(|smsf| smsf.instance.clone());
            let preferred = Some(held.or(sms.named.take())?);
            let supi = state.amf_ue.supi.clone()?;
            let context = context_data(&state.amf_ue);
            Some((supi, before, preferred, context, state.sbi_priority()))
        });
        let Some((supi, before, preferred, context, priority)) = moved.flatten() else {
            return;
        };
        let udm = self.pinned_udm();
        tokio::spawn(async move {
            let service = crate::sbi_path::SbiServiceType::NudmSdm;
            let until = tokio::time::Instant::now() + sms::ACTIVATION_WAIT;
            let request = sms::Request {
                udm: registration_steps::udm_by(until, udm, service, &supi).await,
                supi,
                active: None,
                preferred,
                context,
                priority,
            };
            sms::bring_here(request, before).await;
        });
    }

    /// Tell the UEs whose SMS the network has given or taken away. One that is not connected is
    /// told on its next connection.
    pub(super) async fn process_sms_updates(&mut self) {
        let pending = {
            let ctx = crate::context::amf_self();
            let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
            ctx.sms_update_drain()
        };
        for id in pending {
            self.send_owed_update(id, |_| ()).await;
        }
    }

    /// An SMS of the UE, for its SMSF (TS 24.501 §5.4.5.2.3 b)).
    pub(super) fn forward_ul_sms(&self, amf_ue_ngap_id: u64, message: sms::Message) {
        let uplink = self.ue_auth_state.with(amf_ue_ngap_id, |state| {
            Some(sms::Uplink {
                amf_ue_ngap_id,
                supi: state.amf_ue.supi.clone()?,
                message,
                context: context_data(&state.amf_ue),
                priority: state.sbi_priority(),
            })
        });
        if let Some(uplink) = uplink.flatten() {
            sms::send(uplink);
        }
    }
}
