//! Sending the information of the UDM for a UE, and its acknowledgements ([`crate::steering`],
//! #3494).

use super::*;
use crate::steering::{self, Kind, Via, Waiting};

/// How long the release of a connection that has no other use waits for information to go
/// out and for the UE to acknowledge it. Our choice: the specifications give no time.
const RELEASE_HELD: Duration = Duration::from_secs(5);

/// A release that waits for that.
pub(super) struct HeldRelease {
    association_id: u64,
    ran_ue_ngap_id: u32,
    pub(super) until: Instant,
}

impl NgapServer {
    /// Send what waits for the UEs that a notification was for, or whose context is set up,
    /// and for those that were busy until now.
    pub(super) async fn process_ue_information(&mut self) {
        let queued = {
            let ctx = crate::context::amf_self();
            let guard = ctx.read().unwrap_or_else(|e| e.into_inner());
            guard.ue_information_drain()
        };
        let mut due = std::mem::take(&mut self.ue_information_due);
        due.extend(queued);
        for id in due {
            let id = self.ue_id_now(id);
            if self.send_ue_information(id).await {
                self.ue_information_due.insert(id);
            }
        }
        self.process_held_releases().await;
    }

    /// Release the connections whose UE has acknowledged, or has had its time.
    async fn process_held_releases(&mut self) {
        let held: Vec<_> = self
            .releases_held
            .iter()
            .map(|(id, h)| (*id, h.association_id, h.ran_ue_ngap_id))
            .collect();
        for (id, association_id, ran_ue_ngap_id) in held {
            let in_use = self.up_active.iter().any(|(ue, _)| *ue == id);
            let asked = self.ue_auth_state.with_mut(id, |s| {
                let same = s.association_id == association_id && s.ran_ue_ngap_id == ran_ue_ngap_id;
                let release = same && !in_use && !s.is_cm_idle();
                s.release_after_registration |= release;
                release
            });
            if asked != Some(true) {
                self.releases_held.remove(&id);
                continue;
            }
            let released =
                self.release_after_registration_update(association_id, id, ran_ue_ngap_id);
            if let Err(e) = Box::pin(released).await {
                log::warn!("UE {id}: its connection is not released: {e}");
                self.releases_held.remove(&id);
            }
        }
    }

    /// Send what waits for the UE, or page it. Whether to come again: something waits that
    /// the state of the UE may let go without another event.
    async fn send_ue_information(&mut self, id: u64) -> bool {
        let Some(kind) = self
            .ue_auth_state
            .with_mut(id, |s| s.amf_ue.registration_type)
        else {
            return false;
        };
        if self.is_emergency_registered(id, kind) {
            self.ue_auth_state
                .with_mut(id, |s| s.amf_ue.steering = None);
            return false;
        }
        enum Next {
            Nothing,
            Later,
            Page(Box<crate::context::AmfUe>),
            Send((u64, u32), Vec<(Kind, Waiting)>),
        }
        let next = self.ue_auth_state.with_mut(id, |s| {
            let idle = s.is_cm_idle();
            let pageable =
                idle && s.registered && !s.mobile_reachable_expired && s.has_registration_area();
            // Not into a registration or another procedure that the UE has to answer first.
            let busy = |r: &NasRetx| r.timer != NasProcTimer::T3555;
            let is_ready = !crate::namf_server::handover_to_amf::may_be_elsewhere(&s.amf_ue)
                && s.is_bound()
                && s.registered
                && s.initial_context_setup_response_received
                && s.procedure.step.is_none()
                && !s.retx.as_ref().is_some_and(busy);
            let connection = (s.association_id, s.ran_ue_ngap_id);
            let held = s.amf_ue.steering.as_mut();
            let Some(held) = held.filter(|held| !held.waits_for().is_empty()) else {
                return Next::Nothing;
            };
            if idle {
                // It is paged once. Then the information waits for its next connection, and
                // so it does for a UE that cannot be paged.
                return match pageable && held.take_unpaged() {
                    true => Next::Page(Box::new(s.amf_ue.clone())),
                    false => Next::Nothing,
                };
            }
            match is_ready {
                true => Next::Send(connection, held.take_due(id)),
                false => Next::Later,
            }
        });
        match next.unwrap_or(Next::Nothing) {
            Next::Nothing => false,
            Next::Later => true,
            Next::Page(ue) => {
                // Without a URI for a failure it joins any page that is queued.
                let _ = crate::namf_handler::page_idle_ue_for_positioning(&ue, None, "sdm");
                false
            }
            Next::Send((association_id, ran_ue_ngap_id), messages) => {
                let mut all_sent = true;
                for (kind, waiting) in messages {
                    let container = &waiting.container;
                    let sent = self
                        .send_ue_container(association_id, id, ran_ue_ngap_id, kind, container)
                        .await;
                    if !sent {
                        all_sent = false;
                        self.ue_auth_state.with_mut(id, |s| {
                            let held = s.amf_ue.steering.get_or_insert_default();
                            held.not_sent(kind, waiting);
                        });
                    }
                }
                if !all_sent {
                    return false;
                }
                self.ue_auth_state
                    .with_mut(id, |s| s.waits_for_information())
                    .unwrap_or(false)
            }
        }
    }

    /// Send `container` in a DL NAS TRANSPORT (TS 24.501 §5.4.5.3.2, cases d and e). Only
    /// protected: a UE discards it otherwise.
    async fn send_ue_container(
        &mut self,
        association_id: u64,
        id: u64,
        ran_ue_ngap_id: u32,
        kind: Kind,
        container: &[u8],
    ) -> bool {
        let plain =
            gmm_build::build_dl_nas_transport(None, kind.container_type(), container, None, None);
        let protected = plain.and_then(|plain| self.protect_nas(id, &plain));
        let sent = match protected {
            Some(nas) => self
                .send_nas_pdu(association_id, id, ran_ue_ngap_id, &nas)
                .await
                .is_ok(),
            None => false,
        };
        match sent {
            true => log::info!("UE {id}: {} sent", kind.member()),
            false => log::warn!(
                "UE {id}: {} could not be sent, it waits for the next connection",
                kind.member()
            ),
        }
        sent
    }

    /// The subscriber of `state`, `supi`, has authenticated, so its K_AUSF is a new one. What
    /// waits was protected with the one of before: the UE would find a wrong MAC, and may
    /// leave a VPLMN because of it (TS 33.501 §6.14.2.1). An earlier record counts too: the
    /// registration can go on with it.
    pub(super) fn drop_information_of_old_key(&self, state: &mut UeNasContext, supi: &str) {
        let why = "a new authentication replaced the key that protects it";
        state.drop_information(why);
        for (id, _) in self.ue_auth_state.find_all_by_supi(supi) {
            self.ue_auth_state.with_mut(id, |s| s.drop_information(why));
        }
    }

    /// Before the connection of a UE is released with nothing more to do on it: send what
    /// waits. Whether the release waits, for that or for an acknowledgement, at most
    /// [`RELEASE_HELD`]. Another message of the UE ends the wait: it uses the connection.
    pub(super) async fn holds_release(
        &mut self,
        association_id: u64,
        id: u64,
        ran_ue_ngap_id: u32,
    ) -> bool {
        let waits = self.send_ue_information(id).await;
        if waits {
            self.ue_information_due.insert(id);
        }
        let owes = |s: &mut UeNasContext| {
            let held = s.amf_ue.steering.as_ref();
            held.is_some_and(|held| held.owes_on(id))
        };
        let owes = self.ue_auth_state.with_mut(id, owes).unwrap_or(false);
        let now = Instant::now();
        let held = self.releases_held.entry(id).or_insert(HeldRelease {
            association_id,
            ran_ue_ngap_id,
            until: now + RELEASE_HELD,
        });
        if (waits || owes) && now < held.until {
            return true;
        }
        self.releases_held.remove(&id);
        false
    }

    /// The acknowledgement that a REGISTRATION COMPLETE may have (TS 33.501 §6.14.2.1 step
    /// 14).
    pub(super) fn take_acknowledgement_of_complete(&self, id: u64, message: &[u8], checked: bool) {
        let container = steering::of_complete(message);
        let via = Via::RegistrationComplete;
        self.take_acknowledgement(id, Kind::Steering, container.as_deref(), via, checked);
    }

    /// The acknowledgement in a UL NAS TRANSPORT (TS 24.501 §5.4.5.2.3 cases d and e).
    /// Whether it was a message for this.
    pub(super) fn take_acknowledgement_of_transport(
        &self,
        id: u64,
        message: &[u8],
        checked: bool,
    ) -> bool {
        let Some((kind, container)) = steering::of_transport(message) else {
            return false;
        };
        self.take_acknowledgement(id, kind, Some(container), Via::UlNasTransport, checked);
        true
    }

    /// Give the UDM the acknowledgement of the UE. Nothing waits for it. It goes to the UDM
    /// that has the subscription: that one gave the information, and it alone knows the
    /// expected value.
    fn take_acknowledgement(
        &self,
        id: u64,
        kind: Kind,
        container: Option<&[u8]>,
        via: Via,
        checked: bool,
    ) {
        let info = self.ue_auth_state.with_mut(id, |s| {
            let info = steering::acknowledgement(&mut s.amf_ue, id, kind, container, via, checked)?;
            let udm = s.sdm_subscription_udm.clone();
            Some((s.amf_ue.supi.clone()?, info, udm, s.sbi_priority()))
        });
        if let Some((supi, info, udm, priority)) = info.flatten() {
            let udm = udm.or_else(|| self.pinned_udm());
            let of = supi.clone();
            let udm = async move {
                udm_or_selected(udm, crate::sbi_path::SbiServiceType::NudmSdm, &of).await
            };
            steering::send_acknowledgement(kind, id, supi, info, udm, priority);
        }
    }
}

impl UeNasContext {
    /// Whether information of the UDM waits for the UE.
    pub(super) fn waits_for_information(&self) -> bool {
        let held = self.amf_ue.steering.as_ref();
        held.is_some_and(|held| !held.waits_for().is_empty())
    }

    /// The record of the UE goes, and with it what waits for the UE.
    pub(super) fn log_lost_information(&mut self) {
        self.drop_information("this AMF has ended the context of the UE");
    }

    /// Drop what waits for the UE, with a warning.
    pub(super) fn drop_information(&mut self, why: &str) {
        let id = self.amf_ue.id;
        let held = self.amf_ue.steering.as_mut();
        for line in held
            .map(|held| held.drop_waiting(id, why))
            .unwrap_or_default()
        {
            log::warn!("{line}");
        }
    }
}
