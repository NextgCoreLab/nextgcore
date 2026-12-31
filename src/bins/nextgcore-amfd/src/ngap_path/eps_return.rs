//! A UE that is back from the EPS has one record here (#3753).
//!
//! The AMF keeps the record of a UE that moved to the EPS over N26: it has the native security
//! context, the 5G-GUTI, the registration at the UDM, the policy associations and what other NFs
//! subscribed to. A UE that comes back gets a new record first, by a handover (TS 23.502
//! §4.11.1.2.2) or because it registers with its SUCI (§4.11.1.3.3). Once it is certain that the
//! UE is here, the record of before is the UE's again, on the new connection and with the security
//! context in use there.

use super::*;
use crate::n26_moved::EpsStay;

impl NgapServer {
    /// The registered record that this AMF has of the subscriber besides `id`.
    fn earlier_record(&self, id: u64, supi: &str) -> Option<(u64, UeNasContext)> {
        let mut records = self.ue_auth_state.find_all_by_supi(supi);
        records.retain(|(other, state)| *other != id && state.registered);
        records.pop()
    }

    /// The UE of a handover from the EPS is at the target gNB (TS 23.502 §4.11.1.2.2.3 step 4).
    /// Before anything is reported about it.
    pub(super) async fn arrive_from_eps(&mut self, id: u64) {
        let arrived = self.ue_auth_state.with_mut(id, |s| {
            let was_expected = std::mem::take(&mut s.expected_from_eps);
            was_expected.then(|| s.clone())
        });
        let Some(new) = arrived.flatten() else {
            return;
        };
        let Some(supi) = new.amf_ue.supi.as_deref() else {
            return;
        };
        let Some((old_id, mut old)) = self.earlier_record(id, supi) else {
            return;
        };
        // The PDU sessions of the UE are the ones that the handover brought. The others are
        // released, but not one that the EPS has.
        crate::n26_moved::came_along(old_id, id);
        self.offload_superseded_releases(old_id, id);
        self.forget_ue_sessions(old_id);
        if !self.adopt_idle_context(old_id, id, supi, true).await {
            return;
        }
        // Where the UE was last reported.
        old.seed_location_baseline();
        self.ue_auth_state.with_mut(id, |s| {
            s.location_evaluated = old.location_evaluated;
            let (ue, new) = (&mut s.amf_ue, &new.amf_ue);
            ue.assigned_ebis = new.assigned_ebis.clone();
            // The SMFs have the URIs that were made with it.
            ue.sm_context_status_key = new.sm_context_status_key.clone();
            ue.pei = ue.pei.take().or_else(|| new.pei.clone());
            ue.eps_stay = EpsStay::Back;
        });
    }

    /// Whether the UE was in the EPS since it was registered at the UDM.
    pub(super) fn was_in_eps(&self, id: u64) -> bool {
        let stay = self.ue_auth_state.with(id, |s| s.amf_ue.eps_stay);
        stay.is_some_and(|stay| stay != EpsStay::No)
    }

    /// The UDM says that the UE is registered in the EPS. Whether the UE is back from there: then
    /// it is still served, but its registration and its subscription at the UDM are not used any
    /// more. The UE gets new ones with its next registration.
    pub(super) fn is_back_from_eps(&mut self, id: u64) -> bool {
        let state = self.ue_auth_state.with_mut(id, |s| {
            if s.amf_ue.eps_stay != EpsStay::Back {
                return None;
            }
            let state = s.clone();
            s.amf_ue.uecm_dereg_token = None;
            s.amf_ue.uecm_guami = None;
            s.amf_ue.sdm_notify_token = None;
            s.sdm_subscription_id = None;
            s.sdm_subscription_udm = None;
            Some(state)
        });
        let Some(state) = state.flatten() else {
            return false;
        };
        log::info!("UE {id}: it is back from the EPS, and will be registered at the UDM again");
        let priority = state.sbi_priority();
        if let (Some(supi), Some(sub)) = (&state.amf_ue.supi, state.sdm_subscription_id) {
            self.end_sdm_subscription(supi, sub, state.sdm_subscription_udm, priority);
        }
        true
    }

    /// The UE of the record `id` has shown who it is, with an update of a registration that
    /// `id` does not have (TS 24.501 §5.5.1.3.2): it has the one of its earlier record here.
    /// And what becomes of a de-registration by the network that ran there.
    pub(super) async fn resume_earlier_registration(&mut self, id: u64) -> OldDeregistration {
        let updates = self.ue_auth_state.with_mut(id, |s| {
            let kind = s.amf_ue.registration_type;
            let updates = kind == gmm_build::registration_type::MOBILITY_UPDATING;
            let is_new = !s.registered && !s.is_provisional();
            (updates && is_new).then(|| s.amf_ue.supi.clone())?
        });
        let Some(supi) = updates.flatten() else {
            return OldDeregistration::None;
        };
        if let Some((old_id, _)) = self.earlier_record(id, &supi) {
            let asks = InitialAsks::Registration(gmm_build::registration_type::MOBILITY_UPDATING);
            let deregistration = self.take_deregistration(old_id, asks);
            if self.adopt_idle_context(old_id, id, &supi, true).await {
                crate::n26_moved::is_in_5gs(id);
                self.complete_takeover(id, ue_context_takeover::TakeoverVia::Registration);
                return deregistration;
            }
        }
        OldDeregistration::None
    }
}
