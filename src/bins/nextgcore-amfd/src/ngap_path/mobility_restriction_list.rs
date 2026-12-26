//! When the NG-RAN node of a UE gets the Mobility Restriction List
//! ([`crate::mobility_restriction_list`]): in each HANDOVER REQUEST, in an INITIAL CONTEXT
//! SETUP REQUEST when a restriction applies, and in a DOWNLINK NAS TRANSPORT when the node has
//! another one than the AMF.

use super::*;
use crate::mobility_restriction_list::MobilityRestrictionList;

impl UeNasContext {
    /// The list `now` for an INITIAL CONTEXT SETUP REQUEST, if one is needed. The NG-RAN node
    /// has it from then on.
    pub(super) fn take_restrictions_for_setup(
        &mut self,
        now: MobilityRestrictionList,
    ) -> Option<MobilityRestrictionList> {
        let needed = Some(now).filter(MobilityRestrictionList::is_needed);
        self.gnb_restrictions = needed.clone().map(Box::new);
        needed
    }

    /// The list `now` for a DOWNLINK NAS TRANSPORT, if the NG-RAN node has the UE's context
    /// with another one. The new one replaces it (TS 38.413 §8.6.2.2), so the list with the
    /// serving PLMN alone ends the restrictions.
    fn restrictions_owed(&self, now: MobilityRestrictionList) -> Option<MobilityRestrictionList> {
        let has_another = match &self.gnb_restrictions {
            Some(held) => **held != now,
            None => now.is_needed(),
        };
        (self.initial_context_setup_request_sent && has_another).then_some(now)
    }
}

impl NgapServer {
    /// The list for `ue`, held as `amf_ue_ngap_id`, in the PLMN that serves it.
    pub(super) fn restriction_list(
        &self,
        amf_ue_ngap_id: u64,
        ue: &AmfUe,
    ) -> MobilityRestrictionList {
        self.restriction_list_in(amf_ue_ngap_id, ue, ue.nr_tai.plmn_id.clone())
    }

    /// The one in `serving_plmn`.
    pub(super) fn restriction_list_in(
        &self,
        amf_ue_ngap_id: u64,
        ue: &AmfUe,
        serving_plmn: PlmnId,
    ) -> MobilityRestrictionList {
        let for_emergency = ue.unauthenticated_emergency
            || self.is_emergency_registered(amf_ue_ngap_id, ue.registration_type);
        MobilityRestrictionList::of(ue, serving_plmn, for_emergency)
    }

    /// The list that the NG-RAN node of `state` has to get.
    pub(super) fn restrictions_owed_to_gnb(
        &self,
        amf_ue_ngap_id: u64,
        state: &UeNasContext,
    ) -> Option<MobilityRestrictionList> {
        state.restrictions_owed(self.restriction_list(amf_ue_ngap_id, &state.amf_ue))
    }

    /// Send `nas`, which tells the UE its Service area list, in a DOWNLINK NAS TRANSPORT that
    /// tells the NG-RAN node the restrictions, if it has others, and the UE's
    /// `allowed_nssai`, if any. The octets sent.
    pub(super) async fn send_nas_with_restrictions(
        &mut self,
        association_id: u64,
        amf_ue_ngap_id: u64,
        ran_ue_ngap_id: u32,
        nas: &[u8],
        allowed_nssai: &[crate::context::SNssai],
    ) -> Result<Vec<u8>> {
        let owed = self
            .ue_auth_state
            .get(amf_ue_ngap_id)
            .and_then(|state| self.restrictions_owed_to_gnb(amf_ue_ngap_id, &state));
        let pdu = crate::ngap_asn1::build_downlink_nas_transport_with_ue_data_asn1(
            amf_ue_ngap_id,
            ran_ue_ngap_id,
            nas,
            owed.as_ref(),
            allowed_nssai,
        )
        .ok_or_else(|| anyhow::anyhow!("Failed to build Downlink NAS Transport"))?;
        self.send_to_association(association_id, &pdu).await?;
        crate::metrics::observe_downlink_nas(nas);
        if owed.is_some() {
            self.ue_auth_state
                .with_mut(amf_ue_ngap_id, |s| s.gnb_restrictions = owed.map(Box::new));
        }
        Ok(pdu)
    }

    /// The list for the HANDOVER REQUEST of `required`, in the PLMN selected for the target
    /// (TS 38.413 §9.3.1.25). The source's stays as it is until the UE is at the target.
    pub(super) fn restrictions_for_target(
        &mut self,
        required: &crate::ngap_types::HandoverRequired,
        ue: &AmfUe,
    ) -> MobilityRestrictionList {
        let serving_plmn = match &required.target_id {
            crate::ngap_types::TargetId::TargetRanNodeId { selected_tai, .. } => {
                plmn_id_from_ngap_bytes(&selected_tai.tai_plmn)
            }
            crate::ngap_types::TargetId::TargetGlobalNgEnbId { .. } => ue.nr_tai.plmn_id.clone(),
        };
        let list = self.restriction_list_in(required.amf_ue_ngap_id, ue, serving_plmn);
        self.handover_restrictions
            .insert(required.amf_ue_ngap_id, list.clone());
        list
    }
    /// Queue the update of a UE that arrives where the NG-RAN node has the list `at_target`,
    /// when the restrictions changed after the HANDOVER REQUEST. Its location is the old one.
    pub(super) fn queue_restrictions_changed_during_handover(
        &self,
        amf_ue_ngap_id: u64,
        at_target: Option<&MobilityRestrictionList>,
    ) {
        let (Some(at_target), Some(state)) = (at_target, self.ue_auth_state.get(amf_ue_ngap_id))
        else {
            return;
        };
        let serving_plmn = at_target.serving_plmn().clone();
        let now = self.restriction_list_in(amf_ue_ngap_id, &state.amf_ue, serving_plmn);
        if now != *at_target {
            let ctx = crate::context::amf_self();
            let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
            ctx.service_area_update_add(amf_ue_ngap_id);
        }
    }
}
