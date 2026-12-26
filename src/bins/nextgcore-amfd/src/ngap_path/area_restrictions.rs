//! What a UE is refused where it is, by the restrictions of its subscription
//! ([`crate::mobility_restrictions`], [`crate::operator_barring`]): the registration, or the
//! services (TS 23.501 §5.3.4.1.1).

use super::*;
use crate::context::RatType;
use crate::gmm_handler::service_type;
use crate::mobility_restrictions::Restrictions;
use crate::operator_barring::{self, Bar};

/// The Request types of TS 24.501 §5.4.5.2.5 a) 15): "initial request", "existing PDU
/// session", "modification request" and "MA PDU request".
const RESTRICTED_REQUEST_TYPES: [u8; 4] = [0x01, 0x02, 0x05, 0x06];

/// "elevated signalling" (TS 24.501 §9.11.3.50).
const ELEVATED_SIGNALLING: u8 = 6;

/// The warning for values that the AMF cannot read. It names the members alone: a value can be
/// anything.
fn unreadable(restrictions: &Restrictions) -> Option<String> {
    (!restrictions.unreadable.is_empty()).then(|| {
        format!(
            "cannot read a value of {} in its Access and Mobility Subscription data \
             (TS 29.503 §6.1.6.2.4), and leaves it out",
            restrictions.unreadable.join(", ")
        )
    })
}

/// Why `ue`, whose subscription is `am_data`, may not be registered where it is.
pub(super) fn refusal(ue: &AmfUe, am_data: Option<&serde_json::Value>) -> Option<GmmCause> {
    if Bar::of(ue, am_data) == Some(Bar::Registration) {
        let cause = operator_barring::cause(ue);
        log::warn!(
            "UE {}: the operator bars its packet services: refusing the registration with 5GMM \
             #{} (TS 23.015)",
            ue.id,
            cause as u8
        );
        return Some(cause);
    }
    let restrictions = Restrictions::of(am_data);
    if let Some(warning) = unreadable(&restrictions) {
        log::warn!("UE {}: {warning}", ue.id);
    }
    let rat = crate::sbi_path::serving_rat_type(ue);
    let cause = restrictions.refusal(ue.nr_tai.tac, rat, ue.redcap_indication)?;
    log::warn!(
        "UE {}: its subscription does not allow tracking area {:06x} or {rat:?}: refusing the \
         registration with 5GMM #{} (TS 23.501 §5.3.4.1.1)",
        ue.id,
        ue.nr_tai.tac,
        cause as u8
    );
    Some(cause)
}

/// Whether a SERVICE REQUEST is one that a UE may not send from a non-allowed area (TS 24.501
/// §5.6.1.5): "signalling" and "data", and what is interpreted as one of them.
pub(super) fn service_request_is_restricted(plain: &[u8]) -> bool {
    !matches!(
        service_request_service_type(plain),
        Some(
            service_type::MOBILE_TERMINATED_SERVICES
                | service_type::EMERGENCY_SERVICES
                | service_type::EMERGENCY_SERVICES_FALLBACK
                | service_type::HIGH_PRIORITY_ACCESS
                | ELEVATED_SIGNALLING
        )
    )
}

impl NgapServer {
    /// The PDU sessions of a UE: all, and the ones for emergency services, as PSI bitmaps.
    pub(super) fn held_and_emergency_sessions(&self, amf_ue_ngap_id: u64) -> (u16, u16) {
        let sessions = {
            let ctx = crate::context::amf_self();
            let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
            ctx.sess_list_for_ue(amf_ue_ngap_id)
        };
        let assigned = self.emergency_pdu_session(amf_ue_ngap_id);
        let dnn = Some(self.emergency.emergency_dnn());
        sessions
            .iter()
            .filter(|s| s.psi < 16)
            .fold((0, 0), |(held, emergency), s| {
                let bit = 1 << s.psi;
                let is_one = s.dnn.as_deref() == dnn || assigned == Some(s.psi);
                (held | bit, emergency | if is_one { bit } else { 0 })
            })
    }

    /// Whether `ue`, held as `amf_ue_ngap_id`, is where it may not use services. No area is
    /// restricted for a UE registered for emergency services.
    pub(super) fn service_is_restricted(&self, amf_ue_ngap_id: u64, ue: &AmfUe) -> bool {
        self.emergency.emergency_context(amf_ue_ngap_id).is_none()
            && crate::mobility_restrictions::service_is_restricted(ue)
    }

    /// Whether the UE of `required` may not be handed over to the target: the selected TAI is
    /// in a forbidden area, or its subscription restricts the RAT of the target or the EPC. "The
    /// radio access network and the core network" execute the restrictions of a UE in
    /// RRC_CONNECTED (TS 23.501 §5.3.4.1.1).
    ///
    /// A non-allowed area refuses no handover: it restricts services that are "not related to
    /// mobility" (§5.3.4.1.1).
    ///
    /// The AMF ignores all restrictions "when there is an active PDU Session associated with
    /// emergency service" (§5.16.4.3), and for a UE that is registered for emergency services.
    pub(super) fn handover_is_restricted(
        &self,
        required: &crate::ngap_types::HandoverRequired,
    ) -> bool {
        use crate::ngap_types::{GlobalRanNodeId, HandoverType, TargetId};
        let ue_id = required.amf_ue_ngap_id;
        let Some(state) = self.ue_auth_state.get(ue_id) else {
            return false;
        };
        let ue = &state.amf_ue;
        let restrictions = Restrictions::of(ue.am_data.as_ref());
        let (is_restricted, target) = match (required.handover_type, &required.target_id) {
            (HandoverType::FivegsToEps, _) => (restrictions.refuses_eps(), "the EPS".to_string()),
            (
                _,
                TargetId::TargetRanNodeId {
                    global_ran_node_id,
                    selected_tai,
                },
            ) => {
                // The kind of node is all that the Target ID tells about the RAT. A restriction
                // of satellite access or of unlicensed bands alone refuses nothing here.
                let rat = match global_ran_node_id {
                    GlobalRanNodeId::GlobalGnbId { .. } => RatType::Nr,
                    GlobalRanNodeId::GlobalNgEnbId { .. } => RatType::Eutra,
                };
                let [a, b, c] = selected_tai.tai_tac;
                let tac = u32::from_be_bytes([0, a, b, c]);
                let refusal = restrictions.refusal(tac, rat, ue.redcap_indication);
                (
                    refusal.is_some(),
                    format!("tracking area {tac:06x} over {rat:?}"),
                )
            }
            (_, TargetId::TargetGlobalNgEnbId { .. }) => return false,
        };
        let is_for_emergency = || {
            state.is_emergency()
                || ue.unauthenticated_emergency
                || self.emergency.emergency_context(ue_id).is_some()
                || self.held_and_emergency_sessions(ue_id).1 != 0
        };
        if !is_restricted || is_for_emergency() {
            return false;
        }
        log::warn!(
            "UE {ue_id}: its subscription does not allow {target}: refusing the handover with \
             ho-target-not-allowed (TS 23.501 §5.3.4.1.1)"
        );
        true
    }

    /// Refuse the registration update of a UE that may not be registered where it is now.
    /// Whether it was refused.
    ///
    /// After #15 the UE is still registered and looks for another tracking area (TS 24.501
    /// §5.5.1.3.5), so only its connection is released. After #27 it is not, and a barred one
    /// does not stay registered either.
    ///
    /// One with an emergency PDU session is accepted, as registered for emergency services and
    /// with that session only (§5.5.1.3.4).
    pub(super) async fn refuse_update_here(
        &mut self,
        association_id: u64,
        amf_ue_ngap_id: u64,
        ran_ue_ngap_id: u32,
    ) -> Result<bool> {
        let Some(state) = self.ue_auth_state.get(amf_ue_ngap_id) else {
            return Ok(false);
        };
        if !state.registered
            || !state.amf_ue.security_context_available
            || state.is_emergency()
            || self.emergency.emergency_context(amf_ue_ngap_id).is_some()
        {
            return Ok(false);
        }
        let Some(cause) = refusal(&state.amf_ue, state.amf_ue.am_data.as_ref()) else {
            return Ok(false);
        };
        let barred = Bar::of(&state.amf_ue, state.amf_ue.am_data.as_ref()).is_some();
        let (_, emergency) = self.held_and_emergency_sessions(amf_ue_ngap_id);
        if emergency != 0 {
            let psi = emergency.trailing_zeros() as u8;
            log::warn!(
                "UE {amf_ue_ngap_id}: accepted for emergency services, as it has emergency PDU \
                 session {psi}; the others are released (TS 24.501 §5.5.1.3.4)"
            );
            self.emergency
                .handle_emergency_registration(amf_ue_ngap_id, true);
            self.emergency
                .assign_emergency_pdu_session(amf_ue_ngap_id, psi);
            self.ue_auth_state.with_mut(amf_ue_ngap_id, |s| {
                s.amf_ue.registration_type = crate::gmm_build::registration_type::EMERGENCY;
                let ies = s.registration_session_ies.unwrap_or_default();
                s.registration_session_ies = Some(emergency_only_session_ies(ies, Some(psi)));
            });
            return Ok(false);
        }
        let plain = gmm_build::build_registration_reject(cause);
        let reject = self.protect_nas(amf_ue_ngap_id, &plain).unwrap_or(plain);
        if barred || cause == GmmCause::N1ModeNotAllowed {
            self.reject_and_release(association_id, amf_ue_ngap_id, ran_ue_ngap_id, &reject, 0)
                .await?;
            return Ok(true);
        }
        self.ue_auth_state.with_mut(amf_ue_ngap_id, |s| {
            s.registration_session_ies = None;
            s.slices_reselected = None;
        });
        self.deliver_nas_best_effort(
            association_id,
            amf_ue_ngap_id,
            ran_ue_ngap_id,
            &reject,
            "the Registration Reject",
        )
        .await;
        self.release_connection(association_id, amf_ue_ngap_id, ran_ue_ngap_id)
            .await?;
        Ok(true)
    }

    /// Take the sessions out of the Uplink data status of a registration update whose user
    /// plane is not set up in a non-allowed area (TS 24.501 §5.5.1.3.4), as a PSI bitmap.
    pub(super) fn take_area_restricted(
        &self,
        amf_ue_ngap_id: u64,
        ue: &AmfUe,
        ies: &mut ServiceRequestSessionIes,
    ) -> u16 {
        let Some(asked) = ies.uplink_data_status else {
            return 0;
        };
        if !self.service_is_restricted(amf_ue_ngap_id, ue) {
            return 0;
        }
        let (held, emergency) = self.held_and_emergency_sessions(amf_ue_ngap_id);
        // One the UE says it does not have is released.
        let gone = ies.pdu_session_status.map_or(0, |status| !status);
        let restricted = asked & held & !emergency & !gone;
        ies.uplink_data_status = Some(asked & !restricted);
        restricted
    }

    /// Answer a SERVICE REQUEST from a non-allowed area with #28. The UE waits for the release
    /// of the connection and then updates its registration (TS 24.501 §5.6.1.5).
    pub(super) async fn refuse_service_request_here(
        &mut self,
        association_id: u64,
        amf_ue_ngap_id: u64,
        ran_ue_ngap_id: u32,
        ies: ServiceRequestSessionIes,
    ) -> Result<()> {
        log::warn!(
            "UE {amf_ue_ngap_id}: Service Request from a non-allowed area: refused with 5GMM \
             #28 (TS 24.501 §5.6.1.5)"
        );
        let (held, _) = self.held_and_emergency_sessions(amf_ue_ngap_id);
        let status = ies.pdu_session_status.map(|_| held);
        let plain = gmm_build::build_service_reject(GmmCause::RestrictedServiceArea, status);
        if let Some(reject) = self.protect_nas(amf_ue_ngap_id, &plain) {
            let what = "the Service Reject";
            self.deliver_nas_best_effort(
                association_id,
                amf_ue_ngap_id,
                ran_ue_ngap_id,
                &reject,
                what,
            )
            .await;
        }
        self.release_connection(association_id, amf_ue_ngap_id, ran_ue_ngap_id)
            .await
    }

    /// Send a 5GSM message back that the UE sent with `request_type` from a non-allowed area
    /// (TS 24.501 §5.4.5.2.5 a) 15)). Whether it was sent back.
    pub(super) async fn refuse_session_request_here(
        &mut self,
        association_id: u64,
        amf_ue_ngap_id: u64,
        ran_ue_ngap_id: u32,
        sm_pdu: &[u8],
        request_type: Option<u8>,
    ) -> Result<bool> {
        let Some(&psi) = sm_pdu.get(1) else {
            return Ok(false);
        };
        let restricted = request_type.is_some_and(|t| RESTRICTED_REQUEST_TYPES.contains(&t))
            && self
                .ue_auth_state
                .get(amf_ue_ngap_id)
                .is_some_and(|s| self.service_is_restricted(amf_ue_ngap_id, &s.amf_ue));
        let (_, emergency) = self.held_and_emergency_sessions(amf_ue_ngap_id);
        if !restricted || (psi < 16 && emergency & (1 << psi) != 0) {
            return Ok(false);
        }
        self.answer_not_forwarded(
            association_id,
            amf_ue_ngap_id,
            ran_ue_ngap_id,
            sm_pdu,
            GmmCause::RestrictedServiceArea,
            None,
            ": the UE is in a non-allowed area",
        )
        .await?;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn the_warning_names_the_member_and_not_its_value_2805() {
        let warning = |data| unreadable(&Restrictions::of(Some(&data)));
        let of_two = warning(json!({
            "forbiddenAreas": [{ "areaCode": "a-place" }], "ratRestrictions": ["a-rat"] }))
        .expect("a warning");
        assert!(of_two.contains("forbiddenAreas, ratRestrictions"));
        assert!(!of_two.contains("a-place") && !of_two.contains("a-rat"));
        assert_eq!(warning(json!({ "ratRestrictions": ["NR"] })), None);
    }
}
