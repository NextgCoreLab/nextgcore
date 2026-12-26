//! What follows when the authentication of a UE fails: its RES* or EAP-Response is wrong, or
//! it does not accept the network (TS 24.501 §5.4.1.2.2.10, §5.4.1.3.5, §5.4.1.3.7).
//!
//! No answer of the AUSF, or an unusable one, is no failure of the UE
//! ([`NgapServer::authentication_not_performed`]).

use super::*;

/// How a procedure goes on after a failed authentication.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Next {
    /// An emergency registration without authentication (TS 33.501 §10.2.2.2).
    Unauthenticated,
    /// An emergency registration under the 5G NAS security context that its request was
    /// verified with.
    CurrentContext,
    /// The identification of the UE, which its 5G-GUTI may have named wrongly.
    AskForSuci,
    Reject,
}

impl UeNasContext {
    /// Whether this record is of the subscriber that a 5G-GUTI names, and nothing else says
    /// that the UE on the connection is that one. A registered UE on its own connection has
    /// shown it, and one that gave its SUCI has named itself.
    pub(super) fn is_known_by_guti_only(&self) -> bool {
        self.claimed_identity.is_some()
            || (self.is_provisional() && self.emergency_service_request.is_none())
    }

    fn after_failed_authentication(&self, unauthenticated_allowed: bool) -> Next {
        let emergency = unauthenticated_allowed
            && self.emergency_service_request.is_none()
            && self.amf_ue.registration_type == crate::gmm_build::registration_type::EMERGENCY;
        if emergency && self.amf_ue.supi.is_none() {
            Next::Unauthenticated
        } else if emergency && self.procedure.verified && !self.is_provisional() {
            Next::CurrentContext
        } else if self.is_known_by_guti_only() {
            Next::AskForSuci
        } else {
            Next::Reject
        }
    }

    /// A record for the UE on the connection of this provisional copy, with nothing of the
    /// subscriber that the copy is of. The UE is asked who it is, whatever its request says.
    fn unidentified(&self) -> Self {
        let mut ue = UeNasContext::new(
            self.amf_ue.id,
            self.ran_ue_ngap_id,
            self.association_id,
            crate::context::nas_security_canary(),
        );
        ue.amf_ue.access_type = self.amf_ue.access_type;
        ue.amf_ue.nr_tai = self.amf_ue.nr_tai.clone();
        ue.amf_ue.nr_cgi = self.amf_ue.nr_cgi.clone();
        ue.amf_ue.snpn_nid = self.amf_ue.snpn_nid.clone();
        ue.amf_ue.redcap_indication = self.amf_ue.redcap_indication;
        ue.amf_ue.stamp_location_now();
        ue.amf_ue.priority_access_cause = self.amf_ue.priority_access_cause;
        ue.amf_ue.emergency_access_cause = self.amf_ue.emergency_access_cause;
        ue.identify_by_suci = true;
        ue
    }
}

impl NgapServer {
    /// The authentication of the UE failed, with the `eap_failure` of the AUSF in EAP-AKA'.
    ///
    /// - An emergency registration goes on, where the policy allows it without
    ///   authentication.
    /// - A UE that a 5G-GUTI identified is asked for its SUCI and authenticated with that. It
    ///   happens once: the record has no claim then, and is no copy of a held one. What this
    ///   AMF holds for the 5G-GUTI stays as it is.
    /// - Otherwise AUTHENTICATION REJECT.
    pub(super) async fn authentication_failed(
        &mut self,
        association_id: u64,
        amf_ue_ngap_id: u64,
        ran_ue_ngap_id: u32,
        eap_failure: Option<&[u8]>,
    ) -> Result<()> {
        let allowed = self.emergency.policy().allow_unauthenticated;
        let decided = self.ue_auth_state.with_mut(amf_ue_ngap_id, |s| {
            // A late answer to it is discarded.
            s.procedure.authentication = None;
            s.procedure.eap = None;
            s.after_failed_authentication(allowed)
        });
        let Some(next) = decided else {
            return Ok(());
        };
        log::warn!("UE {amf_ue_ngap_id}: its authentication failed, next: {next:?}");
        if next == Next::Reject {
            let reject = match eap_failure {
                Some(failure) => gmm_build::build_eap_authentication_reject(failure),
                None => gmm_build::build_authentication_reject(),
            };
            return self
                .reject_and_release(association_id, amf_ue_ngap_id, ran_ue_ngap_id, &reject, 1)
                .await;
        }
        let result = eap_failure.and_then(|failure| {
            self.ue_auth_state.with_mut(amf_ue_ngap_id, |s| {
                gmm_build::build_authentication_result(&s.amf_ue, failure)
            })
        });
        if let Some(result) = result {
            let result = self.protect_when_secure(amf_ue_ngap_id, &result);
            self.send_nas_pdu(association_id, amf_ue_ngap_id, ran_ue_ngap_id, &result)
                .await?;
        }
        match next {
            Next::Unauthenticated => {
                let Some(state) = self.ue_auth_state.remove(amf_ue_ngap_id) else {
                    return Ok(());
                };
                self.continue_unauthenticated_emergency_registration(
                    association_id,
                    amf_ue_ngap_id,
                    ran_ue_ngap_id,
                    state,
                )
                .await
            }
            Next::CurrentContext => {
                self.continue_emergency_registration_under_current_context(
                    association_id,
                    amf_ue_ngap_id,
                    ran_ue_ngap_id,
                )
                .await
            }
            Next::AskForSuci | Next::Reject => {
                self.identify_again(association_id, amf_ue_ngap_id, ran_ue_ngap_id)
                    .await
            }
        }
    }

    /// Ask the UE for its SUCI after its authentication as the subscriber of its 5G-GUTI
    /// failed (TS 24.501 §5.4.1.3.5).
    async fn identify_again(
        &mut self,
        association_id: u64,
        amf_ue_ngap_id: u64,
        ran_ue_ngap_id: u32,
    ) -> Result<()> {
        let copy = self
            .ue_auth_state
            .get(amf_ue_ngap_id)
            .filter(UeNasContext::is_provisional);
        let Some(copy) = copy else {
            self.ue_auth_state
                .with_mut(amf_ue_ngap_id, |s| s.drop_claim());
            return self
                .request_suci(association_id, amf_ue_ngap_id, ran_ue_ngap_id)
                .await;
        };
        // The request is processed again, as that of a UE nobody knows. A periodic update
        // is rejected with #9 then, and the UE registers with its SUCI.
        self.emergency.release_emergency(amf_ue_ngap_id);
        self.ue_auth_state
            .insert(amf_ue_ngap_id, copy.unidentified());
        Box::pin(self.process_registration_request(
            association_id,
            amf_ue_ngap_id,
            ran_ue_ngap_id,
            &copy.procedure.request,
            false,
        ))
        .await
    }
}
