//! The result of an authentication that succeeded. The AUSF gave it to the UDM, and the AMF
//! has it removed when the NAS security mode control after it fails, and when it purges the
//! UE after a deregistration (TS 29.509 §5.2.2.2.5 and §5.2.2.2.6).

use super::*;

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AuthenticationResult {
    /// The AUSF that authenticated the UE. Only it knows the `authCtxId`.
    pub ausf: (String, u16),
    pub auth_ctx_id: String,
    /// By EAP-AKA', and not by 5G AKA.
    pub eap: bool,
    /// The security mode control after it has completed.
    pub secured: bool,
}

impl NgapServer {
    /// The SECURITY MODE COMPLETE after the authentication has come, and is right.
    pub(super) fn authentication_is_secured(&self, amf_ue_ngap_id: u64) {
        self.ue_auth_state.with_mut(amf_ue_ngap_id, |s| {
            if let Some(result) = s.authentication_result.as_mut() {
                result.secured = true;
            }
        });
    }

    /// The UE is purged: its authentication ends with its registration.
    pub(super) fn remove_authentication_result(&self, amf_ue_ngap_id: u64) {
        self.remove_authentication_result_if(amf_ue_ngap_id, |_| true);
    }

    /// The security mode control does not complete any more. Nothing to do if the last
    /// authentication is not one that waits for it.
    pub(super) fn remove_unsecured_authentication_result(&self, amf_ue_ngap_id: u64) {
        self.remove_authentication_result_if(amf_ue_ngap_id, |result| !result.secured);
    }

    /// Nothing waits for the AUSF, and the UE is released also when it refuses. After a failure
    /// it is asked again (#3699): the UDM would keep the result until the next authentication.
    fn remove_authentication_result_if(
        &self,
        amf_ue_ngap_id: u64,
        which: impl FnOnce(&AuthenticationResult) -> bool,
    ) {
        let taken = self.ue_auth_state.with_mut(amf_ue_ngap_id, |s| {
            let result = s.authentication_result.take_if(|result| which(result))?;
            Some((result, s.amf_ue.nr_tai.plmn_id.clone(), s.sbi_priority()))
        });
        let Some((result, serving, priority)) = taken.flatten() else {
            return;
        };
        // The end of one association can end the authentications of many UEs.
        let permits = Arc::clone(&self.udm_purge_permits);
        tokio::spawn(with_priority(priority, async move {
            let what = format!("UE {amf_ue_ngap_id}: the removal of the authentication result");
            let (host, port) = &result.ausf;
            let id = &result.auth_ctx_id;
            let end = || async {
                crate::sbi_path::call_ausf_remove_result(host, *port, &serving, id, result.eap)
                    .await?;
                log::info!("UE {amf_ue_ngap_id}: authentication result removed");
                Ok(())
            };
            crate::peer_end::end_at_peer(&what, &permits, end).await;
        }));
    }
}
