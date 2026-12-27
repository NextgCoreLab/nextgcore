//! Another SMF serves the PDU session now (#2777, TS 29.503 §5.3.2.3.2): the UDM tells the
//! SMF of the earlier registration at its `deregCallbackUri`, and this SMF releases what it
//! holds. Otherwise the address, the N4 session and the policy association would stay.

use crate::Release;
use nextgcore_sbi::callback_auth::CallbackToken;
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

/// The sessions whose create runs: registered at the UDM, and no binding yet.
static BEING_CREATED: Mutex<Option<HashMap<String, CallbackToken>>> = Mutex::new(None);

fn all() -> MutexGuard<'static, Option<HashMap<String, CallbackToken>>> {
    BEING_CREATED.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The create of the session at this reference runs, until dropped.
pub(crate) struct BeingCreated(String);

impl BeingCreated {
    pub(crate) fn new(sm_context_ref: &str, token: CallbackToken) -> Self {
        let creates = &mut *all();
        let creates = creates.get_or_insert_default();
        creates.insert(sm_context_ref.to_string(), token);
        Self(sm_context_ref.to_string())
    }
}

impl Drop for BeingCreated {
    fn drop(&mut self) {
        if let Some(creates) = &mut *all() {
            creates.remove(&self.0);
        }
    }
}

/// The references of the sessions whose create runs.
pub(crate) fn references() -> Vec<String> {
    let creates = all();
    creates.iter().flat_map(|c| c.keys().cloned()).collect()
}

/// Whether `token` is that of a session whose create runs.
pub(crate) fn being_created(sm_context_ref: &str, token: &str) -> bool {
    let creates = all();
    let held = creates.as_ref().and_then(|c| c.get(sm_context_ref));
    held.is_some_and(|held| held.matches(token))
}

/// The session cannot be released while its create runs. The UDM tries again.
pub(crate) fn not_yet() -> SbiResponse {
    nextgcore_sbi::server::send_service_unavailable("the PDU session is being established")
}

/// `POST /nsmf-callback/v1/{smContextRef}/dereg-notify/{token}`, the token checked. The
/// release runs on after the answer.
pub(crate) fn handle_dereg_notification(sm_context_ref: &str, request: &SbiRequest) -> SbiResponse {
    let body = request.http.content.as_deref().unwrap_or_default();
    let Ok(body) = serde_json::from_str::<serde_json::Value>(body) else {
        return crate::problem_400("INVALID_MSG_FORMAT", "a DeregistrationData is required");
    };
    let Some(reason) = body["deregReason"].as_str() else {
        return match body["deregReason"].is_null() {
            true => crate::problem_400("MANDATORY_IE_MISSING", "deregReason is required"),
            false => crate::problem_400("MANDATORY_IE_INCORRECT", "deregReason is a string"),
        };
    };
    let Some(binding) = crate::lookup_policy_binding(sm_context_ref) else {
        let kind = crate::context::SessionCallback::DeregNotify;
        return crate::callback_not_admitted(sm_context_ref, kind);
    };
    let release = match reason {
        "DUPLICATE_PDU_SESSION" | "SMF_CONTEXT_TRANSFERRED" => {
            Release::MovedAway { by_epdg: false }
        }
        "DUPLICATE_PDU_SESSION_EPDG" => Release::MovedAway { by_epdg: true },
        // The UE is to establish the session again.
        "PDU_SESSION_REACTIVATION_REQUIRED" => {
            let cause = crate::policy::gsm_cause::REACTIVATION_REQUESTED;
            crate::start_network_release(sm_context_ref, &binding, cause, "the UDM asks for it");
            return SbiResponse::with_status(204);
        }
        // The other reasons are an AMF's, and later releases may add some.
        _ => {
            log::warn!("ref={sm_context_ref}: the UDM ended the registration: {reason:?}");
            Release::ByNetwork
        }
    };
    log::warn!(
        "ref={sm_context_ref} (PSI {}): the UDM says that another SMF has the PDU session \
         ({reason:?}); releasing it here",
        binding.psi
    );
    let reference = sm_context_ref.to_string();
    crate::spawn_gsm_release(async move {
        if release == (Release::MovedAway { by_epdg: true })
            && crate::up_connection_active(&reference)
        {
            if let Some(amf_uri) = &binding.sm_context_status_uri {
                let n2 = crate::build_release_command_transfer();
                crate::send_n2_release_transfer(amf_uri, &binding.supi, binding.psi, &n2).await;
            }
        }
        crate::release_context(&reference, release).await;
    });
    SbiResponse::with_status(204)
}
