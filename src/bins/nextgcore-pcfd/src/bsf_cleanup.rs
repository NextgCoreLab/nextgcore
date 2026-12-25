//! The PCF's answer to the BSF's question which PDU session bindings are still valid
//! (#3009; TS 29.521 §4.2.8.2, feature "StaleRegistration" of Table 5.8-1).
//!
//! Every binding this PCF registers carries a `cleanUpCallbackUri`. The BSF POSTs a
//! list of `bindingIds` there, and this PCF answers which of them no session of its
//! own holds. The BSF then removes those.
//!
//! The URI ends in this PCF's NF instance ID and holds no secret. It outlives a
//! restart of a PCF with a fixed instance ID, which is when bindings are left behind:
//! a PCF that came back without its sessions calls their bindings invalid. Another
//! PCF that got the address has another ID and answers 404, so it does not speak for
//! bindings it did not register. Where the listener requires a token, the route is
//! open to a verified BSF peer only; the answer says nothing more than whether a
//! session exists for an id that cannot be guessed.

use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::server::{send_bad_request, send_error};

use crate::sbi_path::PcfSelfInfo;

/// The callback path; the NF instance ID follows it.
pub const CALLBACK_PATH: &str = "/npcf-callback/v1/bsf-stale-registration";

/// The `suppFeat` of a binding registration (TS 29.521 Table 5.8-1): BindingUpdate
/// (feature 2), which [`crate::bsf_bindings::pcf_update_bsf_binding`] uses, and
/// StaleRegistration (feature 9).
pub const BINDING_SUPP_FEAT: &str = "102";

/// The most ids answered in one request.
const MAX_IDS: usize = 1000;

/// The `cleanUpCallbackUri` of the PCF `info` describes.
pub fn callback_uri(info: &PcfSelfInfo) -> String {
    format!(
        "{}://{}{CALLBACK_PATH}/{}",
        crate::sbi_path::advertised_sbi_scheme(),
        nextgcore_sbi::uri_encode::uri_authority(&info.sbi_addr, info.sbi_port),
        info.nf_instance_id
    )
}

/// Whether `id` is this PCF's NF instance ID.
pub fn is_this_pcf(id: &str) -> bool {
    crate::sbi_path::pcf_self_info().is_some_and(|info| info.nf_instance_id == id)
}

/// Answer a BsfNotification with a BsfNotificationRsp.
pub fn handle_stale_check(request: &SbiRequest) -> SbiResponse {
    let asked: Option<Vec<String>> = request
        .http
        .content
        .as_deref()
        .and_then(|body| serde_json::from_str::<serde_json::Value>(body).ok())
        .and_then(|body| serde_json::from_value(body.get("bindingIds")?.clone()).ok());
    let asked = match asked {
        Some(ids) if !ids.is_empty() && ids.len() <= MAX_IDS => ids,
        _ => {
            return send_bad_request(
                &format!("bindingIds must be an array of 1 to {MAX_IDS} strings"),
                Some("MANDATORY_IE_INCORRECT"),
            )
        }
    };
    let Ok(invalid) = crate::context::pcf_self()
        .read()
        .map(|ctx| ctx.bsf_bindings_not_held(&asked))
    else {
        // Not an answer: the BSF keeps the bindings and asks again.
        return send_error(
            500,
            "Internal Server Error",
            "PCF context unavailable",
            Some("SYSTEM_FAILURE"),
        );
    };
    let answer = if invalid.is_empty() {
        serde_json::json!({ "allRegsValid": true })
    } else {
        log::info!(
            "BSF stale binding check: {} of {} binding(s) belong to no session",
            invalid.len(),
            asked.len()
        );
        serde_json::json!({ "invalidBindingIds": invalid })
    };
    SbiResponse::with_status(200)
        .with_json_body(&answer)
        .unwrap_or_else(|_| SbiResponse::with_status(500))
}
