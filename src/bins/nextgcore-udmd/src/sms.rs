//! Where a short message for a UE goes (#3865): the routing information for the SMSF that
//! holds the message (TS 29.503 §5.3.2.13), and the SMSF that the UE is registered at, for
//! the AMF (TS 29.503 §5.2.2.2.12).
//!
//! The service data itself, `sms-data` and `sms-mng-data`, is the UDR's and is relayed.

use nextgcore_sbi::log_redact::log_ue;
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::types::NfType;
use nextgcore_sbi::{owner_binding, server};
use serde_json::{json, Value};

use crate::app::{send_problem, subscriber_is_known};
use crate::uecm::{members, read_context_resource, UdrClient, UecmAccess};

/// What others are told of the registration of an SMSF. Its callback URI stays here.
const ADDRESS: [&str; 6] = [
    "smsfInstanceId",
    "smsfSetId",
    "plmnId",
    "smsfMAPAddress",
    "smsfDiameterAddress",
    "smsfSbiSupInd",
];

fn answer(body: &Value) -> SbiResponse {
    SbiResponse::with_status(200)
        .with_json_body(body)
        .unwrap_or_else(|_| server::send_internal_error("serialize failed"))
}

/// The `names` of the SMSF registrations of `supi`: over 3GPP access, and over the other.
async fn registrations(supi: &str, names: &[&str]) -> Result<[Option<Value>; 2], SbiResponse> {
    let read =
        |access: UecmAccess| read_context_resource(supi, &UdrClient::Live, access.smsf_resource());
    let three_gpp = read(UecmAccess::ThreeGpp).await?;
    let other = read(UecmAccess::Non3Gpp).await?;
    Ok([three_gpp, other].map(|stored| stored.map(|doc| members(&doc, names))))
}

/// An object of those that are there, by their `names`.
fn by_name(names: [&str; 2], registrations: [Option<Value>; 2]) -> Value {
    let there = names.into_iter().zip(registrations);
    there
        .filter_map(|(name, registration)| Some((name.to_string(), registration?)))
        .collect::<serde_json::Map<_, _>>()
        .into()
}

/// `GET /nudm-sdm/v2/{supi}/ue-context-in-smsf-data` (TS 29.503 §5.2.2.2.12): the
/// `UeContextInSmsfData`. It is empty for a UE without an SMSF, and 404 for a subscriber
/// that the UDR does not hold.
pub(crate) async fn handle_get_ue_context_in_smsf_data(supi: &str) -> SbiResponse {
    log::info!("Get UE context in SMSF data: {}", log_ue(supi));
    let found = match registrations(supi, &["smsfInstanceId", "plmnId", "smsfSetId"]).await {
        Ok(found) => found,
        Err(unavailable) => return unavailable,
    };
    if found.iter().all(Option::is_none) {
        if let Err(refused) = subscriber_is_known(supi).await {
            return refused;
        }
    }
    answer(&by_name(
        ["smsfInfo3GppAccess", "smsfInfoNon3GppAccess"],
        found,
    ))
}

/// The 403 for a caller that is neither an SMSF nor an HSS, or `None` to go on. Where a
/// subscriber is registered is not for the other consumers of Nudm_UECM. The SMS-GMSC, which
/// TS 29.503 names too, is not an NF that this core has.
async fn not_for_the_caller(request: &SbiRequest) -> Option<SbiResponse> {
    let what = "routing information for SM";
    let refused = owner_binding::nf_type_refusal(request, NfType::Smsf, what).await?;
    let hss = owner_binding::nf_type_refusal(request, NfType::Hss, what).await;
    hss.map(|_| refused)
}

/// The SUPI of `ue_id`, a SUPI or a GPSI.
async fn supi_of(ue_id: &str) -> Result<String, SbiResponse> {
    if !ue_id.starts_with("msisdn-") && !ue_id.starts_with("extid-") {
        return Ok(ue_id.to_string());
    }
    let translated = SbiRequest::get("");
    let translated = crate::app::handle_id_translation_result(ue_id, &translated).await;
    if translated.status != 200 {
        return Err(translated);
    }
    let body = translated.http.content.as_deref().unwrap_or_default();
    let body: Value = serde_json::from_str(body).unwrap_or_default();
    let supi = body["supi"].as_str().map(str::to_string);
    supi.ok_or_else(|| send_problem(404, "USER_NOT_FOUND", "no SUPI for this GPSI"))
}

/// The 403 when `supi` may not receive short messages, and 404 for an unknown subscriber.
async fn may_receive(supi: &str) -> Result<(), SbiResponse> {
    let read = crate::udm_nudr_dr_send_provisioned_data_get(supi, "sms-mng-data", 0, 0).await;
    let resp = read.map_err(|e| {
        let ue = log_ue(supi);
        log::warn!("[{ue}] UDR sms-mng-data query failed: {e}");
        crate::upstream::failed("UDR", None)
    })?;
    let body = resp.http.content.as_deref().unwrap_or_default();
    let body: Option<Value> = serde_json::from_str(body).ok();
    let sms = match (resp.status, body) {
        (200, Some(sms)) => sms,
        (404, Some(problem)) if problem["cause"] == "USER_NOT_FOUND" => {
            return Err(send_problem(404, "USER_NOT_FOUND", "no such subscriber"));
        }
        // No such data: no SMS.
        (404, _) => json!({}),
        (status, _) => return Err(crate::upstream::failed("UDR", Some(status))),
    };
    if sms["mtSmsSubscribed"] != true {
        let detail = "the subscriber has no SMS to receive";
        return Err(send_problem(403, "SERVICE_NOT_PROVISIONED", detail));
    }
    if sms["mtSmsBarringAll"] == true {
        let detail = "receiving SMS is barred";
        return Err(send_problem(403, "SERVICE_NOT_ALLOWED", detail));
    }
    Ok(())
}

/// `POST /nudm-uecm/v1/{ueId}/registrations/send-routing-info-sm` (TS 29.503 §5.3.2.13.2):
/// the SMSFs that the receiver of a short message is registered at. That the subscriber
/// cannot receive goes before that there is no SMSF. An IP-SM-GW is not told.
pub(crate) async fn handle_send_routing_info(ue_id: &str, request: &SbiRequest) -> SbiResponse {
    log::info!("Send routing info for SM: {}", log_ue(ue_id));
    if let Some(refused) = not_for_the_caller(request).await {
        return refused;
    }
    match crate::app::parse_request_json(request) {
        Ok(body) if body.is_object() => {}
        Ok(_) => {
            return server::send_bad_request(
                "RoutingInfoSmRequest is an object",
                Some("INVALID_MSG_FORMAT"),
            )
        }
        Err(refused) => return *refused,
    }
    routing_info(ue_id).await.unwrap_or_else(|refused| refused)
}

async fn routing_info(ue_id: &str) -> Result<SbiResponse, SbiResponse> {
    let supi = supi_of(ue_id).await?;
    may_receive(&supi).await?;
    let found = registrations(&supi, &ADDRESS).await?;
    if found.iter().all(Option::is_none) {
        let detail = "the UE is registered at no SMSF";
        return Err(send_problem(404, "ABSENT_SUBSCRIBER_SM", detail));
    }
    let mut info = by_name(["smsf3Gpp", "smsfNon3Gpp"], found);
    info["supi"] = json!(supi);
    Ok(answer(&info))
}
