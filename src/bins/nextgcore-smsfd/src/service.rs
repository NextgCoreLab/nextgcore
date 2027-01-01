//! The routes of Nsmsf_SMService (TS 29.540 V20.1.0, `nsmsf-sms/v2`) and what each request
//! must carry. No text, no octet of a message and no subscriber identifier goes into a log
//! line or an error text.

use crate::callback::{self, About};
use crate::operations::{Activated, Deactivation, NotActivated, NotDeactivated, Smsf};
use crate::relay::NoContext;
use bytes::Bytes;
use nextgcore_sbi::constants::content_type::APPLICATION_JSON;
use nextgcore_sbi::constants::custom_header::SENDER_TIMESTAMP;
use nextgcore_sbi::datetime::origination_timestamp_to_epoch_ms;
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::owner_binding;
use nextgcore_sbi::server::{
    send_bad_request, send_error, send_forbidden, send_method_not_allowed_with_allow,
    send_not_found, send_service_unavailable,
};
use nextgcore_sbi::types::NfType;
use nextgcore_sbi::uri_encode::{decode_query_value, encode_query_value};
use serde_json::{json, Map, Value};
use std::sync::Arc;

pub const API: &str = "nsmsf-sms";
pub const API_VERSION: &str = "v2";
/// `info.version` of the OpenAPI file of TS 29.540 V20.1.0.
pub const API_FULL_VERSION: &str = "2.5.0-alpha.2";

/// The binary part of a message (TS 29.540 §6.1.6.4).
const CONTENT_SMS: &str = "application/vnd.3gpp.sms";
/// The shortest CP message, a CP-ACK: protocol discriminator with transaction identifier,
/// and message type (TS 24.011 §7.2.2).
const SHORTEST_CP_MESSAGE: usize = 2;

const MISSING: &str = "MANDATORY_IE_MISSING";
const INCORRECT: &str = "MANDATORY_IE_INCORRECT";
const OPTIONAL_INCORRECT: &str = "OPTIONAL_IE_INCORRECT";

type Refused = Box<SbiResponse>;

fn bad(detail: &str, cause: &str) -> Refused {
    Box::new(send_bad_request(detail, Some(cause)))
}

/// An operation or a part of one that this SMSF does not have (TS 29.500 §5.2.7.2).
fn not_built(what: &str) -> SbiResponse {
    let detail = format!("this SMSF does not support {what}");
    send_error(501, "Not Implemented", &detail, Some("NOT_IMPLEMENTED"))
}

/// What a request to this service asks for.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
enum Operation {
    Activate,
    Deactivate,
    Update,
    UplinkSms,
    MtSms,
}

impl Operation {
    fn name(self) -> &'static str {
        match self {
            Self::Activate => "Nsmsf_SMService_Activate",
            Self::Deactivate => "Nsmsf_SMService_Deactivate",
            Self::Update => "the update of a UE context for SMS",
            Self::UplinkSms => "Nsmsf_SMService_UplinkSMS",
            Self::MtSms => "Nsmsf_SMService_MtForwardSm",
        }
    }
}

/// The operation and the `{supi}` of a request (TS 29.540 table 6.1.3.1-1).
fn route(method: &str, uri: &str) -> Result<(Operation, String), Refused> {
    let path = uri.split('?').next().unwrap_or(uri);
    let parts: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    let refuse = |resource: &str, allowed: &[&str]| {
        let answer = send_method_not_allowed_with_allow(method, resource, allowed);
        Err(Box::new(answer))
    };
    let (operation, supi) = match parts.as_slice() {
        [API, API_VERSION, "ue-contexts", supi] => match method {
            "PUT" => (Operation::Activate, supi),
            "PATCH" => (Operation::Update, supi),
            "DELETE" => (Operation::Deactivate, supi),
            _ => return refuse("ue-contexts/{supi}", &["PUT", "PATCH", "DELETE"]),
        },
        [API, API_VERSION, "ue-contexts", supi, "sendsms"] => match method {
            "POST" => (Operation::UplinkSms, supi),
            _ => return refuse("ue-contexts/{supi}/sendsms", &["POST"]),
        },
        [API, API_VERSION, "ue-contexts", supi, "send-mt-sms"] => match method {
            "POST" => (Operation::MtSms, supi),
            _ => return refuse("ue-contexts/{supi}/send-mt-sms", &["POST"]),
        },
        // The URI is not repeated: it can have the identity of a subscriber in it.
        _ => {
            return Err(Box::new(send_not_found(
                "this SMSF has no such resource",
                Some("RESOURCE_URI_NOT_FOUND"),
            )))
        }
    };
    let supi = decode_query_value(supi);
    if !is_supi(&supi) {
        return Err(Box::new(send_not_found(
            "the {supi} of the path is not a SUPI",
            Some("USER_NOT_FOUND"),
        )));
    }
    Ok((operation, supi))
}

fn digits(s: &str, count: std::ops::RangeInclusive<usize>) -> bool {
    count.contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit())
}

/// A SUPI of the forms that this core has: an IMSI, or a network specific identifier
/// (TS 29.571 §5.3.2).
fn is_supi(s: &str) -> bool {
    match s.split_once('-') {
        Some(("imsi", imsi)) => digits(imsi, 5..=15),
        Some(("nai", nai)) => !nai.is_empty() && !nai.chars().any(char::is_control),
        _ => false,
    }
}

/// TS 29.571 §5.3.2: `msisdn-` with 5 to 15 digits, or an external identifier.
fn is_gpsi(s: &str) -> bool {
    match s.split_once('-') {
        Some(("msisdn", number)) => digits(number, 5..=15),
        Some(("extid", id)) => id
            .split_once('@')
            .is_some_and(|(user, domain)| !user.is_empty() && !domain.is_empty()),
        _ => false,
    }
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Access {
    ThreeGpp,
    Non3Gpp,
}

impl Access {
    fn parse(s: &str) -> Option<Self> {
        match s {
            "3GPP_ACCESS" => Some(Self::ThreeGpp),
            "NON_3GPP_ACCESS" => Some(Self::Non3Gpp),
            _ => None,
        }
    }
}

/// The JSON body, or the JSON part of a multipart body.
fn json_body(request: &SbiRequest) -> Result<Map<String, Value>, Refused> {
    let text = request.http.content.as_deref().unwrap_or_default();
    match serde_json::from_str(text) {
        Ok(Value::Object(body)) => Ok(body),
        _ => Err(bad("the body is not a JSON object", "INVALID_MSG_FORMAT")),
    }
}

fn required<'a>(body: &'a Map<String, Value>, name: &str) -> Result<&'a str, Refused> {
    match body.get(name) {
        None => Err(bad(&format!("{name} is missing"), MISSING)),
        Some(Value::String(s)) if !s.is_empty() => Ok(s),
        Some(_) => Err(bad(
            &format!("{name} is not a string with content"),
            INCORRECT,
        )),
    }
}

fn optional<'a>(body: &'a Map<String, Value>, name: &str) -> Result<Option<&'a str>, Refused> {
    match body.get(name) {
        None => Ok(None),
        Some(Value::String(s)) if !s.is_empty() => Ok(Some(s)),
        Some(_) => {
            let detail = format!("{name} is not a string with content");
            Err(bad(&detail, OPTIONAL_INCORRECT))
        }
    }
}

fn access(name: &str, value: &str, cause: &str) -> Result<Access, Refused> {
    Access::parse(value).ok_or_else(|| bad(&format!("{name} is not an AccessType"), cause))
}

fn gpsi(body: &Map<String, Value>) -> Result<Option<String>, Refused> {
    match optional(body, "gpsi")? {
        Some(g) if !is_gpsi(g) => Err(bad("gpsi is not a Gpsi", OPTIONAL_INCORRECT)),
        g => Ok(g.map(str::to_string)),
    }
}

/// A `UeSmsContextData` that passed its checks (TS 29.540 §6.1.6.2.2).
pub struct Activation {
    pub supi: String,
    pub gpsi: Option<String>,
    pub amf_id: String,
    pub access: Access,
    pub additional_access: Option<Access>,
    /// When the AMF sent it, by its clock, in ms since the epoch.
    pub sent: Option<i64>,
}

/// `3gpp-Sbi-Sender-Timestamp` (TS 29.500 §5.2.3.2.2). One that cannot be read is none.
fn sent(request: &SbiRequest) -> Option<i64> {
    origination_timestamp_to_epoch_ms(request.http.get_header(SENDER_TIMESTAMP)?)
}

fn activation(supi: String, request: &SbiRequest) -> Result<Activation, Refused> {
    let body = json_body(request)?;
    if required(&body, "supi")? != supi {
        return Err(bad("supi is not the one of the path", INCORRECT));
    }
    let amf_id = required(&body, "amfId")?.to_string();
    let first = access("accessType", required(&body, "accessType")?, INCORRECT)?;
    let additional = optional(&body, "additionalAccessType")?
        .map(|a| access("additionalAccessType", a, OPTIONAL_INCORRECT))
        .transpose()?;
    if additional == Some(first) {
        let detail = "additionalAccessType is the same as accessType";
        return Err(bad(detail, OPTIONAL_INCORRECT));
    }
    optional(&body, "ratType")?;
    // TS 29.540 table 6.1.6.2.2-1.
    if optional(&body, "additionalRatType")?.is_some() && additional.is_none() {
        let detail = "additionalRatType without additionalAccessType";
        return Err(bad(detail, OPTIONAL_INCORRECT));
    }
    match body.get("guamis") {
        None => {}
        Some(Value::Array(g)) if !g.is_empty() && g.iter().all(Value::is_object) => {}
        Some(_) => return Err(bad("guamis is not a list of Guami", OPTIONAL_INCORRECT)),
    }
    Ok(Activation {
        gpsi: gpsi(&body)?,
        supi,
        amf_id,
        access: first,
        additional_access: additional,
        sent: sent(request),
    })
}

/// A `SmsRecordData` with its message (TS 29.540 §6.1.6.2.3).
pub struct UplinkSms {
    pub supi: String,
    pub record_id: String,
    pub gpsi: Option<String>,
    pub access: Option<Access>,
    /// The CP message of the UE.
    pub message: Bytes,
}

fn uplink_sms(supi: String, request: &SbiRequest) -> Result<UplinkSms, Refused> {
    let body = json_body(request)?;
    let record_id = required(&body, "smsRecordId")?.to_string();
    let content_id = match body.get("smsPayload") {
        None => return Err(bad("smsPayload is missing", MISSING)),
        Some(reference) => reference
            .get("contentId")
            .and_then(Value::as_str)
            .filter(|c| !c.is_empty())
            .ok_or_else(|| bad("smsPayload is not a RefToBinaryData", INCORRECT))?,
    };
    let part = request.http.parts.iter().find(|p| {
        let id = p.content_id.as_deref().unwrap_or_default();
        id.trim_matches(|c| c == '<' || c == '>') == content_id
    });
    let Some(part) = part else {
        let detail = "the body has no part that smsPayload names";
        return Err(bad(detail, "SMS_PAYLOAD_MISSING"));
    };
    let media_type = part.content_type.as_deref().unwrap_or_default();
    let media_type = media_type.split(';').next().unwrap_or_default().trim();
    if !media_type.eq_ignore_ascii_case(CONTENT_SMS) {
        let detail = format!("the part with the message is not {CONTENT_SMS}");
        return Err(bad(&detail, "SMS_PAYLOAD_ERROR"));
    }
    if part.data.len() < SHORTEST_CP_MESSAGE {
        let detail = "the message is shorter than a CP message";
        return Err(bad(detail, "SMS_PAYLOAD_ERROR"));
    }
    Ok(UplinkSms {
        supi,
        record_id,
        gpsi: gpsi(&body)?,
        access: optional(&body, "accessType")?
            .map(|a| access("accessType", a, OPTIONAL_INCORRECT))
            .transpose()?,
        message: part.data.clone(),
    })
}

/// The verified identity of the sender. Under the `production` profile it must have one.
fn caller(
    request: &SbiRequest,
    operation: Operation,
    production: bool,
) -> Result<Option<String>, Refused> {
    let refuse = |why: &str| {
        let detail = format!("{}: {why}", operation.name());
        Err(Box::new(send_forbidden(&detail, None)))
    };
    match owner_binding::verified_consumer_id_with(request, production) {
        Ok(None) if production => refuse("the requester has no verified identity"),
        Ok(caller) => Ok(caller),
        Err(why) => refuse(&why),
    }
}

pub async fn handle(smsf: Arc<Smsf>, request: SbiRequest) -> SbiResponse {
    answer(&smsf, &request, owner_binding::identity_required())
        .await
        .unwrap_or_else(|refused| *refused)
}

async fn answer(
    smsf: &Arc<Smsf>,
    request: &SbiRequest,
    production: bool,
) -> Result<SbiResponse, Refused> {
    if let Some(named) = callback_of(&request.header.uri) {
        return notified(smsf, request, named).await;
    }
    let (operation, supi) = route(request.header.method.as_str(), &request.header.uri)?;
    if operation == Operation::MtSms {
        return Ok(not_built(operation.name()));
    }
    // TS 29.540 §5.2.1: the AMF is the consumer of the other operations.
    let refusal =
        owner_binding::nf_type_refusal_with(request, NfType::Amf, operation.name(), production);
    if let Some(refusal) = refusal.await {
        return Err(Box::new(refusal));
    }
    match operation {
        Operation::Activate => {
            let wanted = activation(supi, request)?;
            // Messages for the UE go to the AMF that is named.
            let caller = caller(request, operation, production)?;
            if caller.is_some_and(|c| !owner_binding::same_nf_instance_id(&c, &wanted.amf_id)) {
                let detail = format!("{}: amfId is not the requester", operation.name());
                return Err(Box::new(send_forbidden(&detail, None)));
            }
            Ok(activate(smsf, wanted).await)
        }
        Operation::Deactivate => {
            let asked = Deactivation {
                supi,
                amf_id: caller(request, operation, production)?,
                sent: sent(request),
                if_match: request.http.get_header("If-Match").cloned(),
            };
            Ok(deactivate(smsf, asked).await)
        }
        Operation::UplinkSms => {
            let caller = caller(request, operation, production)?;
            Ok(uplink(smsf, uplink_sms(supi, request)?, caller.as_deref()))
        }
        Operation::Update | Operation::MtSms => Ok(not_built(operation.name())),
    }
}

async fn activate(smsf: &Arc<Smsf>, wanted: Activation) -> SbiResponse {
    if wanted.access == Access::Non3Gpp || wanted.additional_access.is_some() {
        return not_built("SMS over non-3GPP access");
    }
    let Activation { supi, amf_id, .. } = &wanted;
    let mut body = json!({"supi": supi, "amfId": amf_id, "accessType": "3GPP_ACCESS"});
    if let Some(gpsi) = &wanted.gpsi {
        body["gpsi"] = json!(gpsi);
    }
    let supi = encode_query_value(supi);
    let location = format!(
        "{}/{API}/{API_VERSION}/ue-contexts/{supi}",
        smsf.udm.api_root
    );
    match smsf.activate(wanted).await {
        Ok(Activated::Created { etag }) => SbiResponse::with_status(201)
            .with_header("Location", location)
            .with_header("ETag", etag)
            .with_body(body.to_string(), APPLICATION_JSON),
        Ok(Activated::Updated { etag }) => SbiResponse::with_status(204).with_header("ETag", etag),
        Err(NotActivated::TimedOut) => send_error(
            504,
            "Gateway Timeout",
            "the requester has sent a later request for this UE",
            Some("TIMED_OUT_REQUEST"),
        ),
        Err(NotActivated::UnknownUser) => {
            send_not_found("the UDM does not know the UE", Some("USER_NOT_FOUND"))
        }
        Err(NotActivated::NotAllowed) => send_forbidden(
            "the UE has no subscription to SMS",
            Some("SERVICE_NOT_ALLOWED"),
        ),
        Err(NotActivated::Unavailable) => send_service_unavailable("SMS cannot be activated now"),
    }
}

async fn deactivate(smsf: &Arc<Smsf>, asked: Deactivation) -> SbiResponse {
    match smsf.deactivate(asked).await {
        Ok(()) => SbiResponse::with_status(204),
        Err(NotDeactivated::NoContext) => send_not_found(
            "the requester has no UE context for SMS here",
            Some("CONTEXT_NOT_FOUND"),
        ),
        Err(NotDeactivated::Changed) => send_error(
            412,
            "Precondition Failed",
            "the UE context for SMS has another entity tag",
            None,
        ),
        Err(NotDeactivated::NotKept) => send_service_unavailable("SMS cannot be deactivated now"),
    }
}

fn uplink(smsf: &Arc<Smsf>, sms: UplinkSms, caller: Option<&str>) -> SbiResponse {
    if sms.access == Some(Access::Non3Gpp) {
        return not_built("SMS over non-3GPP access");
    }
    let taken = json!({
        "smsRecordId": sms.record_id,
        "deliveryStatus": "SMS_DELIVERY_SMSF_ACCEPTED",
    });
    match smsf.uplink(sms, caller) {
        Ok(()) => SbiResponse::ok().with_body(taken.to_string(), APPLICATION_JSON),
        Err(NoContext) => send_not_found(
            "the requester has no UE context for SMS here",
            Some("CONTEXT_NOT_FOUND"),
        ),
    }
}

/// What a notification URI is about, its reference and its token.
fn callback_of(uri: &str) -> Option<(About, &str, &str)> {
    let path = uri.split('?').next()?.trim_start_matches('/');
    match path.split('/').collect::<Vec<_>>().as_slice() {
        [callback::API, "v1", reference, segment, token] => {
            Some((About::of_segment(segment)?, reference, token))
        }
        _ => None,
    }
}

/// Whether a report of the UDM or of the AMF says that the UE can be reached. The UDM has a
/// list of `MonitoringReport` (TS 29.503 §6.4.5.2), this UDM in a `reportList`. The AMF has an
/// `AmfEventNotification`, whose reports can name another state (TS 29.518 §6.2.6.2.5).
fn is_reachable(text: &str) -> Result<bool, Refused> {
    let body: Value = serde_json::from_str(text)
        .map_err(|_| bad("the body is not in JSON", "INVALID_MSG_FORMAT"))?;
    let Some(reports) = body.as_array().or_else(|| body["reportList"].as_array()) else {
        return Err(bad("the body has no list of reports", MISSING));
    };
    let can = |report: &Value| report.get("reachability").is_none_or(|r| r == "REACHABLE");
    Ok(reports.iter().any(can))
}

/// A notification of the UDM or the AMF. Of a change only that there is one is taken from it:
/// the data are read again.
async fn notified(
    smsf: &Arc<Smsf>,
    request: &SbiRequest,
    (about, reference, token): (About, &str, &str),
) -> Result<SbiResponse, Refused> {
    if request.header.method != "POST" {
        let refused =
            send_method_not_allowed_with_allow(&request.header.method, "the callback", &["POST"]);
        return Err(Box::new(refused));
    }
    let text = request.http.content.as_deref().unwrap_or_default();
    let is_reachable = match about {
        About::Reachability => is_reachable(text)?,
        About::Data
            if json_body(request)?
                .get("notifyItems")
                .is_some_and(Value::is_array) =>
        {
            false
        }
        About::Data => return Err(bad("notifyItems is missing or no list", MISSING)),
    };
    let Some(supi) = smsf.subscriber_of(about, reference, token) else {
        let detail = "this SMSF has no such subscription";
        return Err(Box::new(send_not_found(detail, Some("CONTEXT_NOT_FOUND"))));
    };
    if about == About::Reachability {
        if is_reachable {
            smsf.is_back(&supi);
        }
        return Ok(SbiResponse::with_status(204));
    }
    Ok(match smsf.follow_change(supi).await {
        true => SbiResponse::with_status(204),
        false => send_service_unavailable("the changed data cannot be read now"),
    })
}

#[cfg(test)]
#[path = "service_tests.rs"]
mod tests;
