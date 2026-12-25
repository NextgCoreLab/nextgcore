//! The PINE update registration request over HTTP (#3372; TS 23.542 §8.4.2.2.7).

use crate::context::registration::ElementChange;
use crate::context::{pin_self, PinContextError};
use crate::{bad_member, caller_supi, element_json, notification_uri, send_pin_forbidden};
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::server::{send_bad_request, send_not_found};
use serde_json::Value;

const MAX_TEXT: usize = 256;
const MAX_CAPABILITIES: usize = 64;
/// What an update can name. The type, the host and the identifiers do not change.
const MEMBERS: [&str; 7] = [
    "pineAddress",
    "port",
    "macAddress",
    "vendorName",
    "deviceDescription",
    "capabilities",
    "notificationUri",
];

fn short(value: &Value) -> Option<String> {
    let text = value.as_str()?.trim();
    (!text.is_empty() && text.len() <= MAX_TEXT).then(|| text.to_string())
}

fn parse(data: &Value) -> Result<ElementChange, Box<SbiResponse>> {
    let given = data.as_object().into_iter().flat_map(|o| o.keys());
    let (mut known, mut other) = (0, None);
    for name in given {
        match MEMBERS.contains(&name.as_str()) {
            true => known += 1,
            false => other = Some(name),
        }
    }
    if let Some(name) = other {
        return Err(bad_member(name, "a member that an update can change"));
    }
    if known == 0 {
        return Err(Box::new(send_bad_request(
            "The update changes nothing",
            Some("MANDATORY_IE_MISSING"),
        )));
    }
    let text = |name: &str| match data.get(name) {
        None => Ok(None),
        Some(Value::Null) => Ok(Some(None)),
        Some(v) => short(v)
            .map(|text| Some(Some(text)))
            .ok_or_else(|| bad_member(name, "a string of 1 to 256 bytes")),
    };
    let pine_address = match data.get("pineAddress") {
        None => None,
        Some(v) => Some(short(v).ok_or_else(|| bad_member("pineAddress", "an address"))?),
    };
    let port = match data.get("port") {
        None => None,
        Some(v) => Some(
            v.as_u64()
                .and_then(|p| u16::try_from(p).ok())
                .filter(|p| *p != 0)
                .ok_or_else(|| bad_member("port", "a port number"))?,
        ),
    };
    let capabilities = match data.get("capabilities") {
        None => None,
        Some(Value::Null) => Some(Vec::new()),
        Some(v) => Some(
            v.as_array()
                .filter(|all| all.len() <= MAX_CAPABILITIES)
                .and_then(|all| all.iter().map(short).collect())
                .ok_or_else(|| bad_member("capabilities", "an array of at most 64 strings"))?,
        ),
    };
    Ok(ElementChange {
        pine_address,
        port,
        mac_address: text("macAddress")?,
        vendor_name: text("vendorName")?,
        device_description: text("deviceDescription")?,
        capabilities,
        notification_uri: notification_uri(data)?,
    })
}

/// PATCH `/pinapp/v1/pins/{pinId}/elements/{elementId}`, with a merge patch.
pub async fn handle(pin_id: &str, element_id: &str, request: &SbiRequest) -> SbiResponse {
    let Some(content) = &request.http.content else {
        return send_bad_request("Missing request body", Some("MISSING_BODY"));
    };
    let change = match serde_json::from_str::<Value>(content) {
        Ok(data) => match parse(&data) {
            Ok(change) => change,
            Err(refused) => return *refused,
        },
        Err(e) => return send_bad_request(&format!("Invalid JSON: {e}"), Some("INVALID_JSON")),
    };
    let caller = caller_supi(request);
    let updated = pin_self()
        .read()
        .map_err(|_| PinContextError::NotFound)
        .and_then(|c| c.element_update(pin_id, element_id, change, caller.as_deref()));
    match updated {
        Ok(element) => SbiResponse::with_status(200)
            .with_json_body(&element_json(&element))
            .unwrap_or_else(|_| SbiResponse::with_status(200)),
        Err(e @ PinContextError::PemcRequiresOwner) => {
            send_pin_forbidden(&e, "urn:nextgcore:pin:element-authorization-failed")
        }
        Err(_) => send_not_found(
            &format!("Element {element_id} not found"),
            Some("ELEMENT_NOT_FOUND"),
        ),
    }
}
