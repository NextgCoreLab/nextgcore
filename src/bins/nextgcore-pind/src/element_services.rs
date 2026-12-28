//! The services of an element over HTTP (#3731; TS 23.542 §8.5.11): a PEMC tells the PIN
//! server which ones an element of its PIN offers, and which ones it takes back.

use crate::application_server::{mandatory, missing, read_json, with_body, MAX_ID};
use crate::context::services::{ElementService, ServiceChange, MAX_SERVICES};
use crate::context::{now_epoch_secs, pin_self, PinContextError, PinElement};
use crate::service_switch::no_pin;
use crate::{bad_member, caller_supi, send_pin_forbidden};
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::server::{send_error, send_forbidden, send_not_found};
use serde_json::{json, Value};
use std::collections::HashSet;

/// The services of an element, as they are shown with it.
pub fn services_json(element: &PinElement) -> Vec<Value> {
    let services = element.services_at(now_epoch_secs());
    services
        .map(|s| {
            json!({
                "serviceId": s.service_id,
                "serviceType": s.service_type,
                "serviceDescription": s.description,
                "validityEndTime": s.valid_until,
            })
        })
        .collect()
}

/// An optional text that people read.
fn words(data: &Value, name: &str) -> Result<Option<String>, Box<SbiResponse>> {
    match data.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty() && s.len() <= MAX_ID && !s.contains(char::is_control))
            .map(|s| Some(s.to_string()))
            .ok_or_else(|| bad_member(name, "a line of 1 to 256 bytes")),
    }
}

fn service(data: &Value, now: u64) -> Result<ElementService, Box<SbiResponse>> {
    let valid_until = match data.get("validityDuration") {
        None | Some(Value::Null) => None,
        Some(v) => Some(
            v.as_u64()
                .filter(|seconds| *seconds > 0)
                .map(|seconds| now.saturating_add(seconds))
                .ok_or_else(|| bad_member("validityDuration", "a positive number of seconds"))?,
        ),
    };
    Ok(ElementService {
        service_id: mandatory(data, "serviceId")?,
        service_type: words(data, "serviceType")?,
        description: words(data, "serviceDescription")?,
        valid_until,
    })
}

/// The list of services of Tables 8.5.11.3.2-1 and 8.5.11.3.4-1.
fn read(request: &SbiRequest, now: u64) -> Result<Vec<ElementService>, Box<SbiResponse>> {
    let data = read_json(request)?;
    let list = data.get("services").ok_or_else(|| missing("services"))?;
    let list = list
        .as_array()
        .filter(|all| (1..=MAX_SERVICES).contains(&all.len()))
        .ok_or_else(|| bad_member("services", "an array of 1 to 64 services"))?;
    let services: Vec<_> = list
        .iter()
        .map(|s| service(s, now))
        .collect::<Result<_, _>>()?;
    let mut seen = HashSet::new();
    if !services.iter().all(|s| seen.insert(&s.service_id)) {
        return Err(bad_member(
            "services",
            "an array that names each service once",
        ));
    }
    Ok(services)
}

fn refusal(pin_id: &str, e: PinContextError) -> Box<SbiResponse> {
    Box::new(match e {
        PinContextError::NotFound => return no_pin(pin_id),
        PinContextError::ElementNotFound => send_not_found(e.detail(), Some(e.cause())),
        PinContextError::MaxServicesReached => send_forbidden(e.detail(), Some(e.cause())),
        PinContextError::PemcRequiresOwner => {
            send_pin_forbidden(&e, "urn:nextgcore:pin:element-authorization-failed")
        }
        e => send_error(409, "Conflict", e.detail(), Some(e.cause())),
    })
}

fn change(
    pin_id: &str,
    element_id: &str,
    request: &SbiRequest,
    register: bool,
) -> Result<SbiResponse, Box<SbiResponse>> {
    let now = now_epoch_secs();
    let services = read(request, now)?;
    let change = match register {
        true => ServiceChange::Register(services),
        false => ServiceChange::Deregister(services.into_iter().map(|s| s.service_id).collect()),
    };
    let caller = caller_supi(request);
    let element = pin_self()
        .read()
        .map_err(|_| PinContextError::NotFound)
        .and_then(|c| c.services_change(pin_id, element_id, change, caller.as_deref(), now))
        .map_err(|e| refusal(pin_id, e))?;
    let answer = json!({
        "pinId": pin_id,
        "elementId": element_id,
        "services": services_json(&element),
    });
    Ok(with_body(200, &answer))
}

/// POST `/pinapp/v1/pins/{pinId}/elements/{elementId}/services`.
pub fn register(pin_id: &str, element_id: &str, request: &SbiRequest) -> SbiResponse {
    change(pin_id, element_id, request, true).unwrap_or_else(|refused| *refused)
}

/// POST `/pinapp/v1/pins/{pinId}/elements/{elementId}/services/deregistration`.
pub fn deregister(pin_id: &str, element_id: &str, request: &SbiRequest) -> SbiResponse {
    change(pin_id, element_id, request, false).unwrap_or_else(|refused| *refused)
}
