//! Service continuity when an element gets another gateway (#3137; TS 23.542 §8.9.2.1.4): the
//! PEMC tells the PIN server that a session of an element goes through another PEGC, and the
//! server tells the application server that subscribed to it (§8.9.2.1.6).

use crate::application_server::{mandatory, read_json, text, with_body};
use crate::context::continuity::GatewayChange;
use crate::context::{pin_self, PinContextError};
use crate::service_switch::{no_pin, MAX_DESCRIPTOR, PIN_SERVER};
use crate::subscriptions::{addresses, Event};
use crate::{caller_supi, notify};
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::server::{send_error, send_forbidden, send_not_found};
use serde_json::json;

fn refusal(pin_id: &str, e: PinContextError) -> Box<SbiResponse> {
    Box::new(match e {
        PinContextError::NotFound => return no_pin(pin_id),
        PinContextError::ElementNotFound => send_not_found(e.detail(), Some(e.cause())),
        PinContextError::PemcRequired => send_forbidden(e.detail(), Some(e.cause())),
        e => send_error(409, "Conflict", e.detail(), Some(e.cause())),
    })
}

/// The request of Table 8.9.3.6-1.
fn update(pin_id: &str, request: &SbiRequest) -> Result<SbiResponse, Box<SbiResponse>> {
    let data = read_json(request)?;
    let change = GatewayChange {
        requester: mandatory(&data, "requesterPineId")?,
        element: mandatory(&data, "pineId")?,
        source: mandatory(&data, "sourcePegcId")?,
        target: mandatory(&data, "targetPegcId")?,
    };
    let application_client = mandatory(&data, "applicationClientId")?;
    let application_server = mandatory(&data, "applicationServerId")?;
    let session = mandatory(&data, "applicationSessionId")?;
    let descriptor = text(&data, "applicationSessionDescriptor", MAX_DESCRIPTOR)?;

    pin_self()
        .read()
        .map_err(|_| PinContextError::NotFound)
        .and_then(|c| c.gateway_change(pin_id, &change, caller_supi(request).as_deref()))
        .map_err(|e| refusal(pin_id, e))?;

    let event = Event::ServiceContinuity;
    for (id, uri) in addresses(event, pin_id, &application_server) {
        let mut told = json!({
            "subscriptionId": id,
            "event": event.name(),
            "requestorId": PIN_SERVER,
            "pinId": pin_id,
            "pineIds": [change.element],
            "pegcId": change.target,
            "applicationClientId": application_client,
            "applicationSessionId": session,
        });
        if let Some(descriptor) = &descriptor {
            told["applicationSessionDescriptor"] = descriptor.as_str().into();
        }
        notify::send(uri, pin_id.to_string(), told);
    }
    let answer = json!({"pinId": pin_id, "pineId": change.element, "pegcId": change.target});
    Ok(with_body(200, &answer))
}

/// POST `/pinapp/v1/pins/{pinId}/service-continuity`.
pub fn handle(pin_id: &str, request: &SbiRequest) -> SbiResponse {
    update(pin_id, request).unwrap_or_else(|refused| *refused)
}
