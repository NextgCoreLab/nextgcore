//! Service switch with the PIN server (#3586; TS 23.542 §8.7.2.1): an application session
//! moves from one element of a PIN to another one. The PEMC configures the switch, and the
//! application server (AS) is told of it. For that the AS subscribes (`subscriptions`).

use crate::application_server::{mandatory, read_json, text, with_body, MAX_ID};
use crate::context::{pin_self, PinContextError, PinElement};
use crate::subscriptions::{addresses, Event};
use crate::{caller_supi, notify};
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::server::{send_error, send_forbidden, send_not_found};
use serde_json::{json, Value};

/// The longest description of the traffic of a session.
pub(crate) const MAX_DESCRIPTOR: usize = 1024;

pub(crate) const PIN_SERVER: &str = "pin-server";

const EVENT: Event = Event::ServiceSwitch;

type Answer = Result<SbiResponse, Box<SbiResponse>>;

pub(crate) fn no_pin(pin_id: &str) -> Box<SbiResponse> {
    Box::new(send_not_found(
        &format!("PIN {pin_id} not found"),
        Some("PIN_NOT_FOUND"),
    ))
}

fn conflict(cause: &str, detail: &str) -> Box<SbiResponse> {
    Box::new(send_error(409, "Conflict", detail, Some(cause)))
}

/// A PIN service switch request (Table 8.7.3.2-1).
struct Switch {
    requester: String,
    application_client: String,
    application_server: String,
    session: String,
    descriptor: Option<String>,
    target: Option<String>,
}

impl Switch {
    fn parse(data: &Value) -> Result<Self, Box<SbiResponse>> {
        Ok(Self {
            requester: mandatory(data, "pinClientId")?,
            application_client: mandatory(data, "applicationClientId")?,
            application_server: mandatory(data, "applicationServerId")?,
            session: mandatory(data, "applicationSessionId")?,
            descriptor: text(data, "applicationSessionDescriptor", MAX_DESCRIPTOR)?,
            target: text(data, "targetPinClientId", MAX_ID)?,
        })
    }

    /// What the PEMC and the AS are both told.
    fn information(&self, pin_id: &str, target: &str) -> Value {
        let mut information = json!({
            "pinId": pin_id,
            "requestorId": PIN_SERVER,
            "applicationClientId": self.application_client,
            "applicationSessionId": self.session,
            "targetPinClientId": target,
        });
        if let Some(descriptor) = &self.descriptor {
            information["applicationSessionDescriptor"] = descriptor.as_str().into();
        }
        information
    }
}

/// The element that the session goes to, and where the PEMC is asked.
fn parties(
    pin_id: &str,
    switch: &Switch,
    caller: Option<&str>,
) -> Result<(String, String), Box<SbiResponse>> {
    let (pin, elements) = {
        let context = pin_self();
        let context = context.read().map_err(|_| no_pin(pin_id))?;
        let pin = context.pin_find(pin_id).ok_or_else(|| no_pin(pin_id))?;
        (pin, context.element_discover(pin_id, None))
    };
    let requester = elements
        .iter()
        .find(|e| e.pin_client_id == switch.requester && e.host_supi.as_deref() == caller);
    if caller.is_none() || requester.is_none() {
        return Err(Box::new(send_forbidden(
            "The PIN client is no element of the caller in this PIN",
            Some("PIN_CLIENT_NOT_ALLOWED"),
        )));
    }
    if !pin.active {
        let e = PinContextError::PinNotActive;
        return Err(conflict(e.cause(), e.detail()));
    }
    let other = |e: &&PinElement| e.pin_client_id != switch.requester && e.is_available();
    let runs_the_client = |e: &&PinElement| e.capabilities.contains(&switch.application_client);
    let mut others = elements.iter().filter(other);
    let target = match &switch.target {
        Some(id) => others.find(|e| e.pin_client_id == *id),
        None => others.find(runs_the_client),
    };
    let target = target.ok_or_else(|| {
        conflict(
            "NO_TARGET",
            "The target is no other available element of the PIN, or none names the \
             application client in its capabilities",
        )
    })?;
    let pemc = elements
        .iter()
        .find(|e| pin.primary_pemc_id.as_ref() == Some(&e.element_id) && e.is_available())
        .and_then(|e| e.notification_uri.clone())
        .ok_or_else(|| {
            conflict(
                "PEMC_NOT_REACHABLE",
                "The PIN has no available PEMC that gave an address",
            )
        })?;
    Ok((target.pin_client_id.clone(), pemc))
}

async fn switch(pin_id: &str, request: &SbiRequest) -> Answer {
    let switch = Switch::parse(&read_json(request)?)?;
    let (target, pemc) = parties(pin_id, &switch, caller_supi(request).as_deref())?;
    // The session stays where it is when its other end does not hear of the switch.
    if addresses(EVENT, pin_id, &switch.application_server).is_empty() {
        return Err(conflict(
            "AS_NOT_SUBSCRIBED",
            "The application server has no subscription to the switches in this PIN",
        ));
    }
    let mut configure = switch.information(pin_id, &target);
    configure["requestType"] = "SERVICE_SWITCH_CONFIGURE".into();
    configure["applicationServerId"] = switch.application_server.as_str().into();
    if !notify::ask(&pemc, pin_id, &configure).await {
        return Err(conflict(
            "SWITCH_REFUSED",
            "The PEMC did not configure the switch",
        ));
    }
    for (id, uri) in addresses(EVENT, pin_id, &switch.application_server) {
        let mut told = switch.information(pin_id, &target);
        told["subscriptionId"] = id.into();
        told["event"] = EVENT.name().into();
        notify::send(uri, pin_id.to_string(), told);
    }
    log::info!("PIN {pin_id}: an application session is switched to another element");
    let mut body = json!({ "pinId": pin_id });
    if switch.target.is_none() {
        body["targetPinClientId"] = target.into();
    }
    Ok(with_body(200, &body))
}

/// POST `/pinapp/v1/pins/{pinId}/service-switch`.
pub async fn handle(pin_id: &str, request: &SbiRequest) -> SbiResponse {
    switch(pin_id, request)
        .await
        .unwrap_or_else(|refused| *refused)
}
