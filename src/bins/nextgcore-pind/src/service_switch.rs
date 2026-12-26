//! Service switch with the PIN server (#3586; TS 23.542 §8.7.2.1): an application session
//! moves from one element of a PIN to another one. The PEMC configures the switch, and the
//! application server (AS) is told of it. For that the AS subscribes (§8.7.2.1.4).

use crate::application_server::{
    granted, missing, not_allowed, read_json, text, with_body, with_registry,
};
use crate::context::{now_epoch_secs, pin_self, PinContextError, PinElement};
use crate::{bad_member, caller_supi, notification_uri, notify};
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::server::{send_error, send_forbidden, send_method_not_allowed, send_not_found};
use serde_json::{json, Value};

/// The most subscriptions of one AS.
const MAX_PER_AS: usize = 256;
/// The longest identifier, and description of the traffic of a session.
const MAX_ID: usize = 256;
const MAX_DESCRIPTOR: usize = 1024;

/// The event type of Table 8.7.3.10-1.
const SERVICE_SWITCH: &str = "SERVICE_SWITCH";
const PIN_SERVER: &str = "pin-server";

type Answer = Result<SbiResponse, Box<SbiResponse>>;

/// The subscription of an AS to the switches in a PIN.
#[derive(Debug, Clone)]
pub(crate) struct Subscription {
    as_id: String,
    pin_id: String,
    notification_uri: String,
    /// Epoch seconds.
    pub(crate) expires_at: u64,
}

fn mandatory(data: &Value, name: &str) -> Result<String, Box<SbiResponse>> {
    text(data, name, MAX_ID)?.ok_or_else(|| missing(name))
}

fn no_pin(pin_id: &str) -> Box<SbiResponse> {
    Box::new(send_not_found(
        &format!("PIN {pin_id} not found"),
        Some("PIN_NOT_FOUND"),
    ))
}

fn conflict(cause: &str, detail: &str) -> Box<SbiResponse> {
    Box::new(send_error(409, "Conflict", detail, Some(cause)))
}

fn pin_exists(pin_id: &str) -> bool {
    pin_self()
        .read()
        .is_ok_and(|c| c.pin_find(pin_id).is_some())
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

/// The subscriptions of `as_id` to the switches in the PIN.
fn subscribed(pin_id: &str, as_id: &str) -> Vec<(String, String)> {
    with_registry(now_epoch_secs(), |registry| {
        let of_both = |s: &&Subscription| s.pin_id == pin_id && s.as_id == as_id;
        let all = registry.switches.iter().filter(|(_, s)| of_both(s));
        all.map(|(id, s)| (id.clone(), s.notification_uri.clone()))
            .collect()
    })
}

async fn switch(pin_id: &str, request: &SbiRequest) -> Answer {
    let switch = Switch::parse(&read_json(request)?)?;
    let (target, pemc) = parties(pin_id, &switch, caller_supi(request).as_deref())?;
    // The session stays where it is when its other end does not hear of the switch.
    if subscribed(pin_id, &switch.application_server).is_empty() {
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
    for (id, uri) in subscribed(pin_id, &switch.application_server) {
        let mut told = switch.information(pin_id, &target);
        told["subscriptionId"] = id.into();
        told["event"] = SERVICE_SWITCH.into();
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

fn subscription_json(id: &str, subscription: &Subscription) -> Value {
    json!({
        "subscriptionId": id,
        "asId": subscription.as_id,
        "pinId": subscription.pin_id,
        "subscribedEvent": SERVICE_SWITCH,
        "notificationUri": subscription.notification_uri,
        "expirationTime": subscription.expires_at,
    })
}

/// What a request gives of a subscription, besides its event.
struct Given {
    pin_id: Option<String>,
    notification_uri: Option<String>,
    expires_at: u64,
}

fn read(data: &Value) -> Result<Given, Box<SbiResponse>> {
    if text(data, "subscribedEvent", MAX_ID)?.is_some_and(|event| event != SERVICE_SWITCH) {
        return Err(bad_member("subscribedEvent", SERVICE_SWITCH));
    }
    let notification_uri = match notification_uri(data)? {
        Some(None) => return Err(bad_member("notificationUri", "an address")),
        given => given.flatten(),
    };
    let pin_id = text(data, "pinId", MAX_ID)?;
    if let Some(pin_id) = pin_id.as_deref().filter(|id| !pin_exists(id)) {
        return Err(no_pin(pin_id));
    }
    Ok(Given {
        pin_id,
        notification_uri,
        expires_at: granted(data, now_epoch_secs())?,
    })
}

/// §8.7.2.1.4.2.1.
fn subscribe(request: &SbiRequest) -> Answer {
    let now = now_epoch_secs();
    let caller = caller_supi(request).ok_or_else(not_allowed)?;
    if !with_registry(now, |r| r.allowed.contains(&caller)) {
        return Err(not_allowed());
    }
    let data = read_json(request)?;
    if mandatory(&data, "asId")? != caller {
        return Err(not_allowed());
    }
    mandatory(&data, "subscribedEvent")?;
    let given = read(&data)?;
    let subscription = Subscription {
        as_id: caller,
        pin_id: given.pin_id.ok_or_else(|| missing("pinId"))?,
        notification_uri: given
            .notification_uri
            .ok_or_else(|| missing("notificationUri"))?,
        expires_at: given.expires_at,
    };
    let id = uuid::Uuid::new_v4().simple().to_string();
    let body = subscription_json(&id, &subscription);
    let added = with_registry(now, |registry| {
        let own = |s: &&Subscription| s.as_id == subscription.as_id;
        let room = registry.switches.values().filter(own).count() < MAX_PER_AS;
        if room {
            registry.switches.insert(id.clone(), subscription.clone());
        }
        room
    });
    if !added {
        return Err(Box::new(send_forbidden(
            "The application server has too many subscriptions",
            Some("MAX_SUBSCRIPTIONS_REACHED"),
        )));
    }
    let location = format!("/pinapp/v1/service-switch-subscriptions/{id}");
    Ok(with_body(201, &body).with_header("Location", location))
}

/// `/pinapp/v1/service-switch-subscriptions`.
pub fn collection(method: &str, request: &SbiRequest) -> SbiResponse {
    match method {
        "POST" => subscribe(request).unwrap_or_else(|refused| *refused),
        _ => send_method_not_allowed(method, "service-switch-subscriptions"),
    }
}

/// `/pinapp/v1/service-switch-subscriptions/{subscriptionId}`: for the AS that made it
/// (§8.7.2.1.4.2.3, §8.7.2.1.4.2.4).
pub fn subscription(method: &str, id: &str, request: &SbiRequest) -> SbiResponse {
    if !["PATCH", "DELETE"].contains(&method) {
        return send_method_not_allowed(method, "service-switch-subscriptions/{id}");
    }
    own_subscription(method, id, request).unwrap_or_else(|refused| *refused)
}

fn own_subscription(method: &str, id: &str, request: &SbiRequest) -> Answer {
    let now = now_epoch_secs();
    let gone = || {
        Box::new(send_not_found(
            &format!("Subscription {id} not found"),
            Some("SUBSCRIPTION_NOT_FOUND"),
        ))
    };
    let live = with_registry(now, |r| r.switches.get(id).cloned()).ok_or_else(gone)?;
    if caller_supi(request).as_deref() != Some(live.as_id.as_str()) {
        return Err(not_allowed());
    }
    if method == "DELETE" {
        with_registry(now, |r| r.switches.remove(id));
        return Ok(SbiResponse::with_status(204));
    }
    let data = read_json(request)?;
    let given = read(&data)?;
    // One for a PIN that is gone meanwhile is not kept alive.
    if given.pin_id.is_none() && !pin_exists(&live.pin_id) {
        with_registry(now, |r| r.switches.remove(id));
        return Err(no_pin(&live.pin_id));
    }
    with_registry(now, |registry| {
        let live = registry.switches.get_mut(id)?;
        live.expires_at = given.expires_at;
        if let Some(pin_id) = given.pin_id {
            live.pin_id = pin_id;
        }
        if let Some(uri) = given.notification_uri {
            live.notification_uri = uri;
        }
        Some(with_body(200, &subscription_json(id, live)))
    })
    .ok_or_else(gone)
}
