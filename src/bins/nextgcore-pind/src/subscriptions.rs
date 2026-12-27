//! The subscriptions of application servers (AS) to what happens to the application sessions
//! of a PIN: service switches (#3586; TS 23.542 §8.7.2.1.4) and service continuity (#3137;
//! §8.9.2.1.6).

use crate::application_server::{
    granted, mandatory, missing, not_allowed, read_json, text, with_body, with_registry, MAX_ID,
};
use crate::context::{now_epoch_secs, pin_self};
use crate::service_switch::no_pin;
use crate::{bad_member, caller_supi, notification_uri};
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::server::{send_forbidden, send_method_not_allowed, send_not_found};
use serde_json::{json, Value};

/// The most subscriptions of one AS to one event.
const MAX_PER_AS: usize = 256;

type Answer = Result<SbiResponse, Box<SbiResponse>>;

/// The event types of Tables 8.7.3.10-1 and 8.9.3.10-1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Event {
    ServiceSwitch,
    ServiceContinuity,
}

impl Event {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::ServiceSwitch => "SERVICE_SWITCH",
            Self::ServiceContinuity => "SERVICE_CONTINUITY",
        }
    }

    /// The collection of the subscriptions to it.
    fn collection(self) -> &'static str {
        match self {
            Self::ServiceSwitch => "service-switch-subscriptions",
            Self::ServiceContinuity => "service-continuity-subscriptions",
        }
    }
}

/// The subscription of an AS to an event in a PIN.
#[derive(Debug, Clone)]
pub(crate) struct Subscription {
    event: Event,
    as_id: String,
    pin_id: String,
    notification_uri: String,
    /// Epoch seconds.
    pub(crate) expires_at: u64,
}

fn pin_exists(pin_id: &str) -> bool {
    pin_self()
        .read()
        .is_ok_and(|c| c.pin_find(pin_id).is_some())
}

/// The subscriptions of `as_id` to `event` in the PIN: their identifiers and addresses.
pub(crate) fn addresses(event: Event, pin_id: &str, as_id: &str) -> Vec<(String, String)> {
    with_registry(now_epoch_secs(), |registry| {
        let wanted = |s: &&Subscription| s.event == event && s.pin_id == pin_id && s.as_id == as_id;
        let all = registry.subscriptions.iter().filter(|(_, s)| wanted(s));
        all.map(|(id, s)| (id.clone(), s.notification_uri.clone()))
            .collect()
    })
}

fn subscription_json(id: &str, subscription: &Subscription) -> Value {
    json!({
        "subscriptionId": id,
        "asId": subscription.as_id,
        "pinId": subscription.pin_id,
        "subscribedEvent": subscription.event.name(),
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

fn read(event: Event, data: &Value) -> Result<Given, Box<SbiResponse>> {
    if text(data, "subscribedEvent", MAX_ID)?.is_some_and(|given| given != event.name()) {
        return Err(bad_member("subscribedEvent", event.name()));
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

/// §8.7.2.1.4.2.1, §8.9.2.1.6.2.1.
fn subscribe(event: Event, request: &SbiRequest) -> Answer {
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
    let given = read(event, &data)?;
    let subscription = Subscription {
        event,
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
        let own = |s: &&Subscription| s.event == event && s.as_id == subscription.as_id;
        let room = registry.subscriptions.values().filter(own).count() < MAX_PER_AS;
        if room {
            registry
                .subscriptions
                .insert(id.clone(), subscription.clone());
        }
        room
    });
    if !added {
        return Err(Box::new(send_forbidden(
            "The application server has too many subscriptions",
            Some("MAX_SUBSCRIPTIONS_REACHED"),
        )));
    }
    let location = format!("/pinapp/v1/{}/{id}", event.collection());
    Ok(with_body(201, &body).with_header("Location", location))
}

/// `/pinapp/v1/service-switch-subscriptions` and `/pinapp/v1/service-continuity-subscriptions`.
pub fn collection(event: Event, method: &str, request: &SbiRequest) -> SbiResponse {
    match method {
        "POST" => subscribe(event, request).unwrap_or_else(|refused| *refused),
        _ => send_method_not_allowed(method, event.collection()),
    }
}

/// One subscription of a collection: for the AS that made it (§8.7.2.1.4.2.3, §8.7.2.1.4.2.4,
/// §8.9.2.1.6.2.3, §8.9.2.1.6.2.4).
pub fn subscription(event: Event, method: &str, id: &str, request: &SbiRequest) -> SbiResponse {
    if !["PATCH", "DELETE"].contains(&method) {
        return send_method_not_allowed(method, &format!("{}/{{id}}", event.collection()));
    }
    own_subscription(event, method, id, request).unwrap_or_else(|refused| *refused)
}

fn own_subscription(event: Event, method: &str, id: &str, request: &SbiRequest) -> Answer {
    let now = now_epoch_secs();
    let gone = || {
        Box::new(send_not_found(
            &format!("Subscription {id} not found"),
            Some("SUBSCRIPTION_NOT_FOUND"),
        ))
    };
    let live = with_registry(now, |r| r.subscriptions.get(id).cloned())
        .filter(|s| s.event == event)
        .ok_or_else(gone)?;
    if caller_supi(request).as_deref() != Some(live.as_id.as_str()) {
        return Err(not_allowed());
    }
    if method == "DELETE" {
        with_registry(now, |r| r.subscriptions.remove(id));
        return Ok(SbiResponse::with_status(204));
    }
    let data = read_json(request)?;
    let given = read(event, &data)?;
    // One for a PIN that is gone meanwhile is not kept alive.
    if given.pin_id.is_none() && !pin_exists(&live.pin_id) {
        with_registry(now, |r| r.subscriptions.remove(id));
        return Err(no_pin(&live.pin_id));
    }
    with_registry(now, |registry| {
        let live = registry.subscriptions.get_mut(id)?;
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
