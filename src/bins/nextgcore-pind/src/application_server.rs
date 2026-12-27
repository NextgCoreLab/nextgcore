//! Application servers (AS) that PIN elements use (#3373; TS 23.542 §8.8): an AS registers
//! the service that it provides, and the PEMCs find it by that service.
//!
//! Only an AS that the operator names (`--application-server`) registers. Its registration
//! ends at the expiration time, unless it is updated before. The subscriptions of these AS
//! are in the same registry.

use crate::subscriptions::Subscription;
use crate::{bad_member, caller_supi, context, uri_param};
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::server::{
    send_bad_request, send_forbidden, send_method_not_allowed, send_not_found,
};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashSet};
use std::sync::{Mutex, MutexGuard};

/// The most registrations of one AS.
const MAX_PER_AS: usize = 64;
/// The longest service identifier and connectivity information.
const MAX_SERVICE_ID: usize = 256;
const MAX_CONNECTIVITY: usize = 1024;
/// The longest identifier in a request about an application session.
pub(crate) const MAX_ID: usize = 256;

/// A registration of an AS.
#[derive(Debug, Clone)]
struct Registration {
    /// The identity that made it.
    as_id: String,
    service_id: String,
    /// An IP address, a host name or a URI.
    connectivity: String,
    /// Epoch seconds.
    expires_at: u64,
}

#[derive(Default)]
pub(crate) struct Registry {
    pub(crate) allowed: HashSet<String>,
    registrations: BTreeMap<String, Registration>,
    /// #3586, #3137
    pub(crate) subscriptions: BTreeMap<String, Subscription>,
}

static REGISTRY: Mutex<Option<Registry>> = Mutex::new(None);

/// The registry without the registrations and subscriptions whose time is over.
pub(crate) fn with_registry<T>(now: u64, use_it: impl FnOnce(&mut Registry) -> T) -> T {
    let mut held: MutexGuard<'_, _> = REGISTRY.lock().unwrap_or_else(|e| e.into_inner());
    let registry = held.get_or_insert_with(Registry::default);
    registry.registrations.retain(|_, r| r.expires_at > now);
    registry.subscriptions.retain(|_, s| s.expires_at > now);
    use_it(registry)
}

/// Name the identities that may register as an AS. Forgets every registration
/// and subscription.
pub fn init(allowed: impl IntoIterator<Item = String>) {
    let registry = Registry {
        allowed: allowed.into_iter().filter(|id| !id.is_empty()).collect(),
        registrations: BTreeMap::new(),
        subscriptions: BTreeMap::new(),
    };
    *REGISTRY.lock().unwrap_or_else(|e| e.into_inner()) = Some(registry);
}

/// What a request gives of a registration.
struct Given {
    service_id: Option<String>,
    connectivity: Option<String>,
    expires_at: u64,
}

pub(crate) fn read_json(request: &SbiRequest) -> Result<Value, Box<SbiResponse>> {
    let content = request.http.content.as_deref().unwrap_or("");
    serde_json::from_str(content).map_err(|e| {
        Box::new(send_bad_request(
            &format!("Invalid JSON: {e}"),
            Some("INVALID_JSON"),
        ))
    })
}

/// The member `name`, an identifier or an address.
pub(crate) fn text(
    data: &Value,
    name: &str,
    longest: usize,
) -> Result<Option<String>, Box<SbiResponse>> {
    match data.get(name) {
        None => Ok(None),
        Some(v) => v
            .as_str()
            .filter(|s| !s.is_empty() && s.len() <= longest)
            .filter(|s| !s.contains(|c: char| c.is_whitespace() || c.is_control()))
            .map(|s| Some(s.to_string()))
            .ok_or_else(|| bad_member(name, "a string without spaces that is short enough")),
    }
}

fn read(request: &SbiRequest, now: u64) -> Result<(Value, Given), Box<SbiResponse>> {
    let data = read_json(request)?;
    let given = Given {
        service_id: text(&data, "serviceId", MAX_SERVICE_ID)?,
        connectivity: text(&data, "connectivityInfo", MAX_CONNECTIVITY)?,
        expires_at: granted(&data, now)?,
    };
    Ok((data, given))
}

/// The time granted for the proposed `expirationTime`: at most the lifetime of a PIN from
/// now.
pub(crate) fn granted(data: &Value, now: u64) -> Result<u64, Box<SbiResponse>> {
    let proposed = match data.get("expirationTime") {
        None => None,
        Some(v) => Some(
            v.as_u64()
                .ok_or_else(|| bad_member("expirationTime", "a time in epoch seconds"))?,
        ),
    };
    let lifetime = context::pin_self()
        .read()
        .map_or(context::DEFAULT_PIN_LIFETIME_SECS, |c| {
            c.default_pin_lifetime_secs()
        });
    let latest = now.saturating_add(lifetime);
    match proposed {
        Some(t) if t <= now => Err(bad_member("expirationTime", "in the future")),
        Some(t) => Ok(t.min(latest)),
        None => Ok(latest),
    }
}

pub(crate) fn missing(name: &str) -> Box<SbiResponse> {
    Box::new(send_bad_request(
        &format!("Missing {name}"),
        Some("MANDATORY_IE_MISSING"),
    ))
}

/// The identifier `name`, which the request must have.
pub(crate) fn mandatory(data: &Value, name: &str) -> Result<String, Box<SbiResponse>> {
    text(data, name, MAX_ID)?.ok_or_else(|| missing(name))
}

pub(crate) fn not_allowed() -> Box<SbiResponse> {
    log::warn!(
        "request of an application server refused: the caller is not one that this server allows"
    );
    Box::new(send_forbidden(
        "The caller is no application server of this PIN server",
        Some("AS_NOT_ALLOWED"),
    ))
}

pub(crate) fn with_body(status: u16, body: &Value) -> SbiResponse {
    SbiResponse::with_status(status)
        .with_json_body(body)
        .unwrap_or_else(|_| SbiResponse::with_status(status))
}

fn registration_json(id: &str, registration: &Registration) -> Value {
    json!({
        "registrationId": id,
        "asId": registration.as_id,
        "serviceId": registration.service_id,
        "connectivityInfo": registration.connectivity,
        "expirationTime": registration.expires_at,
    })
}

/// §8.8.2.3.
fn register(request: &SbiRequest) -> Result<SbiResponse, Box<SbiResponse>> {
    let now = context::now_epoch_secs();
    let caller = caller_supi(request).ok_or_else(not_allowed)?;
    if !with_registry(now, |r| r.allowed.contains(&caller)) {
        return Err(not_allowed());
    }
    let (data, given) = read(request, now)?;
    match data.get("asId").and_then(Value::as_str) {
        None => return Err(missing("asId")),
        Some(id) if id != caller => return Err(not_allowed()),
        Some(_) => {}
    }
    let registration = Registration {
        as_id: caller,
        service_id: given.service_id.ok_or_else(|| missing("serviceId"))?,
        connectivity: given
            .connectivity
            .ok_or_else(|| missing("connectivityInfo"))?,
        expires_at: given.expires_at,
    };
    let id = uuid::Uuid::new_v4().simple().to_string();
    let body = registration_json(&id, &registration);
    let added = with_registry(now, |registry| {
        let own = |r: &&Registration| r.as_id == registration.as_id;
        let room = registry.registrations.values().filter(own).count() < MAX_PER_AS;
        if room {
            registry
                .registrations
                .insert(id.clone(), registration.clone());
        }
        room
    });
    if !added {
        return Err(Box::new(send_forbidden(
            "The application server has too many registrations",
            Some("MAX_REGISTRATIONS_REACHED"),
        )));
    }
    log::info!("application server registration {id} added");
    let location = format!("/pinapp/v1/application-servers/{id}");
    Ok(with_body(201, &body).with_header("Location", location))
}

/// §8.8.2.2: for the owner and the PEMCs of any PIN.
fn discover(request: &SbiRequest) -> Result<SbiResponse, Box<SbiResponse>> {
    let caller = caller_supi(request);
    let manages = context::pin_self()
        .read()
        .is_ok_and(|c| c.manages_a_pin(caller.as_deref().unwrap_or("")));
    if !manages {
        return Err(Box::new(send_forbidden(
            "The caller is neither owner nor PEMC of a PIN",
            Some("PEMC_REQUIRES_OWNER"),
        )));
    }
    let service_id = uri_param(request, "service-id").ok_or_else(|| missing("service-id"))?;
    let found: Vec<Value> = with_registry(context::now_epoch_secs(), |registry| {
        let of_service = |r: &&Registration| r.service_id == service_id;
        let found = registry.registrations.values().filter(of_service);
        found
            .map(|r| {
                json!({
                    "asId": r.as_id,
                    "serviceId": r.service_id,
                    "connectivityInfo": r.connectivity,
                })
            })
            .collect()
    });
    if found.is_empty() {
        return Err(Box::new(send_not_found(
            "No application server provides this service",
            Some("AS_NOT_FOUND"),
        )));
    }
    Ok(with_body(200, &json!({"applicationServers": found})))
}

/// `/pinapp/v1/application-servers`.
pub fn collection(method: &str, request: &SbiRequest) -> SbiResponse {
    match method {
        "POST" => register(request),
        "GET" => discover(request),
        _ => return send_method_not_allowed(method, "application-servers"),
    }
    .unwrap_or_else(|refused| *refused)
}

/// `/pinapp/v1/application-servers/{registrationId}`: for the AS that made it (§8.8.2.4,
/// §8.8.2.5).
pub fn registration(method: &str, id: &str, request: &SbiRequest) -> SbiResponse {
    if !["GET", "PATCH", "DELETE"].contains(&method) {
        return send_method_not_allowed(method, "application-servers/{id}");
    }
    own_registration(method, id, request).unwrap_or_else(|refused| *refused)
}

fn own_registration(
    method: &str,
    id: &str,
    request: &SbiRequest,
) -> Result<SbiResponse, Box<SbiResponse>> {
    let now = context::now_epoch_secs();
    let gone = || {
        Box::new(send_not_found(
            &format!("Registration {id} not found"),
            Some("REGISTRATION_NOT_FOUND"),
        ))
    };
    let caller = caller_supi(request);
    let live = with_registry(now, |r| r.registrations.get(id).cloned()).ok_or_else(gone)?;
    if caller.as_deref() != Some(live.as_id.as_str()) {
        return Err(not_allowed());
    }
    match method {
        "GET" => Ok(with_body(200, &registration_json(id, &live))),
        "DELETE" => {
            with_registry(now, |r| r.registrations.remove(id));
            log::info!("application server registration {id} removed");
            Ok(SbiResponse::with_status(204))
        }
        _ => {
            let (_, given) = read(request, now)?;
            with_registry(now, |registry| {
                let live = registry.registrations.get_mut(id)?;
                // An update keeps the registration alive, also one that changes nothing else.
                live.expires_at = given.expires_at;
                if let Some(service_id) = given.service_id {
                    live.service_id = service_id;
                }
                if let Some(connectivity) = given.connectivity {
                    live.connectivity = connectivity;
                }
                Some(with_body(200, &registration_json(id, live)))
            })
            .ok_or_else(gone)
        }
    }
}

/// Tests: let the time of a registration end now.
#[cfg(test)]
pub(crate) fn expire_for_test(id: &str) {
    with_registry(0, |r| r.registrations.get_mut(id).unwrap().expires_at = 1);
}
