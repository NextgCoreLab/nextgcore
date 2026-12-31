//! A notification to a consumer that came back at another address (#4016).
//!
//! A callback URI names the address that its consumer had when it subscribed. An NF that keeps
//! its state over a restart keeps the subscription too, but a new pod has a new IP address. So
//! when nothing answers at the address of the URI, the profile of that NF instance at the NRF
//! says where it is now (TS 23.527 §6.6.3), and the authority of the URI is replaced by it
//! (TS 29.500 §6.5.3.2). The path stays, with the token of the consumer in it.
//!
//! That is done only
//! - when nothing of the notification can have arrived: no connection was made, or the SCP says
//!   that it does not reach the consumer. An answer of the consumer, whatever it is, stands;
//! - for a URI with an IP address. A name leads to the consumer wherever it is;
//! - for the instance that made the subscription ([`Consumer`]);
//! - once for each time that the caller sends.

use crate::callback::{Callback, CallbackUri};
use crate::client::SbiClient;
use crate::error::{SbiError, SbiResult};
use crate::message::{SbiRequest, SbiResponse};
use crate::nf_addressing::{classify_host, service_host, service_port, HostKind};
use crate::owner_binding::same_nf_instance_id;
use crate::security::SbiProfile;
use crate::service_list::services_of;
use crate::types::{NfType, UriScheme};
use serde_json::Value;
use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// How long the notifications go straight to the address that was found. Then the one of the
/// URI is tried again.
const KNOWN_FOR: Duration = Duration::from_secs(60);

/// How long the answer of the NRF about an instance serves the other notifications to it.
const ANSWER_SERVES: Duration = Duration::from_secs(5);

/// The most instances, and the most replaced addresses, that are remembered.
const MAX_KNOWN: usize = 1024;

/// The NF instance whose callback URI it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Consumer {
    id: String,
    /// What it has to be, when only the body of its request named it.
    nf_types: Option<&'static [NfType]>,
}

impl Consumer {
    /// The NF that its certificate or its access token showed to be `owner` when it made the
    /// subscription ([`crate::owner_binding`]).
    pub fn verified(owner: Option<&str>) -> Option<Self> {
        Self::new(owner?, None)
    }

    /// The NF that the request named as `id`, for a consumer that proved no identity. A
    /// notification goes to it only if it is one of `nf_types`, those that have such callbacks.
    pub fn stated(id: Option<&str>, nf_types: &'static [NfType]) -> Option<Self> {
        Self::new(id?, Some(nf_types))
    }

    fn new(id: &str, nf_types: Option<&'static [NfType]>) -> Option<Self> {
        // It becomes a part of a path.
        let is_id = !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
        is_id.then(|| Self {
            id: id.to_ascii_lowercase(),
            nf_types,
        })
    }

    /// Whether `profile` is that of this consumer.
    fn is_of(&self, profile: &Value) -> bool {
        let has = |name: &str, is: &dyn Fn(&str) -> bool| profile[name].as_str().is_some_and(is);
        let is_one_of = |wanted: &[NfType]| {
            has("nfType", &|t| {
                wanted.iter().any(|w| t.eq_ignore_ascii_case(w.to_str()))
            })
        };
        has("nfInstanceId", &|id| same_nf_instance_id(id, &self.id))
            && self.nf_types.is_none_or(is_one_of)
    }
}

/// Send the notification `body` to `to`, and once more to where `consumer` is now when nobody
/// is there. `client` makes the client for an address.
pub async fn notify_consumer<T: serde::Serialize>(
    to: &CallbackUri,
    consumer: Option<&Consumer>,
    callback: Callback,
    body: &T,
    client: impl Fn(&CallbackUri) -> SbiClient,
) -> SbiResult<SbiResponse> {
    let request = callback.request(to.path()).with_json_body(body)?;
    send_to_consumer(to, consumer, request, client).await
}

/// [`notify_consumer`] for a `request` that is made already, for the path of `to`.
pub async fn send_to_consumer(
    to: &CallbackUri,
    consumer: Option<&Consumer>,
    request: SbiRequest,
    client: impl Fn(&CallbackUri) -> SbiClient,
) -> SbiResult<SbiResponse> {
    let again = consumer.map(|_| request.clone());
    let found = consumer.and_then(|c| known().get(c, to));
    let first = found.as_ref().unwrap_or(to);
    let result = client(first).send_request(request).await;
    let (Some(consumer), Some(again), Err(failed)) = (consumer, again, &result) else {
        return result;
    };
    if !matches!(
        failed,
        SbiError::ConnectionError(_) | SbiError::TargetNotReached(_)
    ) {
        return result;
    }
    known().forget(consumer, to);
    let Some(now) = Box::pin(address_of(consumer, to)).await else {
        return result;
    };
    if now.origin() == first.origin() {
        return result;
    }
    log::info!(
        "NF instance {} is not at {}; its profile says {}, where the notification goes now",
        consumer.id,
        first.origin(),
        now.origin()
    );
    let result = client(&now).send_request(again).await;
    if result.is_ok() && now.origin() != to.origin() {
        known().keep(consumer, to, now);
    }
    result
}

/// Where the profile of `consumer` says that the callback of `to` is, `to` included.
async fn address_of(consumer: &Consumer, to: &CallbackUri) -> Option<CallbackUri> {
    if matches!(classify_host(to.host()), HostKind::Fqdn(_)) {
        return None;
    }
    let profile = profile_of(&consumer.id).await?;
    if !consumer.is_of(&profile) {
        log::warn!(
            "the profile of NF instance {} is not that of the consumer; no notification to it",
            consumer.id
        );
        return None;
    }
    address_in(&profile, to, SbiProfile::resolve())
}

/// `to` at the address that `profile` names.
///
/// The address of a callback is not in a profile. All services of our NFs, and their callbacks,
/// are behind one listener, so a service at the port of `to` gives the address and the scheme.
/// Without one the port of `to` stays (TS 29.500 §6.5.3.2), unless all services have one other
/// port.
pub(crate) fn address_in(
    profile: &Value,
    to: &CallbackUri,
    sbi: SbiProfile,
) -> Option<CallbackUri> {
    let services = services_of(profile);
    let at = |port: u16| {
        services
            .iter()
            .copied()
            .find(|s| service_port(Some(s)) == Some(port))
    };
    let service = at(to.port()).or_else(|| {
        let first = service_port(services.first().copied())?;
        let same = |s: &&Value| service_port(Some(s)) == Some(first);
        services.iter().all(same).then(|| at(first))?
    });
    let scheme = match service.and_then(|s| s["scheme"].as_str()) {
        Some(s) if s.eq_ignore_ascii_case("https") => UriScheme::Https,
        Some(_) => UriScheme::Http,
        None => to.scheme(),
    };
    // Never from TLS to clear.
    let needs_tls = to.scheme() == UriScheme::Https || sbi.is_production();
    if needs_tls && scheme != UriScheme::Https {
        return None;
    }
    let host = service_host(profile, service)?;
    let port = service_port(service).unwrap_or(to.port());
    Some(to.moved(scheme, host, port))
}

/// The answer of the NRF about an instance, and when it came. `None`: it gave no profile.
type Answer = Option<(Instant, Option<Arc<Value>>)>;

/// The profile of the instance `id` at the NRF (NFProfileRetrieval, TS 29.510 §5.2.2.9). It is
/// there for an NF that is not to be discovered, which an SMF without a UPF is. The
/// notifications for one instance share an answer.
async fn profile_of(id: &str) -> Option<Arc<Value>> {
    type Answers = HashMap<String, Arc<tokio::sync::Mutex<Answer>>>;
    static ANSWERS: LazyLock<Mutex<Answers>> = LazyLock::new(Mutex::default);
    let nrf_uri = crate::context::global_context().get_nrf_uri().await?;
    let answer = {
        let mut answers = ANSWERS.lock().unwrap_or_else(PoisonError::into_inner);
        if answers.len() >= MAX_KNOWN && !answers.contains_key(id) {
            // Those that nobody waits for.
            answers.retain(|_, a| Arc::strong_count(a) > 1);
        }
        answers.entry(id.to_string()).or_default().clone()
    };
    let mut answer = answer.lock().await;
    if let Some((at, profile)) = &*answer {
        if at.elapsed() < ANSWER_SERVES {
            return profile.clone();
        }
    }
    let profile = match ask_nrf(&nrf_uri, id).await {
        Ok(profile) => profile.map(Arc::new),
        Err(why) => {
            log::warn!("where NF instance {id} is now is not known: {why}");
            None
        }
    };
    *answer = Some((Instant::now(), profile.clone()));
    profile
}

async fn ask_nrf(nrf_uri: &str, id: &str) -> Result<Option<Value>, String> {
    let client = crate::owner_binding::nrf_client(nrf_uri).ok_or("the NRF URI is not valid")?;
    let request = SbiRequest::get(format!("/nnrf-nfm/v1/nf-instances/{id}"));
    let sent = client.send_request(request).await;
    let answer = sent.map_err(|e| format!("the NRF does not answer: {e}"))?;
    match answer.status {
        200 => serde_json::from_str(answer.http.content.as_deref().unwrap_or_default())
            .map(Some)
            .map_err(|e| format!("the answer of the NRF does not parse: {e}")),
        // Not registered (again).
        404 => Ok(None),
        status => Err(format!("the NRF answered {status}")),
    }
}

/// The addresses that were found, by consumer and the origin that they stand for.
#[derive(Default)]
struct Known(HashMap<(String, String), (Instant, CallbackUri)>);

fn known() -> MutexGuard<'static, Known> {
    static KNOWN: LazyLock<Mutex<Known>> = LazyLock::new(Mutex::default);
    KNOWN.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Known {
    fn key(consumer: &Consumer, to: &CallbackUri) -> (String, String) {
        (consumer.id.clone(), to.origin())
    }

    /// `to` at the address that was found for it.
    fn get(&self, consumer: &Consumer, to: &CallbackUri) -> Option<CallbackUri> {
        let (since, at) = self.0.get(&Self::key(consumer, to))?;
        let is_new = since.elapsed() < KNOWN_FOR;
        is_new.then(|| to.moved(at.scheme(), at.host().to_string(), at.port()))
    }

    fn keep(&mut self, consumer: &Consumer, to: &CallbackUri, at: CallbackUri) {
        if self.0.len() >= MAX_KNOWN {
            self.0.retain(|_, (since, _)| since.elapsed() < KNOWN_FOR);
        }
        if self.0.len() < MAX_KNOWN {
            // Without the path, which carries the token of one subscription.
            let at = at.without_path();
            self.0.insert(Self::key(consumer, to), (Instant::now(), at));
        }
    }

    fn forget(&mut self, consumer: &Consumer, to: &CallbackUri) {
        self.0.remove(&Self::key(consumer, to));
    }
}
