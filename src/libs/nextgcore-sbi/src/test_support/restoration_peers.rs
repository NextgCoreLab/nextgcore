//! A stand-in for the NRF and for the consumers that [`crate::data_restoration`] tells
//! (#2979).

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};

use serde_json::{json, Value};

use super::bound_listener;
use crate::message::{SbiRequest, SbiResponse};
use crate::server::{SbiServer, SbiServerConfig};

/// Where the profile of a consumer has the default subscription.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Subscribes {
    InTheProfile,
    InAService,
    Not,
}

/// A notification that a consumer got.
#[derive(Clone, Debug, PartialEq)]
pub struct Told {
    pub consumer: String,
    /// Its `3gpp-Sbi-Callback`.
    pub callback: String,
    pub body: Value,
}

#[derive(Default)]
struct State {
    consumers: Vec<(&'static str, &'static str, Subscribes)>,
    answers: HashMap<String, u16>,
    nrf_fails: bool,
    registered: Vec<Value>,
    discoveries: Vec<String>,
    told: Vec<Told>,
}

/// One server that is the NRF and every consumer. The process must have the `dev` SBI
/// profile.
pub struct RestorationPeers {
    pub uri: String,
    state: Arc<Mutex<State>>,
    _server: SbiServer,
}

impl RestorationPeers {
    /// With these consumers: NF type, instance ID, and where it subscribes.
    pub async fn start(consumers: &[(&'static str, &'static str, Subscribes)]) -> Self {
        let (listener, addr) = bound_listener().into_parts();
        let uri = format!("http://{addr}");
        let state = Arc::new(Mutex::new(State {
            consumers: consumers.to_vec(),
            ..State::default()
        }));
        let server = SbiServer::on_listener(SbiServerConfig::new(addr), listener);
        let (shared, base) = (state.clone(), uri.clone());
        server
            .start(move |request: SbiRequest| {
                let answer = answer(&mut lock(&shared), &request, &base);
                async move { answer }
            })
            .await
            .expect("the stand-in starts");
        Self {
            uri,
            state,
            _server: server,
        }
    }

    /// The consumer `id` answers `status` from now on, and not 204.
    pub fn answers(&self, id: &str, status: u16) {
        lock(&self.state).answers.insert(id.to_string(), status);
    }

    /// Whether the NRF answers 503 to a discovery.
    pub fn nrf_fails(&self, fails: bool) {
        lock(&self.state).nrf_fails = fails;
    }

    /// One more consumer is at the NRF.
    pub fn add(&self, nf_type: &'static str, id: &'static str) {
        let consumer = (nf_type, id, Subscribes::InTheProfile);
        lock(&self.state).consumers.push(consumer);
    }

    /// The profiles that were registered.
    pub fn registered(&self) -> Vec<Value> {
        lock(&self.state).registered.clone()
    }

    /// How often the NRF was asked for consumers.
    pub fn discoveries(&self) -> usize {
        lock(&self.state).discoveries.len()
    }

    /// The NF types that the NRF was asked for, in the order of the names.
    pub fn discovered(&self) -> Vec<String> {
        let mut types = lock(&self.state).discoveries.clone();
        types.sort();
        types
    }

    /// Every notification so far.
    pub fn told(&self) -> Vec<Told> {
        lock(&self.state).told.clone()
    }

    /// Who was told so far, in the order of the names.
    pub fn who(&self) -> Vec<String> {
        let mut who: Vec<String> = self.told().into_iter().map(|t| t.consumer).collect();
        who.sort();
        who
    }
}

fn lock(state: &Mutex<State>) -> MutexGuard<'_, State> {
    state.lock().unwrap_or_else(|e| e.into_inner())
}

fn profile(nf_type: &str, id: &str, subscribes: Subscribes, base: &str) -> Value {
    let entry = json!({"notificationType": "DATA_RESTORATION_NOTIFICATION",
        "callbackUri": format!("{base}/restored/{id}")});
    // A subscription of another type, which must not be taken for it.
    let mut subscriptions = vec![json!({"notificationType": "N1_MESSAGES",
        "callbackUri": format!("{base}/other/{id}")})];
    let mut service = json!({"serviceInstanceId": "s", "serviceName": "a-service"});
    match subscribes {
        Subscribes::InTheProfile => subscriptions.push(entry),
        Subscribes::InAService => service["defaultNotificationSubscriptions"] = json!([entry]),
        Subscribes::Not => {}
    }
    json!({"nfInstanceId": id, "nfType": nf_type, "nfStatus": "REGISTERED",
        "defaultNotificationSubscriptions": subscriptions, "nfServices": [service]})
}

fn answer(state: &mut State, request: &SbiRequest, base: &str) -> SbiResponse {
    let json = |status, body: &Value| {
        SbiResponse::with_status(status)
            .with_json_body(body)
            .expect("json")
    };
    let path = request.header.uri.split('?').next().unwrap_or_default();
    let body = request.http.content.as_deref().unwrap_or_default();
    let body: Value = serde_json::from_str(body).unwrap_or_default();
    if path == "/nnrf-disc/v1/nf-instances" {
        let wanted = request.http.params.get("target-nf-type");
        // The search for one instance is not for the consumers: it can come from what another
        // test of the process left behind.
        if !request.http.params.contains_key("target-nf-instance-id") {
            let nf_type = wanted.cloned().unwrap_or_default();
            state.discoveries.push(nf_type);
        }
        if state.nrf_fails {
            return SbiResponse::with_status(503);
        }
        let found: Vec<Value> = state
            .consumers
            .iter()
            .filter(|(nf_type, ..)| wanted.is_some_and(|w| w == nf_type))
            .map(|(nf_type, id, subscribes)| profile(nf_type, id, *subscribes, base))
            .collect();
        return json(200, &json!({"validityPeriod": 10, "nfInstances": found}));
    }
    if path.starts_with("/nnrf-nfm/v1/nf-instances/") {
        if request.header.method == "PUT" {
            state.registered.push(body.clone());
            return json(201, &body);
        }
        return SbiResponse::with_status(204);
    }
    let Some((_, consumer)) = path.split_once("/restored/") else {
        return SbiResponse::with_status(404);
    };
    state.told.push(Told {
        consumer: consumer.to_string(),
        callback: request.http.callback().cloned().unwrap_or_default(),
        body,
    });
    SbiResponse::with_status(state.answers.get(consumer).copied().unwrap_or(204))
}
