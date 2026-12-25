//! A stand-in for the NRF and the UDM that [`crate::user_consent`] asks (#2893, #2906).

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex, MutexGuard};

use serde_json::{json, Value};

use super::bound_listener;
use crate::message::{SbiRequest, SbiResponse};
use crate::server::{SbiServer, SbiServerConfig};

#[derive(Default)]
struct State {
    consents: HashMap<String, Value>,
    supis: HashMap<String, String>,
    fails: bool,
    no_subscriptions: bool,
    lifetime: Option<u64>,
    discoveries: usize,
    reads: usize,
    subscriptions: Vec<Value>,
    live: BTreeSet<String>,
}

/// One server that is an NRF with one UDM, and that UDM. The process must have the `dev` SBI
/// profile.
pub struct ConsentUdm {
    pub uri: String,
    state: Arc<Mutex<State>>,
    _server: SbiServer,
}

impl ConsentUdm {
    pub async fn start() -> Self {
        let (listener, addr) = bound_listener().into_parts();
        let state = Arc::<Mutex<State>>::default();
        let server = SbiServer::on_listener(SbiServerConfig::new(addr), listener);
        let shared = state.clone();
        server
            .start(move |request: SbiRequest| {
                let answer = answer(&mut lock(&shared), &request, addr.port());
                async move { answer }
            })
            .await
            .expect("the stand-in starts");
        Self {
            uri: format!("http://{addr}"),
            state,
            _server: server,
        }
    }

    /// The `userConsentPerPurposeList` of `supi`; `Null` removes it.
    pub fn set(&self, supi: &str, consents: Value) {
        lock(&self.state)
            .consents
            .insert(supi.to_string(), consents);
    }

    /// `gpsi` belongs to `supi`.
    pub fn name(&self, gpsi: &str, supi: &str) {
        lock(&self.state).supis.insert(gpsi.into(), supi.into());
    }

    /// Whether the UDM answers 503.
    pub fn fail(&self, fails: bool) {
        lock(&self.state).fails = fails;
    }

    /// Refuse the subscriptions from now on.
    pub fn refuse_subscriptions(&self) {
        lock(&self.state).no_subscriptions = true;
    }

    /// Grant subscriptions for `secs` seconds only.
    pub fn grant(&self, secs: u64) {
        lock(&self.state).lifetime = Some(secs);
    }

    /// How often the NRF was asked for the UDM.
    pub fn discoveries(&self) -> usize {
        lock(&self.state).discoveries
    }

    /// The paths of the subscriptions that were not deleted.
    pub fn live(&self) -> Vec<String> {
        lock(&self.state).live.iter().cloned().collect()
    }

    /// How often a consent was read.
    pub fn reads(&self) -> usize {
        lock(&self.state).reads
    }

    /// The `SdmSubscription`s that were made.
    pub fn subscriptions(&self) -> Vec<Value> {
        lock(&self.state).subscriptions.clone()
    }

    /// The notification of a change of the consent of `supi`, as udmd sends it.
    pub fn notification(supi: &str) -> Value {
        json!({"subscriptionId": "1", "notifyItems": [{
            "resourceId": format!("/nudm-sdm/v2/{supi}/uc-data"),
            "changes": [{"op": "REPLACE", "path": "/userConsentPerPurposeList"}],
        }]})
    }
}

fn lock(state: &Mutex<State>) -> MutexGuard<'_, State> {
    state.lock().unwrap_or_else(|e| e.into_inner())
}

fn answer(state: &mut State, request: &SbiRequest, port: u16) -> SbiResponse {
    let json = |status, body: &Value| {
        SbiResponse::with_status(status)
            .with_json_body(body)
            .expect("json")
    };
    let path = request.header.uri.split('?').next().unwrap_or_default();
    if path == "/nnrf-disc/v1/nf-instances" {
        state.discoveries += 1;
        return json(
            200,
            &json!({"validityPeriod": 10, "nfInstances": [{
                "nfInstanceId": "udm", "nfType": "UDM", "nfStatus": "REGISTERED",
                "nfServices": [{"serviceInstanceId": "s", "serviceName": "nudm-sdm",
                    "scheme": "http", "ipEndPoints": [{"ipv4Address": "127.0.0.1", "port": port}]}],
            }]}),
        );
    }
    if state.fails {
        return SbiResponse::with_status(503);
    }
    let parts: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    match (request.header.method.as_str(), parts.as_slice()) {
        ("GET", ["nudm-sdm", "v2", supi, "uc-data"]) => {
            state.reads += 1;
            let supi = crate::uri_encode::decode_query_value(supi);
            match state.consents.get(&supi) {
                Some(given) if !given.is_null() => {
                    json(200, &json!({ "userConsentPerPurposeList": given }))
                }
                _ => json(404, &json!({"status": 404, "cause": "DATA_NOT_FOUND"})),
            }
        }
        ("DELETE", ["nudm-sdm", "v2", _, "sdm-subscriptions", _]) => {
            SbiResponse::with_status(if state.live.remove(path) { 204 } else { 404 })
        }
        ("GET", ["nudm-sdm", "v2", gpsi, "id-translation-result"]) => {
            match state
                .supis
                .get(&crate::uri_encode::decode_query_value(gpsi))
            {
                Some(supi) => json(200, &json!({ "supi": supi })),
                None => SbiResponse::with_status(404),
            }
        }
        ("POST", ["nudm-sdm", "v2", _, "sdm-subscriptions"]) if !state.no_subscriptions => {
            let body = request.http.content.as_deref().unwrap_or_default();
            let mut body: Value = serde_json::from_str(body).unwrap_or_default();
            state.subscriptions.push(body.clone());
            let id = state.subscriptions.len().to_string();
            let location = format!("{path}/{id}");
            state.live.insert(location.clone());
            body["subscriptionId"] = json!(id);
            if let Some(secs) = state.lifetime {
                let ends = crate::datetime::now_epoch_secs() + secs;
                body["expires"] = json!(crate::datetime::epoch_to_rfc3339(ends));
            }
            json(201, &body).with_header("Location", location)
        }
        _ => SbiResponse::with_status(501),
    }
}
