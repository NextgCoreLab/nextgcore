//! A stand-in for the NRF and the UDM, and an SMSF that uses it.

use crate::messages::Limits;
use crate::operations::Smsf;
use crate::store::Store;
use crate::udm::{now, Plmn, Udm};
use nextgcore_sbi::context::SbiContext;
use nextgcore_sbi::datetime::epoch_to_rfc3339_signed;
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::search_again::SearchAgain;
use nextgcore_sbi::security::{set_sbi_profile_override, SbiProfile};
use nextgcore_sbi::server::SbiServer;
use nextgcore_sbi::test_support::sbi_server_on_free_port;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

pub const SMSF_ID: &str = "38650000-0000-4000-8000-00000000535f";

/// The requests to the UDM, as the tests name them.
pub const REGISTER: &str = "register";
pub const DEREGISTER: &str = "deregister";
pub const MANAGEMENT: &str = "management";
pub const SUBSCRIBE: &str = "subscribe";
pub const UNSUBSCRIBE: &str = "unsubscribe";
pub const RENEW: &str = "renew";

#[derive(Default)]
struct State {
    management: Value,
    /// Status and cause in place of the good answer.
    answers: HashMap<&'static str, (u16, &'static str)>,
    delays: HashMap<&'static str, Duration>,
    asked: Vec<(&'static str, Value)>,
    subscriptions: usize,
    /// In seconds: the UDM confirms an expiry after this time.
    lifetime: Option<i64>,
    /// The data change after the next request of this name.
    change: Option<(&'static str, Value)>,
    /// The port that the next search gives for the UDM, in place of the right one.
    old_port: Option<u16>,
}

pub struct StandIn {
    state: Arc<Mutex<State>>,
    nrf_uri: String,
    _server: SbiServer,
}

fn lock(state: &Mutex<State>) -> MutexGuard<'_, State> {
    state.lock().unwrap_or_else(|e| e.into_inner())
}

pub fn subscribed(mo: bool, mt: bool) -> Value {
    json!({"moSmsSubscribed": mo, "mtSmsSubscribed": mt})
}

fn name_of(method: &str, path: &str) -> &'static str {
    match method {
        "PUT" if path.ends_with("/registrations/smsf-3gpp-access") => REGISTER,
        "DELETE" if path.ends_with("/registrations/smsf-3gpp-access") => DEREGISTER,
        "GET" if path.ends_with("/sms-mng-data") => MANAGEMENT,
        "POST" if path.ends_with("/sdm-subscriptions") => SUBSCRIBE,
        "DELETE" if path.contains("/sdm-subscriptions/") => UNSUBSCRIBE,
        "PATCH" if path.contains("/sdm-subscriptions/") => RENEW,
        _ => panic!("the stand-in has no {method} {path}"),
    }
}

impl StandIn {
    /// Its UDM has a subscriber with SMS in both directions.
    pub async fn start() -> Self {
        set_sbi_profile_override(SbiProfile::Dev);
        let state = Arc::new(Mutex::new(State {
            management: subscribed(true, true),
            ..State::default()
        }));
        let shared = state.clone();
        let port = Arc::new(Mutex::new(0));
        let own_port = port.clone();
        let (server, addr) = sbi_server_on_free_port(move |request: SbiRequest| {
            let (state, port) = (shared.clone(), *own_port.lock().unwrap());
            async move { answer(&state, &request, port).await }
        })
        .await;
        *port.lock().unwrap() = addr.port();
        Self {
            state,
            nrf_uri: format!("http://{addr}"),
            _server: server,
        }
    }

    /// The next search finds the UDM at `port`, where it is not any more.
    pub fn was_at(&self, port: u16) {
        lock(&self.state).old_port = Some(port);
    }

    pub fn port(&self) -> Option<u16> {
        self.nrf_uri.rsplit(':').next()?.parse().ok()
    }

    pub async fn smsf(&self, file: Option<&Path>) -> Arc<Smsf> {
        self.smsf_in(SbiContext::new_isolated(), file).await
    }

    pub async fn smsf_in(&self, sbi: Arc<SbiContext>, file: Option<&Path>) -> Arc<Smsf> {
        sbi.set_nrf_uri(&self.nrf_uri).await;
        let plmn = Plmn {
            mcc: "999".to_string(),
            mnc: "70".to_string(),
        };
        let udm = Udm {
            sbi,
            oauth2: None,
            smsf_id: SMSF_ID.to_string(),
            plmn,
            api_root: "http://smsf.example:7777".to_string(),
            searches: SearchAgain::new(),
        };
        Arc::new(Smsf::new(udm, Store::open(file, Limits::default())))
    }

    pub fn has(&self, management: Value) {
        lock(&self.state).management = management;
    }

    pub fn has_after(&self, name: &'static str, management: Value) {
        lock(&self.state).change = Some((name, management));
    }

    pub fn confirms(&self, lifetime: Option<i64>) {
        lock(&self.state).lifetime = lifetime;
    }

    pub fn answers(&self, name: &'static str, status: u16, cause: &'static str) {
        lock(&self.state).answers.insert(name, (status, cause));
    }

    pub fn is_good_again(&self) {
        let mut state = lock(&self.state);
        state.answers.clear();
        state.delays.clear();
    }

    pub fn waits(&self, name: &'static str, delay: Duration) {
        lock(&self.state).delays.insert(name, delay);
    }

    /// What the UDM was asked so far. It is empty after that.
    pub fn asked(&self) -> Vec<&'static str> {
        self.asked_with_bodies().into_iter().map(|a| a.0).collect()
    }

    /// How many requests the UDM got since the last [`Self::asked`].
    pub fn count(&self) -> usize {
        lock(&self.state).asked.len()
    }

    pub fn asked_with_bodies(&self) -> Vec<(&'static str, Value)> {
        std::mem::take(&mut lock(&self.state).asked)
    }

    /// Waits until the UDM has been asked these, in this order.
    pub async fn is_asked(&self, wanted: &[&str]) {
        for _ in 0..500 {
            if lock(&self.state).asked.len() >= wanted.len() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(self.asked(), wanted);
    }
}

async fn answer(state: &Mutex<State>, request: &SbiRequest, port: u16) -> SbiResponse {
    let path = request.header.uri.split('?').next().unwrap_or_default();
    if path == "/nnrf-disc/v1/nf-instances" {
        let port = lock(state).old_port.take().unwrap_or(port);
        let service = |name: &str| {
            json!({"serviceInstanceId": name, "serviceName": name, "scheme": "http",
                "nfServiceStatus": "REGISTERED",
                "ipEndPoints": [{"ipv4Address": "127.0.0.1", "port": port}]})
        };
        let udm = json!({"nfInstanceId": "38650000-0000-4000-8000-0000000000d1",
            "nfType": "UDM", "nfStatus": "REGISTERED", "ipv4Addresses": ["127.0.0.1"],
            "nfServices": [service("nudm-sdm"), service("nudm-uecm")]});
        let found = json!({"validityPeriod": 3600, "nfInstances": [udm]});
        return json_answer(200, &found);
    }
    let name = name_of(&request.header.method, path);
    let body = request.http.content.as_deref().unwrap_or("null");
    let body = serde_json::from_str(body).expect("JSON");
    let (delay, forced, management, expires) = {
        let mut state = lock(state);
        state.asked.push((name, body));
        (
            state.delays.get(name).copied(),
            state.answers.get(name).copied(),
            state.management.clone(),
            state.lifetime.map(|l| epoch_to_rfc3339_signed(now() + l)),
        )
    };
    let changed = lock(state).change.take_if(|(after, _)| *after == name);
    if let Some((_, management)) = changed {
        lock(state).management = management;
    }
    if let Some(delay) = delay {
        tokio::time::sleep(delay).await;
    }
    if let Some((status, cause)) = forced {
        return json_answer(status, &json!({"status": status, "cause": cause}));
    }
    let held = expires.map_or_else(|| json!({}), |at| json!({"expires": at}));
    match name {
        REGISTER => json_answer(201, &json!({"smsfInstanceId": SMSF_ID})),
        MANAGEMENT => json_answer(200, &management),
        SUBSCRIBE => {
            let number = {
                let mut state = lock(state);
                state.subscriptions += 1;
                state.subscriptions
            };
            let location = format!("http://127.0.0.1:{port}{path}/sub-{number}");
            json_answer(201, &held).with_header("Location", location)
        }
        RENEW => json_answer(200, &held),
        _ => SbiResponse::with_status(204),
    }
}

fn json_answer(status: u16, body: &Value) -> SbiResponse {
    SbiResponse::with_status(status).with_body(body.to_string(), "application/json")
}
