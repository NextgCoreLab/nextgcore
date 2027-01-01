//! A stand-in for the NRF, the UDM and the AMF, and an SMSF that uses it.

use crate::messages::Limits;
use crate::operations::Smsf;
use crate::store::Store;
use crate::talk::Timers;
use crate::udm::{now, Plmn, Udm};
use nextgcore_sbi::context::SbiContext;
use nextgcore_sbi::datetime::epoch_to_rfc3339_signed;
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::search_again::SearchAgain;
use nextgcore_sbi::security::{set_sbi_profile_override, SbiProfile};
use nextgcore_sbi::server::SbiServer;
use nextgcore_sbi::test_support::sbi_server_on_free_port;
use nextgcore_sms::cp::CpMessage;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

pub const SMSF_ID: &str = "38650000-0000-4000-8000-00000000535f";

pub const AMF_ID: &str = "38650000-0000-4000-8000-0000000000a1";

/// The requests to the UDM and the AMF, as the tests name them.
pub const REGISTER: &str = "register";
pub const DEREGISTER: &str = "deregister";
pub const MANAGEMENT: &str = "management";
pub const SUBSCRIBE: &str = "subscribe";
pub const UNSUBSCRIBE: &str = "unsubscribe";
pub const RENEW: &str = "renew";
pub const TRANSLATE: &str = "translate";
pub const ROUTE: &str = "route";
pub const REACH: &str = "reach";
/// The reachability of a UE.
pub const ORDER: &str = "order";
pub const END_ORDER: &str = "end order";
pub const TRANSFER: &str = "transfer";

/// For a test that sends to a producer that is not there. The client then uses the context of
/// the process, whose search for producers belongs to one of these tests: another one that
/// runs it at the same time would take the connection with it when it ends.
pub static MOVED_PRODUCER: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// An address where a connect gets no answer at all, as that of a pod that is gone: nobody
/// takes the connections, and there is no room for another one.
pub struct Dead {
    pub port: u16,
    _full: (
        tokio::net::TcpListener,
        Vec<tokio::task::JoinHandle<std::io::Result<tokio::net::TcpStream>>>,
    ),
}

impl Dead {
    pub async fn start() -> Self {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind(([127, 0, 0, 1], 0).into()).unwrap();
        let listener = socket.listen(1).unwrap();
        let at = listener.local_addr().unwrap();
        let mut held = Vec::new();
        for _ in 0..64 {
            let connect = tokio::spawn(tokio::net::TcpStream::connect(at));
            tokio::time::sleep(Duration::from_millis(100)).await;
            let is_full = !connect.is_finished();
            held.push(connect);
            if is_full {
                return Self {
                    port: at.port(),
                    _full: (listener, held),
                };
            }
        }
        panic!("the listener takes all connections");
    }
}

#[derive(Default)]
struct State {
    management: Value,
    /// Status and cause in place of the good answer.
    answers: HashMap<&'static str, (u16, &'static str)>,
    delays: HashMap<&'static str, Duration>,
    asked: Vec<(&'static str, Value)>,
    /// The CP messages for the UEs, and whether each was said to be the last one.
    downlink: Vec<(String, CpMessage, bool)>,
    subscriptions: usize,
    /// The SMSF of the receiver, if it is another one.
    routes_to: Option<String>,
    /// In seconds: the UDM confirms an expiry after this time.
    lifetime: Option<i64>,
    /// The data change after the next request of this name.
    change: Option<(&'static str, Value)>,
    /// How often the NRF was asked.
    searches: usize,
    /// The port that the next search gives, in place of the right one.
    old_port: Option<u16>,
    /// The port that every search gives.
    wrong_port: Option<u16>,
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
        "GET" if path.ends_with("/id-translation-result") => TRANSLATE,
        "POST" if path.ends_with("/registrations/send-routing-info-sm") => ROUTE,
        "POST" if path.starts_with("/namf-mt/") && path.ends_with("/ue-reachind") => REACH,
        "POST" if path.starts_with("/namf-comm/") && path.ends_with("/n1-n2-messages") => TRANSFER,
        "PUT" if path.ends_with("/registrations/smsf-3gpp-access") => REGISTER,
        "DELETE" if path.ends_with("/registrations/smsf-3gpp-access") => DEREGISTER,
        "GET" if path.ends_with("/sms-mng-data") => MANAGEMENT,
        "POST" if path.ends_with("/sdm-subscriptions") => SUBSCRIBE,
        "DELETE" if path.contains("/sdm-subscriptions/") => UNSUBSCRIBE,
        "POST" if path.ends_with("/ee-subscriptions") => ORDER,
        "DELETE" if path.contains("/ee-subscriptions/") => END_ORDER,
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

    /// The next search finds the producer at `port`, where it is not any more.
    pub fn was_at(&self, port: u16) {
        lock(&self.state).old_port = Some(port);
    }

    pub fn is_always_at(&self, port: u16) {
        lock(&self.state).wrong_port = Some(port);
    }

    /// The context of the process, which the client asks. Only with [`MOVED_PRODUCER`].
    pub async fn sbi_of_the_process(&self) -> Arc<SbiContext> {
        let sbi = nextgcore_sbi::context::global_context();
        sbi.set_nrf_uri(&self.nrf_uri).await;
        sbi
    }

    /// An SMSF whose UDM was replaced: the old address, which is known, is `dead`. Nothing was
    /// sent there yet. Only with [`MOVED_PRODUCER`].
    pub async fn smsf_with_dead_udm(&self, dead: &Dead) -> Arc<Smsf> {
        let smsf = self.smsf_in(self.sbi_of_the_process().await, None).await;
        smsf.follow_the_udm();
        self.udm_has_moved(&smsf, dead).await;
        smsf
    }

    pub async fn udm_has_moved(&self, smsf: &Smsf, dead: &Dead) {
        self.was_at(dead.port);
        assert!(smsf.udm.search().await);
    }

    pub fn port(&self) -> Option<u16> {
        self.nrf_uri.rsplit(':').next()?.parse().ok()
    }

    pub fn routes_to(&self, smsf_id: &str) {
        lock(&self.state).routes_to = Some(smsf_id.to_string());
    }

    pub fn searches(&self) -> usize {
        lock(&self.state).searches
    }

    /// The context of an NF that uses this NRF.
    pub async fn sbi(&self) -> Arc<SbiContext> {
        let sbi = SbiContext::new_isolated();
        sbi.set_nrf_uri(&self.nrf_uri).await;
        sbi
    }

    /// The next CP message for `supi`, and whether it was said to be the last one.
    pub async fn next_for(&self, supi: &str) -> (CpMessage, bool) {
        for _ in 0..500 {
            if let Some(next) = self.got(supi) {
                return next;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("the UE gets no message");
    }

    /// [`Self::next_for`], if it is there already.
    pub fn got(&self, supi: &str) -> Option<(CpMessage, bool)> {
        let mut state = lock(&self.state);
        let at = state.downlink.iter().position(|(to, ..)| to == supi)?;
        let (_, message, is_last) = state.downlink.remove(at);
        Some((message, is_last))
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
        let centre = crate::relay::address("+491700000000").expect("a number");
        let mut smsf = Smsf::new(udm, Store::open(file, Limits::default()), centre);
        smsf.timers = Timers {
            tc1: Duration::from_millis(300),
            tr1n: Duration::from_millis(1500),
            busy: Duration::from_millis(50),
        };
        Arc::new(smsf)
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
        let port = {
            let mut state = lock(state);
            state.searches += 1;
            state.old_port.take().or(state.wrong_port).unwrap_or(port)
        };
        let service = |name: &str| {
            json!({"serviceInstanceId": name, "serviceName": name, "scheme": "http",
                "nfServiceStatus": "REGISTERED",
                "ipEndPoints": [{"ipv4Address": "127.0.0.1", "port": port}]})
        };
        let udm = json!({"nfInstanceId": "38650000-0000-4000-8000-0000000000d1",
            "nfType": "UDM", "nfStatus": "REGISTERED", "ipv4Addresses": ["127.0.0.1"],
            "nfServices": [service("nudm-sdm"), service("nudm-uecm"), service("nudm-ee")]});
        let amf = json!({"nfInstanceId": AMF_ID,
            "nfType": "AMF", "nfStatus": "REGISTERED", "ipv4Addresses": ["127.0.0.1"],
            "nfServices": [service("namf-comm"), service("namf-mt")]});
        // Only the services that are asked for.
        let (mut udm, mut amf) = (udm, amf);
        if let Some(names) = request.http.get_param("service-names") {
            let is_asked = |s: &Value| names.split(',').any(|name| s["serviceName"] == name);
            for nf in [&mut udm, &mut amf] {
                nf["nfServices"].as_array_mut().unwrap().retain(is_asked);
            }
        }
        let wanted = request.http.get_param("target-nf-type");
        let of_type = if wanted.is_some_and(|t| t == "AMF") {
            amf
        } else {
            udm
        };
        let found = json!({"validityPeriod": 3600, "nfInstances": [of_type]});
        return json_answer(200, &found);
    }
    let name = name_of(&request.header.method, path);
    let body = request.http.content.as_deref().unwrap_or("null");
    let mut body: Value = serde_json::from_str(body).expect("JSON");
    if let Some(part) = request.http.parts.first() {
        let message = CpMessage::decode(&part.data).ok();
        let supi = path.split('/').nth(4).unwrap_or_default().to_string();
        let is_last = body["lastMsgIndication"] == true;
        let mut state = lock(state);
        if let Some(message) = message.filter(|_| !state.answers.contains_key(name)) {
            state.downlink.push((supi, message, is_last));
        }
        body["part"] = json!({"id": part.content_id, "type": part.content_type,
            "octets": hex::encode(&part.data)});
    }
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
        SUBSCRIBE | ORDER => {
            let number = {
                let mut state = lock(state);
                state.subscriptions += 1;
                state.subscriptions
            };
            let location = format!("http://127.0.0.1:{port}{path}/sub-{number}");
            let options = held["expires"].as_str().map(|at| json!({"expiry": at}));
            let made = match name {
                ORDER => json!({"eeSubscription": {"reportingOptions": options}}),
                _ => held,
            };
            json_answer(201, &made).with_header("Location", location)
        }
        RENEW => json_answer(200, &held),
        TRANSLATE => json_answer(200, &json!({"supi": "imsi-999700000000002"})),
        ROUTE => {
            let at = lock(state).routes_to.clone();
            let at = at.unwrap_or_else(|| SMSF_ID.to_string());
            let info = json!({"supi": "imsi-999700000000002", "smsf3Gpp": {"smsfInstanceId": at}});
            json_answer(200, &info)
        }
        REACH => json_answer(200, &json!({"reachability": "REACHABLE"})),
        TRANSFER => json_answer(200, &json!({"cause": "N1_N2_TRANSFER_INITIATED"})),
        _ => SbiResponse::with_status(204),
    }
}

fn json_answer(status: u16, body: &Value) -> SbiResponse {
    SbiResponse::with_status(status).with_body(body.to_string(), "application/json")
}
