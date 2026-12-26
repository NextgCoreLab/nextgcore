//! Producers that serve different subscribers, and the NRF that lists them (#3511).

use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use serde_json::{json, Value};

use crate::message::{SbiRequest, SbiResponse};
use crate::server::SbiServer;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Its method, path and query.
fn line_of(request: &SbiRequest) -> String {
    let params = request.http.params.iter();
    let mut params: Vec<_> = params
        .map(|(name, value)| format!("{name}={value}"))
        .collect();
    params.sort();
    let sign = if params.is_empty() { "" } else { "?" };
    let (method, uri) = (&request.header.method, &request.header.uri);
    format!("{method} {uri}{sign}{}", params.join("&"))
}

/// A server, and what it was asked.
pub struct Peer {
    pub addr: SocketAddr,
    server: SbiServer,
    got: Arc<Mutex<Vec<String>>>,
}

impl Peer {
    pub async fn start(
        answer: impl Fn(&SbiRequest) -> SbiResponse + Send + Sync + 'static,
    ) -> Self {
        let got = Arc::<Mutex<Vec<String>>>::default();
        let kept = got.clone();
        let handler = move |request: SbiRequest| {
            lock(&kept).push(line_of(&request));
            let answer = answer(&request);
            async move { answer }
        };
        let (server, addr) = super::sbi_server_on_free_port(handler).await;
        Self { addr, server, got }
    }

    /// The method, the path and the query of each request since the last call.
    pub fn got(&self) -> Vec<String> {
        std::mem::take(&mut *lock(&self.got))
    }

    /// Nothing listens at its address any more.
    pub async fn stop(&self) {
        self.server.stop().await.expect("stop");
    }

    /// Its profile at the NRF. `info` is `{"udmInfo": {...}}` or the like.
    pub fn profile(&self, id: &str, nf_type: &str, service: &str, info: Value) -> Value {
        let (ip, port) = (self.addr.ip().to_string(), self.addr.port());
        let mut profile = json!({
            "nfInstanceId": id, "nfType": nf_type, "nfStatus": "REGISTERED",
            "ipv4Addresses": [ip],
            "nfServices": [{"serviceInstanceId": "1", "serviceName": service, "scheme": "http",
                "nfServiceStatus": "REGISTERED",
                "ipEndPoints": [{"ipv4Address": ip, "port": port}]}],
        });
        for (name, value) in info.as_object().into_iter().flatten() {
            profile[name] = value.clone();
        }
        profile
    }
}

/// The SUPIs `imsi-<start>` to `imsi-<end>`.
pub fn supis(start: &str, end: &str) -> Value {
    json!([{"start": start, "end": end}])
}

/// An NRF that answers every search with the same profiles, whoever is asked for.
pub struct Nrf {
    pub peer: Peer,
    listed: Arc<Mutex<Option<Vec<Value>>>>,
}

impl Nrf {
    /// Started, and the NRF of this process.
    pub async fn start() -> Self {
        let listed = Arc::<Mutex<Option<Vec<Value>>>>::default();
        let profiles = listed.clone();
        let peer = Peer::start(move |request| {
            let search = request.header.uri == "/nnrf-disc/v1/nf-instances";
            match &*lock(&profiles) {
                Some(found) if search => {
                    let found = json!({"validityPeriod": 3600, "nfInstances": found});
                    SbiResponse::ok().with_json_body(&found).expect("JSON")
                }
                _ => SbiResponse::with_status(500),
            }
        })
        .await;
        let nrf = format!("http://{}", peer.addr);
        crate::context::global_context().set_nrf_uri(nrf).await;
        Self { peer, listed }
    }

    pub fn lists(&self, profiles: Vec<Value>) {
        *lock(&self.listed) = Some(profiles);
    }

    /// It answers 500 from now on.
    pub fn fails(&self) {
        *lock(&self.listed) = None;
    }

    /// How often it was searched since the last call. No search may name a subscriber.
    pub fn searches(&self) -> usize {
        let got = self.peer.got();
        for line in &got {
            assert!(line.contains("target-nf-type="), "{line}");
            let names_one = ["supi", "gpsi", "imsi", "msisdn", "routing-indicator"];
            assert!(!names_one.iter().any(|name| line.contains(name)), "{line}");
        }
        got.len()
    }
}
