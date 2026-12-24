//! The federated model's consumer against a stub NRF and FL server on loopback.
use super::*;
use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
use std::time::Instant;

const OWN: &str = "00000000-0482-4000-8000-0000000000c0";
const SERVER: &str = "00000000-0482-4000-8000-0000000000f0";

/// What the stub NRF and FL server do, and what they saw.
#[derive(Default)]
struct Script {
    /// Discoveries that find nothing before one finds the server.
    empty: usize,
    /// The Subscribe's answers in order; 201 when exhausted.
    statuses: Vec<u16>,
    /// Model GETs answered 503 before one is served.
    broken: usize,
    model: Vec<u8>,
    manifest: Value,
    searches: Vec<[String; 2]>,
    subscribes: Vec<Value>,
    gets: Vec<String>,
}

struct World {
    script: Arc<Mutex<Script>>,
    consumer: Arc<Consumer>,
    port: u16,
    _server: SbiServer,
}

fn script(world: &World) -> MutexGuard<'_, Script> {
    world.script.lock().unwrap()
}

fn fast() -> Limits {
    Limits {
        tries: 4,
        backoff: Duration::from_millis(10),
        backoff_max: Duration::from_millis(20),
        call: Duration::from_secs(3),
        fetches: 3,
        fetch_pause: Duration::from_millis(10),
        no_model_after: Duration::from_millis(10),
    }
}

/// The artefact and manifest this NWDAF's own store exports for `weights`.
fn artefact(weights: &[f64]) -> (Vec<u8>, Value) {
    let mut ctx = crate::context::NwdafContext::new("fl-server".into());
    ctx.init(4);
    let (c, i) = data::served(weights);
    let bytes = crate::onnx_export::encode_linear_regressor(&c, i);
    let model = crate::onnx_model::OnnxLinearRegressor::from_bytes(&bytes, "m").unwrap();
    ctx.lock_engine().set_predictor(Box::new(model));
    let v = ctx.current_model_version().unwrap();
    (v.bytes.to_vec(), v.manifest.clone())
}

fn profile(id: &str, port: u16, capability: &str) -> Value {
    json!({
        "nfInstanceId": id,
        "nfType": "NWDAF",
        "nwdafInfo": { "mlAnalyticsList": [
            { "mlAnalyticsIds": ["NF_LOAD"], "flCapabilityType": capability }
        ]},
        "nfServices": [{
            "serviceName": SERVICE,
            "ipEndPoints": [{ "ipv4Address": "127.0.0.1", "port": port }],
        }],
    })
}

fn answer(s: &mut Script, port: u16, req: &SbiRequest) -> SbiResponse {
    let ok = |status, v: &Value| SbiResponse::with_status(status).with_json_body(v).unwrap();
    let uri = &req.header.uri;
    if uri.starts_with("/nnrf-disc/") {
        let param = |k: &str| req.http.get_param(k).cloned().unwrap_or_default();
        s.searches
            .push([param("service-names"), param("ml-analytics-info-list")]);
        // An FL client first: an NRF may ignore the filter.
        let mut found = vec![profile(
            "00000000-0482-4000-8000-000000000001",
            9,
            "FL_CLIENT",
        )];
        if s.searches.len() > s.empty {
            found.push(profile(SERVER, port, "FL_SERVER"));
        }
        return ok(200, &json!({ "nfInstances": found }));
    }
    if uri.ends_with("/subscriptions") {
        let body = req.http.content.as_deref().unwrap();
        s.subscribes.push(serde_json::from_str(body).unwrap());
        let status = s.statuses.get(s.subscribes.len() - 1).copied();
        return ok(status.unwrap_or(201), &json!({}));
    }
    s.gets.push(uri.clone());
    if uri.ends_with(crate::model_store::MANIFEST_SUFFIX) {
        return ok(200, &s.manifest);
    }
    if s.broken > 0 {
        s.broken -= 1;
        return SbiResponse::with_status(503);
    }
    let mut r = SbiResponse::with_status(200);
    r.http
        .set_header("Content-Type", crate::onnx_export::ONNX_CONTENT_TYPE);
    r.http.binary_content = Some(s.model.clone().into());
    r
}

impl World {
    async fn new(mut s: Script) -> World {
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        (s.model, s.manifest) = artefact(&[0.1, 0.0, 0.1, 0.2, 0.4, 0.05]);
        let script = Arc::new(Mutex::new(s));
        let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let server = SbiServer::on_listener(SbiServerConfig::new(addr), listener);
        let (port, seen) = (addr.port(), script.clone());
        server
            .start(move |req: SbiRequest| {
                let seen = seen.clone();
                async move { answer(&mut seen.lock().unwrap(), port, &req) }
            })
            .await
            .expect("stub");
        let base = format!("http://127.0.0.1:{port}");
        let consumer = Consumer::new(Config { seed: 482 }, &base, "http://me:1/", OWN, fast());
        World {
            script,
            consumer,
            port,
            _server: server,
        }
    }

    fn url(&self, host: &str, sha: &str) -> String {
        format!(
            "http://{host}:{}/nnwdaf-mlmodelprovision/v1/models/NF_LOAD/{sha}",
            self.port
        )
    }

    fn sha(&self) -> String {
        script(self).manifest["sha256"]
            .as_str()
            .unwrap()
            .to_string()
    }

    fn notify(&self, token: &str, url: &str) -> u16 {
        let body = json!([{
            "subscriptionId": "s1",
            "eventNotifs": [{ "event": "NF_LOAD", "mLFileAddr": { "mLModelUrl": url } }],
        }]);
        self.post(token, &body.to_string())
    }

    fn post(&self, token: &str, body: &str) -> u16 {
        let req = SbiRequest::post("/x").with_body(body, "application/json");
        handle_notify(Some(&self.consumer), token, &req).status
    }

    /// Wait until no download runs; what was verified.
    async fn settled(&self) -> Option<Verified> {
        let end = Instant::now() + Duration::from_secs(15);
        while self.consumer.lock().downloading {
            assert!(Instant::now() < end, "the download never ended");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        self.consumer.verified()
    }
}

/// The whole chain: the server registers late and refuses once, the Subscribe
/// carries what TS 29.520 and the plan ask, the model is verified and scored,
/// and the token is given up. No line or `Debug` shows the token.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn it_subscribes_until_accepted_and_scores_the_model() {
    let w = World::new(Script {
        empty: 1,
        statuses: vec![503],
        ..Script::default()
    })
    .await;
    w.consumer.clone().run().await;
    let token = w.consumer.token().to_string();
    {
        let s = script(&w);
        assert_eq!(s.searches.len(), 3);
        let [service, info] = &s.searches[0];
        assert_eq!(service, "nnwdaf-mlmodelprovision");
        let want = json!([{ "mlAnalyticsIds": ["NF_LOAD"], "flCapabilityType": "FL_SERVER" }]);
        assert_eq!(serde_json::from_str::<Value>(info).unwrap(), want);
        assert_eq!(s.subscribes.len(), 2);
        assert_eq!(
            s.subscribes[1],
            json!({
                "mLEventSubscs": [{
                    "mLEvent": "NF_LOAD",
                    "mLEventFilter": {},
                    "mlEvRepCon": { "modelMetric": "ACCURACY" },
                }],
                "notifUri": format!("http://me:1/nnwdaf-callback/v1/hfl-prov/{token}"),
                "eventReq": { "notifMethod": "ONE_TIME" },
                "suppFeats": "9",
            })
        );
    }
    assert!(holds_callback_token(Some(&w.consumer), &token));
    let (sha, before) = (w.sha(), format!("{:?}", w.consumer));
    assert_eq!(w.notify(&token, &w.url("127.0.0.1", &sha)), 204);
    let v = w.settled().await.expect("verified");
    let (c, i) = data::served(&[0.1, 0.0, 0.1, 0.2, 0.4, 0.05]);
    let mse = data::served_mse(&c, i, &data::holdout(482));
    assert_eq!(
        (v.sha256.as_str(), v.mse.to_bits()),
        (sha.as_str(), mse.to_bits())
    );
    assert!(verified_line(&v).ends_with(&format!("mse_bits=0x{:016x}", mse.to_bits())));

    assert!(!holds_callback_token(Some(&w.consumer), &token), "given up");
    assert_eq!(w.notify(&token, &w.url("127.0.0.1", &sha)), 404, "a replay");
    let after = format!("{:?}", w.consumer);
    assert!(after.contains("verified: Some"), "{after}");
    // Whole chunks only: a shorter rest is in the sha256 by chance.
    for part in token
        .as_bytes()
        .chunks_exact(6)
        .map(|p| std::str::from_utf8(p).unwrap())
    {
        assert!(!before.contains(part) && !after.contains(part), "{part}");
    }
}

/// At most `tries` tries, then the token is given up.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn it_gives_up_after_its_tries() {
    let w = World::new(Script {
        empty: usize::MAX,
        ..Script::default()
    })
    .await;
    w.consumer.clone().run().await;
    assert_eq!(script(&w).searches.len(), 4);
    assert!(
        script(&w).subscribes.is_empty(),
        "an FL client is no server"
    );
    let token = w.consumer.token().to_string();
    assert!(!holds_callback_token(Some(&w.consumer), &token));
}

/// What is not this consumer's notification gets no download.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_wrong_notify_is_refused() {
    let w = World::new(Script::default()).await;
    w.consumer.clone().run().await;
    let (token, url) = (w.consumer.token().to_string(), w.url("127.0.0.1", &w.sha()));
    assert_eq!(w.notify("forged", &url), 404);
    assert_eq!(
        handle_notify(None, &token, &SbiRequest::post("/x")).status,
        404
    );
    assert_eq!(w.post(&token, "{"), 400);
    assert_eq!(w.post(&token, "{}"), 400);
    let other = json!([{ "subscriptionId": "s", "eventNotifs": [{ "event": "UE_MOBILITY" }] }]);
    assert_eq!(w.post(&token, &other.to_string()), 204);
    assert_eq!(w.settled().await, None);
    assert!(script(&w).gets.is_empty());
}

/// Bytes that are not the manifest's, a manifest that is not the named model's,
/// and another origin are refused; the token is kept, and a good Notify after
/// them counts.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unverified_model_is_refused() {
    let w = World::new(Script::default()).await;
    w.consumer.clone().run().await;
    let token = w.consumer.token().to_string();
    let good = w.url("127.0.0.1", &w.sha());

    // Another live NWDAF that would serve the very same model.
    let other = World::new(Script::default()).await;
    assert_eq!(other.sha(), w.sha());
    let foreign = other.url("127.0.0.1", &other.sha());
    assert_eq!(w.notify(&token, &foreign), 204);
    assert_eq!(w.settled().await, None);
    assert!(script(&other).gets.is_empty(), "nothing is fetched there");

    let last = script(&w).model.len() - 1;
    script(&w).model[last] ^= 1;
    assert_eq!(w.notify(&token, &good), 204);
    assert_eq!(w.settled().await, None, "sha256 mismatch");
    assert_eq!(script(&w).gets.len(), 2, "not tried again");
    script(&w).model[last] ^= 1;

    assert_eq!(w.notify(&token, &w.url("127.0.0.1", &"a".repeat(64))), 204);
    assert_eq!(w.settled().await, None, "another model than named");

    assert_eq!(w.notify(&token, &good), 204);
    assert!(w.settled().await.is_some());
}

/// The same port, and the same host by name or by address.
#[tokio::test]
async fn an_origin_is_a_host_and_a_port() {
    let at = |h: &str, p: u16| (h.to_string(), p);
    let peer = at("127.0.0.1", 80);
    assert!(same_origin(&peer, &at("127.0.0.1", 80)).await);
    assert!(same_origin(&peer, &at("localhost", 80)).await);
    assert!(!same_origin(&peer, &at("127.0.0.1", 81)).await);
    assert!(!same_origin(&peer, &at("192.0.2.1", 80)).await);
}

/// A download that does not get through is tried again, a bounded number of
/// times. The server may name itself by another host name.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_download_is_tried_again() {
    let w = World::new(Script {
        broken: 5,
        ..Script::default()
    })
    .await;
    w.consumer.clone().run().await;
    let token = w.consumer.token().to_string();
    let url = w.url("localhost", &w.sha());
    assert_eq!(w.notify(&token, &url), 204);
    assert_eq!(w.settled().await, None);
    assert_eq!(script(&w).gets.len(), 3);
    assert_eq!(w.notify(&token, &url), 204);
    assert!(
        w.settled().await.is_some(),
        "the third try of the second Notify"
    );
}

/// A model of another shape verifies but cannot be scored.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_model_of_another_shape_is_refused() {
    let w = World::new(Script::default()).await;
    w.consumer.clone().run().await;
    let mut ctx = crate::context::NwdafContext::new("fl-server".into());
    ctx.init(4);
    let bytes = crate::onnx_export::encode_linear_regressor(&[0.5, 0.5], 0.0);
    let model = crate::onnx_model::OnnxLinearRegressor::from_bytes(&bytes, "m").unwrap();
    ctx.lock_engine().set_predictor(Box::new(model));
    let v = ctx.current_model_version().unwrap();
    {
        let mut s = script(&w);
        s.model = v.bytes.to_vec();
        s.manifest = v.manifest.clone();
    }
    let token = w.consumer.token().to_string();
    assert_eq!(w.notify(&token, &w.url("127.0.0.1", &w.sha())), 204);
    assert_eq!(w.settled().await, None);
}
