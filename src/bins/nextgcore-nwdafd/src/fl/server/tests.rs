//! The FL server engine (nextgsim#482 PR 4), over real HTTP on loopback: a stub
//! NRF and consumer, and as clients either the real FL client
//! ([`crate::fl::client`]) or a scripted one.
use super::*;
use crate::fl::client::{Client, LocalUpdate, Trainer};
use crate::notification_dispatcher::dispatch_ml_prov_notifications;
use crate::onnx_model::OnnxLinearRegressor;
use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
use std::sync::atomic::{AtomicUsize, Ordering};

const NF_LOAD: AnalyticsId = AnalyticsId::NfLoad;
const OWN: &str = "00000000-0482-4000-8000-0000000000ff";

fn cid(n: usize) -> String {
    format!("00000000-0482-4000-8000-{n:012}")
}

// ── Stubs ──

/// One loopback listener answering with `answer`.
async fn listen<F>(answer: F) -> (SbiServer, u16)
where
    F: Fn(SbiRequest) -> SbiResponse + Clone + Send + Sync + 'static,
{
    // Plaintext loopback peers: a dev deployment (#1666).
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
    let server = SbiServer::on_listener(SbiServerConfig::new(addr), listener);
    server
        .start(move |req: SbiRequest| {
            let answer = answer.clone();
            async move { answer(req) }
        })
        .await
        .expect("listener");
    (server, addr.port())
}

fn ok(status: u16, body: &Value) -> SbiResponse {
    SbiResponse::with_status(status)
        .with_json_body(body)
        .unwrap()
}

/// Moves half-way from the global model to its own target.
struct Halfway {
    target: [f64; 2],
    samples: u64,
}

impl Trainer for Halfway {
    fn dimension(&self, _: AnalyticsId) -> usize {
        2
    }
    fn estimate(&self, _: AnalyticsId) -> Duration {
        Duration::ZERO
    }
    fn train(&self, _: AnalyticsId, global: &[f64], _: u32) -> Result<LocalUpdate, String> {
        let weights = global.iter().zip(self.target);
        Ok(LocalUpdate {
            weights: weights.map(|(g, t)| g + 0.5 * (t - g)).collect(),
            num_samples: self.samples,
            loss: 0.5,
        })
    }
}

/// Accuracy is 100 × the first weight; a weight of 9 makes it panic. It records
/// the final weights, and on `wire` when it got them.
#[derive(Default)]
pub(super) struct Model {
    finished: Mutex<Vec<Vec<f64>>>,
    wire: Wire,
}

impl GlobalModel for Model {
    fn initial(&self, _: AnalyticsId) -> Vec<f64> {
        vec![0.0, 0.0]
    }
    fn accuracy(&self, _: AnalyticsId, w: &[f64]) -> Result<f64, String> {
        assert!(w[0] < 9.0, "stub panic");
        Ok(100.0 * w[0])
    }
    fn predictor(&self, _: AnalyticsId, w: &[f64]) -> Result<Box<dyn InferenceModel>, String> {
        assert!(w[0] < 8.0, "stub panic");
        let bytes = crate::onnx_export::encode_linear_regressor(w, 0.0);
        Ok(Box::new(OnnxLinearRegressor::from_bytes(
            &bytes, "fl-test",
        )?))
    }
    fn finished(&self, event: AnalyticsId, w: &[f64]) {
        assert_eq!(event, NF_LOAD);
        lock(&self.wire).push("model finished".to_string());
        lock(&self.finished).push(w.to_vec());
    }
}

type Wire = Arc<Mutex<Vec<String>>>;

/// A request a scripted client got.
#[derive(Clone, Debug)]
struct Got {
    method: String,
    path: String,
    body: Value,
}

/// A client that records what it gets and answers from a script: `status` says
/// what a request gets, `None` for the normal answer.
struct Scripted {
    got: Arc<Mutex<Vec<Got>>>,
    port: u16,
    _server: SbiServer,
}

impl Scripted {
    async fn start<S>(name: &'static str, wire: &Wire, status: S) -> Scripted
    where
        S: Fn(&Got, usize) -> Option<u16> + Clone + Send + Sync + 'static,
    {
        let got: Arc<Mutex<Vec<Got>>> = Arc::default();
        let (g, w) = (got.clone(), wire.clone());
        let (server, port) = listen(move |req| {
            let body = req.http.content.as_deref().unwrap_or("null");
            let one = Got {
                method: req.header.method.clone(),
                path: req.header.uri.clone(),
                body: serde_json::from_str(body).unwrap(),
            };
            lock(&w).push(format!("{name} {} {}", one.method, one.path));
            let nth = {
                let mut all = lock(&g);
                all.push(one.clone());
                all.iter().filter(|o| o.method == one.method).count()
            };
            if let Some(s) = status(&one, nth) {
                return SbiResponse::with_status(s);
            }
            match one.method.as_str() {
                "POST" if one.path.ends_with("/subscriptions") => {
                    ok(201, &one.body).with_header("Location", format!("{}/sub-{nth}", one.path))
                }
                "PUT" | "PATCH" => ok(200, &one.body),
                _ => SbiResponse::with_status(204),
            }
        })
        .await;
        Scripted {
            got,
            port,
            _server: server,
        }
    }

    fn all(&self, method: &str) -> Vec<Got> {
        let got = lock(&self.got);
        got.iter().filter(|g| g.method == method).cloned().collect()
    }

    /// The Subscribe or PUT that carried `round`, once it came.
    async fn round(&self, round: u64) -> Value {
        let mut found = Value::Null;
        until("a round's model", || {
            let got = lock(&self.got);
            let at = got.iter().rev().find(|g| {
                matches!(g.method.as_str(), "POST" | "PUT") && g.body["roundInd"] == round
            });
            found = at.map_or(Value::Null, |g| g.body.clone());
            !found.is_null()
        })
        .await;
        found
    }
}

async fn until(what: &str, mut done: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(20);
    while !done() {
        assert!(Instant::now() < end, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn token_of(sub: &Value) -> String {
    let uri = sub["notifUri"].as_str().unwrap();
    uri.rsplit('/').next().unwrap().to_string()
}

/// The Notify a client sends for the subscription (or PUT) `sub`.
fn notify(sub: &Value, weights: &[f64], samples: u64) -> Value {
    json!({
        "notifCorreId": sub["notifCorreId"],
        "mlCorreId": sub["mlCorreId"],
        "roundInd": sub["roundInd"],
        "mLModelInfos": [{
            "event": "NF_LOAD",
            "mlFile": json!({ "weights": weights, "num_samples": samples }).to_string(),
        }],
    })
}

fn delay(sub: &Value, cause: &str, exp: u64) -> Value {
    json!({
        "notifCorreId": sub["notifCorreId"],
        "roundInd": sub["roundInd"],
        "delayEventNotif": { "delayEventInd": true, "delayCause": cause, "expCompTime": exp },
    })
}

struct World {
    ctx: Arc<RwLock<NwdafContext>>,
    server: Arc<Server>,
    wire: Wire,
    /// The bodies the consumer was notified with.
    notified: Arc<Mutex<Vec<Value>>>,
    consumer_port: u16,
    searches: Arc<AtomicUsize>,
    model: Arc<Model>,
    _servers: Vec<SbiServer>,
}

fn fast() -> Limits {
    Limits {
        call_budget: Duration::from_secs(3),
        tries: 3,
        backoff: Duration::from_millis(20),
        discovery_tries: 4,
        discovery_backoff: Duration::from_millis(20),
        grace: Duration::from_millis(200),
        wait_cap: Duration::from_millis(400),
        shutdown: Duration::from_secs(5),
    }
}

fn config(rounds_max: u32, min_clients: u32) -> FlConfig {
    let mut cfg = FlConfig::new(Capability::Server);
    cfg.rounds_max = rounds_max;
    cfg.min_clients = min_clients;
    cfg.max_response_time_s = 1;
    cfg
}

fn instance(id: &str, port: u16, cap: &str) -> Value {
    json!({
        "nfInstanceId": id,
        "nfType": "NWDAF",
        "nwdafInfo": { "mlAnalyticsList": [
            { "mlAnalyticsIds": ["NF_LOAD"], "flCapabilityType": cap }
        ]},
        "nfServices": [{
            "serviceName": "nnwdaf-mlmodeltraining",
            "ipEndPoints": [{ "ipv4Address": "127.0.0.1", "port": port }],
        }],
    })
}

impl World {
    /// A server for clients on `ports`; the NRF finds none in the first
    /// `empty` searches.
    async fn new(cfg: FlConfig, mode: &str, wire: Wire, ports: &[u16], empty: usize) -> World {
        let searches = Arc::new(AtomicUsize::new(0));
        let mut found: Vec<Value> = ports
            .iter()
            .enumerate()
            .map(|(i, p)| instance(&cid(i + 1), *p, "FL_CLIENT"))
            .collect();
        // What an NRF that ignores the filter would add.
        found.push(instance(&cid(90), 9, "FL_SERVER"));
        found.push(instance(OWN, 9, "FL_CLIENT"));
        let n = searches.clone();
        let (nrf, nrf_port) = listen(move |req| {
            assert!(req.header.uri.contains("/nnrf-disc/v1/nf-instances"));
            let all = n.fetch_add(1, Ordering::SeqCst) >= empty;
            ok(
                200,
                &json!({ "nfInstances": if all { found.clone() } else { vec![] } }),
            )
        })
        .await;
        let notified: Arc<Mutex<Vec<Value>>> = Arc::default();
        let (seen, w) = (notified.clone(), wire.clone());
        let (consumer, consumer_port) = listen(move |req| {
            lock(&w).push("consumer notified".to_string());
            let body = req.http.content.as_deref().unwrap();
            lock(&seen).push(serde_json::from_str(body).unwrap());
            SbiResponse::with_status(204)
        })
        .await;
        let mut ctx = NwdafContext::new(OWN.to_string());
        ctx.init(16);
        let ctx = Arc::new(RwLock::new(ctx));
        let model = Arc::new(Model {
            wire: wire.clone(),
            ..Model::default()
        });
        let setup = Setup {
            cfg,
            mode: mode.to_string(),
            model: model.clone(),
            nrf_uri: format!("http://127.0.0.1:{nrf_port}"),
            own_id: OWN.to_string(),
            limits: fast(),
        };
        let server = Server::new(setup, &ctx);
        ctx.read().unwrap().install_fl_server(server.clone());
        let s = server.clone();
        let (callbacks, port) = listen(move |req| {
            let path = req.header.uri.clone();
            let token = path.strip_prefix("/nnwdaf-callback/v1/fl-train/").unwrap();
            handle_notify(Some(&s), token, &req)
        })
        .await;
        ctx.read()
            .unwrap()
            .set_sbi_base_uri(format!("http://127.0.0.1:{port}"));
        World {
            ctx,
            server,
            wire,
            notified,
            consumer_port,
            searches,
            model,
            _servers: vec![nrf, consumer, callbacks],
        }
    }

    async fn federated(cfg: FlConfig, wire: Wire, ports: &[u16]) -> World {
        World::new(cfg, "federated", wire, ports, 0).await
    }

    /// A consumer subscribes through the real handler; its subscription id.
    fn subscribe(&self) -> String {
        let r = self.subscribe_with(json!({ "mLEvent": "NF_LOAD", "mLEventFilter": {} }), "1");
        r["subscriptionId"].as_str().unwrap().to_string()
    }

    fn subscribe_with(&self, event: Value, feats: &str) -> Value {
        let mut req = SbiRequest::post("/nnwdaf-mlmodelprovision/v1/subscriptions")
            .with_json_body(&json!({
                "notifUri": format!("http://127.0.0.1:{}/prov", self.consumer_port),
                "mLEventSubscs": [event],
                "suppFeats": feats,
            }))
            .unwrap();
        req.oauth2_subject = Some(cid(50));
        let ctx = self.ctx.read().unwrap();
        let r = crate::sbi_handler::handle_ml_prov_subscription_create_with_ctx(&ctx, &req, true);
        assert_eq!(r.status, 201, "{:?}", r.http.content);
        json_of(&r)
    }

    fn phase(&self) -> Option<Phase> {
        lock(&self.server.state).phases.get(&NF_LOAD).copied()
    }

    fn has(&self, line: &str) -> usize {
        let journal = lock(&self.server.journal);
        journal.iter().filter(|l| l.contains(line)).count()
    }

    fn journal(&self) -> String {
        lock(&self.server.journal).join("\n")
    }

    async fn ended(&self, phase: Phase) {
        let end = Instant::now() + Duration::from_secs(20);
        while self.phase() != Some(phase) {
            assert!(Instant::now() < end, "no {phase:?}:\n{}", self.journal());
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// Hand a Notify body to the engine on `sub`'s token.
    fn send(&self, sub: &Value, body: &Value) -> u16 {
        self.send_as(&token_of(sub), &body.to_string(), None)
    }

    fn send_as(&self, token: &str, body: &str, who: Option<&str>) -> u16 {
        let mut r = SbiRequest::post("/x").with_body(body, "application/json");
        r.oauth2_subject = who.map(str::to_string);
        handle_notify(Some(&self.server), token, &r).status
    }

    fn active(&self) -> Vec<f64> {
        let ctx = self.ctx.read().unwrap();
        let form = ctx.lock_engine().predictor().linear_form();
        form.unwrap().0
    }
}

/// The real FL client behind a listener, as `id` sees its server.
async fn real_client(name: &'static str, wire: &Wire, trainer: Halfway) -> (SbiServer, u16) {
    let c = Client::new(FlConfig::new(Capability::Client), Some(Arc::new(trainer)));
    let w = wire.clone();
    listen(move |mut req| {
        let (method, uri) = (req.header.method.clone(), req.header.uri.clone());
        lock(&w).push(format!("{name} {method} {uri}"));
        // What this listener's OAuth2 gate would have verified.
        req.oauth2_subject = Some(OWN.to_string());
        let rest = uri.strip_prefix("/nnwdaf-mlmodeltraining/v1/").unwrap();
        let rest: Vec<&str> = rest.split('/').collect();
        crate::fl::client::route_with(Some(&c), &method, &rest, &req, true)
    })
    .await
}

async fn two_scripted() -> (Wire, Scripted, Scripted) {
    let wire = Wire::default();
    let a = Scripted::start("c1", &wire, |_, _| None).await;
    let b = Scripted::start("c2", &wire, |_, _| None).await;
    (wire, a, b)
}

/// A run waiting for its one client in round 1, for a test of the listener
/// around the engine.
pub(crate) struct HeldRun {
    world: World,
    sub: Value,
    _client: Scripted,
}

impl HeldRun {
    pub(crate) async fn start() -> HeldRun {
        let wire = Wire::default();
        let client = Scripted::start("c1", &wire, |_, _| None).await;
        let mut cfg = config(9, 1);
        cfg.max_response_time_s = 60;
        let world = World::federated(cfg, wire, &[client.port]).await;
        world.subscribe();
        let sub = client.round(1).await;
        HeldRun {
            world,
            sub,
            _client: client,
        }
    }
    pub(crate) fn server(&self) -> Arc<Server> {
        self.world.server.clone()
    }
    pub(crate) fn token(&self) -> String {
        token_of(&self.sub)
    }
    pub(crate) fn notify(&self) -> Value {
        notify(&self.sub, &[0.5, 0.5], 1)
    }
}

// ── The whole procedure ──

/// TS 23.288 §6.2C.2.2 with two real clients and a ticking dispatcher: the
/// sample-weighted global model over three rounds, then both Unsubscribes, then
/// one Provision_Notify of a new model version. While the run is on, the
/// provision is held. No line or `Debug` shows a token or a callback URI.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_full_procedure_with_two_real_clients() {
    let wire = Wire::default();
    let t1 = Halfway {
        target: [0.8, 0.4],
        samples: 600,
    };
    let t2 = Halfway {
        target: [0.4, 0.0],
        samples: 200,
    };
    let (_c1, p1) = real_client("c1", &wire, t1).await;
    let (_c2, p2) = real_client("c2", &wire, t2).await;
    let mut cfg = config(3, 2);
    cfg.round_interval_ms = 100;
    let w = World::federated(cfg, wire, &[p1, p2]).await;
    let v1 = w.ctx.read().unwrap().current_model_version().unwrap();
    let sub = w.subscribe();
    let mut debug = String::new();
    let mut tokens = BTreeSet::new();
    while w.phase() == Some(Phase::Running) {
        dispatch_ml_prov_notifications(w.ctx.clone()).await;
        debug.push_str(&format!("{:?}", w.server));
        for run in lock(&w.server.state).runs.values() {
            for m in run.members.values() {
                tokens.extend([m.token.clone(), m.corre_id.clone()]);
            }
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    until("the notify", || !lock(&w.notified).is_empty()).await;
    dispatch_ml_prov_notifications(w.ctx.clone()).await;

    // Each round halves the distance to the weighted mean of the targets.
    let mut want = vec![0.0, 0.0];
    for _ in 0..3 {
        let step = |t: [f64; 2]| -> Vec<f64> {
            want.iter().zip(t).map(|(g, t)| g + 0.5 * (t - g)).collect()
        };
        let updates = [(1, [0.8, 0.4], 600), (2, [0.4, 0.0], 200)].map(|(n, t, s)| {
            let u = WeightedUpdate {
                model: step(t),
                num_samples: s,
            };
            (cid(n), u)
        });
        want = aggregate_weighted(&updates.into(), 100_000).unwrap();
    }
    for (got, want) in w.active().iter().zip(&want) {
        assert!((got - want).abs() < 1e-6, "{got} {want}");
    }
    until("the scoring", || !lock(&w.model.finished).is_empty()).await;
    assert_eq!(*lock(&w.model.finished), [want], "the f64 weights, once");

    let bodies = lock(&w.notified).clone();
    assert_eq!(bodies.len(), 1, "one Provision_Notify");
    let url = bodies[0][0]["eventNotifs"][0]["mLFileAddr"]["mLModelUrl"].to_string();
    let v2 = w.ctx.read().unwrap().current_model_version().unwrap();
    assert!(url.contains(&v2.sha256) && v2.sha256 != v1.sha256, "{url}");

    let wire = lock(&w.wire).clone();
    let end = ["consumer notified", "model finished"].map(String::from);
    assert_eq!(wire[wire.len() - 2..], end, "{wire:?}");
    for c in ["c1", "c2"] {
        let of = |m: &str| {
            let start = format!("{c} {m}");
            wire.iter().filter(move |l| l.starts_with(&start))
        };
        assert_eq!(of("PUT").count(), 2, "{wire:?}");
        assert_eq!(of("POST").count(), 2, "subscribe and unsubscribe-info");
        assert!(of("POST")
            .next_back()
            .unwrap()
            .ends_with("/unsubscribe-info"));
    }

    let journal = w.journal();
    for line in [
        format!("hfl run start sub={sub} event=NF_LOAD target_accuracy=none suppFeats=1"),
        format!("found=2 [{},{}]", cid(1), cid(2)),
        format!(
            "hfl training subscribe client={} round=1 maxResTime=1",
            cid(1)
        ),
        format!("hfl notify client={} round=3 samples=200", cid(2)),
        "hfl round=3 clients=2 aggregated weights=600,200 acc=".to_string(),
        "hfl stop reason=iteration-cap round=3".to_string(),
        format!(
            "hfl unsubscribe client={} termCause=FL_FINISHED status=204",
            cid(2)
        ),
        format!("MLModelProvision: provision held sub={sub} (fl run in progress)"),
    ] {
        assert!(journal.contains(&line), "{line}\n{journal}");
    }
    assert!(!journal.contains("update_refused"), "{journal}");
    assert!(tokens.len() >= 4, "the tokens were seen: {}", tokens.len());
    for secret in tokens
        .iter()
        .map(|t| &t[..8])
        .chain(["fl-train", "127.0.0.1"])
    {
        assert!(!journal.contains(secret), "{secret} logged\n{journal}");
        assert!(!debug.contains(secret), "{secret} in Debug");
    }
    // The tokens died with the run.
    for t in &tokens {
        assert!(!holds_callback_token(Some(&w.server), t));
    }
}

/// The request bodies (TS 29.520 §4.6.2.2.2, §4.6.2.3.3): the mandatory
/// attributes, `modelInterInfo` a string, the consumer's metric, a token per
/// client, the global model in the PUT and in the Unsubscribe.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_requests_carry_what_the_clause_asks() {
    let (wire, a, b) = two_scripted().await;
    let mut cfg = config(2, 2);
    cfg.sample_cap = 3;
    let w = World::federated(cfg, wire, &[a.port, b.port]).await;
    let created = w.subscribe_with(
        json!({
            "mLEvent": "NF_LOAD",
            "mLEventFilter": {},
            "mlEvRepCon": { "modelMetric": "MSE", "mlAccuracyThreshold": 1 },
        }),
        "9",
    );
    assert_eq!(created["suppFeats"], "9", "FederatedLearning is negotiated");
    let cond = &created["mLEventSubscs"][0]["mlEvRepCon"];
    assert_eq!(cond["modelMetric"], "MSE");
    let (s1, s2) = (a.round(1).await, b.round(1).await);
    let event = &s1["mLEventSubscs"][0];
    assert_eq!(event["mLEvent"], "NF_LOAD");
    assert!(event["mLEventFilter"].is_object() && event["modelInterInfo"].is_string());
    assert_eq!(event["mlEvRepCon"]["modelMetric"], "MSE");
    assert_eq!(s1["mLTrainRepInfo"]["maxResTime"], 1);
    assert_eq!(s1["suppFeats"], "1");
    assert_eq!(s1["mlCorreId"], s2["mlCorreId"], "one FL process");
    assert_ne!(token_of(&s1), token_of(&s2));
    assert_ne!(s1["notifCorreId"], s2["notifCorreId"]);
    // 9 samples count as the cap of 3: the weights are 3 and 1.
    assert_eq!(w.send(&s1, &notify(&s1, &[0.5, 0.0], 9)), 204);
    assert_eq!(w.send(&s2, &notify(&s2, &[0.1, 0.0], 1)), 204);
    // The consumer's accuracy threshold of 1 % is met, and does not stop the run.
    let put = a.round(2).await;
    let file: Value =
        serde_json::from_str(put["mLModelInfos"][0]["mlFile"].as_str().unwrap()).unwrap();
    assert_eq!(file["weights"], json!([0.75 * 0.5 + 0.25 * 0.1, 0.0]));
    b.round(2).await;
    for s in [&s1, &s2] {
        let mut n = notify(s, &[0.6, 0.1], 1);
        n["roundInd"] = json!(2);
        assert_eq!(w.send(s, &n), 204);
    }
    w.ended(Phase::Done).await;
    let end = a.all("POST").pop().unwrap();
    assert!(end.path.ends_with("/subscriptions/sub-1/unsubscribe-info"));
    assert_eq!(end.body["termCause"], "FL_FINISHED");
    let last = end.body["mLModelInfos"][0]["mlFile"].as_str().unwrap();
    assert_eq!(MlFile::parse(last, 2).unwrap().weights, [0.6, 0.1]);
}

/// NOTE 4: the target accuracy ends the run in the round that meets it; 0 is
/// met by the first round.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_target_accuracy_stops_the_run() {
    for (target, rounds) in [(0.0, 1u64), (60.0, 2)] {
        let (wire, a, b) = two_scripted().await;
        let mut cfg = config(9, 2);
        cfg.target_accuracy = Some(target);
        let w = World::federated(cfg, wire, &[a.port, b.port]).await;
        w.subscribe();
        for round in 1..=rounds {
            for c in [&a, &b] {
                let s = c.round(round).await;
                assert_eq!(w.send(&s, &notify(&s, &[0.3 * round as f64, 0.0], 1)), 204);
            }
        }
        w.ended(Phase::Done).await;
        let line = format!("hfl stop reason=target-accuracy round={rounds} ");
        assert_eq!(w.has(&line), 1, "{}", w.journal());
        assert_eq!(a.all("PUT").len() as u64, rounds - 1);
    }
}

// ── Clients that are late, silent or wrong ──

/// Step 5: a client that never answers is timed out, skipped and asked again in
/// the next round; the others' models are aggregated.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_silent_client_does_not_stop_the_round() {
    let (wire, a, b) = two_scripted().await;
    let w = World::federated(config(2, 2), wire, &[a.port, b.port]).await;
    w.subscribe();
    for round in 1..=2 {
        let s = a.round(round).await;
        assert_eq!(w.send(&s, &notify(&s, &[0.5, 0.5], 7)), 204);
    }
    w.ended(Phase::Done).await;
    assert_eq!(w.has("clients=1 aggregated weights=7"), 2);
    assert_eq!(w.has(&format!("timed_out={}", cid(2))), 2);
    let patches = b.all("PATCH");
    assert_eq!(patches.len(), 2);
    assert_eq!(patches[0].body, json!({ "roundInd": 1, "skipFlInd": true }));
    assert_eq!(b.all("PUT").len(), 1, "asked again in round 2");
}

/// `on_timeout: wait` waits longer, but not for ever: then the client is
/// unselected, and the run goes on only with `min_clients`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn waiting_for_a_silent_client_is_bounded() {
    for (min, end) in [(1, Phase::Done), (2, Phase::Failed)] {
        let (wire, a, b) = two_scripted().await;
        let mut cfg = config(2, min);
        cfg.on_timeout = OnTimeout::Wait;
        let w = World::federated(cfg, wire, &[a.port, b.port]).await;
        w.subscribe();
        let start = Instant::now();
        let s = a.round(1).await;
        assert_eq!(w.send(&s, &notify(&s, &[0.5, 0.5], 7)), 204);
        if min == 1 {
            let s = a.round(2).await;
            assert!(start.elapsed() >= Duration::from_millis(1_500), "waited");
            assert_eq!(w.send(&s, &notify(&s, &[0.5, 0.5], 7)), 204);
        }
        w.ended(end).await;
        assert!(b.all("PUT").is_empty());
        let gone = b.all("POST").pop().unwrap();
        assert_eq!(gone.body["termCause"], "FL_CLI_UNSELECTED");
    }
}

/// `on_timeout: wait`: an update after the maximum response time still counts.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn waiting_takes_a_late_update() {
    let (wire, a, b) = two_scripted().await;
    let mut cfg = config(1, 2);
    cfg.on_timeout = OnTimeout::Wait;
    let w = World::federated(cfg, wire, &[a.port, b.port]).await;
    w.subscribe();
    let (s1, s2) = (a.round(1).await, b.round(1).await);
    assert_eq!(w.send(&s1, &notify(&s1, &[0.5, 0.5], 1)), 204);
    tokio::time::sleep(Duration::from_millis(1_350)).await;
    assert_eq!(w.send(&s2, &notify(&s2, &[0.5, 0.5], 1)), 204);
    w.ended(Phase::Done).await;
    assert_eq!(w.has("clients=2 aggregated"), 1, "{}", w.journal());
}

/// Step 4a: a Delay Event gets a new maximum response time once; the next one,
/// or one that expects too long, skips the round.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_delay_event_gets_more_time_once() {
    let (wire, a, b) = two_scripted().await;
    let w = World::federated(config(1, 2), wire, &[a.port, b.port]).await;
    w.subscribe();
    let (s1, s2) = (a.round(1).await, b.round(1).await);
    assert_eq!(w.send(&s1, &delay(&s1, "NEED_MORE_TIME", 2)), 204);
    assert_eq!(w.send(&s2, &delay(&s2, "NEED_MORE_TIME", 301)), 204);
    until("both PATCHes", || {
        a.all("PATCH").len() == 1 && b.all("PATCH").len() == 1
    })
    .await;
    let more = json!({ "roundInd": 1, "mLTrainRepInfo": { "maxResTime": 2 } });
    assert_eq!(a.all("PATCH")[0].body, more);
    let skip = json!({ "roundInd": 1, "skipFlInd": true });
    assert_eq!(b.all("PATCH")[0].body, skip);
    // Past the first maximum response time, within the new one.
    tokio::time::sleep(Duration::from_millis(1_400)).await;
    assert_eq!(w.phase(), Some(Phase::Running));
    assert_eq!(w.send(&s2, &notify(&s2, &[0.5, 0.5], 1)), 400, "skipped");
    assert_eq!(w.send(&s1, &delay(&s1, "NEED_MORE_TIME", 2)), 204);
    until("the skip", || a.all("PATCH").len() == 2).await;
    assert_eq!(a.all("PATCH")[1].body, skip);
    w.ended(Phase::Failed).await;
}

/// A client whose training failed is out of that round at once, and three
/// rounds with no update end the run.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rounds_without_an_update_end_the_run() {
    let (wire, a, b) = two_scripted().await;
    let w = World::federated(config(50, 2), wire, &[a.port, b.port]).await;
    let sub = w.subscribe();
    let start = Instant::now();
    for round in 1..=3 {
        for c in [&a, &b] {
            let s = c.round(round).await;
            assert_eq!(w.send(&s, &delay(&s, "ML_MODEL_TRAIN_FAILURE", 0)), 204);
        }
    }
    w.ended(Phase::Failed).await;
    assert!(
        start.elapsed() < Duration::from_secs(1),
        "no timeout waited"
    );
    assert_eq!(w.has("clients=0 carried over"), 3);
    let released = format!("hold released sub={sub} (fl run ended termCause=OTHER, no new model)");
    until("the release", || w.has(&released) == 1).await;
    assert_eq!(a.all("POST").pop().unwrap().body["termCause"], "OTHER");
}

/// Every update that is not a model of this round from this client is refused,
/// and changes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_wrong_notify_is_refused() {
    let (wire, a, b) = two_scripted().await;
    let w = World::federated(config(2, 2), wire, &[a.port, b.port]).await;
    w.subscribe();
    let (s1, s2) = (a.round(1).await, b.round(1).await);
    let good = notify(&s1, &[0.5, 0.5], 1);
    let with = |k: &str, v: Value| {
        let mut n = good.clone();
        n[k] = v;
        n
    };
    let (t1, t2) = (token_of(&s1), token_of(&s2));
    let text = good.to_string();
    assert_eq!(w.send_as("nope", &text, None), 404, "unknown token");
    assert_eq!(w.send_as(&t1[1..], &text, None), 404, "part of a token");
    assert_eq!(
        w.send_as(&t2, &text, None),
        404,
        "c1's update on c2's token"
    );
    assert_eq!(w.send_as(&t1, &text, Some(&cid(2))), 403, "sent by c2");
    for (why, body, status) in [
        ("future round", with("roundInd", json!(2)), 400),
        ("stale round", with("roundInd", json!(0)), 400),
        ("no round", with("roundInd", Value::Null), 400),
        ("no notifCorreId", with("notifCorreId", Value::Null), 400),
        ("other notifCorreId", with("notifCorreId", json!("x")), 404),
        ("other mlCorreId", with("mlCorreId", json!("x")), 404),
        (
            "nothing",
            json!({ "notifCorreId": s1["notifCorreId"], "roundInd": 1 }),
            400,
        ),
    ] {
        assert_eq!(w.send(&s1, &body), status, "{why}");
    }
    let report = |id: &str| {
        lock(&w.server.state)
            .member(NF_LOAD, id)
            .unwrap()
            .report
            .clone()
    };
    assert_eq!(report(&cid(1)), Report::Waiting, "still waited for");
    assert_eq!(report(&cid(2)), Report::Waiting);
    // The client's own identity is accepted, and a repeat is acknowledged but
    // not taken again.
    assert_eq!(w.send_as(&t1, &text, Some(&cid(1))), 204);
    assert_eq!(w.send(&s1, &notify(&s1, &[7.0, 7.0], 99)), 204);
    assert_eq!(w.send(&s2, &notify(&s2, &[0.5, 0.5], 1)), 204);
    a.round(2).await;
    assert_eq!(w.has("clients=2 aggregated weights=1,1"), 1);
    // Round 1's update after the round closed.
    assert_eq!(w.send(&s1, &good), 400, "late");
    assert_eq!(w.has("update_refused"), 10, "{}", w.journal());
}

/// A malformed or oversized model is refused, and its client is out of the
/// round without waiting for the timeout. `sample_cap` caps the others.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_bad_model_is_refused_and_the_round_goes_on() {
    let big = format!(
        "{{\"weights\":[1,1],\"x\":\"{}\"}}",
        "y".repeat(MAX_ML_FILE_BYTES)
    );
    let file = |f: &str| json!([{ "event": "NF_LOAD", "mlFile": f }]);
    for (why, infos) in [
        ("dimension", file("{\"weights\":[1],\"num_samples\":1}")),
        (
            "infinite",
            file("{\"weights\":[1,1e999],\"num_samples\":1}"),
        ),
        (
            "not a number",
            file("{\"weights\":[1,\"NaN\"],\"num_samples\":1}"),
        ),
        ("no samples", file("{\"weights\":[1,1],\"num_samples\":0}")),
        (
            "negative samples",
            file("{\"weights\":[1,1],\"num_samples\":-1}"),
        ),
        ("oversized", file(&big)),
        ("not JSON", file("weights")),
        (
            "by address",
            json!([{ "event": "NF_LOAD", "mLFileAddr": {} }]),
        ),
        (
            "other event",
            json!([{ "event": "UE_MOBILITY", "mlFile": "{}" }]),
        ),
        ("not a list", json!(7)),
    ] {
        let (wire, a, b) = two_scripted().await;
        let mut cfg = config(1, 2);
        cfg.sample_cap = 5;
        let w = World::federated(cfg, wire, &[a.port, b.port]).await;
        w.subscribe();
        let (s1, s2) = (a.round(1).await, b.round(1).await);
        let start = Instant::now();
        let mut n = notify(&s1, &[0.0, 0.0], 1);
        n["mLModelInfos"] = infos;
        assert_eq!(w.send(&s1, &n), 400, "{why}");
        assert_eq!(w.send(&s2, &notify(&s2, &[0.25, 0.5], 1_000)), 204);
        w.ended(Phase::Done).await;
        assert!(
            start.elapsed() < Duration::from_millis(900),
            "{why}: waited"
        );
        assert_eq!(w.has("clients=1 aggregated weights=5 "), 1, "{why}");
        assert_eq!(w.active(), [0.25, 0.5], "{why}");
    }
}

/// A Notify may come before the 201 of its Subscribe: it is matched by its
/// token and correlation, not by the Location.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_notify_before_the_201_counts() {
    let wire = Wire::default();
    let slot: Arc<Mutex<Option<Arc<Server>>>> = Arc::default();
    let early: Arc<Mutex<Vec<u16>>> = Arc::default();
    let (s, e) = (slot.clone(), early.clone());
    let a = Scripted::start("c1", &wire, move |got, _| {
        if got.path.ends_with("/subscriptions") {
            let body = notify(&got.body, &[0.5, 0.5], 1).to_string();
            let r = SbiRequest::post("/x").with_body(body, "application/json");
            let answer = handle_notify(lock(&s).as_ref(), &token_of(&got.body), &r);
            lock(&e).push(answer.status);
        }
        None
    })
    .await;
    let w = World::federated(config(1, 1), wire, &[a.port]).await;
    *lock(&slot) = Some(w.server.clone());
    w.subscribe();
    w.ended(Phase::Done).await;
    assert_eq!(*lock(&early), [204]);
    assert_eq!(w.has("clients=1 aggregated"), 1);
}

// ── Clients that refuse or go away ──

/// A refused Subscribe is not repeated; one with no usable answer is, each time
/// on a new token, and the old token stops working.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn subscribe_failures() {
    let wire = Wire::default();
    let a = Scripted::start("c1", &wire, |_, _| Some(403)).await;
    let b = Scripted::start("c2", &wire, |g, nth| {
        (g.path.ends_with("/subscriptions") && nth < 3).then_some(503)
    })
    .await;
    let w = World::federated(config(1, 1), wire, &[a.port, b.port]).await;
    w.subscribe();
    until("the 3rd try", || b.all("POST").len() == 3).await;
    let tries = b.all("POST");
    let tokens: BTreeSet<String> = tries.iter().map(|g| token_of(&g.body)).collect();
    assert_eq!(tokens.len(), 3);
    let old = &tries[0].body;
    assert_eq!(w.send(old, &notify(old, &[0.5, 0.5], 1)), 404);
    let s = &tries[2].body;
    assert_eq!(w.send(s, &notify(s, &[0.5, 0.5], 1)), 204);
    w.ended(Phase::Done).await;
    assert_eq!(a.all("POST").len(), 1);
    assert_eq!(w.has(&format!("subscribe client={} status=403", cid(1))), 1);
}

/// §6.2C.2.3: a client that lost its subscription (404) or does not take the
/// new round leaves the run, which goes on with `min_clients` or ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_client_that_is_gone_leaves_the_run() {
    for (status, min, puts, end) in [
        (404, 1, 1, Phase::Done),
        (500, 1, 3, Phase::Done),
        (404, 2, 1, Phase::Failed),
    ] {
        let wire = Wire::default();
        let a = Scripted::start("c1", &wire, |_, _| None).await;
        let b = Scripted::start("c2", &wire, move |g, _| {
            (g.method == "PUT").then_some(status)
        })
        .await;
        let w = World::federated(config(2, min), wire, &[a.port, b.port]).await;
        w.subscribe();
        for c in [&a, &b] {
            let s = c.round(1).await;
            assert_eq!(w.send(&s, &notify(&s, &[0.5, 0.5], 1)), 204);
        }
        if end == Phase::Done {
            let s = a.round(2).await;
            assert_eq!(w.send(&s, &notify(&s, &[0.5, 0.5], 1)), 204);
        }
        w.ended(end).await;
        assert_eq!(b.all("PUT").len(), puts, "{status}");
        let told = b.all("POST").len() == 2;
        assert_eq!(told, status == 500, "{status}: unsubscribed unless gone");
        assert!(lock(&w.notified).len() <= 1);
        if end == Phase::Failed {
            dispatch_ml_prov_notifications(w.ctx.clone()).await;
            assert!(lock(&w.notified).is_empty(), "no FL model, no Notify");
        }
    }
}

/// §6.2C.2.3 step 1b: a client may leave with a termination request.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_client_may_ask_to_leave() {
    let (wire, a, b) = two_scripted().await;
    let w = World::federated(config(2, 1), wire, &[a.port, b.port]).await;
    w.subscribe();
    let (s1, s2) = (a.round(1).await, b.round(1).await);
    let leave = json!({ "notifCorreId": s2["notifCorreId"], "termTrainReq": "NWDAF_OVERLOAD" });
    assert_eq!(w.send(&s2, &leave), 204);
    assert_eq!(w.send(&s1, &notify(&s1, &[0.5, 0.5], 1)), 204);
    let s = a.round(2).await;
    assert_eq!(w.send(&s, &notify(&s, &[0.5, 0.5], 1)), 204);
    w.ended(Phase::Done).await;
    assert!(b.all("PUT").is_empty());
    let end = b.all("POST").pop().unwrap();
    assert_eq!(end.body["termCause"], "FL_CLI_UNSELECTED");
}

/// Discovery is repeated until `min_clients` are found, and given up after a
/// bounded number of tries: then no client is asked and nothing is provisioned,
/// not even this NWDAF's own model. A new Subscribe tries again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn too_few_clients_end_the_run() {
    let wire = Wire::default();
    let a = Scripted::start("c1", &wire, |_, _| None).await;
    let w = World::federated(config(1, 2), wire.clone(), &[a.port]).await;
    let sub = w.subscribe();
    w.ended(Phase::Failed).await;
    assert_eq!(w.searches.load(Ordering::SeqCst), 4);
    until("the release", || {
        w.has(&format!("hold released sub={sub} ")) == 1
    })
    .await;
    for _ in 0..3 {
        dispatch_ml_prov_notifications(w.ctx.clone()).await;
    }
    assert!(lock(&w.notified).is_empty());
    assert!(a.all("POST").is_empty());
    assert_eq!(w.has("hold released"), 1);
    w.subscribe();
    until("the 2nd run", || w.has("hfl run start") == 2).await;

    let w = World::new(config(1, 1), "federated", wire, &[a.port], 2).await;
    w.subscribe();
    let s = a.round(1).await;
    assert_eq!(w.searches.load(Ordering::SeqCst), 3);
    assert_eq!(w.send(&s, &notify(&s, &[0.5, 0.5], 1)), 204);
    w.ended(Phase::Done).await;
}

// ── Consumers, the hold, start and stop ──

/// Step 6b/6c: with its last consumer gone the run ends with OTHER and nothing
/// is provisioned. A later Subscribe starts a new one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_last_consumer_leaving_ends_the_run() {
    let (wire, a, b) = two_scripted().await;
    let w = World::federated(config(9, 2), wire, &[a.port, b.port]).await;
    let (one, two) = (w.subscribe(), w.subscribe());
    assert_eq!(w.has("hfl run start"), 1);
    assert_eq!(w.has(&format!("hfl run joined sub={two}")), 1);
    let v1 = w.active();
    a.round(1).await;
    let remove = |id: &str| w.ctx.read().unwrap().remove_ml_prov_subscription(id);
    remove(&one).unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(w.phase(), Some(Phase::Running), "the other still waits");
    remove(&two).unwrap();
    until("the end", || w.phase().is_none()).await;
    for c in [&a, &b] {
        assert_eq!(c.all("POST").pop().unwrap().body["termCause"], "OTHER");
    }
    assert_eq!(w.active(), v1, "the predictor is untouched");
    assert!(lock(&w.notified).is_empty());
    w.subscribe();
    assert_eq!(w.phase(), Some(Phase::Running));
}

/// Two consumers get the one result, and one that comes later gets it without a
/// new run.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_consumer_gets_the_result() {
    let (wire, a, b) = two_scripted().await;
    let w = World::federated(config(1, 2), wire, &[a.port, b.port]).await;
    w.subscribe();
    w.subscribe();
    for c in [&a, &b] {
        let s = c.round(1).await;
        assert_eq!(w.send(&s, &notify(&s, &[0.5, 0.5], 1)), 204);
    }
    until("both notifies", || lock(&w.notified).len() == 2).await;
    w.subscribe();
    // Two ticks at once do not notify the same subscription twice.
    tokio::join!(
        dispatch_ml_prov_notifications(w.ctx.clone()),
        dispatch_ml_prov_notifications(w.ctx.clone())
    );
    assert_eq!(lock(&w.notified).len(), 3);
    assert_eq!(w.has("hfl run start"), 1);
}

/// Mode `local-only`: no run and no provision; the hold is logged on entry and
/// then once per [`HELD_LOG_EVERY`] ticks.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn local_only_holds_and_runs_nothing() {
    let (wire, a, b) = two_scripted().await;
    let ports = [a.port, b.port];
    let w = World::new(config(1, 2), "local-only", wire, &ports, 0).await;
    let sub = w.subscribe();
    for _ in 0..=HELD_LOG_EVERY {
        dispatch_ml_prov_notifications(w.ctx.clone()).await;
    }
    let held = format!("provision held sub={sub} (mode local-only, no fl run)");
    assert_eq!(w.has(&held), 2, "{}", w.journal());
    assert_eq!(w.searches.load(Ordering::SeqCst), 0);
    assert!(lock(&w.notified).is_empty());
    // The bookkeeping goes with the subscription.
    w.ctx.read().unwrap().remove_ml_prov_subscription(&sub);
    dispatch_ml_prov_notifications(w.ctx.clone()).await;
    assert!(lock(&w.server.state).held.is_empty());
}

/// A panic in the accuracy leaves the round without one; a panic in the final
/// model ends the run, and the predictor in use stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_panic_ends_the_run_not_the_server() {
    let (wire, a, b) = two_scripted().await;
    let mut cfg = config(1, 2);
    cfg.target_accuracy = Some(1.0);
    let w = World::federated(cfg, wire, &[a.port, b.port]).await;
    let before = w.active();
    w.subscribe();
    for c in [&a, &b] {
        let s = c.round(1).await;
        assert_eq!(w.send(&s, &notify(&s, &[9.5, 0.5], 1)), 204);
    }
    w.ended(Phase::Failed).await;
    assert_eq!(w.has("hfl accuracy failed"), 1);
    assert_eq!(w.has("the run panicked"), 1);
    assert_eq!(w.active(), before);
    assert!(lock(&w.server.state).runs.is_empty());
    assert!(lock(&w.model.finished).is_empty());
}

/// A shutdown tells the clients, and nothing starts after it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_shutdown_unsubscribes_the_clients() {
    let (wire, a, b) = two_scripted().await;
    let w = World::federated(config(9, 2), wire, &[a.port, b.port]).await;
    w.subscribe();
    a.round(1).await;
    b.round(1).await;
    w.server.shutdown().await;
    for c in [&a, &b] {
        assert_eq!(c.all("POST").pop().unwrap().body["termCause"], "OTHER");
    }
    w.subscribe();
    assert!(lock(&w.server.state).runs.is_empty());
}

/// After a restart a subscription that was never notified starts a run; one
/// that was notified does not, and is not sent this NWDAF's own model.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restored_subscription_starts_a_run() {
    let restored = |id: &str, port: u16, notified: bool| {
        let uri = format!("http://127.0.0.1:{port}/prov");
        let mut s = MlProvSubscription::new(id.to_string(), uri, None, vec![NF_LOAD]);
        s.notified = notified;
        s
    };
    for notified in [true, false] {
        let w = World::federated(config(1, 1), Wire::default(), &[]).await;
        lock(&w.server.state).stopping = true;
        let sub = restored("mlsub-old", w.consumer_port, notified);
        w.ctx.read().unwrap().add_ml_prov_subscription(sub).unwrap();
        lock(&w.server.state).stopping = false;
        w.server.resume();
        assert_eq!(w.phase().is_some(), !notified);
        dispatch_ml_prov_notifications(w.ctx.clone()).await;
        assert!(lock(&w.notified).is_empty());
    }
}

// ── Gating ──

/// Only a configured server with a global model runs. Everything else leaves
/// the context, and with it the feature negotiation, as without `hfl`.
#[tokio::test]
async fn only_a_configured_server_with_a_model_runs() {
    let server = Plan::Configured(FlConfig::new(Capability::Server));
    let client = Plan::Configured(FlConfig::new(Capability::Client));
    let on = Some("federated");
    for (plan, mode, with_model, runs) in [
        (&Plan::Off, on, true, false),
        (&Plan::Ignored, None, true, false),
        (&client, on, true, false),
        (&server, on, false, false),
        (&server, None, true, false),
        (&server, on, true, true),
    ] {
        let ctx = Arc::new(RwLock::new(NwdafContext::new(OWN.to_string())));
        let model = with_model.then(|| Arc::new(Model::default()) as Arc<dyn GlobalModel>);
        let s = start(plan, mode, model, &ctx, "http://127.0.0.1:9", OWN);
        assert_eq!(s.is_some(), runs, "{plan:?} {mode:?} {with_model}");
        let ctx = ctx.read().unwrap();
        assert_eq!(ctx.fl_server().is_some(), runs);
        let feats = if runs { "9" } else { "8" };
        assert_eq!(ctx.ml_prov_supported_features(), feats);
    }
}

/// Without a server the callback is the router's own 404, and a provision goes
/// out as before.
#[tokio::test]
async fn without_a_server_nothing_changes() {
    assert!(server().is_none(), "no test installs a process-wide server");
    let path = "/nnwdaf-callback/v1/fl-train/x";
    let other = "/nnwdaf-callback/v1/no-such/x";
    for method in ["POST", "GET"] {
        let ask = |uri: &str| {
            let mut r = SbiRequest::post(uri);
            r.header.method = method.to_string();
            crate::nwdaf_sbi_request_handler(r)
        };
        let (got, want) = (ask(path).await, ask(other).await);
        assert_eq!((got.status, want.status), (404, 404));
        let want = want.http.content.unwrap().replace("no-such", "fl-train");
        assert_eq!(got.http.content.unwrap(), want);
    }
    let r = handle_notify(None, "x", &SbiRequest::post(path));
    assert_eq!(r.status, 404);
    assert!(!holds_callback_token(None, ""));
}

// ── Small parts ──

/// Only the id is taken from a Location, never a host or a path.
#[test]
fn a_location_gives_only_an_id() {
    for (location, want) in [
        ("/nnwdaf-mlmodeltraining/v1/subscriptions/a-1", Some("a-1")),
        ("https://evil.example/x/y/a_2?q=1#f", Some("a_2")),
        ("/subscriptions/", None),
        ("/subscriptions/..", None),
        ("/subscriptions/a%2Fb", None),
        ("", None),
    ] {
        assert_eq!(resource_id(location), want, "{location}");
    }
    assert_eq!(resource_id(&"a".repeat(129)), None);
}

/// The clients of a search result: FL clients of the event with the service,
/// not this NWDAF, each once, in id order, at most [`MAX_CLIENTS`].
#[test]
fn only_fl_clients_of_the_event_are_taken() {
    let ids = |list: Vec<Value>| -> Vec<String> {
        clients_in(&json!({ "nfInstances": list }), NF_LOAD, OWN)
            .into_iter()
            .map(|(id, _, _)| id)
            .collect()
    };
    let good = |n| instance(&cid(n), 80, "FL_CLIENT");
    let with = |n, path: &str, v: Value| {
        let mut i = good(n);
        *i.pointer_mut(path).unwrap() = v;
        i
    };
    let item = "/nwdafInfo/mlAnalyticsList/0/mlAnalyticsIds";
    let got = ids(vec![
        good(2),
        instance(&cid(1), 80, "FL_SERVER_AND_CLIENT"),
        good(2),
        instance(&cid(3), 80, "FL_SERVER"),
        with(4, "/nfType", json!("AF")),
        with(5, item, json!(["UE_MOBILITY"])),
        with(6, "/nfServices", json!([])),
        with(7, "/nfInstanceId", json!("a\nb")),
        instance(&OWN.to_ascii_uppercase(), 80, "FL_CLIENT"),
        json!({}),
    ]);
    assert_eq!(got, [cid(1), cid(2)]);
    assert_eq!(ids((1..=20).map(good).collect()).len(), MAX_CLIENTS);
    assert!(clients_in(&Value::Null, NF_LOAD, OWN).is_empty());
}
