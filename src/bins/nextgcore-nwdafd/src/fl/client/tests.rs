//! The FL client producer (nextgsim#482 PR 3).
use super::*;
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::Instant;

const OWNER: &str = "5a1b2c3d-0482-4000-8000-000000000001";
const OTHER: &str = "5a1b2c3d-0482-4000-8000-000000000002";
const BASE: &str = "/nnwdaf-mlmodeltraining/v1/subscriptions";
const TOKEN: &str = "SECRETTOKEN123";

/// A deterministic trainer: adds 1 to every weight, 10 samples, loss 0.5.
struct Stub {
    dim: usize,
    estimate: Duration,
    takes: Duration,
    fail: bool,
    panic: bool,
    calls: Mutex<Vec<(u32, Vec<f64>)>>,
    /// The round it announces no delay for.
    silent: Option<u32>,
    finished: Mutex<Vec<Vec<f64>>>,
}

impl Stub {
    fn new() -> Arc<Stub> {
        Arc::new(Stub {
            dim: 2,
            estimate: Duration::ZERO,
            takes: Duration::ZERO,
            fail: false,
            panic: false,
            calls: Mutex::new(Vec::new()),
            silent: None,
            finished: Mutex::new(Vec::new()),
        })
    }
    fn slow(takes: Duration, estimate: Duration) -> Arc<Stub> {
        Arc::new(Stub {
            takes,
            estimate,
            ..Arc::try_unwrap(Stub::new()).ok().unwrap()
        })
    }
    fn calls(&self) -> Vec<(u32, Vec<f64>)> {
        lock(&self.calls).clone()
    }
}

impl Trainer for Stub {
    fn dimension(&self, _: AnalyticsId) -> usize {
        self.dim
    }
    fn estimate(&self, _: AnalyticsId) -> Duration {
        self.estimate
    }
    fn train(&self, _: AnalyticsId, global: &[f64], round: u32) -> Result<LocalUpdate, String> {
        lock(&self.calls).push((round, global.to_vec()));
        std::thread::sleep(self.takes);
        if self.panic {
            panic!("stub trainer panic");
        }
        if self.fail {
            return Err("stub failure".into());
        }
        Ok(LocalUpdate {
            weights: global.iter().map(|w| w + 1.0).collect(),
            num_samples: 10,
            loss: 0.5,
        })
    }
    fn silent(&self, round: u32) -> bool {
        self.silent == Some(round)
    }
    fn finished(&self, event: AnalyticsId, weights: &[f64]) {
        assert_eq!(event, AnalyticsId::NfLoad);
        lock(&self.finished).push(weights.to_vec());
    }
}

fn client_with(trainer: Arc<Stub>) -> Arc<Client> {
    Client::new(FlConfig::new(Capability::Client), Some(trainer))
}

/// A notify sink: records every body sent to its own path, answers `status`.
/// Any other path is a stray Notify (another process's test, on a reused port):
/// 404, not recorded.
struct Sink {
    port: u16,
    path: String,
    bodies: Arc<Mutex<Vec<Value>>>,
    status: Arc<AtomicU16>,
    _server: nextgcore_sbi::SbiServer,
}

impl Sink {
    async fn start() -> Sink {
        // A plaintext sink: the dev profile, or the peer client dials https
        // (the owner rule is passed to the router explicitly).
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let bodies = Arc::new(Mutex::new(Vec::new()));
        let status = Arc::new(AtomicU16::new(204));
        let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let server = nextgcore_sbi::SbiServer::on_listener(
            nextgcore_sbi::SbiServerConfig::new(addr),
            listener,
        );
        static SINKS: AtomicU16 = AtomicU16::new(0);
        let path = format!(
            "/nnwdaf-callback/v1/fl-train/{TOKEN}-{}-{}",
            std::process::id(),
            SINKS.fetch_add(1, Ordering::SeqCst)
        );
        let (b, s, own) = (bodies.clone(), status.clone(), path.clone());
        server
            .start(move |req: SbiRequest| {
                let (b, s, own) = (b.clone(), s.clone(), own.clone());
                async move {
                    nextgcore_sbi::test_support::assert_callback(
                        &req,
                        Some("Nnwdaf_MLModelTraining_myNotification"),
                    );
                    if req.header.uri != own {
                        return SbiResponse::with_status(404);
                    }
                    let body = req
                        .http
                        .content
                        .as_deref()
                        .and_then(|t| serde_json::from_str(t).ok())
                        .unwrap_or(Value::Null);
                    lock(&b).push(body);
                    SbiResponse::with_status(s.load(Ordering::SeqCst))
                }
            })
            .await
            .expect("sink");
        Sink {
            port: addr.port(),
            path,
            bodies,
            status,
            _server: server,
        }
    }
    fn uri(&self) -> String {
        format!("http://127.0.0.1:{}{}", self.port, self.path)
    }
    fn bodies(&self) -> Vec<Value> {
        lock(&self.bodies).clone()
    }
    async fn wait_for(&self, n: usize, within: Duration) -> Vec<Value> {
        let end = Instant::now() + within;
        while Instant::now() < end {
            let b = self.bodies();
            if b.len() >= n {
                return b;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        self.bodies()
    }
}

fn ml_file(w: &[f64]) -> String {
    MlFile {
        weights: w.to_vec(),
        num_samples: 0,
    }
    .render()
}

fn sub_body(notif: &str) -> Value {
    nextgcore_sbi::test_support::use_dev_profile();
    json!({
        "notifUri": notif,
        "notifCorreId": "corr-1",
        "mlCorreId": "ml-1",
        "mLEventSubscs": [{
            "mLEvent": "NF_LOAD",
            "mLEventFilter": {},
            "modelInterInfo": "nextg"
        }],
        "mLModelInfos": [{ "event": "NF_LOAD", "mlFile": ml_file(&[0.5, 0.25]) }],
        "mLTrainRepInfo": { "maxResTime": 10 },
        "roundInd": 1,
        "suppFeats": "3"
    })
}

fn req(method: &str, uri: &str, body: Option<&Value>, sub: Option<&str>) -> SbiRequest {
    let mut r = match method {
        "POST" => SbiRequest::post(uri),
        "PUT" => SbiRequest::put(uri),
        "PATCH" => SbiRequest::patch(uri),
        "DELETE" => SbiRequest::delete(uri),
        _ => SbiRequest::get(uri),
    };
    if let Some(b) = body {
        r = r.with_json_body(b).unwrap();
    }
    r.oauth2_subject = sub.map(str::to_string);
    r
}

fn call(c: &Arc<Client>, r: SbiRequest) -> SbiResponse {
    let path = r.header.uri.clone();
    let rest: Vec<&str> = path
        .trim_start_matches("/nnwdaf-mlmodeltraining/v1/")
        .split('/')
        .collect();
    let method = r.header.method.clone();
    route_with(Some(c), &method, &rest, &r, true)
}

fn json_of(r: &SbiResponse) -> Value {
    serde_json::from_str(r.http.content.as_deref().unwrap_or("null")).unwrap_or(Value::Null)
}

fn create_ok(c: &Arc<Client>, body: &Value) -> String {
    let r = call(c, req("POST", BASE, Some(body), Some(OWNER)));
    assert_eq!(r.status, 201, "{:?}", r.http.content);
    let loc = r.http.get_header("Location").unwrap().clone();
    assert!(loc.starts_with(&format!("{BASE}/")), "{loc}");
    loc.rsplit('/').next().unwrap().to_string()
}

fn models_of(n: &Value) -> Vec<MlFile> {
    n["mLModelInfos"]
        .as_array()
        .map(|l| {
            l.iter()
                .map(|m| MlFile::parse(m["mlFile"].as_str().unwrap(), 2).unwrap())
                .collect()
        })
        .unwrap_or_default()
}

// ── Gating ──

/// Off, ignored, a server: no client, so the routes are not served. A
/// configured client is served, with no trainer in this build.
#[test]
fn only_a_configured_client_is_served() {
    assert!(client_for(&Plan::Off, None).is_none());
    assert!(client_for(&Plan::Ignored, None).is_none());
    assert!(client_for(&Plan::Configured(FlConfig::new(Capability::Server)), None).is_none());
    let c = client_for(&Plan::Configured(FlConfig::new(Capability::Client)), None).unwrap();
    assert!(!c.has_trainer());
    assert!(!trainer_installed(), "nothing installs a client in tests");
    let r = route_with(
        None,
        "POST",
        &["subscriptions"],
        &SbiRequest::post(BASE),
        true,
    );
    assert_eq!(r.status, 404);
}

/// With no client installed (the block off, the kill switch, a server), the
/// router answers the MLModelTraining paths exactly as a build without the
/// feature: its catch-all 404.
#[tokio::test]
async fn without_a_client_the_router_answers_as_main() {
    assert!(client().is_none());
    for (method, path) in [
        ("POST", BASE.to_string()),
        ("PUT", format!("{BASE}/x")),
        ("DELETE", format!("{BASE}/x")),
        ("POST", format!("{BASE}/x/unsubscribe-info")),
    ] {
        let r = crate::nwdaf_sbi_request_handler_with(
            req(method, &path, Some(&sub_body("http://h:1/n")), Some(OWNER)),
            nextgcore_sbi::security::SbiProfile::Dev,
        )
        .await;
        let main =
            nextgcore_sbi::server::send_not_found(&format!("Resource not found: {path}"), None);
        assert_eq!(r.status, main.status, "{method} {path}");
        assert_eq!(r.http.content, main.http.content, "{method} {path}");
    }
}

/// No trainer: a Subscribe gets 500 UNAVAILABLE_ML_MODEL_TRAINING_FOR_ALLEVENTS
/// with the named reason, nothing is stored, and every id is 404.
#[test]
fn without_a_trainer_a_subscribe_is_500_with_the_reason() {
    let c = Client::new(FlConfig::new(Capability::Client), None);
    let r = call(
        &c,
        req("POST", BASE, Some(&sub_body("http://h:1/n")), Some(OWNER)),
    );
    assert_eq!(r.status, 500);
    let p = json_of(&r);
    assert_eq!(p["cause"], UNAVAILABLE_FOR_ALL_EVENTS);
    assert_eq!(p["detail"], NO_TRAINER_DETAIL);
    assert_eq!(c.subscriptions(), 0);
    for m in ["PUT", "PATCH", "DELETE"] {
        let r = call(
            &c,
            req(
                m,
                &format!("{BASE}/x"),
                Some(&sub_body("http://h:1/n")),
                Some(OWNER),
            ),
        );
        assert_eq!(r.status, 404, "{m}");
    }
}

// ── Create ──

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_subscribe_is_201_trains_and_notifies_the_local_model() {
    let sink = Sink::start().await;
    let stub = Stub::new();
    let c = client_with(stub.clone());
    let body = sub_body(&sink.uri());
    let r = call(&c, req("POST", BASE, Some(&body), Some(OWNER)));
    assert_eq!(r.status, 201);
    let echo = json_of(&r);
    assert_eq!(echo["suppFeats"], "1", "UnsubscribeWithInfo shared");
    assert_eq!(echo["notifCorreId"], "corr-1");
    assert!(echo.get("failEventReports").is_none());
    let got = sink.wait_for(1, Duration::from_secs(5)).await;
    assert_eq!(got.len(), 1, "{got:?}");
    let n = &got[0];
    assert_eq!(n["notifCorreId"], "corr-1");
    assert_eq!(n["mlCorreId"], "ml-1");
    assert_eq!(n["roundInd"], 1);
    assert_eq!(n["mLModelInfos"][0]["event"], "NF_LOAD");
    assert_eq!(
        models_of(n),
        vec![MlFile {
            weights: vec![1.5, 1.25],
            num_samples: 10
        }]
    );
    assert_eq!(n["statusReport"]["mlModelLoss"], 0.5);
    assert!(n.get("delayEventNotif").is_none());
    assert_eq!(stub.calls(), vec![(1, vec![0.5, 0.25])]);
    let id = r
        .http
        .get_header("Location")
        .unwrap()
        .rsplit('/')
        .next()
        .unwrap()
        .to_string();
    assert_eq!(c.round_of(&id), Some((1, false)));
}

#[test]
fn supp_feats_is_negotiated() {
    for (theirs, ours) in [
        ("1", Some("1")),
        ("3", Some("1")),
        ("2", Some("0")),
        ("f1", Some("1")),
    ] {
        assert_eq!(
            negotiate(Some(&json!(theirs))).unwrap().as_deref(),
            ours,
            "{theirs}"
        );
    }
    assert_eq!(negotiate(None).unwrap(), None);
    for bad in [json!(""), json!("xz"), json!(1)] {
        assert_eq!(negotiate(Some(&bad)).unwrap_err().status, 400, "{bad}");
    }
}

/// Each mandatory attribute (TS 29.520 §4.6.2.2.2) missing is 400 naming it.
#[tokio::test]
async fn a_missing_mandatory_attribute_is_400_naming_it() {
    let c = client_with(Stub::new());
    let cases: [(&str, fn(&mut Value)); 6] = [
        ("notifUri", |b| {
            b.as_object_mut().unwrap().remove("notifUri");
        }),
        ("notifCorreId", |b| {
            b.as_object_mut().unwrap().remove("notifCorreId");
        }),
        ("mLEventSubscs", |b| {
            b.as_object_mut().unwrap().remove("mLEventSubscs");
        }),
        ("mLEventSubscs[0].mLEvent", |b| {
            b["mLEventSubscs"][0]
                .as_object_mut()
                .unwrap()
                .remove("mLEvent");
        }),
        ("mLEventSubscs[0].mLEventFilter", |b| {
            b["mLEventSubscs"][0]
                .as_object_mut()
                .unwrap()
                .remove("mLEventFilter");
        }),
        ("mLEventSubscs[0].modelInterInfo", |b| {
            b["mLEventSubscs"][0]
                .as_object_mut()
                .unwrap()
                .remove("modelInterInfo");
        }),
    ];
    for (attr, strip) in cases {
        let mut b = sub_body("http://h:1/n");
        strip(&mut b);
        let r = call(&c, req("POST", BASE, Some(&b), Some(OWNER)));
        assert_eq!(r.status, 400, "{attr}");
        let p = json_of(&r);
        assert_eq!(p["cause"], "MANDATORY_IE_MISSING", "{attr}");
        assert_eq!(p["invalidParams"][0]["param"], attr);
    }
    assert_eq!(c.subscriptions(), 0);
}

/// An event this NWDAF does not train goes to failEventReports; none trained
/// is 500.
#[tokio::test]
async fn untrained_events_are_reported_and_none_is_500() {
    let c = client_with(Stub::new());
    let mut b = sub_body("http://h:1/n");
    b["mLPreFlag"] = json!(true);
    b["mLEventSubscs"]
        .as_array_mut()
        .unwrap()
        .push(json!({"mLEvent": "UE_MOBILITY", "mLEventFilter": {}, "modelInterInfo": "nextg"}));
    let r = call(&c, req("POST", BASE, Some(&b), Some(OWNER)));
    assert_eq!(r.status, 201);
    assert_eq!(
        json_of(&r)["failEventReports"],
        json!([{ "mLTrainEvent": "UE_MOBILITY", "failureCodeTrain": UNAVAILABLE_ML_MODEL_TRAIN }])
    );
    b["mLEventSubscs"] =
        json!([{"mLEvent": "UE_MOBILITY", "mLEventFilter": {}, "modelInterInfo": "nextg"}]);
    let r = call(&c, req("POST", BASE, Some(&b), Some(OWNER)));
    assert_eq!(r.status, 500);
    assert_eq!(json_of(&r)["cause"], UNAVAILABLE_FOR_ALL_EVENTS);
}

#[tokio::test]
async fn a_bad_ml_file_is_400_and_an_address_only_model_403() {
    let c = client_with(Stub::new());
    let big = format!(
        "{{\"weights\":[1,2],\"pad\":\"{}\"}}",
        "x".repeat(MAX_ML_FILE_BYTES)
    );
    for (name, file) in [
        ("not JSON", json!("weights")),
        ("wrong dimension", json!(ml_file(&[1.0, 2.0, 3.0]))),
        ("out of range", json!("{\"weights\":[1e400,1]}")),
        ("not a number", json!("{\"weights\":[\"a\",1]}")),
        ("too big", json!(big)),
        ("not a string", json!(3)),
    ] {
        let mut b = sub_body("http://h:1/n");
        b["mLModelInfos"][0]["mlFile"] = file;
        let r = call(&c, req("POST", BASE, Some(&b), Some(OWNER)));
        assert_eq!(r.status, 400, "{name}");
        assert_eq!(json_of(&r)["cause"], "MANDATORY_IE_INCORRECT", "{name}");
    }
    let mut b = sub_body("http://h:1/n");
    b["mLModelInfos"] =
        json!([{ "event": "NF_LOAD", "mLFileAddr": { "mLModelUrl": "http://m/x" } }]);
    let r = call(&c, req("POST", BASE, Some(&b), Some(OWNER)));
    assert_eq!(r.status, 403);
    assert_eq!(json_of(&r)["cause"], REQS_NOT_MET);
    assert_eq!(c.subscriptions(), 0);
}

#[test]
fn ml_file_round_trips() {
    let f = MlFile {
        weights: vec![0.1, -2.5e-7],
        num_samples: 42,
    };
    assert_eq!(MlFile::parse(&f.render(), 2), Ok(f));
    assert_eq!(
        MlFile::parse("{\"weights\":[1,2]}", 2).unwrap().num_samples,
        0
    );
    assert!(MlFile::parse("{\"weights\":[1,2],\"num_samples\":-1}", 2).is_err());
    assert!(MlFile::parse("{\"weights\":[1,2]}", 3).is_err());
    assert!(MlFile::parse("{}", 2).is_err());
}

/// Weights cross an `mlFile` bit for bit, so a run's digest does not depend on
/// how often they are sent (`float_roundtrip`, which the `hfl` feature turns on:
/// without it some values come back one unit in the last place off).
#[test]
fn weights_cross_an_ml_file_exactly() {
    let mut x = 0x9E37_79B9_7F4A_7C15u64;
    let weights: Vec<f64> = (0..10_000)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x as f64 / u64::MAX as f64 - 0.5) * 3.0
        })
        .collect();
    for w in weights.chunks(100) {
        let back = MlFile::parse(&ml_file(w), w.len()).unwrap().weights;
        let bits = |v: &[f64]| v.iter().map(|w| w.to_bits()).collect::<Vec<_>>();
        assert_eq!(bits(&back), bits(w));
    }
}

/// The trainer is given the final model once the server says FL_FINISHED, and
/// only then. An unusable one is left out; the answer is 204 all the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_trainer_gets_the_final_model() {
    let model = |e: &str, f: String| json!([{ "event": e, "mlFile": f }]);
    let last = ml_file(&[7.0, 8.0]);
    for (cause, models, want) in [
        (
            "FL_FINISHED",
            model("NF_LOAD", last.clone()),
            Some([7.0, 8.0]),
        ),
        ("OTHER", model("NF_LOAD", last.clone()), None),
        ("FL_FINISHED", model("UE_MOBILITY", last), None),
        ("FL_FINISHED", model("NF_LOAD", ml_file(&[7.0])), None),
        ("FL_FINISHED", json!("x"), None),
    ] {
        let sink = Sink::start().await;
        let stub = Stub::new();
        let c = client_with(stub.clone());
        let id = create_ok(&c, &sub_body(&sink.uri()));
        sink.wait_for(1, Duration::from_secs(5)).await;
        let body = json!({ "termCause": cause, "mLModelInfos": models });
        let uri = format!("{BASE}/{id}/unsubscribe-info");
        let r = call(&c, req("POST", &uri, Some(&body), Some(OWNER)));
        assert_eq!(r.status, 204, "{body}");
        let end = Instant::now() + Duration::from_secs(5);
        while want.is_some() && lock(&stub.finished).is_empty() && Instant::now() < end {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        if want.is_none() {
            // The trainer is told after the answer: give a wrong call time to land.
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
        let got = lock(&stub.finished).clone();
        assert_eq!(got, Vec::from_iter(want.map(Vec::from)), "{body}");
    }
}

/// The cap is 403 OVERLOAD; a DELETE frees a slot.
#[tokio::test]
async fn the_cap_is_403_overload() {
    let c = Client::with_limits(
        FlConfig::new(Capability::Client),
        Some(Stub::new()),
        2,
        NOTIFY_BUDGET,
    );
    assert_eq!(Client::new(FlConfig::new(Capability::Client), None).cap, 8);
    let mut b = sub_body("http://h:1/n");
    b["mLPreFlag"] = json!(true);
    let first = create_ok(&c, &b);
    create_ok(&c, &b);
    let r = call(&c, req("POST", BASE, Some(&b), Some(OWNER)));
    assert_eq!(r.status, 403);
    assert_eq!(json_of(&r)["cause"], OVERLOAD);
    let r = call(
        &c,
        req("DELETE", &format!("{BASE}/{first}"), None, Some(OWNER)),
    );
    assert_eq!(r.status, 204);
    create_ok(&c, &b);
}

/// `notifUri`, `roundInd`, `maxResTime` and the flags are checked; the
/// notifUri is never echoed in the refusal.
#[tokio::test]
async fn bad_optional_attributes_are_400() {
    let c = client_with(Stub::new());
    for (attr, v) in [
        (
            "notifUri",
            json!(format!("ftp://h/nnwdaf-callback/v1/fl-train/{TOKEN}")),
        ),
        ("notifUri", json!("http://")),
        (
            "notifUri",
            json!(format!("http://h:1/nnwdaf-callback/v1/fl-train/{TOKEN} x")),
        ),
        ("notifCorreId", json!("")),
        ("mlCorreId", json!("x".repeat(MAX_CORRE_ID_LEN + 1))),
        ("roundInd", json!(0)),
        ("roundInd", json!(MAX_ROUND + 1)),
        ("mLTrainRepInfo", json!({ "maxResTime": "10" })),
        ("mLPreFlag", json!("yes")),
        ("skipFlInd", json!(1)),
        ("suppFeats", json!("g")),
        ("mLEventSubscs", json!([])),
    ] {
        let mut b = sub_body("http://h:1/n");
        b[attr] = v;
        let r = call(&c, req("POST", BASE, Some(&b), Some(OWNER)));
        assert_eq!(r.status, 400, "{attr}");
        assert!(!r.http.content.clone().unwrap_or_default().contains(TOKEN));
    }
    let r = call(
        &c,
        SbiRequest::post(BASE)
            .with_body("not json", "application/json")
            .tap_sub(OWNER),
    );
    assert_eq!(r.status, 400);
    assert_eq!(c.subscriptions(), 0);
}

trait TapSub {
    fn tap_sub(self, sub: &str) -> Self;
}
impl TapSub for SbiRequest {
    fn tap_sub(mut self, sub: &str) -> Self {
        self.oauth2_subject = Some(sub.to_string());
        self
    }
}

#[test]
fn max_res_time_is_clamped() {
    let t = |v: Value| max_res(Some(&json!({ "maxResTime": v }))).unwrap();
    assert_eq!(t(json!(0)), Some(Duration::from_secs(1)));
    assert_eq!(t(json!(7)), Some(Duration::from_secs(7)));
    assert_eq!(t(json!(10_000)), Some(Duration::from_secs(MAX_RES_TIME_S)));
    assert_eq!(max_res(Some(&json!({}))).unwrap(), None);
    assert_eq!(max_res(None).unwrap(), None);
}

// ── Rounds ──

/// mLPreFlag: 201 at round 0 and no training; PUT round 1 then trains.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn preparation_trains_nothing_until_round_1() {
    let sink = Sink::start().await;
    let stub = Stub::new();
    let c = client_with(stub.clone());
    let mut b = sub_body(&sink.uri());
    b["mLPreFlag"] = json!(true);
    let id = create_ok(&c, &b);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(stub.calls().is_empty());
    assert_eq!(c.round_of(&id), Some((0, false)));
    let mut put = sub_body(&sink.uri());
    put["roundInd"] = json!(1);
    let r = call(
        &c,
        req("PUT", &format!("{BASE}/{id}"), Some(&put), Some(OWNER)),
    );
    assert_eq!(r.status, 200);
    assert_eq!(json_of(&r)["suppFeats"], "1", "kept from the create");
    assert_eq!(sink.wait_for(1, Duration::from_secs(5)).await.len(), 1);
    assert_eq!(stub.calls(), vec![(1, vec![0.5, 0.25])]);
}

/// Round N+1 trains from the PUT's global model; stale and skipped round
/// numbers are 400.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_next_round_trains_the_new_global_model() {
    let sink = Sink::start().await;
    let stub = Stub::new();
    let c = client_with(stub.clone());
    let id = create_ok(&c, &sub_body(&sink.uri()));
    sink.wait_for(1, Duration::from_secs(5)).await;
    let uri = format!("{BASE}/{id}");
    let mut put = sub_body(&sink.uri());
    put["roundInd"] = json!(2);
    put["mLModelInfos"][0]["mlFile"] = json!(ml_file(&[3.0, 4.0]));
    assert_eq!(
        call(&c, req("PUT", &uri, Some(&put), Some(OWNER))).status,
        200
    );
    let got = sink.wait_for(2, Duration::from_secs(5)).await;
    assert_eq!(got[1]["roundInd"], 2);
    assert_eq!(models_of(&got[1])[0].weights, vec![4.0, 5.0]);
    assert_eq!(stub.calls()[1], (2, vec![3.0, 4.0]));
    for (round, why) in [
        (1, "stale"),
        (4, "skipped"),
        (2, "a new model in the current round"),
    ] {
        let mut p = put.clone();
        p["roundInd"] = json!(round);
        p["mLModelInfos"][0]["mlFile"] = json!(ml_file(&[9.0, 9.0]));
        let r = call(&c, req("PUT", &uri, Some(&p), Some(OWNER)));
        assert_eq!(r.status, 400, "{why}");
        assert_eq!(
            json_of(&r)["invalidParams"][0]["param"],
            "roundInd",
            "{why}"
        );
    }
    // The current round with nothing to change is 400 too.
    let r = call(
        &c,
        req("PATCH", &uri, Some(&json!({ "roundInd": 2 })), Some(OWNER)),
    );
    assert_eq!(r.status, 400);
    // The trained events may not change on a PUT.
    let mut p = put.clone();
    p["roundInd"] = json!(3);
    p["mLEventSubscs"][0]["mLEvent"] = json!("UE_MOBILITY");
    assert_eq!(
        call(&c, req("PUT", &uri, Some(&p), Some(OWNER))).status,
        400
    );
    // A PUT is a full representation: no notifUri is 400.
    let mut p = put.clone();
    p["roundInd"] = json!(3);
    p.as_object_mut().unwrap().remove("notifUri");
    assert_eq!(
        call(&c, req("PUT", &uri, Some(&p), Some(OWNER))).status,
        400
    );
    assert_eq!(c.round_of(&id), Some((2, false)));
    assert_eq!(stub.calls().len(), 2);
}

/// A new round while the previous one trains is 403 ML_TRAINING_NOT_COMPLETE.
/// A PATCH of the current round's maxResTime (step 4a) is accepted, and
/// skipFlInd stops the round with nothing sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_round_in_flight_refuses_the_next_and_can_be_extended_or_skipped() {
    let sink = Sink::start().await;
    let stub = Stub::slow(Duration::from_millis(600), Duration::ZERO);
    let c = client_with(stub.clone());
    let id = create_ok(&c, &sub_body(&sink.uri()));
    let uri = format!("{BASE}/{id}");
    assert_eq!(c.round_of(&id), Some((1, true)));
    let mut put = sub_body(&sink.uri());
    put["roundInd"] = json!(2);
    let r = call(&c, req("PUT", &uri, Some(&put), Some(OWNER)));
    assert_eq!(r.status, 403);
    assert_eq!(json_of(&r)["cause"], TRAINING_NOT_COMPLETE);
    let ext = json!({ "roundInd": 1, "mLTrainRepInfo": { "maxResTime": 30 } });
    let r = call(&c, req("PATCH", &uri, Some(&ext), Some(OWNER)));
    assert_eq!(r.status, 200);
    assert_eq!(json_of(&r)["mLTrainRepInfo"]["maxResTime"], 30);
    assert_eq!(c.round_of(&id), Some((1, true)), "still training");
    let got = sink.wait_for(1, Duration::from_secs(5)).await;
    assert_eq!(got.len(), 1);
    assert!(
        got[0].get("delayEventNotif").is_none(),
        "no Delay Event: {got:?}"
    );
    // Round 2, skipped while it trains: nothing is sent for it.
    assert_eq!(
        call(&c, req("PUT", &uri, Some(&put), Some(OWNER))).status,
        200
    );
    let skip = json!({ "skipFlInd": true });
    assert_eq!(
        call(&c, req("PATCH", &uri, Some(&skip), Some(OWNER))).status,
        200
    );
    assert_eq!(c.round_of(&id), Some((2, false)));
    tokio::time::sleep(Duration::from_millis(900)).await;
    assert_eq!(sink.bodies().len(), 1, "{:?}", sink.bodies());
    // Round 3 then proceeds.
    let mut put3 = put.clone();
    put3["roundInd"] = json!(3);
    assert_eq!(
        call(&c, req("PUT", &uri, Some(&put3), Some(OWNER))).status,
        200
    );
    let got = sink.wait_for(2, Duration::from_secs(5)).await;
    assert_eq!(got[1]["roundInd"], 3);
}

/// An estimate past maxResTime sends one Delay Event at once, then the model.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_estimate_past_the_max_response_time_sends_a_delay_event_first() {
    let sink = Sink::start().await;
    let c = client_with(Stub::slow(
        Duration::from_millis(300),
        Duration::from_millis(19_500),
    ));
    let mut b = sub_body(&sink.uri());
    b["mLTrainRepInfo"] = json!({ "maxResTime": 2 });
    create_ok(&c, &b);
    let got = sink.wait_for(2, Duration::from_secs(5)).await;
    assert_eq!(got.len(), 2, "{got:?}");
    assert_eq!(
        got[0],
        json!({
            "notifCorreId": "corr-1",
            "mlCorreId": "ml-1",
            "roundInd": 1,
            "delayEventNotif": {
                "delayEventInd": true,
                "delayCause": "NEED_MORE_TIME",
                "expCompTime": 20
            }
        })
    );
    assert_eq!(models_of(&got[1]).len(), 1);
}

/// Training still running at 3/4 of maxResTime sends one Delay Event before
/// maxResTime, then the model.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_slow_round_sends_one_delay_event_before_the_max_response_time() {
    let sink = Sink::start().await;
    let c = client_with(Stub::slow(Duration::from_millis(1_400), Duration::ZERO));
    let mut b = sub_body(&sink.uri());
    b["mLTrainRepInfo"] = json!({ "maxResTime": 1 });
    let t0 = Instant::now();
    create_ok(&c, &b);
    let got = sink.wait_for(1, Duration::from_secs(3)).await;
    assert!(
        t0.elapsed() < Duration::from_millis(1_000),
        "before maxResTime"
    );
    let delay = &got[0]["delayEventNotif"];
    assert_eq!(delay["delayCause"], "NEED_MORE_TIME", "{got:?}");
    assert_eq!(delay["expCompTime"], 1);
    let got = sink.wait_for(2, Duration::from_secs(5)).await;
    assert_eq!(got.len(), 2);
    assert_eq!(models_of(&got[1]).len(), 1);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(sink.bodies().len(), 2, "exactly one Delay Event");
}

/// A round the trainer keeps silent about sends no Delay Event, whether the
/// overrun is expected or not: only the late model.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_silent_round_sends_no_delay_event() {
    for estimate in [Duration::ZERO, Duration::from_secs(9)] {
        let sink = Sink::start().await;
        let c = client_with(Arc::new(Stub {
            silent: Some(1),
            takes: Duration::from_millis(1_200),
            estimate,
            ..Arc::try_unwrap(Stub::new()).ok().unwrap()
        }));
        let mut b = sub_body(&sink.uri());
        b["mLTrainRepInfo"] = json!({ "maxResTime": 1 });
        create_ok(&c, &b);
        let got = sink.wait_for(1, Duration::from_secs(5)).await;
        assert_eq!(models_of(&got[0]).len(), 1, "{got:?}");
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(sink.bodies().len(), 1);
    }
}

/// A trainer error or panic: an ML_MODEL_TRAIN_FAILURE Delay Event, no model,
/// the subscription kept and the round over.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_round_sends_a_train_failure_and_no_model() {
    for (name, stub) in [
        (
            "error",
            Arc::new(Stub {
                fail: true,
                ..Arc::try_unwrap(Stub::new()).ok().unwrap()
            }),
        ),
        (
            "panic",
            Arc::new(Stub {
                panic: true,
                ..Arc::try_unwrap(Stub::new()).ok().unwrap()
            }),
        ),
    ] {
        let sink = Sink::start().await;
        let c = client_with(stub);
        let id = create_ok(&c, &sub_body(&sink.uri()));
        let got = sink.wait_for(1, Duration::from_secs(5)).await;
        assert_eq!(got.len(), 1, "{name}");
        assert_eq!(
            got[0]["delayEventNotif"],
            json!({ "delayEventInd": true, "delayCause": "ML_MODEL_TRAIN_FAILURE" }),
            "{name}"
        );
        assert!(got[0].get("mLModelInfos").is_none(), "{name}");
        assert_eq!(c.round_of(&id), Some((1, false)), "{name}");
    }
}

#[test]
fn a_bad_trainer_result_is_refused_and_samples_are_capped() {
    let stub = Stub::new();
    let ok = |w: Vec<f64>, n: u64, loss: f64| LocalUpdate {
        weights: w,
        num_samples: n,
        loss,
    };
    let events = [AnalyticsId::NfLoad];
    assert!(checked(vec![], &events, stub.as_ref(), 100).is_err());
    assert!(checked(vec![ok(vec![1.0], 1, 0.0)], &events, stub.as_ref(), 100).is_err());
    assert!(checked(
        vec![ok(vec![1.0, f64::NAN], 1, 0.0)],
        &events,
        stub.as_ref(),
        100
    )
    .is_err());
    assert!(checked(
        vec![ok(vec![1.0, 2.0], 1, f64::INFINITY)],
        &events,
        stub.as_ref(),
        100
    )
    .is_err());
    let capped = checked(
        vec![ok(vec![1.0, 2.0], 500, 0.1)],
        &events,
        stub.as_ref(),
        100,
    )
    .unwrap();
    assert_eq!(capped[0].num_samples, 100);
    assert_eq!(
        weighted_loss(&[ok(vec![], 1, 1.0), ok(vec![], 3, 3.0)]),
        2.5
    );
    assert_eq!(weighted_loss(&[ok(vec![], 0, 1.0)]), 0.0);
}

// ── Ownership ──

/// Another verified NF instance gets 403 on every operation and changes
/// nothing; an unknown id is 404 first; an anonymous create is 403.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_the_owner_manages_a_subscription() {
    let sink = Sink::start().await;
    let c = client_with(Stub::slow(Duration::from_millis(400), Duration::ZERO));
    let id = create_ok(&c, &sub_body(&sink.uri()));
    let uri = format!("{BASE}/{id}");
    let mut put = sub_body(&sink.uri());
    put["roundInd"] = json!(1);
    put["skipFlInd"] = json!(true);
    let unsub = json!({ "termCause": "FL_FINISHED" });
    for (m, u, b) in [
        ("PUT", uri.clone(), Some(&put)),
        ("PATCH", uri.clone(), Some(&json!({ "skipFlInd": true }))),
        ("DELETE", uri.clone(), None),
        ("POST", format!("{uri}/unsubscribe-info"), Some(&unsub)),
    ] {
        for who in [Some(OTHER), None] {
            let r = call(&c, req(m, &u, b, who));
            assert_eq!(r.status, 403, "{m} {who:?}");
        }
        let r = call(&c, req(m, &u.replace(&id, "unknown"), b, Some(OTHER)));
        assert_eq!(r.status, 404, "{m}: unknown first");
    }
    assert_eq!(c.round_of(&id), Some((1, true)), "untouched");
    let got = sink.wait_for(1, Duration::from_secs(5)).await;
    assert_eq!(models_of(&got[0]).len(), 1, "the round ran to its Notify");
    let r = call(&c, req("POST", BASE, Some(&sub_body("http://h:1/n")), None));
    assert_eq!(r.status, 403);
    assert_eq!(c.subscriptions(), 1);
}

/// Under the dev profile an anonymous create is allowed (ownerless), as for
/// every owner-bound resource.
#[tokio::test]
async fn dev_allows_an_ownerless_subscription() {
    let c = client_with(Stub::new());
    let mut b = sub_body("http://h:1/n");
    b["mLPreFlag"] = json!(true);
    let r = req("POST", BASE, Some(&b), None);
    let r = route_with(Some(&c), "POST", &["subscriptions"], &r, false);
    assert_eq!(r.status, 201);
}

// ── Unsubscribe ──

/// DELETE and unsubscribe-info: 204, the round in flight stopped with nothing
/// sent after, the id then 404; unsubscribe-info needs a termCause.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unsubscribing_stops_the_round_and_sends_nothing() {
    for via_info in [false, true] {
        let sink = Sink::start().await;
        let stub = Stub::slow(Duration::from_millis(400), Duration::ZERO);
        let c = client_with(stub.clone());
        let id = create_ok(&c, &sub_body(&sink.uri()));
        let uri = format!("{BASE}/{id}");
        // Unsubscribe while the round trains, not before it started.
        let end = Instant::now() + Duration::from_secs(5);
        while stub.calls().is_empty() && Instant::now() < end {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(c.round_of(&id), Some((1, true)), "{via_info}: training");
        let r = if via_info {
            let bad = call(
                &c,
                req(
                    "POST",
                    &format!("{uri}/unsubscribe-info"),
                    Some(&json!({})),
                    Some(OWNER),
                ),
            );
            assert_eq!(bad.status, 400);
            assert_eq!(json_of(&bad)["cause"], "MANDATORY_IE_MISSING");
            call(
                &c,
                req(
                    "POST",
                    &format!("{uri}/unsubscribe-info"),
                    Some(&json!({ "termCause": "FL_FINISHED" })),
                    Some(OWNER),
                ),
            )
        } else {
            call(&c, req("DELETE", &uri, None, Some(OWNER)))
        };
        assert_eq!(r.status, 204, "{via_info}");
        assert_eq!(c.subscriptions(), 0);
        tokio::time::sleep(Duration::from_millis(700)).await;
        assert!(sink.bodies().is_empty(), "{via_info}: {:?}", sink.bodies());
        assert_eq!(stub.calls().len(), 1, "it had started");
        assert_eq!(call(&c, req("DELETE", &uri, None, Some(OWNER))).status, 404);
    }
}

#[tokio::test]
async fn unknown_paths_and_methods() {
    let c = client_with(Stub::new());
    let r = call(&c, req("GET", BASE, None, Some(OWNER)));
    assert_eq!(r.status, 405);
    assert_eq!(r.http.get_header("Allow").map(String::as_str), Some("POST"));
    let r = call(&c, req("POST", &format!("{BASE}/x"), None, Some(OWNER)));
    assert_eq!(r.status, 405);
    assert_eq!(
        r.http.get_header("Allow").map(String::as_str),
        Some("PUT, PATCH, DELETE")
    );
    let r = call(
        &c,
        req(
            "GET",
            &format!("{BASE}/x/unsubscribe-info"),
            None,
            Some(OWNER),
        ),
    );
    assert_eq!(r.status, 405);
    let r = call(
        &c,
        req("GET", "/nnwdaf-mlmodeltraining/v1/other", None, Some(OWNER)),
    );
    assert_eq!(r.status, 404);
}

// ── Notify ──

/// A 5xx is tried NOTIFY_TRIES times and a 4xx once. The subscription is kept,
/// but for a server that no longer holds it: 404, or its OAuth2 gate's 401.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failing_notify_is_retried_on_5xx_only() {
    for (status, tries, kept) in [
        (500u16, NOTIFY_TRIES, true),
        (400, 1, true),
        (404, 1, false),
        (401, 1, false),
    ] {
        let sink = Sink::start().await;
        sink.status.store(status, Ordering::SeqCst);
        let c = client_with(Stub::new());
        let id = create_ok(&c, &sub_body(&sink.uri()));
        tokio::time::sleep(Duration::from_millis(2_200)).await;
        assert_eq!(sink.bodies().len(), tries, "{status}");
        let want = kept.then_some((1, false));
        assert_eq!(c.round_of(&id), want, "{status}: kept={kept}");
    }
}

/// `modelInterInfo` is a string (TS 29.520 Table 5.4.6.2.3-1): an object is 400.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_object_model_inter_info_is_400() {
    let c = client_with(Stub::new());
    let mut b = sub_body("http://127.0.0.1:9/x");
    b["mLEventSubscs"][0]["modelInterInfo"] = json!({ "vendorList": ["nextg"] });
    let r = call(&c, req("POST", BASE, Some(&b), Some(OWNER)));
    assert_eq!(r.status, 400);
    let why = &json_of(&r)["invalidParams"][0]["param"];
    assert_eq!(why, "mLEventSubscs[0].modelInterInfo");
}

// ── The notifUri is never logged ──

/// Neither the Debug of the client nor any Notify outcome quotes the notifUri
/// (it carries the server's callback token).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_notif_uri_is_never_quoted() {
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    // Held for the whole test, so no other test's sink gets these Notifies.
    let down = nextgcore_sbi::test_support::down_port();
    let port = down.addr().port();
    let uri = format!("http://127.0.0.1:{port}/nnwdaf-callback/v1/fl-train/{TOKEN}");
    let c = Client::with_limits(
        FlConfig::new(Capability::Client),
        Some(Stub::new()),
        8,
        Duration::from_millis(500),
    );
    let mut b = sub_body(&uri);
    b["mLPreFlag"] = json!(true);
    let id = create_ok(&c, &b);
    let debug = format!("{c:?}");
    assert!(debug.contains(&id) && debug.contains("round"), "{debug}");
    for leak in [TOKEN, "fl-train", "nnwdaf-callback", &port.to_string()] {
        assert!(!debug.contains(leak), "{leak} in {debug}");
    }
    let generation = lock(&c.subs).get(&id).unwrap().generation;
    let job = RoundJob {
        id: id.clone(),
        generation,
        round: 0,
        events: vec![AnalyticsId::NfLoad],
        globals: vec![vec![0.0, 0.0]],
        response_time: Duration::from_secs(1),
        notif_corre_id: "corr-1".into(),
        ml_corre_id: None,
    };
    let outcome = c
        .send(
            &job,
            delay_body(&job, DelayCause::NeedMoreTime, None),
            "delay",
        )
        .await
        .unwrap_err();
    for leak in [TOKEN, "fl-train", "nnwdaf-callback", "127.0.0.1"] {
        assert!(!outcome.contains(leak), "{leak} in {outcome}");
    }
    let line = notify_failed_line(&id, 0, "delay", &outcome);
    assert!(!line.contains(TOKEN), "{line}");
    // A URI the HTTP client refuses once connected: its error quotes the URI
    // whole, and the outcome must not. (Create refuses such a URI; stored here
    // directly.)
    let sink = Sink::start().await;
    lock(&c.subs).get_mut(&id).unwrap().notif_uri = format!(
        "http://127.0.0.1:{}/nnwdaf-callback/v1/fl-train/{TOKEN} x",
        sink.port
    );
    let outcome = c
        .send(
            &job,
            delay_body(&job, DelayCause::NeedMoreTime, None),
            "delay",
        )
        .await
        .unwrap_err();
    for leak in [TOKEN, "fl-train", "nnwdaf-callback"] {
        assert!(!outcome.contains(leak), "{leak} in {outcome}");
    }
}

/// #3265: the URI has to be `https` under the production profile, and the refusal does not
/// quote it.
#[test]
#[ignore = "crate::callback_uri_tests runs it in production"]
fn a_notif_uri_in_clear_is_refused_in_production_3265() {
    let parsed = |uri: &str| notif_uri(Some(&json!(uri)));
    assert!(parsed("https://nf/cb").is_ok());
    let refused = parsed(&format!("http://nf/{TOKEN}"))
        .err()
        .expect("refused");
    let refused = refused.http.content.expect("a problem");
    assert!(
        refused.contains("https") && !refused.contains(TOKEN),
        "{refused}"
    );
}
