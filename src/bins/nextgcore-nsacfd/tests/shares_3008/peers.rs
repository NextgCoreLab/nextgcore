//! The NSACF processes, and what is between them.

use std::collections::BTreeMap;
use std::future::Future;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nextgcore_sbi::client::{SbiClient, SbiClientConfig};
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
use nextgcore_sbi::test_support::{free_port, use_dev_profile, NfProcess, NfSpawn};
use serde_json::{json, Value};

/// A URI where nothing answers.
pub const NOWHERE: &str = "http://127.0.0.1:1";

const AMF: &str = "aaaaaaaa-3008-4000-8000-0000000000a1";
const PROGRAM: &str = env!("CARGO_BIN_EXE_nextgcore-nsacfd");

/// The `nsacf` section with SST 1 and these settings.
pub fn slice(settings: &str) -> String {
    format!("nsacf:\n  slice_quotas:\n    - {{ sst: 1, {settings} }}\n")
}

fn environment(cmd: &mut Command, id: &str) {
    for variable in [
        "NEXTGCORE_NF_INSTANCE_ID",
        "NEXTGCORE_SBI_ADVERTISE",
        "RUST_LOG",
    ] {
        cmd.env_remove(variable);
    }
    cmd.env("NEXTGCORE_SBI_PROFILE", "dev")
        .env("NEXTGCORE_NSACF_INSTANCE_ID", id)
        .env("OTEL_EXPORTER_OTLP_ENDPOINT", NOWHERE);
}

/// The log of an NSACF that has to refuse its configuration. `state` is the name of the state
/// file, or empty.
pub fn failed_start(config: &str, id: &str, state: &str) -> String {
    let dir = Files::new("failed");
    let file = dir.0.join("nsacf.yaml");
    std::fs::write(&file, config).unwrap();
    let mut cmd = Command::new(PROGRAM);
    environment(&mut cmd, id);
    cmd.arg("-c").arg(&file);
    cmd.args(["--nrf-uri", NOWHERE, "--sbi-port", &free_port().to_string()]);
    if !state.is_empty() {
        cmd.arg("--state-file").arg(dir.0.join(state));
    }
    std::fs::write(dir.0.join("unreadable"), "{").unwrap();
    let mut child = cmd.stderr(Stdio::piped()).spawn().unwrap();
    // One that starts is stopped, and its log has no reason.
    for _ in 0..200 {
        if child.try_wait().unwrap().is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = child.kill();
    let output = child.wait_with_output().unwrap();
    assert!(!output.status.success());
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// A directory for the state file, which is there longer than one process.
struct Files(PathBuf);

impl Files {
    fn new(tag: &str) -> Self {
        let name = format!("nsacfd-3008-{tag}-{}-{}", std::process::id(), free_port());
        let dir = std::env::temp_dir().join(name);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    /// Have a file instead of the directory. One that is only missing would be made again.
    ///
    /// The NSACF may write its state at the same time: a new file while the directory is
    /// removed, or the directory again before the file is there. So both steps are repeated.
    async fn put_a_file_in_the_way(&self) {
        let until = Instant::now() + Duration::from_secs(5);
        loop {
            let removed = std::fs::remove_dir_all(&self.0);
            let Err(e) = std::fs::write(&self.0, "in the way") else {
                return;
            };
            assert!(
                Instant::now() < until,
                "{:?} is still a directory. Removing it: {removed:?}. The file: {e}",
                self.0
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
}

impl Drop for Files {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub struct Nsacf {
    process: NfProcess,
    client: Arc<SbiClient>,
    files: Files,
    tag: String,
    id: String,
    config: String,
}

impl Nsacf {
    pub async fn start(tag: &str, id: &str, config: &str) -> Self {
        Self::with_files(Files::new(tag), tag, id, config).await
    }

    async fn with_files(files: Files, tag: &str, id: &str, config: &str) -> Self {
        use_dev_profile();
        let state = files.0.join("state.json");
        let process = NfSpawn::new(PROGRAM, &format!("nsacfd-3008-{tag}"))
            .ready_when_logged("NextGCore NSACF ready")
            .spawn_async(|cmd, port, dir| {
                let file = dir.join("nsacf.yaml");
                std::fs::write(&file, config).unwrap();
                environment(cmd, id);
                cmd.arg("-c").arg(file).arg("--state-file").arg(&state);
                cmd.args(["--nrf-uri", NOWHERE, "--sbi-port", &port.to_string()]);
            })
            .await;
        Self {
            client: client_for(process.port()),
            process,
            files,
            tag: tag.to_string(),
            id: id.to_string(),
            config: config.to_string(),
        }
    }

    /// Kill it, so that it writes nothing more, and start it again.
    pub async fn restart(self) -> Self {
        let (tag, id, config) = (self.tag, self.id, self.config);
        drop(self.process);
        Self::with_files(self.files, &tag, &id, &config).await
    }

    /// As [`Self::restart`], with another configuration.
    pub async fn restart_with(mut self, config: &str) -> Self {
        self.config = config.to_string();
        self.restart().await
    }

    /// As [`Self::restart`], with something changed in the state file.
    pub async fn restart_with_state(self, change: impl FnOnce(&mut Value)) -> Self {
        let (tag, id, config) = (self.tag, self.id, self.config);
        drop(self.process);
        let file = self.files.0.join("state.json");
        let mut state = serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
        change(&mut state);
        std::fs::write(&file, state.to_string()).unwrap();
        Self::with_files(self.files, &tag, &id, &config).await
    }

    pub async fn restart_without_state(self) -> Self {
        let (tag, id, config) = (self.tag, self.id, self.config);
        drop(self.process);
        Self::start(&tag, &id, &config).await
    }

    pub fn log(&self) -> String {
        self.process.log()
    }

    /// Run `test` while the state file cannot be written.
    pub async fn without_directory(&self, test: impl Future<Output = ()>) {
        self.files.put_a_file_in_the_way().await;
        test.await;
        std::fs::remove_file(&self.files.0).unwrap();
        std::fs::create_dir_all(&self.files.0).unwrap();
    }

    pub fn state(&self) -> Value {
        let state = std::fs::read_to_string(self.files.0.join("state.json"));
        serde_json::from_str(&state.unwrap_or_default()).unwrap_or_default()
    }

    /// Wait until `member` is in the state file.
    pub async fn written(&self, member: &str) {
        for _ in 0..200 {
            if self.state().to_string().contains(&format!("\"{member}\"")) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("{member} is not in {}", self.state());
    }

    pub async fn post(&self, path: &str, body: &Value) -> (u16, Value) {
        self.post_as(None, path, body).await
    }

    pub async fn post_as(&self, agent: Option<&str>, path: &str, body: &Value) -> (u16, Value) {
        send(
            Arc::clone(&self.client),
            path.to_string(),
            body.clone(),
            agent,
        )
        .await
    }

    /// The request of an AMF for one UE, to be spawned.
    pub fn request(&self, flag: &str, supi: &str) -> impl Future<Output = (u16, Value)> + 'static {
        let operation = json!([{ "updateFlag": flag, "snssai": { "sst": 1 } }]);
        let info = json!({ "supi": supi, "anType": "3GPP_ACCESS", "acuOperationList": operation });
        let body = json!({ "nfId": AMF, "ueACRequestInfo": [info] });
        let path = "/nnsacf-nsac/v1/slices/ues".to_string();
        let client = Arc::clone(&self.client);
        async move { send(client, path, body, None).await }
    }

    pub async fn ue(&self, flag: &str, supi: &str) -> (u16, Value) {
        self.request(flag, supi).await
    }

    /// The request of `amf` for a UE that had the slice in another area.
    pub async fn moved(&self, amf: &str, flag: &str, supi: &str, access: &str) -> u16 {
        let mut info = json!({
            "supi": supi,
            "anType": access,
            "acuOperationList": [{ "updateFlag": flag, "snssai": { "sst": 1 } }],
        });
        if flag == "INCREASE" {
            info["acuOperationList"][0]["ueRegInd"] = json!(true);
        }
        let body = json!({ "nfId": amf, "ueACRequestInfo": [info] });
        self.post("/nnsacf-nsac/v1/slices/ues", &body).await.0
    }

    /// Wait until `member` is not in the state file.
    pub async fn not_written(&self, member: &str) {
        for _ in 0..400 {
            let state = self.state();
            if !state.is_null() && !state.to_string().contains(&format!("\"{member}\"")) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("{member} is still in {}", self.state());
    }

    pub async fn session(&self, flag: &str, supi: &str, id: u64) -> (u16, Value) {
        let info = json!({
            "supi": supi,
            "anType": "3GPP_ACCESS",
            "pduSessionId": id,
            "acuOperationList": [{ "updateFlag": flag, "snssai": { "sst": 1 } }],
        });
        let body = json!({ "pduACRequestInfo": [info] });
        self.post("/nnsacf-nsac/v1/slices/pdus", &body).await
    }
}

fn client_for(port: u16) -> Arc<SbiClient> {
    let config = SbiClientConfig::new("127.0.0.1", port);
    Arc::new(SbiClient::new(
        config.with_request_timeout(Duration::from_secs(30)),
    ))
}

async fn send(
    client: Arc<SbiClient>,
    path: String,
    body: Value,
    agent: Option<&str>,
) -> (u16, Value) {
    let mut request = SbiRequest::post(&path).with_json_body(&body).unwrap();
    if let Some(agent) = agent {
        request.http.set_header("User-Agent", agent);
    }
    let Ok(response) = client.send_request(request).await else {
        return (502, Value::Null);
    };
    let body = response.http.content.as_deref().unwrap_or_default();
    (
        response.status,
        serde_json::from_str(body).unwrap_or_default(),
    )
}

async fn serve<F: Future<Output = SbiResponse> + Send + 'static>(
    handler: impl Fn(SbiRequest) -> F + Send + Sync + Clone + 'static,
) -> (SbiServer, u16) {
    use_dev_profile();
    // A connection of another test can take the port before it is bound here.
    for _ in 0..20 {
        let port = free_port();
        let address = SocketAddr::from(([127, 0, 0, 1], port));
        let server = SbiServer::new(SbiServerConfig::new(address));
        match server.start(handler.clone()).await {
            Ok(()) => return (server, port),
            Err(why) => eprintln!("port {port}: {why}"),
        }
    }
    panic!("no port");
}

/// Path, User-Agent and body of a request.
type Received = (String, String, Value);

#[derive(Default)]
struct Passed {
    port: u16,
    hold: Duration,
    refused: Option<(String, u16)>,
    /// What the paths with this end do: keep the answer back, and answer this.
    slow: Option<(String, Duration, Option<u16>)>,
    requests: Vec<Received>,
    answers: Vec<Value>,
}

/// Passes requests on to an NSACF.
pub struct Link {
    _server: SbiServer,
    port: u16,
    passed: Arc<Mutex<Passed>>,
}

impl Link {
    pub async fn to(nsacf: &Nsacf) -> Self {
        let passed = Arc::new(Mutex::new(Passed {
            port: nsacf.process.port(),
            ..Default::default()
        }));
        let shared = Arc::clone(&passed);
        let (server, port) = serve(move |request| pass_on(request, Arc::clone(&shared))).await;
        Self {
            _server: server,
            port,
            passed,
        }
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn lead_to(&self, nsacf: &Nsacf) {
        self.passed.lock().unwrap().port = nsacf.process.port();
    }

    pub fn lead_to_nothing(&self) {
        self.passed.lock().unwrap().port = 1;
    }

    /// Keep the next answers back for this time.
    pub fn hold(&self, time: Duration) {
        self.passed.lock().unwrap().hold = time;
    }

    /// Answer `status` to each request of a UE whose SUPI begins so.
    pub fn refuse(&self, supi: &str, status: u16) {
        self.passed.lock().unwrap().refused = Some((supi.to_string(), status));
    }

    /// Pass each request to a path with this end on, and keep its answer back for this time. The
    /// NSACF then gets `instead`, if there is one.
    pub fn slow(&self, path: &str, time: Duration, instead: Option<u16>) {
        self.passed.lock().unwrap().slow = Some((path.to_string(), time, instead));
    }

    /// Wait until the NSACF has answered as many requests.
    pub async fn answered(&self, count: usize) {
        for _ in 0..400 {
            if self.passed.lock().unwrap().answers.len() >= count {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("not {count} answers");
    }

    pub fn requests(&self) -> Vec<Received> {
        self.passed.lock().unwrap().requests.clone()
    }

    /// The answers of the NSACF, also those that were kept back.
    pub fn answers(&self) -> Vec<Value> {
        self.passed.lock().unwrap().answers.clone()
    }
}

async fn pass_on(request: SbiRequest, passed: Arc<Mutex<Passed>>) -> SbiResponse {
    let path = request.header.uri.clone();
    let agent = request.http.get_header("User-Agent").cloned();
    let agent = agent.unwrap_or_default();
    let body = request.http.content.as_deref().unwrap_or_default();
    let body: Value = serde_json::from_str(body).unwrap();
    let port = {
        let mut passed = passed.lock().unwrap();
        let received = (path.clone(), agent.clone(), body.clone());
        passed.requests.push(received);
        let supi = body["ueACRequestInfo"][0]["supi"].as_str();
        if let Some((of, status)) = &passed.refused {
            if supi.is_some_and(|supi| supi.starts_with(of)) {
                return SbiResponse::with_status(*status);
            }
        }
        passed.port
    };
    let (mut status, answer) = send(client_for(port), path.clone(), body, Some(&agent)).await;
    let (hold, slow) = {
        let mut passed = passed.lock().unwrap();
        passed.answers.push(answer.clone());
        (passed.hold, passed.slow.clone())
    };
    tokio::time::sleep(hold).await;
    if let Some((_, time, instead)) = slow.filter(|(end, ..)| path.ends_with(end.as_str())) {
        tokio::time::sleep(time).await;
        status = instead.unwrap_or(status);
    }
    if status == 204 {
        return SbiResponse::with_status(status);
    }
    SbiResponse::with_status(status)
        .with_json_body(&answer)
        .unwrap()
}

#[derive(Default)]
struct Registry {
    profiles: BTreeMap<String, Value>,
    queries: Vec<String>,
}

/// An NRF that keeps the profiles and answers each discovery with all of them.
pub struct Nrf {
    _server: SbiServer,
    port: u16,
    registry: Arc<Mutex<Registry>>,
}

pub async fn discovery_nrf() -> Nrf {
    let registry = Arc::new(Mutex::new(Registry::default()));
    let shared = Arc::clone(&registry);
    let (server, port) = serve(move |request| {
        let answer = nrf_answer(&request, &mut shared.lock().unwrap());
        async move { answer }
    })
    .await;
    Nrf {
        _server: server,
        port,
        registry,
    }
}

fn nrf_answer(request: &SbiRequest, registry: &mut Registry) -> SbiResponse {
    let uri = &request.header.uri;
    if uri.starts_with("/nnrf-disc/") {
        let params = &request.http.params;
        let mut query: Vec<String> = params.iter().map(|(k, v)| format!("{k}={v}")).collect();
        query.sort();
        registry.queries.push(query.join("&"));
        let all: Vec<&Value> = registry.profiles.values().collect();
        let result = json!({ "validityPeriod": 60, "nfInstances": all });
        return SbiResponse::with_status(200)
            .with_json_body(&result)
            .unwrap();
    }
    let body = request.http.content.as_deref().unwrap_or_default();
    match (request.header.method.as_str(), uri.rsplit('/').next()) {
        ("PUT", Some(id)) => {
            let profile: Value = serde_json::from_str(body).unwrap();
            registry.profiles.insert(id.to_string(), profile.clone());
            SbiResponse::with_status(201)
                .with_json_body(&profile)
                .unwrap()
        }
        _ => SbiResponse::with_status(204),
    }
}

impl Nrf {
    pub fn uri(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    pub fn queries(&self) -> Vec<String> {
        self.registry.lock().unwrap().queries.clone()
    }

    pub fn profile(&self, id: &str) -> Value {
        self.registry.lock().unwrap().profiles[id].clone()
    }

    /// Name the address of `link` in the profile `id`.
    pub fn lead_to(&self, id: &str, link: &Link) {
        let mut registry = self.registry.lock().unwrap();
        let profile = registry.profiles.get_mut(id).unwrap();
        for service in profile["nfServices"].as_array_mut().unwrap() {
            service["ipEndPoints"] = json!([{ "ipv4Address": "127.0.0.1", "port": link.port() }]);
        }
    }

    pub async fn has_profiles(&self, count: usize) {
        for _ in 0..200 {
            if self.registry.lock().unwrap().profiles.len() >= count {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("not {count} NSACFs registered");
    }
}
