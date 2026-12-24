//! nextgsim#485: the D446C grants as processes. The real `nextgcore-nrfd`
//! authenticates the agents and issues the tokens; the real nwdafd verifies them.
//! The test plays the agents: A, granted; B, registered and authenticated but not
//! granted; C, who sends tokens the NRF never issued.
//!
//! nrfd is a sibling of this crate's binary in the target directory. The CI step
//! that runs this test builds it first; outside CI a run without it skips with a
//! message, and in CI (`CI` set) it fails.
#![cfg(feature = "demo-d446c-agent-oauth")]

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use nextgcore_sbi::oauth::{generate_es256_key, mint_cca, publish_cca_public_jwk};
use nextgcore_sbi::test_support::{DevPki, NfProcess, NfSpawn};
use nextgcore_sbi::{SbiClient, SbiClientConfig, SbiRequest};
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use serde_json::{json, Value};

const NWDAFD: &str = env!("CARGO_BIN_EXE_nextgcore-nwdafd");
const NRF_ID: &str = "0446c000-0000-4000-8000-0000000000f0";
const NWDAF_ID: &str = "0446c000-0000-4000-8000-000000000001";
const A: &str = "0446c000-0000-4000-8000-00000000000a";
const B: &str = "0446c000-0000-4000-8000-00000000000b";
const INFO: &str = "nnwdaf-analyticsinfo";
const EVENTS: &str = "nnwdaf-eventssubscription";

fn child_env(cmd: &mut std::process::Command) {
    cmd.env("NEXTGCORE_SBI_PROFILE", "dev")
        .env("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:1")
        .env("RUST_LOG", "info")
        .env_remove("NEXTGCORE_SBI_OAUTH2_REQUIRE")
        .env_remove("NEXTGCORE_SBI_CCA_SIGNING_KEY_FILE")
        .env_remove("NEXTGCORE_SBI_CCA_PUBLIC_JWK_DIR")
        .env_remove("NEXTGCORE_METRICS_BIND")
        .env_remove("NEXTGCORE_NF_INSTANCE_ID")
        .env_remove("NEXTGCORE_NWDAF_STATE_FILE")
        .env_remove("NEXTGCORE_SBI_ADVERTISE");
}

/// What the processes of a run share.
struct Stack {
    pki: DevPki,
    trust: PathBuf,
}

impl Drop for Stack {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.trust);
    }
}

impl Stack {
    fn new() -> Stack {
        let trust = std::env::temp_dir().join(format!("d446c-trust-{}", std::process::id()));
        std::fs::create_dir_all(&trust).unwrap();
        let rows = [
            ("nwdaf", "NWDAF", NWDAF_ID),
            ("agent-a", "AF", A),
            ("agent-b", "AF", B),
        ];
        Stack {
            pki: DevPki::generate(NRF_ID, &rows),
            trust,
        }
    }

    async fn nrfd(&self, bin: &Path) -> NfProcess {
        NfSpawn::new(bin, "d446c-nrfd")
            .ready_when_logged("server listening on")
            .spawn_async(|cmd, port, dir| {
                child_env(cmd);
                self.pki.nrf_server_env(cmd);
                let config = dir.join("nrf.yaml");
                let trust = self.trust.display();
                let text =
                    format!("nrf:\n  sbi:\n    oauth2:\n      cca_trusted_keys_dir: {trust}\n");
                std::fs::write(&config, text).unwrap();
                cmd.arg("-c")
                    .arg(&config)
                    .args(["--sbi-addr", "127.0.0.1", "--sbi-port", &port.to_string()])
                    .env("NRF_METRICS_PORT", "0");
            })
            .await
    }

    /// The nwdafd, registered; `mode` "off" is the kill switch off, all else equal.
    async fn nwdafd(&self, nrf: u16, mode: &str) -> NfProcess {
        let (enabled, mode) = match mode {
            "off" => (false, "granted"),
            _ => (true, mode),
        };
        let nf = NfSpawn::new(NWDAFD, &format!("d446c-nwdafd-{mode}"))
            .ready_when_accepting(std::net::Ipv4Addr::LOCALHOST.into())
            .spawn_async(|cmd, port, dir| {
                child_env(cmd);
                self.pki.nrf_client_env(cmd, "nwdaf");
                let config = dir.join("nwdaf.yaml");
                let text = format!(
                    "nwdaf:\n  demo_d446c:\n    granted_instances: [{A}]\n  sbi:\n    server:\n      \
                     - address: 127.0.0.1\n        port: {port}\ndemo:\n  enabled: {enabled}\n  \
                     d446c-agent-oauth:\n    enabled: true\n    mode: {mode}\n"
                );
                std::fs::write(&config, text).unwrap();
                cmd.arg("-c")
                    .arg(&config)
                    .args(["--nrf-uri", &format!("https://127.0.0.1:{nrf}")])
                    .args(["--nf-instance-id", NWDAF_ID])
                    .env("NEXTGCORE_SBI_OAUTH2_REQUIRE", "1")
                    .env("NEXTGCORE_SBI_CCA_SIGNING_KEY_FILE", dir.join("cca.key"))
                    .env("NEXTGCORE_SBI_CCA_PUBLIC_JWK_DIR", &self.trust)
                    .env("NWDAF_DISPATCH_INTERVAL_SECS", "1")
                    .env("NWDAF_METRICS_PORT", "0");
            })
            .await;
        until(&nf, "NWDAF registered with NRF successfully").await;
        nf
    }

    /// A client of the NRF, with the certificate `cert` or none.
    fn nrf_client(&self, nrf: u16, cert: Option<&str>) -> SbiClient {
        let mut config = self.pki.nrf_client_config(nrf);
        if let Some(name) = cert {
            config.client_cert = Some(self.pki.file(&format!("{name}.crt")));
            config.client_key = Some(self.pki.file(&format!("{name}.key")));
        }
        SbiClient::new(config)
    }
}

/// An agent: an AF with a certificate and a CCA key.
struct Agent {
    id: &'static str,
    key: SigningKey,
    nrf: SbiClient,
}

impl Agent {
    /// The agent, its key trusted at the NRF.
    fn new(stack: &Stack, nrf: u16, name: &str, id: &'static str) -> Agent {
        let key = generate_es256_key();
        publish_cca_public_jwk(&key, id, &stack.trust).unwrap();
        Agent {
            id,
            key,
            nrf: stack.nrf_client(nrf, Some(name)),
        }
    }

    /// NFRegister of `id` as `nf_type`; the status and the body.
    async fn register(&self, id: &str, nf_type: &str) -> (u16, Value) {
        let profile = json!({
            "nfInstanceId": id, "nfType": nf_type, "nfStatus": "REGISTERED",
            "ipv4Addresses": ["127.0.0.1"], "heartBeatTimer": 60,
        });
        let path = format!("/nnrf-nfm/v1/nf-instances/{id}");
        let r = self.nrf.put_json(&path, &profile).await.expect("an answer");
        (r.status, body(&r.http.content))
    }

    async fn token(&self, nf_type: &str, scope: &str) -> Result<String, String> {
        token(&self.nrf, self.id, nf_type, scope, &self.key, self.id).await
    }
}

fn now() -> u64 {
    let since = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    since.unwrap().as_secs()
}

fn body(content: &Option<String>) -> Value {
    serde_json::from_str(content.as_deref().unwrap_or("null")).unwrap_or(Value::Null)
}

/// An access token request for `id`, asserted by `key` for `subject`: the token, or
/// the AccessTokenErr error.
async fn token(
    nrf: &SbiClient,
    id: &str,
    nf_type: &str,
    scope: &str,
    key: &SigningKey,
    subject: &str,
) -> Result<String, String> {
    let request = json!({
        "grant_type": "client_credentials", "nfInstanceId": id, "nfType": nf_type,
        "targetNfType": "NWDAF", "scope": scope,
        "cca": mint_cca(key, subject, "NRF", now(), 60, &[]),
    });
    let req = SbiRequest::post("/nnrf-oauth2/v1/access-token")
        .with_body(request.to_string(), "application/json");
    let r = nrf.send_request(req).await.expect("an answer");
    let answer = body(&r.http.content);
    match answer["access_token"].as_str() {
        Some(token) => Ok(token.to_string()),
        None => Err(answer["error"].as_str().expect("an error").to_string()),
    }
}

/// `GET NF_LOAD` with `bearer`; the status, WWW-Authenticate and the body.
async fn nf_load(nwdaf: u16, bearer: Option<&str>) -> (u16, String, Value) {
    let client = SbiClient::new(SbiClientConfig::new("127.0.0.1", nwdaf));
    let mut req = SbiRequest::get("/nnwdaf-analyticsinfo/v1/analytics?event-id=NF_LOAD");
    if let Some(bearer) = bearer {
        req = req.with_header("authorization", format!("Bearer {bearer}"));
    }
    let r = client.send_request(req).await.expect("an answer");
    let challenge = r.http.get_header("www-authenticate").cloned();
    (
        r.status,
        challenge.unwrap_or_default(),
        body(&r.http.content),
    )
}

/// A JWT with the claims an NRF token for agent C would have, signed with `key`.
fn forged(alg: &str, key: Option<&SigningKey>) -> String {
    let part = |v: Value| URL_SAFE_NO_PAD.encode(v.to_string());
    let header = part(json!({"alg": alg, "typ": "JWT", "kid": "nrf-es256-1"}));
    let claims = part(json!({
        "iss": NRF_ID, "sub": "0446c000-0000-4000-8000-00000000000c", "aud": "NWDAF",
        "scope": INFO, "iat": now(), "exp": now() + 600,
    }));
    let input = format!("{header}.{claims}");
    let signature = key.map_or_else(String::new, |k| {
        let s: Signature = k.sign(input.as_bytes());
        URL_SAFE_NO_PAD.encode(s.to_bytes())
    });
    format!("{input}.{signature}")
}

/// Wait until `nf` logged `line`; its log.
async fn until(nf: &NfProcess, line: &str) -> String {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let log = nf.log();
        if log.contains(line) {
            return log;
        }
        assert!(Instant::now() < deadline, "never logged {line:?}\n{log}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

const DENIED: &str = "unauthorized_client";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_nrf_and_the_nwdaf_admit_the_granted_agent_only() {
    let nrfd = PathBuf::from(NWDAFD).with_file_name("nextgcore-nrfd");
    if !nrfd.exists() {
        assert!(
            std::env::var_os("CI").is_none(),
            "nextgcore-nrfd is not built next to nextgcore-nwdafd ({NWDAFD}); build it first \
             (`cargo build --bin nextgcore-nrfd`)"
        );
        eprintln!("SKIPPED: nextgcore-nrfd is not built next to nextgcore-nwdafd");
        return;
    }
    let stack = Stack::new();
    let nrf = stack.nrfd(&nrfd).await;
    let a = Agent::new(&stack, nrf.port(), "agent-a", A);
    let b = Agent::new(&stack, nrf.port(), "agent-b", B);
    for agent in [&a, &b] {
        let (status, answer) = agent.register(agent.id, "AF").await;
        assert_eq!(status, 201, "{answer}");
    }

    // Before any NWDAF is registered nothing authorizes the scope.
    assert_eq!(a.token("AF", INFO).await.unwrap_err(), "invalid_scope");

    // ── granted ──
    let nwdaf = stack.nwdafd(nrf.port(), "granted").await;
    let log = until(&nwdaf, "nnwdaf-analyticsinfo grants:").await;
    assert!(log.contains("DEMO MODE ACTIVE: d446c-agent-oauth=granted"));
    assert!(
        log.contains(&format!("(AF withheld) instances=[{A}]")),
        "{log}"
    );

    // A: a token, and NF load analytics. The NRF notifies nwdafd of the load each
    // NF reports in its heartbeat, nwdafd's own among them, so data arrives without
    // anything being seeded.
    let bearer = a.token("AF", INFO).await.expect("A is granted");
    let deadline = Instant::now() + Duration::from_secs(60);
    let analytics = loop {
        let (status, _, answer) = nf_load(nwdaf.port(), Some(&bearer)).await;
        if status == 200 {
            break answer;
        }
        assert_eq!(
            status, 204,
            "authorised, so only data can be missing: {answer}"
        );
        assert!(
            Instant::now() < deadline,
            "no NF_LOAD data\n{}",
            nwdaf.log()
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
    };
    let infos = analytics["nfLoadLevelInfos"].as_array();
    assert!(infos.is_some_and(|l| !l.is_empty()), "{analytics}");
    until(
        &nwdaf,
        &format!("AnalyticsInfo NF_LOAD answered 200 to {A}"),
    )
    .await;

    // B: authenticated, not granted. Neither agent gets the other AF service.
    assert_eq!(b.token("AF", INFO).await.unwrap_err(), DENIED);
    assert_eq!(b.token("AF", EVENTS).await.unwrap_err(), DENIED);
    assert_eq!(a.token("AF", EVENTS).await.unwrap_err(), DENIED);

    // B names A: with its own key and certificate, and with its own key alone.
    let bare = stack.nrf_client(nrf.port(), None);
    for client in [&b.nrf, &bare] {
        for subject in [A, B] {
            let got = token(client, A, "AF", INFO, &b.key, subject).await;
            assert_eq!(got.unwrap_err(), "invalid_client", "asserts {subject}");
        }
    }
    // B takes A's profile, or another NF type for its own.
    let (status, answer) = b.register(A, "AF").await;
    assert_eq!(status, 400, "{answer}");
    let (status, answer) = b.register(B, "PCF").await;
    assert_eq!(status, 400, "{answer}");
    assert_eq!(b.token("PCF", INFO).await.unwrap_err(), "invalid_request");

    // C: tokens the NRF never issued, and none at all.
    let foreign = generate_es256_key();
    for token in [
        forged("ES256", Some(&foreign)),
        forged("none", None),
        "not-a-jwt".to_string(),
    ] {
        let (status, challenge, _) = nf_load(nwdaf.port(), Some(&token)).await;
        assert_eq!(status, 401);
        assert!(challenge.contains("invalid_token"), "{challenge}");
    }
    assert_eq!(nf_load(nwdaf.port(), None).await.0, 401);

    let log = nwdaf.log();
    let answered = log.matches(" answered ").count();
    let to_a = log.matches(&format!(" to {A}")).count();
    assert_eq!(answered, to_a, "only A was answered\n{log}");
    let issued = nrf.log();
    assert!(issued.contains(&format!(
        "Issued access token for {A} (AF) -> NWDAF scope={INFO}"
    )));
    assert!(!issued.contains(&format!("Issued access token for {B}")));
    for log in [&log, &issued] {
        assert!(!log.contains("eyJ"), "a JWT\n{log}");
    }
    drop(nwdaf);

    // ── deny-default: the same config but the mode; A is refused too ──
    let nwdaf = stack.nwdafd(nrf.port(), "deny-default").await;
    until(&nwdaf, "nnwdaf-analyticsinfo grants:").await;
    assert_eq!(a.token("AF", INFO).await.unwrap_err(), DENIED);
    // The grant decides who gets a token, not whether one is accepted: the token A
    // already holds works until it expires.
    let (status, _, _) = nf_load(nwdaf.port(), Some(&bearer)).await;
    assert!(matches!(status, 200 | 204), "{status}");
    drop(nwdaf);

    // ── off: the default, which admits every authenticated AF, B included ──
    let nwdaf = stack.nwdafd(nrf.port(), "off").await;
    b.token("AF", INFO)
        .await
        .expect("the default grants every AF");
    let path = format!("/nnrf-nfm/v1/nf-instances/{NWDAF_ID}");
    let profile = a.nrf.get(&path).await.expect("the profile");
    let profile = profile.http.content.expect("a body");
    assert!(profile.contains(INFO), "{profile}");
    assert!(!profile.contains("allowedOperationsPerNf"), "{profile}");
    assert!(!nwdaf.log().contains("[demo:"), "{}", nwdaf.log());
}
