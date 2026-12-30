//! #2640: on a NEF that requires OAuth2, the AF-facing APIs of TS 29.122 and TS
//! 29.522 are reached with a token the NRF issues. The real `nextgcore-nrfd`
//! issues it from the profile the real nefd registers; the test plays the AFs and
//! the other consumers.
//!
//! nrfd is a sibling of this crate's binary in the target directory. A run without
//! it skips with a message, and in CI (`CI` set) it fails.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use nextgcore_sbi::oauth::{generate_es256_key, mint_cca, publish_cca_public_jwk};
use nextgcore_sbi::test_support::{DevPki, NfProcess, NfSpawn};
use nextgcore_sbi::{SbiClient, SbiRequest};
use serde_json::{json, Value};

const NEFD: &str = env!("CARGO_BIN_EXE_nextgcore-nefd");
const NRF_ID: &str = "26400000-0000-4000-8000-0000000000f0";
const NEF_ID: &str = "26400000-0000-4000-8000-0000000000e0";
const AF: &str = "26400000-0000-4000-8000-00000000000a";
const OTHER_AF: &str = "26400000-0000-4000-8000-00000000000b";
const LMF: &str = "26400000-0000-4000-8000-00000000000c";
const NWDAF: &str = "26400000-0000-4000-8000-00000000000d";
const SCOPE: &str = "nnef-eventexposure";

/// The certificates and the trusted CCA keys the processes share.
struct Stack {
    pki: DevPki,
    trust: PathBuf,
}

impl Drop for Stack {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.trust);
    }
}

fn child_env(cmd: &mut std::process::Command) {
    cmd.env("NEXTGCORE_SBI_PROFILE", "dev")
        .env("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:1")
        .env("NEF_METRICS_PORT", "0")
        .env("RUST_LOG", "info")
        .env_remove("NEXTGCORE_SBI_OAUTH2_REQUIRE")
        .env_remove("NEXTGCORE_SBI_ADVERTISE")
        .env_remove("NEXTGCORE_METRICS_BIND")
        .env_remove("NEXTGCORE_NF_INSTANCE_ID")
        .env_remove("NEXTGCORE_NEF_INSTANCE_ID");
}

impl Stack {
    fn new() -> Stack {
        let trust = std::env::temp_dir().join(format!("nefd-2640-trust-{}", std::process::id()));
        std::fs::create_dir_all(&trust).unwrap();
        let rows = [
            ("nef", "NEF", NEF_ID),
            ("af", "AF", AF),
            ("other-af", "AF", OTHER_AF),
            ("lmf", "LMF", LMF),
            ("nwdaf", "NWDAF", NWDAF),
        ];
        Stack {
            pki: DevPki::generate(NRF_ID, &rows),
            trust,
        }
    }

    async fn nrfd(&self, bin: &Path) -> NfProcess {
        NfSpawn::new(bin, "nefd-2640-nrfd")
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

    /// The nefd, requiring OAuth2 and registered with its own profile.
    async fn nefd(&self, nrf: u16) -> NfProcess {
        let nefd = NfSpawn::new(NEFD, "nefd-2640")
            .ready_when_accepting(std::net::Ipv4Addr::LOCALHOST.into())
            .spawn_async(|cmd, port, dir| {
                child_env(cmd);
                self.pki.nrf_client_env(cmd, "nef");
                let config = dir.join("nef.yaml");
                let text = format!(
                    "nef:\n  sbi:\n    oauth2:\n      require: true\n  af_policy:\n    \
                     - af: {AF}\n      scs_as_ids: [{AF}]\n      \
                     events: [LOCATION_REPORTING]\n      allow_supi: true\n"
                );
                std::fs::write(&config, text).unwrap();
                cmd.arg("-c")
                    .arg(&config)
                    .args(["--sbi-addr", "127.0.0.1", "--sbi-port", &port.to_string()])
                    .args(["--nrf-uri", &format!("https://127.0.0.1:{nrf}")])
                    .args(["--nf-instance-id", NEF_ID])
                    // Nothing listens there: no request of this test gets that far.
                    .args(["--udr-uri", "http://127.0.0.1:1"]);
            })
            .await;
        let deadline = Instant::now() + Duration::from_secs(60);
        while !nefd.log().contains("NEF registered with NRF successfully") {
            assert!(
                Instant::now() < deadline,
                "nefd never registered\n{}",
                nefd.log()
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        nefd
    }
}

/// An NF of the test: its certificate, its CCA key and its registration.
struct Consumer {
    id: &'static str,
    nf_type: &'static str,
    key: p256::ecdsa::SigningKey,
    nrf: SbiClient,
}

impl Consumer {
    async fn register(
        stack: &Stack,
        nrf: u16,
        name: &str,
        nf_type: &'static str,
        id: &'static str,
        services: Value,
    ) -> Consumer {
        let key = generate_es256_key();
        publish_cca_public_jwk(&key, id, &stack.trust).unwrap();
        let mut config = stack.pki.nrf_client_config(nrf);
        config.client_cert = Some(stack.pki.file(&format!("{name}.crt")));
        config.client_key = Some(stack.pki.file(&format!("{name}.key")));
        let nrf = SbiClient::new(config);
        let mut profile = json!({
            "nfInstanceId": id, "nfType": nf_type, "nfStatus": "REGISTERED",
            "ipv4Addresses": ["127.0.0.1"], "heartBeatTimer": 60,
        });
        if !services.is_null() {
            profile["nfServices"] = services;
        }
        let path = format!("/nnrf-nfm/v1/nf-instances/{id}");
        let answer = nrf.put_json(&path, &profile).await.expect("an answer");
        assert_eq!(answer.status, 201, "{name}: {:?}", answer.http.content);
        Consumer {
            id,
            nf_type,
            key,
            nrf,
        }
    }

    /// The NRF's answer to an access token request: the token, or its error.
    async fn token(&self, target: &str, scope: &str) -> Result<String, String> {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
        let now = now.unwrap().as_secs();
        let request = json!({
            "grant_type": "client_credentials", "nfInstanceId": self.id,
            "nfType": self.nf_type, "targetNfType": target, "scope": scope,
            "cca": mint_cca(&self.key, self.id, "NRF", now, 60, &[]),
        });
        let request = SbiRequest::post("/nnrf-oauth2/v1/access-token")
            .with_body(request.to_string(), "application/json");
        let answer = self.nrf.send_request(request).await.expect("an answer");
        let body: Value =
            serde_json::from_str(answer.http.content.as_deref().unwrap_or("null")).unwrap();
        match body["access_token"].as_str() {
            Some(token) => Ok(token.to_string()),
            None => Err(body["error"].as_str().expect("an error").to_string()),
        }
    }
}

/// The status, the `WWW-Authenticate` challenge and the body.
type Answer = (u16, String, Value);

async fn ask(nef: &NfProcess, method: &str, path: &str, bearer: Option<&str>) -> Answer {
    let mut request = match method {
        "GET" => SbiRequest::get(path),
        "DELETE" => SbiRequest::delete(path),
        _ => SbiRequest::post(path).with_body(body_for(path).to_string(), "application/json"),
    };
    if let Some(bearer) = bearer {
        request = request.with_header("Authorization", format!("Bearer {bearer}"));
    }
    let client = SbiClient::with_host_port("127.0.0.1", nef.port());
    let answer = client.send_request(request).await.expect("an answer");
    let challenge = answer.http.get_header("www-authenticate").cloned();
    let body = serde_json::from_str(answer.http.content.as_deref().unwrap_or("null"));
    (
        answer.status,
        challenge.unwrap_or_default(),
        body.unwrap_or(Value::Null),
    )
}

/// A complete create request for the API of `path`.
fn body_for(path: &str) -> Value {
    if path.starts_with("/3gpp-monitoring-event/") {
        json!({
            "monitoringType": "LOCATION_REPORTING", "monitorExpireTime": "2099-01-01T00:00:00Z", "supi": "imsi-001010000002640",
            "notificationDestination": "http://127.0.0.1:9/n",
        })
    } else if path.starts_with("/3gpp-device-triggering/") {
        json!({
            "msisdn": "491700002640", "validityPeriod": 60, "priority": "NO_PRIORITY",
            "applicationPortId": 2640, "triggerPayload": "AQID",
            "notificationDestination": "http://127.0.0.1:9/n",
        })
    } else {
        json!({ "gpsi": "msisdn-491700002640", "rsUeIdMappingInfo": { "appLayerId": "app-2640" } })
    }
}

/// The three collections of the AF `id`.
fn collections(id: &str) -> [String; 3] {
    [
        format!("/3gpp-monitoring-event/v1/{id}/subscriptions"),
        format!("/3gpp-device-triggering/v1/{id}/transactions"),
        format!("/3gpp-ueid/v1/{id}/pp"),
    ]
}

/// How many resources of the AF-facing APIs nefd has created.
fn created(nef: &NfProcess) -> usize {
    nef.log()
        .lines()
        .filter(|l| l.contains(" created: id="))
        .count()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_af_facing_apis_take_the_nrfs_event_exposure_token_2640() {
    let nrfd = PathBuf::from(NEFD).with_file_name("nextgcore-nrfd");
    if !nrfd.exists() {
        assert!(
            std::env::var_os("CI").is_none(),
            "nextgcore-nrfd is not built next to nextgcore-nefd ({NEFD}); build it first \
             (`cargo build --bin nextgcore-nrfd`)"
        );
        eprintln!("SKIPPED: nextgcore-nrfd is not built next to nextgcore-nefd");
        return;
    }
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    let stack = Stack::new();
    let nrf = stack.nrfd(&nrfd).await;
    let port = nrf.port();
    let nef = stack.nefd(port).await;
    let af = Consumer::register(&stack, port, "af", "AF", AF, Value::Null).await;
    let other = Consumer::register(&stack, port, "other-af", "AF", OTHER_AF, Value::Null).await;
    let lmf = Consumer::register(&stack, port, "lmf", "LMF", LMF, Value::Null).await;
    let offered = json!([{
        "serviceInstanceId": "a", "serviceName": "nnwdaf-analyticsinfo", "scheme": "http",
        "nfServiceStatus": "REGISTERED", "allowedNfTypes": ["AF"],
        "versions": [{ "apiVersionInUri": "v1", "apiFullVersion": "1.0.0" }],
    }]);
    let _nwdaf = Consumer::register(&stack, port, "nwdaf", "NWDAF", NWDAF, offered).await;

    // The NRF grants the names of offered services, and the T8 APIs are none.
    for api in [
        "3gpp-monitoring-event",
        "3gpp-device-triggering",
        "3gpp-ueid",
    ] {
        let refused = af.token("NEF", api).await.unwrap_err();
        assert_eq!(refused, "invalid_scope", "{api}");
    }
    let own = af.token("NEF", SCOPE).await.expect("an AF is granted it");
    let others = other
        .token("NEF", SCOPE)
        .await
        .expect("an AF is granted it");
    let other_scope = lmf
        .token("NEF", "nnef-ueid")
        .await
        .expect("an LMF is granted it");
    let other_audience = af
        .token("NWDAF", "nnwdaf-analyticsinfo")
        .await
        .expect("an AF is granted it");

    // Refused by the listener, on every route and verb, and nothing is created.
    for path in collections(AF) {
        for (method, path) in [
            ("POST", path.clone()),
            ("GET", path.clone()),
            ("GET", format!("{path}/x-1")),
            ("DELETE", format!("{path}/x-1")),
        ] {
            let (status, _, _) = ask(&nef, method, &path, None).await;
            assert_eq!(status, 401, "{method} {path} without a token");
            let (status, challenge, _) = ask(&nef, method, &path, Some(&other_scope)).await;
            assert_eq!(status, 403, "{method} {path} with another scope");
            assert!(
                challenge.contains("insufficient_scope") && challenge.contains(SCOPE),
                "{method} {path}: {challenge}"
            );
            let (status, _, body) = ask(&nef, method, &path, Some(&other_audience)).await;
            assert_eq!(status, 403, "{method} {path} for another audience");
            assert_eq!(body["cause"], "ACCESS_TOKEN_CLAIM_MISMATCH", "{body}");
            assert_eq!(body["invalidParams"][0]["param"], "aud", "{body}");
        }
    }
    // The services of the NEF keep their own names as the scope.
    let (status, challenge, _) =
        ask(&nef, "POST", "/nnef-ueid/v1/get-ueid-mapping", Some(&own)).await;
    assert_eq!(status, 403);
    assert!(challenge.contains("nnef-ueid"), "{challenge}");

    // Device triggering and provisioning are the verified AF's own only: a good
    // token of another AF is past the listener and refused by the route.
    let [monitoring, triggering, provisioning] = collections(AF);
    for path in [&triggering, &provisioning] {
        for method in ["POST", "GET"] {
            let (status, challenge, body) = ask(&nef, method, path, Some(&others)).await;
            assert_eq!(status, 403, "{method} {path} of another AF: {body}");
            assert!(challenge.is_empty(), "{challenge}");
            let detail = body["detail"].as_str().unwrap_or_default();
            assert!(detail.contains("verified identity"), "{body}");
        }
    }
    let (status, challenge, body) = ask(&nef, "POST", &monitoring, Some(&others)).await;
    assert_eq!(status, 403, "an AF nef.af_policy does not name: {body}");
    assert!(challenge.is_empty(), "{challenge}");
    assert_eq!(created(&nef), 0, "a refused request created\n{}", nef.log());

    // The AF with its token.
    for path in [&triggering, &provisioning] {
        let (status, _, body) = ask(&nef, "GET", path, Some(&own)).await;
        assert_eq!((status, body), (200, json!([])), "{path}");
    }
    // Past the listener: the routes look for what does not exist.
    for path in collections(AF) {
        let (status, _, body) = ask(&nef, "DELETE", &format!("{path}/x-1"), Some(&own)).await;
        assert_eq!(status, 404, "{path}: {body}");
    }
    for path in [&monitoring, &triggering] {
        let (status, _, body) = ask(&nef, "POST", path, Some(&own)).await;
        assert_eq!(status, 201, "{path}: {body}");
    }
    assert_eq!(created(&nef), 2, "{}", nef.log());
    let (_, _, listed) = ask(&nef, "GET", &triggering, Some(&own)).await;
    assert_eq!(listed.as_array().map(Vec::len), Some(1), "{listed}");

    for log in [nef.log(), nrf.log()] {
        assert!(!log.contains("eyJ"), "a JWT in a log\n{log}");
    }
}
