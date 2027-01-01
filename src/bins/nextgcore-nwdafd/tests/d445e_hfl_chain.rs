//! nextgsim#482: the D445E demo as processes. The real `nextgcore-nrfd` issues
//! the tokens and holds the profiles; four real nwdafd, each enforcing OAuth2,
//! are the FL server, two FL clients and the federated model's consumer (TS
//! 23.288 §6.2C.2). HTTP/2 on loopback.
//!
//! nrfd refuses NF management from a caller with no verified certificate
//! identity (#1617), so it serves TLS from the shipped dev PKI (`DevPki`) and
//! every nwdafd registers with its own certificate and CCA key.
//!
//! nrfd is a sibling of this crate's binary in the target directory. The CI step
//! that runs this test builds it first; outside CI a run without it skips with a
//! message, and in CI (`CI` set) it fails.
#![cfg(feature = "demo-d445e-nwdaf-hfl")]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use nextgcore_sbi::test_support::{DevPki, NfProcess, NfSpawn};
use nextgcore_sbi::{SbiClient, SbiClientConfig, SbiRequest};
use serde_json::Value;

const NWDAFD: &str = env!("CARGO_BIN_EXE_nextgcore-nwdafd");
const NRF_ID: &str = "0482f000-0000-4000-8000-0000000000f0";
const SERVER_ID: &str = "0482f000-0000-4000-8000-000000000001";
const C1_ID: &str = "0482f000-0000-4000-8000-0000000000c1";
const C2_ID: &str = "0482f000-0000-4000-8000-0000000000c2";
const CONSUMER_ID: &str = "0482f000-0000-4000-8000-0000000000a1";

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

/// What every process of a run shares.
struct Stack {
    pki: DevPki,
    /// The CCA public keys nrfd trusts.
    trust: PathBuf,
}

impl Drop for Stack {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.trust);
    }
}

impl Stack {
    fn new() -> Stack {
        let trust = std::env::temp_dir().join(format!("d445e-trust-{}", std::process::id()));
        std::fs::create_dir_all(&trust).unwrap();
        let rows = [
            ("server", "NWDAF", SERVER_ID),
            ("c1", "NWDAF", C1_ID),
            ("c2", "NWDAF", C2_ID),
            ("consumer", "NWDAF", CONSUMER_ID),
        ];
        Stack {
            pki: DevPki::generate(NRF_ID, &rows),
            trust,
        }
    }

    async fn nrfd(&self, bin: &Path) -> NfProcess {
        NfSpawn::new(bin, "d445e-nrfd")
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

    /// The nwdafd `name`, once it is registered at `nrf`.
    async fn nwdafd(&self, nrf: u16, mode: &str, name: &str, id: &str, nwdaf: &str) -> NfProcess {
        let nf = NfSpawn::new(NWDAFD, &format!("d445e-{name}"))
            .ready_when_accepting(std::net::Ipv4Addr::LOCALHOST.into())
            .spawn_async(|cmd, port, dir| {
                child_env(cmd);
                self.pki.nrf_client_env(cmd, name);
                let config = dir.join("nwdaf.yaml");
                let text = format!(
                    "nwdaf:\n{nwdaf}  sbi:\n    server:\n      - address: 127.0.0.1\n        \
                     port: {port}\ndemo:\n  enabled: true\n  d445e-nwdaf-hfl:\n    \
                     enabled: true\n    mode: {mode}\n"
                );
                std::fs::write(&config, text).unwrap();
                cmd.arg("-c")
                    .arg(&config)
                    .args(["--nrf-uri", &format!("https://127.0.0.1:{nrf}")])
                    .args(["--nf-instance-id", id])
                    .env("NEXTGCORE_SBI_OAUTH2_REQUIRE", "1")
                    .env("NEXTGCORE_SBI_CCA_SIGNING_KEY_FILE", dir.join("cca.key"))
                    .env("NEXTGCORE_SBI_CCA_PUBLIC_JWK_DIR", &self.trust)
                    .env("NWDAF_DISPATCH_INTERVAL_SECS", "1")
                    .env("NWDAF_METRICS_PORT", "0");
            })
            .await;
        until(&nf, "NWDAF ready").await;
        nf
    }

    /// The FL server, its two clients and the consumer, in that order.
    async fn nwdafs(&self, nrf: u16, mode: &str) -> [NfProcess; 4] {
        let target = &golden()["target_accuracy"];
        let server = format!(
            "  role: mtlf\n  fl:\n    capability: server\n    rounds_max: 50\n    \
             round_interval_ms: 300\n    target_accuracy: {target}\n  hfl_data:\n    seed: 482\n"
        );
        let client = |shard| {
            format!(
                "  role: mtlf\n  fl:\n    capability: client\n  hfl_data:\n    seed: 482\n    \
                 shard: {shard}\n"
            )
        };
        let consumer = "  role: anlf\n  hfl_data:\n    seed: 482\n  hfl_consumer:\n    \
                        analytics: NF_LOAD\n";
        [
            self.nwdafd(nrf, mode, "server", SERVER_ID, &server).await,
            self.nwdafd(nrf, mode, "c1", C1_ID, &client(1)).await,
            self.nwdafd(nrf, mode, "c2", C2_ID, &client(2)).await,
            self.nwdafd(nrf, mode, "consumer", CONSUMER_ID, consumer)
                .await,
        ]
    }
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

/// The committed `key=value` lines of the pinned run.
fn golden() -> BTreeMap<String, String> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../docker/rust/configs/demo-d445e/golden-digest");
    let text = std::fs::read_to_string(path).expect("the golden digest");
    text.lines()
        .filter(|l| !l.starts_with('#'))
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

/// `lines` are in `log`, in this order.
fn in_order(log: &str, lines: &[&str]) {
    let mut from = 0;
    for line in lines {
        match log[from..].find(line) {
            Some(at) => from += at + line.len(),
            None => panic!("no {line:?} after the ones before it\n{log}"),
        }
    }
}

/// The word after `key` in `log`.
fn value<'a>(log: &'a str, key: &str) -> &'a str {
    let at = log.find(key).unwrap_or_else(|| panic!("no {key:?}\n{log}"));
    log[at + key.len()..].split_whitespace().next().unwrap()
}

/// No log shows an access token or what follows a callback segment: the path of a request is
/// redacted, and the route has `{token}` there.
fn no_secret(logs: &[String]) {
    for log in logs {
        assert!(!log.contains("eyJ"), "a JWT\n{log}");
        assert!(!log.contains("forged"), "the token of a request\n{log}");
        for segment in ["/hfl-prov/", "/fl-train/"] {
            for rest in log.split(segment).skip(1) {
                let hidden = ["<redacted>", "{token}"]
                    .iter()
                    .any(|h| rest.starts_with(h));
                assert!(hidden, "{segment}\n{log}");
            }
        }
    }
}

/// The status of a request without an access token.
async fn bare(port: u16, req: SbiRequest) -> u16 {
    let client = SbiClient::new(SbiClientConfig::new("127.0.0.1", port));
    client.send_request(req).await.expect("an answer").status
}

/// The NF profile of `id` that nrfd returns to an NF of type `requester` for
/// `capability`, if any.
async fn profile(
    stack: &Stack,
    nrf: u16,
    requester: &str,
    capability: &str,
    id: &str,
) -> Option<Value> {
    let list = format!(r#"[{{"mlAnalyticsIds":["NF_LOAD"],"flCapabilityType":"{capability}"}}]"#);
    let list = nextgcore_sbi::uri_encode::encode_query_value(&list);
    let uri = format!(
        "/nnrf-disc/v1/nf-instances?target-nf-type=NWDAF&requester-nf-type={requester}\
         &ml-analytics-info-list={list}"
    );
    let client = SbiClient::new(stack.pki.nrf_client_config(nrf));
    let r = client.get(&uri).await.expect("discovery");
    assert_eq!(r.status, 200, "{uri}");
    let body: Value = serde_json::from_str(r.http.content.as_deref().unwrap_or("")).unwrap();
    let found = body["nfInstances"].as_array().expect("nfInstances");
    let of = |i: &&Value| i["nfInstanceId"] == id;
    found.iter().find(of).cloned()
}

fn service<'a>(profile: &'a Value, name: &str) -> &'a Value {
    let all = profile["nfServices"].as_array().expect("nfServices");
    all.iter().find(|s| s["serviceName"] == name).expect(name)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_demo_runs_as_processes_against_the_real_nrf() {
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

    // ── federated ──
    let nfs = stack.nwdafs(nrf.port(), "federated").await;
    let [server, c1, c2, consumer] = &nfs;
    let consumed = until(consumer, "hfl consumer verified").await;
    let served = until(server, "hfl scorecard").await;
    in_order(
        &consumed,
        &[
            &format!("hfl consumer discovery FL_SERVER found={SERVER_ID}"),
            "hfl consumer subscribe event=NF_LOAD notifMethod=ONE_TIME metric=ACCURACY",
            "hfl consumer subscribed status=201",
            "hfl consumer notify received sha256=",
            "hfl consumer verified sha256=",
        ],
    );
    let golden = golden();
    in_order(
        &served,
        &[
            "hfl run start",
            "suppFeats=9",
            &format!("found=2 [{C1_ID},{C2_ID}]"),
            "hfl round=1 clients=2 aggregated weights=600,200",
            &format!("hfl stop reason=target-accuracy round={}", golden["rounds"]),
            "termCause=FL_FINISHED status=204",
            "termCause=FL_FINISHED status=204",
            "published sha256=",
            "provisioned sha256=",
            "hfl scorecard",
        ],
    );
    // Held while the rounds run: the dispatcher ticks every second.
    in_order(&served, &["provision held", "hfl stop reason="]);
    // The consumer got the published model, and scores it as the server does.
    let sha = value(&consumed, "hfl consumer verified sha256=");
    assert_eq!(sha, value(&consumed, "notify received sha256="));
    assert_eq!(sha, value(&served, "provisioned sha256="));
    assert_eq!(
        value(&consumed, " mse_bits="),
        value(&served, " fed_mse_bits=")
    );
    assert_eq!(value(&served, " digest="), golden["digest"]);
    let fed: f64 = value(&consumed, " mse=").parse().unwrap();
    for (c, shard) in [(c1, 1), (c2, 2)] {
        let log = until(c, "hfl own_regime").await;
        let local: f64 = value(&log, "hfl local_only mse=").parse().unwrap();
        assert!(fed < local, "{fed} against client {shard}'s {local}");
        assert!(log.contains(&format!("shard={shard}")), "{log}");
    }

    // The profiles at the NRF.
    let port = nrf.port();
    let p = profile(&stack, port, "NWDAF", "FL_SERVER", SERVER_ID).await;
    let p = p.expect("the FL server");
    let provision = service(&p, "nnwdaf-mlmodelprovision");
    assert_eq!(provision["supportedFeatures"], "9", "{p}");
    // The training service is for an NWDAF only. `nfInstances` does not name the
    // allowed types (TS 29.510 6.2.6.2.4), so an AMF asks as well.
    let p = profile(&stack, port, "NWDAF", "FL_CLIENT", C2_ID).await;
    service(&p.expect("the FL client"), "nnwdaf-mlmodeltraining");
    if let Some(p) = profile(&stack, port, "AMF", "FL_CLIENT", C2_ID).await {
        assert!(!p.to_string().contains("nnwdaf-mlmodeltraining"), "{p}");
    }

    // Without a bearer: neither service, nor a callback on an unknown token.
    let training = "/nnwdaf-mlmodeltraining/v1/subscriptions";
    let provision = "/nnwdaf-mlmodelprovision/v1/subscriptions";
    for (nf, path) in [
        (c1, training),
        (server, provision),
        (server, "/nnwdaf-callback/v1/fl-train/forged"),
        (consumer, "/nnwdaf-callback/v1/hfl-prov/forged"),
    ] {
        let req = SbiRequest::post(path).with_body("{}", "application/json");
        assert_eq!(bare(nf.port(), req).await, 401, "{path}");
    }
    let logs = nfs.each_ref().map(|n| n.log());
    no_secret(&logs);
    for log in &logs {
        assert!(!log.contains("update_refused"), "{log}");
        assert!(!log.contains("hfl training refused"), "{log}");
    }
    let baselines = [c1, c2].map(|c| value(&c.log(), "hfl local_only mse=").to_string());
    drop(nfs);

    // ── local-only: the same baselines, no run, and no Notify ──
    let nfs = stack.nwdafs(nrf.port(), "local-only").await;
    let [server, c1, c2, consumer] = &nfs;
    until(consumer, "hfl consumer subscribed status=201").await;
    until(server, "provision held").await;
    tokio::time::sleep(Duration::from_secs(4)).await;
    let logs = nfs.each_ref().map(|n| n.log());
    assert!(logs[0].contains("hfl no run"), "{}", logs[0]);
    assert!(!logs[0].contains("provisioned sha256="), "{}", logs[0]);
    assert!(!logs[3].contains("notify received"), "{}", logs[3]);
    for log in &logs {
        assert!(!log.contains("hfl training subscribe"), "{log}");
        assert!(!log.contains("hfl round="), "{log}");
    }
    let again = [c1, c2].map(|c| value(&c.log(), "hfl local_only mse=").to_string());
    assert_eq!(again, baselines);
    no_secret(&logs);
}
