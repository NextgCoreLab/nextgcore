//! #3186: the real `nextgcore-eesd` with `ees.eec_tokens`: an EEC registers with the access
//! token that its ECS gave it (TS 33.558 §6.2), and the log has neither the token nor the GPSI.

use std::path::Path;
use std::process::Command;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use nextgcore_sbi::client::{SbiClient, SbiClientConfig};
use nextgcore_sbi::message::SbiRequest;
use nextgcore_sbi::test_support::oauth2::jwks_for;
use nextgcore_sbi::test_support::NfSpawn;
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use serde_json::json;

const EESD: &str = env!("CARGO_BIN_EXE_nextgcore-eesd");
const ECS: &str = "ecs.operator.example";
const EES: &str = "ees1.operator.example";
const UE: &str = "msisdn-491700003186";
const OTHER_UE: &str = "msisdn-491700003187";

fn token(key: &SigningKey) -> String {
    let now = std::time::UNIX_EPOCH.elapsed().unwrap().as_secs();
    let claims = json!({"iss": ECS, "client_id": "eec-3186", "sub": UE, "aud": EES,
        "scope": "eees-eecregistration", "exp": now + 600});
    let header = json!({"alg": "ES256", "kid": "k1"});
    let [header, claims] = [header, claims].map(|part| URL_SAFE_NO_PAD.encode(part.to_string()));
    let signature: Signature = key.sign(format!("{header}.{claims}").as_bytes());
    let signature = URL_SAFE_NO_PAD.encode(signature.to_bytes());
    format!("{header}.{claims}.{signature}")
}

/// The empty `ees.eec_policy` refuses every other consumer that names a UE, and there is no
/// `--oauth2-jwks-file`.
fn configure(cmd: &mut Command, port: u16, dir: &Path, keys: &Path) {
    let config = dir.join("ees.yaml");
    let issuer = json!({"issuer": ECS, "jwks_file": keys});
    let tokens = json!({"audience": EES, "issuers": [issuer]});
    let root = json!({"ees": {"eec_policy": [], "eec_tokens": tokens}});
    std::fs::write(&config, root.to_string()).unwrap();
    cmd.arg("-c").arg(&config);
    cmd.args(["--sbi-addr", "127.0.0.1", "--sbi-port", &port.to_string()]);
    cmd.env("NEXTGCORE_SBI_PROFILE", "dev")
        .env("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:1")
        .env("RUST_LOG", "debug")
        .env_remove("NEXTGCORE_SBI_OAUTH2_REQUIRE");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_eec_registers_with_the_token_of_its_ecs_3186() {
    let key = SigningKey::from_slice(&[7; 32]).unwrap();
    let ees = NfSpawn::new(EESD, "eesd-3186")
        .ready_when_logged("NextGCore EES ready")
        .spawn_async(|cmd, port, dir| {
            let keys = dir.join("ecs.jwks");
            std::fs::write(&keys, jwks_for(&key, "k1").to_string()).unwrap();
            configure(cmd, port, dir, &keys);
        })
        .await;
    let client = SbiClient::new(SbiClientConfig::new("127.0.0.1", ees.port()));
    let own = token(&key);
    let forged = token(&SigningKey::from_slice(&[8; 32]).unwrap());
    for (token, ue, status) in [(&own, UE, 201), (&own, OTHER_UE, 403), (&forged, UE, 401)] {
        let body = json!({"eecId": "eec-3186", "ueId": ue});
        let request = SbiRequest::post("/eees-eecregistration/v1/registrations")
            .with_header("Authorization", format!("Bearer {token}"))
            .with_body(body.to_string(), "application/json");
        let answer = client.send_request(request).await.unwrap();
        assert_eq!(answer.status, status, "{:?}", answer.http.content);
    }
    let log = ees.log();
    assert!(log.contains("refused 403") && log.contains("refused 401"));
    let of_tokens = own.split('.').chain(forged.split('.'));
    for secret in of_tokens.chain([UE, OTHER_UE]) {
        assert!(!log.contains(secret), "{secret} is in the log");
    }
}

#[test]
fn a_key_file_that_is_missing_stops_the_start_3186() {
    let dir = tempfile::tempdir().unwrap();
    let mut command = Command::new(EESD);
    let port = nextgcore_sbi::test_support::free_port();
    configure(&mut command, port, dir.path(), &dir.path().join("missing"));
    let ended = command.output().unwrap();
    let log = String::from_utf8_lossy(&ended.stderr);
    assert!(!ended.status.success());
    assert!(log.contains("ees.eec_tokens"), "{log}");
}
