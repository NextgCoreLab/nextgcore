//! #2965: what a consumer stored is there after a restart with a state file, and udrd
//! warns at start when it has none.

use std::path::Path;
use std::time::Duration;

use nextgcore_sbi::client::{SbiClient, SbiClientConfig};
use nextgcore_sbi::message::SbiRequest;
use nextgcore_sbi::test_support::{NfProcess, NfSpawn};

const AM_POLICY: &str = "/nudr-dr/v1/policy-data/ues/imsi-001010000002965/am-data";
const WARNING: &str = "No UDR state file";

/// Starts udrd and waits until it listens.
async fn start(tag: &str, state_file: Option<&Path>) -> NfProcess {
    NfSpawn::new(env!("CARGO_BIN_EXE_nextgcore-udrd"), tag)
        .ready_when_logged("SBI HTTP/2 server listening on")
        .within(Duration::from_secs(60))
        .spawn_async(|cmd, port, dir| {
            let config = dir.join("udr.yaml");
            std::fs::write(
                &config,
                format!(
                    "udr:\n  sbi:\n    server:\n      - address: 127.0.0.1\n        port: {port}\n"
                ),
            )
            .unwrap();
            cmd.arg("-c")
                .arg(&config)
                .env("NEXTGCORE_SBI_PROFILE", "dev")
                .env("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:1")
                .env("UDR_METRICS_PORT", "0")
                .env_remove("NEXTGCORE_SBI_ADVERTISE")
                .env_remove("NEXTGCORE_UDR_STATE_FILE")
                .env_remove("DB_URI")
                .env_remove("RUST_LOG");
            if let Some(path) = state_file {
                cmd.env("NEXTGCORE_UDR_STATE_FILE", path);
            }
        })
        .await
}

/// Starts udrd, stores `put` when it is given, reads the document, and stops udrd.
/// Answers the document and whether udrd warned.
async fn run(tag: &str, state_file: Option<&Path>, put: Option<&str>) -> (String, bool) {
    let udrd = start(tag, state_file).await;
    let sbi = SbiClient::new(SbiClientConfig::new("127.0.0.1", udrd.port()));
    if let Some(body) = put {
        let request = SbiRequest::put(AM_POLICY).with_body(body.to_string(), "application/json");
        let answer = sbi.send_request(request).await.expect("an answer to PUT");
        assert_eq!(answer.status, 201);
    }
    let answer = sbi.get(AM_POLICY).await.expect("an answer to GET");
    assert_eq!(answer.status, 200);
    (
        answer.http.content.unwrap_or_default(),
        udrd.log().contains(WARNING),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn policy_data_survives_a_restart_with_a_state_file() {
    let tag = "udrd-2965";
    let dir = std::env::temp_dir().join(format!("{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let state = dir.join("udr-state.json");
    let doc = r#"{"subscCats":["gold"]}"#;

    assert_eq!(
        run(tag, Some(&state), Some(doc)).await,
        (doc.to_string(), false)
    );
    assert_eq!(run(tag, Some(&state), None).await, (doc.to_string(), false));

    // Without the file it is gone, and udrd said so.
    assert_eq!(run(tag, None, Some(doc)).await, (doc.to_string(), true));
    assert_eq!(run(tag, None, None).await, ("{}".to_string(), true));
    let _ = std::fs::remove_dir_all(&dir);
}

/// #2978: a change that was answered is there after the process was killed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_answered_change_survives_a_kill() {
    let tag = "udrd-2978";
    let dir = std::env::temp_dir().join(format!("{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let state = dir.join("udr-state.json");
    let category = |n: usize| format!("{{\"subscCats\":[\"{n}\"]}}");
    for round in 0..3 {
        // Dropped, and so killed, right after the last answer.
        let udrd = start(tag, Some(&state)).await;
        let sbi = SbiClient::new(SbiClientConfig::new("127.0.0.1", udrd.port()));
        if round > 0 {
            let answer = sbi.get(AM_POLICY).await.expect("an answer to GET");
            let kept = answer.http.content.unwrap_or_default();
            assert_eq!(kept, category(100 * (round - 1) + 9));
        }
        for n in 0..10 {
            let body = category(100 * round + n);
            let request = SbiRequest::put(AM_POLICY).with_body(body, "application/json");
            let answer = sbi.send_request(request).await.expect("an answer to PUT");
            assert!([201, 204].contains(&answer.status), "{}", answer.status);
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// A body of 64 levels is stored, a deeper one is refused, and what was stored is there
/// after a restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_stored_state_is_kept_when_a_nested_body_is_refused() {
    let tag = "udrd-nested";
    let dir = std::env::temp_dir().join(format!("{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let state = dir.join("udr-state.json");
    let doc = r#"{"subscCats":["gold"]}"#;
    let other = "/nudr-dr/v1/policy-data/ues/imsi-001010000002966/am-data";
    let nested = |levels: usize| {
        let arrays = levels - 1;
        format!("{{\"x\":{}{}}}", "[".repeat(arrays), "]".repeat(arrays))
    };

    assert_eq!(run(tag, Some(&state), Some(doc)).await.0, doc);
    let mut answers = Vec::new();
    {
        let udrd = start(tag, Some(&state)).await;
        let sbi = SbiClient::new(SbiClientConfig::new("127.0.0.1", udrd.port()));
        for levels in [64, 65] {
            let request = SbiRequest::put(other).with_body(nested(levels), "application/json");
            answers.push(sbi.send_request(request).await.expect("an answer").status);
        }
    }
    assert_eq!(
        run(tag, Some(&state), None).await.0,
        doc,
        "answers {answers:?}"
    );
    assert_eq!(answers, [201, 400]);
    let _ = std::fs::remove_dir_all(&dir);
}
