//! #110, #3883: what an AF is told when the UE that it names has no known SUPI.

use crate::context::nef_self;
use crate::producer::Missing;
use crate::tests::{
    block_on, lock_globals, monitoring_request, reset_context, set_producers, valid_monitoring_body,
};
use crate::{nef_sbi_request_handler, resolve_gpsi_to_supi};
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::server::SbiServer;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const GPSI: &str = "msisdn-491700003883";
const PATH: &str = "/nudm-sdm/v2/msisdn-491700003883/id-translation-result";

/// A UDM that answers with `answer`, or never, and the method and path of what it got.
async fn udm(answer: Option<SbiResponse>) -> (SbiServer, String, Arc<Mutex<Vec<String>>>) {
    let got: Arc<Mutex<Vec<String>>> = Arc::default();
    let sink = got.clone();
    let (server, addr) =
        nextgcore_sbi::test_support::sbi_server_on_free_port(move |request: SbiRequest| {
            let path = request.header.uri.split('?').next().unwrap().to_string();
            let line = format!("{} {path}", request.header.method);
            sink.lock().unwrap().push(line);
            let answer = answer.clone();
            async move {
                match answer {
                    Some(answer) => answer,
                    None => std::future::pending().await,
                }
            }
        })
        .await;
    (server, format!("http://127.0.0.1:{}", addr.port()), got)
}

/// Ask for a subscription at a NEF with the UDM at `uri`. The answer and its cause; nothing
/// may be stored.
async fn create(uri: Option<&str>) -> (SbiResponse, Option<String>) {
    reset_context();
    nextgcore_sbi::test_support::use_dev_profile();
    set_producers(uri, uri);
    nef_self()
        .write()
        .unwrap()
        .set_udm_sdm_uri(uri.map(str::to_string));
    let mut body = valid_monitoring_body();
    body.as_object_mut().unwrap().remove("supi");
    body["msisdn"] = json!("491700003883");
    let answer = nef_sbi_request_handler(monitoring_request(body)).await;
    assert_eq!(nef_self().read().unwrap().subscription_count(), 0);
    let problem: Value = serde_json::from_str(answer.http.content.as_deref().unwrap()).unwrap();
    let cause = problem["cause"].as_str().map(str::to_string);
    (answer, cause)
}

/// The UDM was asked for the SUPI, and neither it nor the AMF, which is at the same address
/// here, for events.
fn only_asked_for_the_supi(got: &Mutex<Vec<String>>) {
    let got = got.lock().unwrap();
    assert!(!got.is_empty());
    assert!(
        got.iter().all(|line| *line == format!("GET {PATH}")),
        "{got:?}"
    );
}

#[test]
fn a_gpsi_that_the_udm_does_not_know_is_404_3883() {
    let _guard = lock_globals();
    block_on(async {
        let (server, uri, got) = udm(Some(SbiResponse::with_status(404))).await;
        let (answer, cause) = create(Some(&uri)).await;
        assert_eq!(
            (answer.status, cause.as_deref()),
            (404, Some("UE_NOT_FOUND"))
        );
        only_asked_for_the_supi(&got);
        let _ = server.stop().await;
    });
    reset_context();
}

/// A 503 that names nothing of the core network (#3606).
fn is_unavailable(answer: (SbiResponse, Option<String>), what: &str) {
    let (answer, cause) = answer;
    assert_eq!((answer.status, cause), (503, None), "{what}");
    crate::assert_shows_nothing_internal(&answer);
}

#[test]
fn a_udm_that_fails_is_503_3883() {
    let _guard = lock_globals();
    block_on(async {
        let json = |body: Value| SbiResponse::with_status(200).with_json_body(&body).unwrap();
        for (what, answer) in [
            ("500", SbiResponse::with_status(500)),
            ("503", SbiResponse::with_status(503)),
            ("504", SbiResponse::with_status(504)),
            ("403", SbiResponse::with_status(403)),
            ("no supi", json(json!({ "gpsi": GPSI }))),
            (
                "no JSON",
                SbiResponse::with_status(200).with_body("x", "application/json"),
            ),
            ("no SUPI", json(json!({ "supi": "imsi-1/../x" }))),
        ] {
            let (server, uri, got) = udm(Some(answer)).await;
            is_unavailable(create(Some(&uri)).await, what);
            only_asked_for_the_supi(&got);
            let _ = server.stop().await;
        }
    });
    reset_context();
}

#[test]
fn a_udm_that_does_not_answer_is_503_3883() {
    let _guard = lock_globals();
    block_on(async {
        let (_server, uri, got) = udm(None).await;
        let answer = tokio::time::timeout(Duration::from_secs(30), create(Some(&uri))).await;
        is_unavailable(answer.expect("the NEF does not wait for ever"), "silent");
        only_asked_for_the_supi(&got);
        let port = nextgcore_sbi::test_support::refused_port();
        let dead = format!("http://127.0.0.1:{port}");
        is_unavailable(create(Some(&dead)).await, "refused");
    });
    reset_context();
}

#[test]
fn without_a_udm_it_is_503_3883() {
    let _guard = lock_globals();
    block_on(async {
        is_unavailable(create(None).await, "no UDM");
        // None of the known ones serves the subscriber: no UDM has said that it is unknown.
        for missing in [Missing::NotKnown, Missing::NotServed] {
            let why = resolve_gpsi_to_supi(Err(missing("why".to_string())), GPSI).await;
            assert_eq!(why, Err("why".to_string()));
        }
    });
    reset_context();
}
