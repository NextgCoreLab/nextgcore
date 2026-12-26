//! #2931: with `NEXTGCORE_SBI_SCP_DISCOVERY=scp` the SCP finds the SMF of a new PDU session and
//! the PCF of a UE. As [`super::scp_discovery_tests`], in a process of its own.

use base64::Engine as _;
use nextgcore_sbi::context::global_context;
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use serde_json::{json, Value};

use super::handler_tests::{make_establishments_due, sets_up, settle_establishments, transfer_for};
use super::scp_discovery_tests::from_scp;
use super::smf_selection_tests::{asks, assert_refused};
use super::*;
use crate::metrics::GlobalMetric;
use crate::sbi_path::{call_pcf_am_policy_create, call_smf_release_sm_context, SbiError};

const SM_CONTEXTS: &str = "/nsmf-pdusession/v1/sm-contexts";
const AM_POLICIES: &str = "/npcf-am-policy-control/v1/policies";
const UE_POLICIES: &str = "/npcf-ue-policy-control/v1/policies";
const KNOWN_TO_THE_NRF: &str = "7b5fcf0d-9f8e-4a51-8d63-2931000000aa";
const KNOWN_TO_NOBODY: &str = "7b5fcf0d-9f8e-4a51-8d63-2931000000bb";
const SOS: Option<u8> = Some(REQUEST_TYPE_INITIAL_EMERGENCY_REQUEST);

fn factor<'a>(request: &'a SbiRequest, name: &str) -> Option<&'a String> {
    let name = format!("3gpp-Sbi-Discovery-{name}");
    request.http.get_header(&name)
}

fn json_body(request: &SbiRequest) -> Value {
    let body = request.http.content.as_deref().unwrap_or_default();
    serde_json::from_str(body).unwrap_or_default()
}

/// The answer to the request for an SM context: its DNN says which one. `before`: how often
/// that DNN was asked for.
fn sm_context(dnn: &str, before: usize) -> SbiResponse {
    let none = || from_scp(400, json!({ "cause": "NF_DISCOVERY_FAILURE" }));
    let unreachable = || from_scp(504, json!({ "cause": "NRF_NOT_REACHABLE" }));
    let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
    let body = json!({
        "n1SmMsg": b64(&[0x2E, 0x05, 0x01, 0xC2]),
        "n2SmInfo": b64(&transfer_for(dnn)),
    });
    let made = SbiResponse::with_status(201)
        .with_json_body(&body)
        .expect("an answer");
    let relative = format!("{SM_CONTEXTS}/{dnn}");
    let by_instance = |id: &str| {
        let mut made = made.clone().with_header("Location", relative.clone());
        made.http.set_producer_nf_instance_id(id);
        made
    };
    let named = || {
        let smf = "http://smf-a.invalid:83";
        let made = made.clone().with_header("Location", relative.clone());
        made.with_header("3gpp-Sbi-Target-apiRoot", smf)
    };
    match dnn {
        "absolute" => made.with_header("Location", format!("https://smf-b.invalid{relative}")),
        "instance" => by_instance(KNOWN_TO_THE_NRF),
        "lost" => by_instance(KNOWN_TO_NOBODY),
        "unnamed" => made.with_header("Location", relative),
        "none" => none(),
        // The emergency sessions, by the number of the request.
        "sos" if [0, 2, 3].contains(&before) => none(),
        "late" if before == 0 => unreachable(),
        "sos" if before == 4 => unreachable(),
        // Of the SMF.
        "stopping" if before == 0 => SbiResponse::with_status(503),
        _ => named(),
    }
}

fn answer(request: &SbiRequest, seen: &[SbiRequest]) -> SbiResponse {
    let uri = request.header.uri.split('?').next().unwrap();
    let created = |id: &str| {
        SbiResponse::with_status(201)
            .with_json_body(&json!({}))
            .unwrap()
            .with_header("Location", format!("{uri}/{id}"))
    };
    match (request.header.method.as_str(), uri) {
        ("GET", "/nnrf-disc/v1/nf-instances") => {
            let id = request.http.get_param("target-nf-instance-id");
            let known = id.is_some_and(|id| id == KNOWN_TO_THE_NRF);
            let smf = json!({
                "nfInstanceId": KNOWN_TO_THE_NRF, "nfType": "SMF", "nfStatus": "REGISTERED",
                "ipv4Addresses": ["192.0.2.29"],
                "nfServices": [{
                    "serviceInstanceId": "1", "serviceName": "nsmf-pdusession",
                    "ipEndPoints": [{ "ipv4Address": "192.0.2.29", "port": 2931 }],
                }],
            });
            let found = if known { vec![smf] } else { Vec::new() };
            SbiResponse::ok()
                .with_json_body(&json!({ "validityPeriod": 60, "nfInstances": found }))
                .unwrap()
        }
        ("POST", SM_CONTEXTS) => {
            let dnn = json_body(request)["dnn"].clone();
            let same = |r: &&SbiRequest| json_body(r)["dnn"] == dnn;
            let before = seen.iter().filter(same).count();
            sm_context(dnn.as_str().expect("a DNN"), before)
        }
        // The first one is of a PCF that is not told.
        ("POST", AM_POLICIES) => created("am"),
        ("POST", UE_POLICIES) if factor(request, "target-nf-type").is_some() => {
            created("ue").with_header("3gpp-Sbi-Target-apiRoot", "http://pcf-b.invalid:85")
        }
        ("POST", UE_POLICIES) => created("ue"),
        _ => SbiResponse::with_status(204),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_scp_finds_the_smf_and_the_pcf_2931() {
    let seen: Arc<std::sync::Mutex<Vec<SbiRequest>>> = Arc::default();
    let sink = Arc::clone(&seen);
    let (scp, addr) =
        nextgcore_sbi::test_support::sbi_server_on_free_port(move |request: SbiRequest| {
            let mut seen = sink.lock().unwrap();
            let answer = answer(&request, &seen);
            seen.push(request);
            async move { answer }
        })
        .await;
    let run = tokio::task::spawn_blocking(move || {
        let test = "ngap_path::tests::scp_session_tests::sessions_in_a_process_of_their_own_2931";
        std::process::Command::new(std::env::current_exe().expect("this program"))
            .args(["--exact", test, "--ignored", "--nocapture"])
            .env("NEXTGCORE_SBI_PROFILE", "dev")
            .env(
                "NEXTGCORE_SBI_SCP",
                format!("http://127.0.0.1:{}", addr.port()),
            )
            .env("NEXTGCORE_SBI_SCP_DISCOVERY", "scp")
            .output()
            .expect("it runs")
    })
    .await
    .unwrap();
    let out = String::from_utf8_lossy(&run.stdout);
    let err = String::from_utf8_lossy(&run.stderr);
    assert!(run.status.success(), "{out}{err}");
    assert!(out.contains("1 passed"), "{out}");
    scp.stop().await.expect("stop");

    let seen = seen.lock().unwrap();
    let creates = seen
        .iter()
        .filter(|r| r.header.method == "POST" && r.header.uri == SM_CONTEXTS);
    let asked: Vec<(String, bool)> = creates
        .map(|r| {
            assert_eq!(r.http.get_header("3gpp-Sbi-Target-apiRoot"), None);
            let text = |name| factor(r, name).map(String::as_str);
            assert_eq!(text("target-nf-type"), Some("SMF"));
            assert_eq!(text("service-names"), Some("nsmf-pdusession"));
            assert_eq!(text("requester-nf-type"), Some("AMF"));
            assert_eq!(text("access-type"), Some("3GPP_ACCESS"));
            let tai = json!({ "plmnId": { "mcc": "999", "mnc": "70" }, "tac": "000001" });
            assert_eq!(text("tai"), Some(tai.to_string().as_str()));
            let dnn = json_body(r)["dnn"].as_str().expect("a DNN").to_string();
            let serves = text("dnn").is_some();
            if serves {
                assert_eq!(text("dnn"), Some(dnn.as_str()));
            }
            assert_eq!(text("snssais"), serves.then_some(r#"[{"sst":1}]"#));
            (dnn, serves)
        })
        .collect();
    let expected = [
        ("relative", true),
        ("absolute", true),
        ("instance", true),
        ("unnamed", true),
        ("lost", true),
        ("none", true),
        // Only an emergency session goes to an SMF that serves something else, and only when the
        // SCP says that none serves it.
        ("sos", true),
        ("sos", false),
        ("sos", true),
        ("sos", false),
        ("late", true),
        ("late", true),
        ("sos", true),
        ("sos", true),
        ("stopping", true),
        ("stopping", true),
    ];
    assert_eq!(
        asked,
        expected.map(|(dnn, serves)| (dnn.to_string(), serves))
    );

    let to = |r: &&SbiRequest| {
        let named = r.http.get_header("3gpp-Sbi-Target-apiRoot").cloned();
        named.or_else(|| {
            Some(format!(
                "{} {}",
                factor(r, "target-nf-type")?,
                factor(r, "service-names")?
            ))
        })
    };
    let of = |path: &str| -> Vec<Option<String>> {
        let there = |r: &&SbiRequest| r.header.uri == path;
        seen.iter().filter(there).map(|r| to(&r)).collect()
    };
    let some = |s: &str| Some(s.to_string());
    assert_eq!(
        of(&format!("{SM_CONTEXTS}/relative/release")),
        [some("http://smf-a.invalid:83")]
    );
    assert_eq!(of(AM_POLICIES), [some("PCF npcf-am-policy-control")]);
    assert_eq!(
        of(UE_POLICIES),
        [
            some("http://pcf-a.invalid:84"),
            some("http://pcf-a.invalid:84"),
            some("PCF npcf-ue-policy-control"),
        ]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "the_scp_finds_the_smf_and_the_pcf_2931 runs it"]
async fn sessions_in_a_process_of_their_own_2931() {
    let scp = std::env::var("NEXTGCORE_SBI_SCP").expect("the SCP");
    global_context().set_nrf_uri(scp).await;
    let mut server = capturing_ngap_server().await;
    let slice = SNssai { sst: 1, sd: None };
    let mut n = 0u32;
    let mut next = || {
        n += 1;
        (29_315_000 + u64::from(n), 293_150 + n)
    };

    for (dnn, host, port) in [
        ("relative", "smf-a.invalid", 83),
        ("absolute", "smf-b.invalid", 443),
        ("instance", "192.0.2.29", 2931),
    ] {
        let ue = next();
        asks(&mut server, ue, &slice, dnn, None).await;
        assert!(sets_up(&take_sent_ngap(&mut server), 5), "{dnn}");
        let smf = server.smf_target_for(ue.0, 5);
        assert_eq!(smf.endpoint, (host.to_string(), port), "{dnn}");
        if dnn == "relative" {
            let smf = smf.dial().await;
            let released = call_smf_release_sm_context(&smf, dnn).await;
            released.expect("released");
        }
        server.forget_ue(ue.0);
    }

    let lost = || crate::metrics::global().get(GlobalMetric::ProducerNotNamed);
    for (dnn, count) in [
        ("unnamed", 1),
        ("lost", 2),
        ("none", 2),
        // It is not sent.
        ("no\ndnn", 2),
        ("no dn\u{fffd}", 2),
    ] {
        let ue = next();
        asks(&mut server, ue, &slice, dnn, None).await;
        assert_refused(&mut server, 90, dnn);
        assert_eq!(lost(), count, "{dnn}");
        server.forget_ue(ue.0);
    }

    let ue = next();
    asks(&mut server, ue, &slice, "sos", SOS).await;
    assert!(sets_up(&take_sent_ngap(&mut server), 5));
    server.forget_ue(ue.0);
    let ue = next();
    asks(&mut server, ue, &slice, "sos", SOS).await;
    assert_refused(&mut server, 90, "no SMF at all");
    server.forget_ue(ue.0);

    // The NRF is away for a moment, or the SMF stops: the UE waits.
    for (dnn, kind) in [("late", None), ("sos", SOS), ("stopping", None)] {
        let ue = next();
        asks(&mut server, ue, &slice, dnn, kind).await;
        assert!(take_sent_ngap(&mut server).is_empty(), "{dnn}");
        assert_eq!(server.pending_establishments.len(), 1, "{dnn}");
        make_establishments_due(&mut server);
        settle_establishments(&mut server).await;
        assert!(sets_up(&take_sent_ngap(&mut server), 5), "{dnn}");
        server.forget_ue(ue.0);
    }

    policies().await;
    assert_eq!(lost(), 3);
}

/// The UE policy association goes to the PCF of the AM policy association.
async fn policies() {
    let pcf =
        crate::sbi_path::found_by_the_scp(crate::sbi_path::SbiServiceType::NpcfAmPolicyControl);
    let unnamed = call_pcf_am_policy_create(&pcf.expect("the SCP finds it"), &json!({})).await;
    let unnamed = unnamed.expect_err("its PCF is not known");
    assert!(
        matches!(unnamed, SbiError::ProducerNotNamed(_)),
        "{unnamed}"
    );
    assert_eq!(
        gmm_cause_from_sbi_error(&unnamed),
        GmmCause::PayloadWasNotForwarded
    );

    let at = |host: &str, port| Some((format!("{host}.invalid"), port));
    let (a, b) = (at("pcf-a", 84), at("pcf-b", 85));
    for (held_at, am_pcf, made_at) in [
        (None, a.clone(), a.clone()),
        // The AM policy association has moved.
        (Some(b.clone()), a.clone(), a.clone()),
        (Some(a.clone()), a, None),
        (None, None, b.clone()),
        (Some(b), None, None),
    ] {
        let job = UePolicyJob {
            ue: 1,
            supi: "imsi-001010000029325".to_string(),
            held_at: held_at.clone(),
            serving: ("001".to_string(), "01".to_string()),
            guami: ("001".to_string(), "01".to_string()),
            amf_id_hex: "020040".to_string(),
            container: None,
            am_pcf: am_pcf.clone(),
        };
        let done = create_ue_policy_at_pcf(job).await;
        let Some(crate::sbi_offload::SbiOutcome::UePolicyCreated(done)) = done else {
            panic!("an outcome");
        };
        assert_eq!(done.pcf().cloned(), made_at, "{held_at:?} {am_pcf:?}");
    }
}
