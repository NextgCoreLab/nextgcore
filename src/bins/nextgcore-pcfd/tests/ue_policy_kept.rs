//! #2863: the UE policy associations are there again after the PCF process was
//! killed and started anew. The real pcfd runs on a state file, against one peer that
//! plays the NRF, the UDR and the AMF.
//!
//! #2862: what the UE has confirmed is stored in its UePolicySet, and the sections an
//! operator provisions there are delivered.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use nextgcore_nas::fiveg::ue_policy as nas_updp;
use nextgcore_sbi::client::SbiClient;
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::server::SbiServer;
use nextgcore_sbi::test_support::{NfProcess, NfSpawn};
use serde_json::{json, Value};

const UES: &str = "/nudr-dr/v2/policy-data/ues/";
const SUBS: &str = "/nudr-dr/v2/policy-data/subs-to-notify";

/// What the peer has seen, and what it answers.
#[derive(Default)]
struct Seen {
    port: u16,
    /// The UePolicySet of the subscriber; `None`: 404.
    document: Option<Value>,
    /// The changes of it: method, content type, body.
    changes: Vec<(String, String, Value)>,
    /// How often it was read.
    reads: usize,
    /// It is read slowly, so that two reads overlap.
    slow: bool,
    /// How many changes the UDR refuses with a 503.
    refuses: usize,
    /// The MANAGE UE POLICY COMMANDs, decoded.
    commands: Vec<nas_updp::ManageUePolicyCommand>,
    /// The callback URIs the PCF gave: UE policy answers, the UE's return, and policy
    /// data changes.
    n1_uri: String,
    return_uri: String,
    data_uri: String,
    /// The UE cannot be reached.
    away: bool,
    /// The CM state subscriptions that were ended.
    ended: Vec<String>,
}

type Peer = Arc<Mutex<Seen>>;

fn json_answer(status: u16, body: Value) -> SbiResponse {
    SbiResponse::with_status(status).with_body(body.to_string(), "application/json")
}

fn profile(nf: &str, service: &str, port: u16) -> Value {
    json!({
        "nfInstanceId": format!("28630000-0000-4000-8000-0000000{port:05}"),
        "nfType": nf,
        "nfStatus": "REGISTERED",
        "ipv4Addresses": ["127.0.0.1"],
        "nfServices": [{
            "serviceInstanceId": service,
            "serviceName": service,
            "versions": [{"apiVersionInUri": "v2", "apiFullVersion": "2.3.0"}],
            "scheme": "http",
            "nfServiceStatus": "REGISTERED",
            "ipEndPoints": [{"ipv4Address": "127.0.0.1", "port": port}],
        }],
    })
}

/// A merge patch without removals, which the PCF sends none of.
fn merge(document: &mut Value, patch: &Value) {
    match (document.as_object_mut(), patch) {
        (Some(members), Value::Object(changed)) => {
            for (name, value) in changed {
                assert!(!value.is_null(), "{name} is not nullable");
                merge(members.entry(name).or_insert(Value::Null), value);
            }
        }
        _ => *document = patch.clone(),
    }
}

fn answer(peer: &Peer, req: &SbiRequest) -> SbiResponse {
    let mut seen = peer.lock().unwrap();
    let path = req.header.uri.split('?').next().unwrap_or("").to_string();
    let body: Value = req
        .http
        .content
        .as_deref()
        .and_then(|c| serde_json::from_str(c).ok())
        .unwrap_or_default();
    let uri_of = |member: &str| body[member].as_str().unwrap_or_default().to_string();
    match (req.header.method.as_str(), path.as_str()) {
        ("PUT", p) if p.starts_with("/nnrf-nfm/") => json_answer(201, body),
        ("GET", p) if p.starts_with("/nnrf-disc/") => {
            let wants = |nf: &str| {
                req.header.uri.contains(&format!("target-nf-type={nf}"))
                    || req.http.params.get("target-nf-type").map(String::as_str) == Some(nf)
            };
            let found = if wants("UDR") {
                vec![profile("UDR", "nudr-dr", seen.port)]
            } else if wants("AMF") {
                vec![profile("AMF", "namf-comm", seen.port)]
            } else {
                vec![]
            };
            json_answer(200, json!({ "nfInstances": found }))
        }
        ("POST", SUBS) => {
            seen.data_uri = uri_of("notificationUri");
            json_answer(201, body).with_header("Location", format!("{SUBS}/1"))
        }
        (_, p) if p.starts_with(SUBS) => SbiResponse::with_status(204),
        ("GET", p) if p.starts_with(UES) && p.ends_with("/ue-policy-set") => {
            seen.reads += 1;
            match &seen.document {
                Some(doc) => json_answer(200, doc.clone()),
                None => SbiResponse::with_status(404),
            }
        }
        ("PUT" | "PATCH", p) if p.starts_with(UES) && p.ends_with("/ue-policy-set") => {
            if seen.refuses > 0 {
                seen.refuses -= 1;
                return SbiResponse::with_status(503);
            }
            let method = req.header.method.clone();
            let kind = req.http.get_header("content-type").cloned();
            if method == "PUT" {
                seen.document = Some(body.clone());
            } else {
                merge(
                    seen.document.as_mut().expect("a PATCH is for a document"),
                    &body,
                );
            }
            seen.changes.push((method, kind.unwrap_or_default(), body));
            SbiResponse::with_status(204)
        }
        ("POST", p) if p.ends_with("/n1-n2-messages/subscriptions") => {
            seen.n1_uri = uri_of("n1NotifyCallbackUri");
            json_answer(201, json!({"n1n2NotifySubscriptionId": "1"}))
        }
        ("POST", p) if p.ends_with("/n1-n2-messages") => {
            if seen.away {
                return json_answer(504, json!({"error": {"cause": "UE_NOT_REACHABLE"}}));
            }
            let pdu = req
                .http
                .parts
                .iter()
                .find_map(|part| nas_updp::ManageUePolicyCommand::decode(&part.data).ok());
            seen.commands.push(pdu.expect("a command"));
            json_answer(200, json!({"cause": "N1_N2_TRANSFER_INITIATED"}))
        }
        ("POST", "/namf-evts/v1/subscriptions") => {
            seen.return_uri = body["subscription"]["eventNotifyUri"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            json_answer(201, json!({"subscriptionId": "cm-1"}))
                .with_header("Location", "/namf-evts/v1/subscriptions/cm-1")
        }
        ("DELETE", p) if p.starts_with("/namf-evts/") => {
            seen.ended.push(p.to_string());
            SbiResponse::with_status(204)
        }
        ("PATCH" | "DELETE", _) => SbiResponse::with_status(204),
        _ => SbiResponse::with_status(404),
    }
}

async fn start_peer() -> (Peer, SbiServer) {
    let peer = Peer::default();
    let state = peer.clone();
    let (server, addr) = nextgcore_sbi::test_support::sbi_server_on_free_port(move |req| {
        let answered = answer(&state, &req);
        // The PCF hears of a change it makes itself, and before it has the answer.
        let path = req.header.uri.clone();
        let told = (path.starts_with(UES) && req.header.method != "GET" && answered.status == 204)
            .then(|| state.lock().unwrap().data_uri.clone());
        let slow = req.header.method == "GET" && state.lock().unwrap().slow;
        async move {
            if slow {
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            if let Some(uri) = told {
                let ue = path[UES.len()..].split('/').next().unwrap_or_default();
                send(&uri, "POST", &json!({ "ueId": ue })).await;
            }
            answered
        }
    })
    .await;
    peer.lock().unwrap().port = addr.port();
    (peer, server)
}

/// The PCF on `state`, its first requests to the peer done.
async fn start_pcf(peer: &Peer, state: &Path) -> NfProcess {
    let nrf_port = {
        let mut seen = peer.lock().unwrap();
        seen.data_uri.clear();
        seen.port
    };
    // Its scratch directory is named after it: one for each test.
    let name = state.parent().and_then(Path::file_name).unwrap();
    let nf = NfSpawn::new(env!("CARGO_BIN_EXE_nextgcore-pcfd"), &name.to_string_lossy())
        .ready_when_logged("SBI HTTP/2 server listening on")
        .spawn_async(|cmd, sbi_port, dir| {
            let config = dir.join("pcf.yaml");
            std::fs::write(
                &config,
                format!(
                    "pcf:\n  sbi:\n    server:\n      - address: 127.0.0.1\n        port: {sbi_port}\n    \
                     client:\n      nrf:\n        - uri: http://127.0.0.1:{nrf_port}\n"
                ),
            )
            .unwrap();
            cmd.arg("-c")
                .arg(&config)
                .arg("--state-file")
                .arg(state)
                .env("NEXTGCORE_SBI_PROFILE", "dev")
                .env("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:1")
                .env("PCF_T3501_SECS", "1")
                .env("PCF_METRICS_PORT", "0");
        })
        .await;
    eventually(peer, "the subscription to policy data", |s| {
        !s.data_uri.is_empty()
    })
    .await;
    nf
}

async fn eventually(peer: &Peer, what: &str, cond: impl Fn(&Seen) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !cond(&peer.lock().unwrap()) {
        assert!(Instant::now() < deadline, "{what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn send(uri: &str, method: &str, body: &Value) -> SbiResponse {
    let rest = uri.strip_prefix("http://").expect("an absolute URI");
    let (authority, path) = rest.split_once('/').expect("a path");
    let (host, port) = authority.rsplit_once(':').expect("a port");
    let mut req =
        SbiRequest::post(format!("/{path}")).with_body(body.to_string(), "application/json");
    req.header.method = method.to_string();
    SbiClient::with_host_port(host, port.parse().unwrap())
        .send_request(req)
        .await
        .expect("the PCF answers")
}

/// The UE's MANAGE UE POLICY COMPLETE for `pti`, as amfd sends it. A URI the process
/// before gave is used at the port of this one: in a deployment the address stays.
async fn ue_accepts(uri: &str, nf: &NfProcess, pti: u8) -> u16 {
    let pdu = nas_updp::ManageUePolicyComplete { pti }.encode().unwrap();
    ue_answers(uri, nf, pdu).await
}

/// The UE's MANAGE UE POLICY COMMAND REJECT, for section `upsc`.
async fn ue_refuses(uri: &str, nf: &NfProcess, pti: u8, upsc: u16) -> u16 {
    let result = nas_updp::UePolicySectionManagementResult {
        subresults: vec![nas_updp::UePolicySectionManagementSubresult {
            plmn_id: nextgcore_nas::common::types::PlmnId::new([0, 0, 1], [0, 1, 0], 2),
            results: vec![nas_updp::UePolicyResult {
                upsc,
                failed_instruction_order: 1,
                cause: nas_updp::UE_POLICY_CAUSE_PROTOCOL_ERROR_UNSPECIFIED,
            }],
        }],
    };
    let pdu = nas_updp::ManageUePolicyCommandReject { pti, result }
        .encode()
        .unwrap();
    ue_answers(uri, nf, pdu).await
}

async fn ue_answers(uri: &str, nf: &NfProcess, pdu: Vec<u8>) -> u16 {
    let path = uri.splitn(4, '/').nth(3).expect("a path");
    let req = nextgcore_amfd::namf_server::build_n1_message_notify_request(
        &format!("/{path}"),
        Some("1"),
        "UPDP",
        None,
        None,
        &pdu,
    )
    .expect("the notification");
    SbiClient::with_host_port("127.0.0.1", nf.port())
        .send_request(req)
        .await
        .expect("the PCF answers")
        .status
}

fn urls(nf: &NfProcess, rest: &str) -> String {
    format!("http://127.0.0.1:{}{rest}", nf.port())
}

/// The policy with one rule, for `dnn`.
fn rules_for(dnn: &str) -> Value {
    json!({"urspRules": [{
        "precedence": 10,
        "trafficDescriptor": {"dnn": dnn},
        "routeSelectionDescriptors": [{"precedence": 10, "sscMode": 1,
            "snssai": {"sst": 1}, "dnn": dnn, "pduSessionType": "ipv4v6"}],
    }]})
}

/// The UPSC of each section of command `n`, and whether its contents name `dnn`.
fn sections(peer: &Peer, n: usize, dnn: &str) -> Vec<(u16, bool)> {
    let seen = peer.lock().unwrap();
    seen.commands[n].list.sublists[0]
        .instructions
        .iter()
        .map(|i| {
            let contents = i.section_contents().unwrap();
            let named = contents
                .windows(dnn.len())
                .any(|w| w.eq_ignore_ascii_case(dnn.as_bytes()));
            (i.upsc, named)
        })
        .collect()
}

fn pti(peer: &Peer, n: usize) -> u8 {
    peer.lock().unwrap().commands[n].pti
}

fn commands(n: usize) -> impl Fn(&Seen) -> bool {
    move |s| s.commands.len() >= n
}

/// A UE policy association for `supi`: its path.
async fn registers(nf: &NfProcess, supi: &str) -> String {
    registers_with(nf, supi, &[]).await
}

/// The same for a UE that reports the sections `upscs`.
async fn registers_with(nf: &NfProcess, supi: &str, upscs: &[u16]) -> String {
    registers_as(nf, supi, upscs, Default::default()).await
}

/// The same for a UE with this UE policy classmark.
async fn registers_as(
    nf: &NfProcess,
    supi: &str,
    upscs: &[u16],
    classmark: nas_updp::UePolicyClassmark,
) -> String {
    let mut request = json!({
        "notificationUri": "http://127.0.0.1:9/callback", "supi": supi, "suppFeat": "0",
        "guami": {"plmnId": {"mcc": "001", "mnc": "01"}, "amfId": "020040"},
    });
    if !upscs.is_empty() || classmark != Default::default() {
        let sublist = nas_updp::UpsiSublist {
            plmn_id: nextgcore_nas::common::types::PlmnId::new([0, 0, 1], [0, 1, 0], 2),
            upscs: upscs.to_vec(),
        };
        let indication = nas_updp::UeStateIndication {
            pti: 0,
            upsi_list: nas_updp::UpsiList {
                sublists: if upscs.is_empty() {
                    vec![]
                } else {
                    vec![sublist]
                },
            },
            classmark,
            os_ids: Vec::new(),
        };
        request["uePolReq"] = BASE64.encode(indication.encode().unwrap()).into();
    }
    let policies = urls(nf, "/npcf-ue-policy-control/v1/policies");
    let created = send(&policies, "POST", &request).await;
    assert_eq!(created.status, 201, "{:?}", created.http.content);
    created
        .http
        .get_header("location")
        .and_then(|l| l.strip_prefix(&urls(nf, "")))
        .expect("a Location at this PCF")
        .to_string()
}

/// A directory of this test's own, and the state file in it.
fn state_file(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("pcfd-2863-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("pcf.json")
}

/// The UE has its policy when the PCF is killed. The association is used by the AMF as
/// before, a change of the policy data reaches the UE, and a deletion lasts.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_association_is_used_after_a_restart_2863() {
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    let (peer, server) = start_peer().await;
    peer.lock().unwrap().document = Some(rules_for("ims"));
    let state = state_file("used");
    let supi = "imsi-001010000028631";

    let nf = start_pcf(&peer, &state).await;
    let association = registers(&nf, supi).await;
    eventually(&peer, "the first command", commands(1)).await;
    assert_eq!(sections(&peer, 0, "ims"), [(1, true)]);
    let first_uri = peer.lock().unwrap().n1_uri.clone();
    assert_eq!(ue_accepts(&first_uri, &nf, pti(&peer, 0)).await, 204);
    drop(nf);

    let nf = start_pcf(&peer, &state).await;
    let updated = send(
        &urls(&nf, &format!("{association}/update")),
        "POST",
        &json!({"notificationUri": "http://127.0.0.1:9/moved"}),
    )
    .await;
    assert_eq!(updated.status, 200, "{:?}", updated.http.content);

    let data_uri = {
        let mut seen = peer.lock().unwrap();
        assert_eq!(
            seen.commands.len(),
            1,
            "it was delivered before the restart"
        );
        seen.document = Some(rules_for("video"));
        seen.data_uri.clone()
    };
    let told = send(&data_uri, "POST", &json!({"ueId": supi})).await;
    assert!(matches!(told.status, 200 | 204), "{}", told.status);
    eventually(&peer, "the changed policy", commands(2)).await;
    assert_eq!(sections(&peer, 1, "video"), [(1, true)], "same section");
    assert_ne!(pti(&peer, 1), pti(&peer, 0), "another procedure");

    let gone = send(&urls(&nf, &association), "DELETE", &json!({})).await;
    assert_eq!(gone.status, 204);
    drop(nf);

    let nf = start_pcf(&peer, &state).await;
    let read = send(&urls(&nf, &association), "GET", &json!({})).await;
    assert_eq!(read.status, 404, "a deleted association stays deleted");
    drop(nf);
    server.stop().await.ok();
    let _ = std::fs::remove_dir_all(state.parent().unwrap());
}

/// A rule that asks for a report of its enforcement, for a UE that does not support
/// it and for one that does (TS 24.501 Table D.6.5.1, TS 24.526 Figure 5.2.4A).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_a_ue_that_reports_gets_the_report_indication_3106() {
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    let (peer, server) = start_peer().await;
    let mut rules = rules_for("ims");
    rules["urspRules"][0]["trafficDescriptor"] = json!({"connectionCapabilities": ["ims"]});
    rules["urspRules"][0]["reportEnforcement"] = json!(true);
    peer.lock().unwrap().document = Some(rules);
    let state = state_file("report");

    let nf = start_pcf(&peer, &state).await;
    let classmark = |rure_supported| nas_updp::UePolicyClassmark {
        andsp_supported: true,
        rure_supported,
        ..Default::default()
    };
    for (n, (rure, indication)) in [(false, None), (true, Some(true))].into_iter().enumerate() {
        let supi = format!("imsi-00101000003106{n}");
        registers_as(&nf, &supi, &[], classmark(rure)).await;
        eventually(&peer, "its command", commands(n + 1)).await;
        let seen = peer.lock().unwrap();
        let part = &seen.commands[n].list.sublists[0].instructions[0].parts[0];
        assert_eq!(part.decode_ursp().unwrap()[0].ureri, indication);
    }
    drop(nf);
    server.stop().await.ok();
    let _ = std::fs::remove_dir_all(state.parent().unwrap());
}

/// The PCF is killed while a command waits for the UE's answer, and while one waits
/// for the UE to come back. Both deliveries are started again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_interrupted_delivery_starts_again_2863() {
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    let (peer, server) = start_peer().await;
    peer.lock().unwrap().document = Some(rules_for("ims"));
    let state = state_file("interrupted");

    let nf = start_pcf(&peer, &state).await;
    registers(&nf, "imsi-001010000028632").await;
    eventually(&peer, "the first command", commands(1)).await;
    drop(nf);

    let nf = start_pcf(&peer, &state).await;
    eventually(&peer, "the command again", commands(2)).await;
    assert_eq!(sections(&peer, 1, "ims"), [(1, true)]);
    assert_ne!(pti(&peer, 1), pti(&peer, 0));
    let uri = peer.lock().unwrap().n1_uri.clone();
    assert_eq!(ue_accepts(&uri, &nf, pti(&peer, 1)).await, 204);

    // Another UE, which is away when its command is sent and when the PCF is killed.
    peer.lock().unwrap().away = true;
    registers(&nf, "imsi-001010000028633").await;
    eventually(&peer, "a subscription to the UE's return", |s| {
        !s.return_uri.is_empty()
    })
    .await;
    // It is saved when the PCF has the answer to it.
    let kept = PathBuf::from(format!("{}.ue-policy", state.display()));
    let deadline = Instant::now() + Duration::from_secs(10);
    while !std::fs::read_to_string(&kept).unwrap().contains("cm-1") {
        assert!(Instant::now() < deadline, "the subscription is saved");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    peer.lock().unwrap().return_uri.clear();
    drop(nf);

    let nf = start_pcf(&peer, &state).await;
    eventually(&peer, "a new subscription in place of the old one", |s| {
        !s.return_uri.is_empty() && s.ended.len() == 1
    })
    .await;
    let return_uri = {
        let mut seen = peer.lock().unwrap();
        assert_eq!(seen.commands.len(), 2, "the first UE has answered");
        seen.away = false;
        seen.return_uri.clone()
    };
    let told = send(
        &return_uri,
        "POST",
        &json!({"reportList": [{"type": "CONNECTIVITY_STATE_REPORT", "state": {"active": true},
            "cmInfoList": [{"cmState": "CONNECTED", "accessType": "3GPP_ACCESS"}]}]}),
    )
    .await;
    assert!(told.status < 300, "{}", told.status);
    eventually(&peer, "the command, now that the UE is back", commands(3)).await;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&kept).unwrap().permissions().mode();
        assert_eq!(mode & 0o077, 0, "the file holds callback tokens: {mode:o}");
    }
    drop(nf);
    server.stop().await.ok();
    let _ = std::fs::remove_dir_all(state.parent().unwrap());
}

/// The UPSI of section `upsc` of 001-01, as the UDR names it.
fn upsi(upsc: u16) -> String {
    let plmn = nextgcore_nas::common::types::PlmnId::new([0, 0, 1], [0, 1, 0], 2);
    BASE64.encode(nas_updp::encode_upsi(&plmn, upsc).unwrap())
}

/// The contents of section `i` of command `n`, as the UDR has them.
fn contents(peer: &Peer, n: usize, i: usize) -> String {
    let seen = peer.lock().unwrap();
    let section = &seen.commands[n].list.sublists[0].instructions[i];
    BASE64.encode(section.section_contents().unwrap())
}

/// An operator's section `upsc`, which is no URSP: its contents, and as a member of
/// `uePolicySections`.
fn operators_section(upsc: u16) -> (nas_updp::Instruction, String, Value) {
    let part = nas_updp::UePolicyPart {
        part_type: nas_updp::UePolicyPartType::Andsp,
        contents: vec![1, 2, 3],
    };
    let instruction = nas_updp::Instruction {
        upsc,
        parts: vec![part],
    };
    let info = BASE64.encode(instruction.section_contents().unwrap());
    let member = json!({"upsi": upsi(upsc), "uePolicySectionInfo": info});
    (instruction, info, member)
}

/// The operator changes the document, and the UDR tells the PCF.
async fn provisions(
    peer: &Peer,
    supi: &str,
    change: impl FnOnce(&mut serde_json::Map<String, Value>),
) {
    let data_uri = {
        let mut seen = peer.lock().unwrap();
        change(seen.document.as_mut().unwrap().as_object_mut().unwrap());
        seen.data_uri.clone()
    };
    send(&data_uri, "POST", &json!({"ueId": supi})).await;
}

/// Each delivery the UE confirms is stored: a PUT when there is no document, a PATCH
/// when there is one. A refusal is not stored, and the PCF does not take its own sections for an operator's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_delivered_sections_are_stored_2862() {
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    let (peer, server) = start_peer().await;
    let state = state_file("stored");
    let supi = "imsi-001010000028621";
    let nf = start_pcf(&peer, &state).await;
    let uri = |peer: &Peer| peer.lock().unwrap().n1_uri.clone();
    let changes = |n: usize| move |s: &Seen| s.changes.len() >= n;

    // No document: the static default, which the UE refuses, then accepts.
    let association = registers(&nf, supi).await;
    eventually(&peer, "the default policy", commands(1)).await;
    ue_refuses(&uri(&peer), &nf, pti(&peer, 0), 1).await;
    let update = json!({"triggers": ["UE_POLICY"]});
    let path = urls(&nf, &format!("{association}/update"));
    assert_eq!(send(&path, "POST", &update).await.status, 200);
    eventually(&peer, "the default policy again", commands(2)).await;
    assert!(
        peer.lock().unwrap().changes.is_empty(),
        "nothing after a reject"
    );
    // The UDR does not take it at first.
    peer.lock().unwrap().refuses = 1;
    ue_accepts(&uri(&peer), &nf, pti(&peer, 1)).await;
    eventually(&peer, "the first document", changes(1)).await;
    let default = json!({
        "uePolicySections": {upsi(1): {"upsi": upsi(1), "uePolicySectionInfo": contents(&peer, 1, 0)}},
        "upsis": [upsi(1)],
    });
    {
        let seen = peer.lock().unwrap();
        assert_eq!(seen.changes[0].0, "PUT");
        assert_eq!(seen.document, Some(default.clone()));
    }

    // The PCF has been told of its own change, which is no news for the UE.
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(peer.lock().unwrap().commands.len(), 2, "not its own change");

    // An operator's rules.
    provisions(&peer, supi, |d| {
        d.insert("urspRules".into(), rules_for("video")["urspRules"].clone());
    })
    .await;
    eventually(&peer, "the operator's rules", commands(3)).await;
    assert_eq!(
        sections(&peer, 2, "video"),
        [(1, true)],
        "not its own change"
    );
    ue_accepts(&uri(&peer), &nf, pti(&peer, 2)).await;
    eventually(&peer, "the second document", changes(2)).await;
    let video = json!({upsi(1): {"upsi": upsi(1), "uePolicySectionInfo": contents(&peer, 2, 0)}});
    {
        let seen = peer.lock().unwrap();
        let (method, kind, body) = &seen.changes[1];
        assert_eq!(
            (method.as_str(), kind.as_str()),
            ("PATCH", "application/merge-patch+json")
        );
        assert_eq!(
            *body,
            json!({"uePolicySections": video, "upsis": [upsi(1)]})
        );
    }

    // The PCF has started anew, and the operator takes the rules back: what is left in
    // the document are the PCF's own sections, and the default applies again.
    drop(nf);
    let nf = start_pcf(&peer, &state).await;
    provisions(&peer, supi, |d| {
        d.remove("urspRules");
    })
    .await;
    eventually(&peer, "the default again", commands(4)).await;
    assert_eq!(contents(&peer, 3, 0), contents(&peer, 1, 0));
    ue_accepts(&uri(&peer), &nf, pti(&peer, 3)).await;
    eventually(&peer, "the document of the default", |s| {
        s.document == Some(default.clone())
    })
    .await;
    drop(nf);
    server.stop().await.ok();
    let _ = std::fs::remove_dir_all(state.parent().unwrap());
}

/// Two notifications of one change at the same time, as when a notification comes while the
/// PCF reads everything again after its start. The UE gets one command.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_change_that_is_told_twice_is_delivered_once_4019() {
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    let (peer, server) = start_peer().await;
    peer.lock().unwrap().document = Some(rules_for("ims"));
    let state = state_file("twice");
    let supi = "imsi-001010000028625";
    peer.lock().unwrap().slow = true;
    let nf = start_pcf(&peer, &state).await;
    let data_uri = peer.lock().unwrap().data_uri.clone();
    let changed = json!([{ "ueId": supi }]);
    let tell = || send(&data_uri, "POST", &changed);
    // Less than T3501, which sends a command again.
    let a_while = || tokio::time::sleep(Duration::from_millis(500));

    // Told while the create reads the policy.
    registers(&nf, supi).await;
    tell().await;
    eventually(&peer, "the first command", commands(1)).await;
    a_while().await;
    assert_eq!(peer.lock().unwrap().commands.len(), 1);
    let uri = peer.lock().unwrap().n1_uri.clone();
    assert_eq!(ue_accepts(&uri, &nf, pti(&peer, 0)).await, 204);
    eventually(&peer, "the delivered sections", |s| !s.changes.is_empty()).await;

    {
        let mut seen = peer.lock().unwrap();
        let document = seen.document.as_mut().unwrap();
        document["urspRules"] = rules_for("video")["urspRules"].clone();
    }
    tokio::join!(tell(), tell());
    eventually(&peer, "the changed policy", commands(2)).await;
    a_while().await;
    assert_eq!(peer.lock().unwrap().commands.len(), 2);
    assert_eq!(ue_accepts(&uri, &nf, pti(&peer, 1)).await, 204);
    eventually(&peer, "the new sections", |s| s.changes.len() == 2).await;
    drop(nf);
    server.stop().await.ok();
    let _ = std::fs::remove_dir_all(state.parent().unwrap());
}

/// A document with both: the UE gets the rules, and the sections stay the operator's,
/// one with the code of a delivered section too. They are delivered when the rules go.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sections_beside_rules_stay_the_operators_2862() {
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    let (peer, server) = start_peer().await;
    let state = state_file("both");
    let nf = start_pcf(&peer, &state).await;
    let theirs = json!({upsi(1): operators_section(1).2, upsi(7): operators_section(7).2});
    let mut document = rules_for("video");
    document["uePolicySections"] = theirs.clone();
    peer.lock().unwrap().document = Some(document);
    let supi = "imsi-001010000028623";
    registers(&nf, supi).await;
    eventually(&peer, "the rules", commands(1)).await;
    assert_eq!(sections(&peer, 0, "video"), [(1, true)]);
    let uri = peer.lock().unwrap().n1_uri.clone();
    ue_accepts(&uri, &nf, pti(&peer, 0)).await;
    eventually(&peer, "the list of the UPSIs", |s| !s.changes.is_empty()).await;
    {
        let seen = peer.lock().unwrap();
        let (method, _, body) = &seen.changes[0];
        assert_eq!(method, "PATCH");
        assert_eq!(*body, json!({"upsis": [upsi(1), upsi(7)]}));
        assert_eq!(seen.document.as_ref().unwrap()["uePolicySections"], theirs);
    }

    provisions(&peer, supi, |d| {
        d.remove("urspRules");
    })
    .await;
    eventually(&peer, "the operator's sections", commands(2)).await;
    assert_eq!(sections(&peer, 1, "video"), [(1, false), (7, false)]);
    let info = operators_section(1).1;
    assert_eq!(
        (contents(&peer, 1, 0), contents(&peer, 1, 1)),
        (info.clone(), info)
    );
    let uri = peer.lock().unwrap().n1_uri.clone();
    ue_accepts(&uri, &nf, pti(&peer, 1)).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    {
        let seen = peer.lock().unwrap();
        assert_eq!(seen.changes.len(), 1);
        assert_eq!(seen.document.as_ref().unwrap()["uePolicySections"], theirs);
    }
    drop(nf);
    server.stop().await.ok();
    let _ = std::fs::remove_dir_all(state.parent().unwrap());
}

/// The UDR took none of the tries to store. The UE registers again and there is nothing
/// to send it, but the UDR gets what the UE has; once it has that, it is left in peace.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_udr_that_is_behind_catches_up_2862() {
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    let (peer, server) = start_peer().await;
    let state = state_file("behind");
    let supi = "imsi-001010000028624";
    let nf = start_pcf(&peer, &state).await;
    let association = registers(&nf, supi).await;
    eventually(&peer, "the default policy", commands(1)).await;
    let many = usize::MAX;
    peer.lock().unwrap().refuses = many;
    let uri = peer.lock().unwrap().n1_uri.clone();
    ue_accepts(&uri, &nf, pti(&peer, 0)).await;
    eventually(&peer, "a try", |s| s.refuses < many).await;
    // The PCF ends without an association, so without a try that is left.
    let gone = send(&urls(&nf, &association), "DELETE", &json!({})).await;
    assert_eq!(gone.status, 204);
    drop(nf);
    let nf = start_pcf(&peer, &state).await;
    {
        let mut seen = peer.lock().unwrap();
        seen.refuses = 0;
        assert!(seen.changes.is_empty());
    }

    let association = registers_with(&nf, supi, &[1]).await;
    eventually(&peer, "the document", |s| !s.changes.is_empty()).await;
    {
        let seen = peer.lock().unwrap();
        assert_eq!(seen.commands.len(), 1, "the UE has the policy");
        assert_eq!(seen.changes[0].0, "PUT");
        assert_eq!(seen.document.as_ref().unwrap()["upsis"], json!([upsi(1)]));
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    let reads = peer.lock().unwrap().reads;
    send(&urls(&nf, &association), "DELETE", &json!({})).await;
    registers_with(&nf, supi, &[1]).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    {
        let seen = peer.lock().unwrap();
        assert_eq!((seen.commands.len(), seen.changes.len()), (1, 1));
        assert_eq!(seen.reads, reads + 1, "for the delivery only");
    }
    drop(nf);
    server.stop().await.ok();
    let _ = std::fs::remove_dir_all(state.parent().unwrap());
}

/// The sections of an operator are delivered as they are, and stay as they are. Those
/// that are not well formed are not delivered, nor written over.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn provisioned_sections_are_delivered_2862() {
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    let (peer, server) = start_peer().await;
    let state = state_file("provisioned");
    let nf = start_pcf(&peer, &state).await;
    let (instruction, info, member) = operators_section(7);
    let foreign = "AvhRAAE="; // 208-15, UPSC 1
    let document = json!({
        "subscCats": ["gold"],
        "uePolicySections": {
            upsi(7): member,
            foreign: {"upsi": foreign, "uePolicySectionInfo": info},
        },
    });
    peer.lock().unwrap().document = Some(document.clone());
    let supi = "imsi-001010000028622";
    registers(&nf, supi).await;
    eventually(&peer, "the operator's section", commands(1)).await;
    {
        let seen = peer.lock().unwrap();
        let sublists = &seen.commands[0].list.sublists;
        assert_eq!(
            (sublists.len(), &sublists[0].instructions),
            (1, &vec![instruction])
        );
    }
    // The operator changes the section, and the UE answers before the PCF hears of it.
    let mut document = document;
    document["uePolicySections"][upsi(7)]["uePolicySectionInfo"] = json!("AAQCAQIE");
    peer.lock().unwrap().document = Some(document.clone());
    let uri = peer.lock().unwrap().n1_uri.clone();
    ue_accepts(&uri, &nf, pti(&peer, 0)).await;
    eventually(&peer, "the list of the UPSIs", |s| s.changes.len() == 1).await;
    {
        let seen = peer.lock().unwrap();
        let (method, _, body) = &seen.changes[0];
        assert_eq!(method, "PATCH");
        let listed: std::collections::BTreeSet<_> = body["upsis"]
            .as_array()
            .unwrap()
            .iter()
            .map(|u| u.as_str().unwrap())
            .collect();
        assert_eq!(listed, [upsi(7).as_str(), foreign].into());
        assert!(
            body.get("uePolicySections").is_none(),
            "they are the operator's"
        );
        let after = seen.document.as_ref().unwrap();
        assert_eq!(after["uePolicySections"], document["uePolicySections"]);
    }

    eventually(&peer, "the section as it is now", commands(2)).await;
    assert_eq!(contents(&peer, 1, 0), "AAQCAQIE");

    // Half of a section: the default is delivered, and the document left alone.
    let cut = BASE64.encode(&BASE64.decode(&info).unwrap()[..3]);
    let bad = json!({"uePolicySections": {upsi(7): {"upsi": upsi(7), "uePolicySectionInfo": cut}}});
    peer.lock().unwrap().document = Some(bad.clone());
    let data_uri = peer.lock().unwrap().data_uri.clone();
    send(&data_uri, "POST", &json!({"ueId": supi})).await;
    eventually(&peer, "the default", commands(3)).await;
    assert_eq!(
        sections(&peer, 2, "internet"),
        [(1, true), (7, false)],
        "in place of section 7"
    );
    let uri = peer.lock().unwrap().n1_uri.clone();
    ue_accepts(&uri, &nf, pti(&peer, 2)).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(peer.lock().unwrap().document, Some(bad));
    drop(nf);
    server.stop().await.ok();
    let _ = std::fs::remove_dir_all(state.parent().unwrap());
}

/// For the tests that restore into this process: its records are global.
static IN_PROCESS: Mutex<()> = Mutex::new(());

/// A file that is not readable is no reason to start without the associations; a record
/// that is not is left out alone.
#[test]
fn an_unreadable_file_stops_the_start_2863() {
    use nextgcore_pcfd::ue_policy_state::restore;
    let _one = IN_PROCESS.lock().unwrap_or_else(|e| e.into_inner());
    let state = state_file("unreadable");
    let kept = PathBuf::from(format!("{}.ue-policy", state.display()));
    assert_eq!(restore(&state, false).expect("no file yet"), 0);

    std::fs::write(&kept, "{\"associations\": [").unwrap();
    assert!(restore(&state, false).is_err(), "cut short");
    std::fs::write(&kept, "{\"version\": 99}").unwrap();
    assert!(restore(&state, false).is_err(), "of a newer build");
    assert_eq!(std::fs::read_to_string(&kept).unwrap(), "{\"version\": 99}");

    std::fs::write(
        &kept,
        "{\"version\": 1, \"associations\": [{\"supi\": 7}], \"nextPti\": 3}",
    )
    .unwrap();
    assert_eq!(restore(&state, false).expect("the rest is taken"), 0);
    assert!(nextgcore_pcfd::ue_policy::alloc_pti() >= 0x80);
    let _ = std::fs::remove_dir_all(state.parent().unwrap());
}

/// #1992: where identities are required, no AMF may use an association without an owner.
/// It is kept for a day after the restart that found it, and no longer.
#[test]
fn an_association_without_an_owner_lapses_2863() {
    use nextgcore_pcfd::ue_policy::{ue_policy_add, ue_policy_find, ue_policy_remove};
    use nextgcore_pcfd::ue_policy_state::restore;
    let _one = IN_PROCESS.lock().unwrap_or_else(|e| e.into_inner());
    let state = state_file("lapse");
    let kept = PathBuf::from(format!("{}.ue-policy", state.display()));
    let id = ue_policy_add("imsi-001010000028634", "http://127.0.0.1:9/cb", "0").pol_asso_id;
    restore(&state, true).expect("no file yet");
    assert!(ue_policy_remove(&id), "the process ends");

    assert_eq!(restore(&state, true).expect("restores"), 1);
    let until = ue_policy_find(&id).expect("held").ownerless_until;
    let until = until.expect("it lapses");
    ue_policy_remove(&id);
    let mut file: Value = serde_json::from_str(&std::fs::read_to_string(&kept).unwrap()).unwrap();
    let saved = &mut file["associations"][0]["ownerless_until"];
    assert_eq!(*saved, until, "a further restart does not extend it");

    *saved = json!(1);
    std::fs::write(&kept, file.to_string()).unwrap();
    assert_eq!(restore(&state, true).expect("restores"), 0);
    assert!(ue_policy_find(&id).is_none());
    std::fs::write(&kept, file.to_string()).unwrap();
    assert_eq!(restore(&state, false).expect("restores"), 1, "in a lab");
    ue_policy_remove(&id);
    let _ = std::fs::remove_dir_all(state.parent().unwrap());
}
