//! #2863: the UE policy associations are there again after the PCF process was
//! killed and started anew. The real pcfd runs on a state file, against one peer that
//! plays the NRF, the UDR and the AMF.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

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
        ("GET", p) if p.starts_with(UES) && p.ends_with("/ue-policy-set") => match &seen.document {
            Some(doc) => json_answer(200, doc.clone()),
            None => SbiResponse::with_status(404),
        },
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
        async move { answered }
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
    let path = uri.splitn(4, '/').nth(3).expect("a path");
    let pdu = nas_updp::ManageUePolicyComplete { pti }.encode().unwrap();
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
    let created = send(
        &urls(nf, "/npcf-ue-policy-control/v1/policies"),
        "POST",
        &json!({
            "notificationUri": "http://127.0.0.1:9/callback", "supi": supi, "suppFeat": "0",
            "guami": {"plmnId": {"mcc": "001", "mnc": "01"}, "amfId": "020040"},
        }),
    )
    .await;
    assert_eq!(created.status, 201, "{:?}", created.http.content);
    created
        .http
        .get_header("location")
        .expect("Location")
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
