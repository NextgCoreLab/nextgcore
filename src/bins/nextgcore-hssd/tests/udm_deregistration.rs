//! #3787: an Update Location Request makes the UDM end the UE's registration at its AMF
//! (TS 23.502 §4.11.1.3.2 step 15), and nothing of it holds up S6a.
//!
//! An integration test: the client, the NRF and the logger are the process's.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use nextgcore_dbi::fake_mongo::FakeMongo;
use nextgcore_dbi::mongodb::bson::{doc, Document};
use nextgcore_diameter::message::DiameterMessage;
use nextgcore_diameter::s6a;
use nextgcore_hssd::s6a_path::dispatch_s6a_request_async;
use nextgcore_hssd::udm_client::{self, Settings, UdmClient};
use nextgcore_sbi::heartbeat;
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::security::{set_sbi_profile_override, SbiProfile};
use nextgcore_sbi::server::SbiServer;
use nextgcore_sbi::test_support::{
    down_port, poll_until, reset_after_receipt, sbi_server_on_free_port,
};
use serde_json::{json, Value};

const IMSI: &str = "001010000378701";
/// The store has no such subscriber.
const UNKNOWN: &str = "001010000378709";
const ATTACH: u32 = 0x23;
const STAYS_IN_5GS: u32 = 0x123;
const PATH: &str = "/nudm-uecm/v1/imsi-001010000378701/registrations/amf-3gpp-access/dereg-amf";

static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
static LINES: Mutex<Vec<(log::Level, String)>> = Mutex::new(Vec::new());

fn lock<T>(of: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    of.lock().unwrap_or_else(PoisonError::into_inner)
}

struct Capture;

impl log::Log for Capture {
    fn enabled(&self, _: &log::Metadata) -> bool {
        true
    }
    fn log(&self, record: &log::Record) {
        // The S6a side names the IMSI of a request that it refuses.
        if record.target() != "nextgcore_hssd::s6a_path" {
            let line = format!("{}: {}", record.target(), record.args());
            lock(&LINES).push((record.level(), line));
        }
    }
    fn flush(&self) {}
}

/// The warnings of the client since the last call. No line of the process at info or above
/// names the subscriber.
fn warnings() -> Vec<String> {
    let lines = std::mem::take(&mut *lock(&LINES));
    let shown = lines.iter().filter(|(level, _)| *level <= log::Level::Info);
    for (_, line) in shown.clone() {
        assert!(!line.contains("378701"), "{line}");
    }
    shown
        .filter(|(level, line)| {
            *level <= log::Level::Warn && line.starts_with("nextgcore_hssd::udm_client")
        })
        .map(|(_, line)| line.clone())
        .collect()
}

type Got = Arc<Mutex<Vec<(String, String)>>>;

/// A server that keeps what it was asked: the request line and the body.
struct Peer {
    addr: SocketAddr,
    got: Got,
    _server: SbiServer,
}

impl Peer {
    /// With `None` it does not answer.
    async fn start(
        answer: impl Fn(&SbiRequest) -> Option<SbiResponse> + Send + Sync + 'static,
    ) -> Self {
        let got = Got::default();
        let kept = got.clone();
        let handler = move |request: SbiRequest| {
            let mut line = format!("{} {}", request.header.method, request.header.uri);
            let mut params: Vec<_> = request.http.params.iter().collect();
            params.sort();
            for (name, value) in params {
                line.push_str(&format!(" {name}={value}"));
            }
            let body = request.http.content.clone().unwrap_or_default();
            lock(&kept).push((line, body));
            let answer = answer(&request);
            async move {
                match answer {
                    Some(answer) => answer,
                    None => std::future::pending().await,
                }
            }
        };
        let (_server, addr) = sbi_server_on_free_port(handler).await;
        Self { addr, got, _server }
    }

    async fn answering(status: u16) -> Self {
        Self::start(move |_| Some(SbiResponse::with_status(status))).await
    }

    fn got(&self) -> Vec<(String, String)> {
        std::mem::take(&mut *lock(&self.got))
    }

    fn count(&self) -> usize {
        lock(&self.got).len()
    }

    async fn asked(&self, times: usize) -> Vec<(String, String)> {
        let limit = Duration::from_secs(4);
        poll_until(limit, Duration::from_millis(10), || async {
            (self.count() >= times).then_some(())
        })
        .await;
        self.got()
    }
}

/// The profile of an NF with one service at `port`.
fn profile(nf_type: &str, service: &str, port: u16) -> Value {
    json!({
        "nfInstanceId": nf_type, "nfType": nf_type, "nfStatus": "REGISTERED",
        "nfServices": [{ "serviceInstanceId": "1", "serviceName": service, "scheme": "http",
            "nfServiceStatus": "REGISTERED",
            "ipEndPoints": [{ "ipv4Address": "127.0.0.1", "port": port }] }],
    })
}

fn udm_at(port: u16) -> Vec<Value> {
    vec![profile("UDM", "nudm-uecm", port)]
}

/// An NRF. The answer to the n-th search is the n-th of `found`, and then the last one.
async fn nrf(found: Vec<Vec<Value>>) -> Peer {
    let left = Mutex::new(found);
    Peer::start(move |request| {
        let status = match request.header.method.as_str() {
            "GET" => {
                let mut left = lock(&left);
                let found = match left.len() {
                    1 => left[0].clone(),
                    _ => left.remove(0),
                };
                let of = request.http.params.get("target-nf-type");
                let found: Vec<Value> = found
                    .into_iter()
                    .filter(|nf| nf["nfType"].as_str() == of.map(String::as_str))
                    .collect();
                let found = json!({ "validityPeriod": 1, "nfInstances": found });
                return SbiResponse::ok().with_json_body(&found).ok();
            }
            "PUT" => 201,
            _ => 204,
        };
        Some(SbiResponse::with_status(status))
    })
    .await
}

/// The searches of the HSS for a UDM since the last call. None names the subscriber.
fn searches(nrf: &Peer) -> usize {
    let got = nrf.got().into_iter().map(|(line, _)| line);
    let of_hss = got.filter(|line| line.contains("requester-nf-type=HSS"));
    of_hss
        .inspect(|line| {
            assert!(line.contains("target-nf-type=UDM"), "{line}");
            assert!(line.contains("service-names=nudm-uecm"), "{line}");
            assert!(!line.contains("378701"), "{line}");
        })
        .count()
}

/// The store, the profile, the logger, and the client with this NRF.
async fn start(nrf: SocketAddr) -> UdmClient {
    process().await;
    heartbeat::clear_registration_abandoned();
    heartbeat::clear_registered_nf_instance_id();
    udm_client::start(Settings {
        nrf_uri: format!("http://{nrf}"),
        require_oauth2: false,
        fqdn: "hss.example.org".to_string(),
    })
    .expect("the client")
}

async fn process() {
    static STORE: tokio::sync::OnceCell<FakeMongo> = tokio::sync::OnceCell::const_new();
    STORE
        .get_or_init(|| async {
            log::set_logger(&Capture).unwrap();
            log::set_max_level(log::LevelFilter::Debug);
            set_sbi_profile_override(SbiProfile::Dev);
            let store = FakeMongo::start(answer_of_the_store);
            let uri = store.uri("");
            let opened = nextgcore_dbi::mongoc::nextgcore_dbi_init_async(uri).await;
            opened.expect("the store");
            store
        })
        .await;
    warnings();
}

fn answer_of_the_store(command: &Document) -> Option<Document> {
    if command.contains_key("update") {
        return Some(doc! { "ok": 1.0, "n": 1, "nModified": 1 });
    }
    command.get_str("find").ok()?;
    let imsi = command.get_document("filter").ok()?.get_str("imsi").ok()?;
    let subscriber = doc! {
        "imsi": imsi, "mme_host": "mme.example.org", "mme_realm": "example.org",
        "slice": [{ "sst": 1, "session": [{ "name": "internet", "type": 1,
            "qos": { "index": 9, "arp": { "priority_level": 8 } } }] }],
    };
    let found = if imsi == UNKNOWN {
        vec![]
    } else {
        vec![subscriber]
    };
    Some(doc! { "ok": 1.0, "cursor": {
    "id": 0_i64, "ns": "nextgcore.subscribers", "firstBatch": found } })
}

/// The answer of the HSS to an Update Location Request with these ULR-Flags.
async fn update_location(imsi: &str, flags: u32) -> DiameterMessage {
    let request = s6a::create_ulr(
        "mme;3787;1",
        "mme.example.org",
        "example.org",
        "example.org",
        imsi,
        &[0x00, 0xf1, 0x10],
        flags,
        1004,
    );
    let at = Instant::now();
    let answer = dispatch_s6a_request_async(request).await;
    let took = at.elapsed();
    assert!(took < Duration::from_secs(1), "the answer took {took:?}");
    answer.expect("an answer")
}

async fn attach() {
    let answer = update_location(IMSI, ATTACH).await;
    assert_eq!(answer.result_code(), Some(2001));
}

async fn some_time() {
    tokio::time::sleep(Duration::from_millis(400)).await;
}

fn reason() -> (String, String) {
    let body = json!({ "deregReason": "5GS_TO_EPS_MOBILITY" });
    (format!("POST {PATH}"), body.to_string())
}

/// The UDM hears of a UE that left 5GS, each time, and of no other. The HSS is registered at
/// the NRF from its start to its end.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_udm_hears_of_a_ue_that_left_5gs_3787() {
    let _one = ONE_AT_A_TIME.lock().await;
    let udm = Peer::answering(204).await;
    let nrf = nrf(vec![udm_at(udm.addr.port())]).await;
    let client = start(nrf.addr).await;

    let (line, body) = nrf.asked(1).await.remove(0);
    let sent: Value = serde_json::from_str(&body).expect("a profile");
    let id = sent["nfInstanceId"].as_str().expect("an ID").to_string();
    assert_eq!(line, format!("PUT /nnrf-nfm/v1/nf-instances/{id}"));
    assert_eq!(sent, udm_client::nf_profile(&id, "hss.example.org"));

    for _ in 0..2 {
        attach().await;
        assert_eq!(udm.asked(1).await, [reason()]);
        assert_eq!(searches(&nrf), 1);
    }

    let answer = update_location(IMSI, STAYS_IN_5GS).await;
    assert_eq!(answer.result_code(), Some(2001));
    // From an SGSN, and for a subscriber that is not there.
    update_location(IMSI, 0x21).await;
    assert_eq!(update_location(UNKNOWN, ATTACH).await.result_code(), None);
    some_time().await;
    assert_eq!((udm.count(), searches(&nrf)), (0, 0));

    tokio::task::spawn_blocking(|| client.stop()).await.unwrap();
    let last = nrf.got().pop().expect("a deregistration");
    assert_eq!(last.0, format!("DELETE /nnrf-nfm/v1/nf-instances/{id}"));
    attach().await;
    some_time().await;
    assert_eq!(udm.count(), 0, "after the end");
    assert_eq!(warnings(), [""; 0]);
}

/// Without a registration at an AMF there is nothing to do. No answer of the UDM is asked for
/// twice.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_answer_of_the_udm_is_the_last_word_3787() {
    let _one = ONE_AT_A_TIME.lock().await;
    for (status, warned) in [(404, 0), (500, 1), (503, 1), (403, 1)] {
        let udm = Peer::answering(status).await;
        let nrf = nrf(vec![udm_at(udm.addr.port())]).await;
        let client = start(nrf.addr).await;
        attach().await;
        udm.asked(1).await;
        tokio::time::sleep(Duration::from_millis(1300)).await;
        assert_eq!(udm.count(), 0, "{status}: once more");
        let warnings = warnings();
        assert_eq!(warnings.len(), warned, "{warnings:?}");
        let named = |line: &String| line.ends_with(&format!("the UDM answered {status}"));
        assert!(warnings.iter().all(named), "{warnings:?}");
        tokio::task::spawn_blocking(|| client.stop()).await.unwrap();
    }
}

/// The MME has its answer at once, and the UDM one request, when the UDM is silent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_silent_udm_holds_up_nobody_3787() {
    let _one = ONE_AT_A_TIME.lock().await;
    let udm = Peer::start(|_| None).await;
    let nrf = nrf(vec![udm_at(udm.addr.port())]).await;
    let client = start(nrf.addr).await;
    attach().await;
    assert_eq!(udm.asked(1).await, [reason()]);
    tokio::time::sleep(Duration::from_millis(5500)).await;
    assert_eq!(udm.count(), 0, "asked again");
    let warnings = warnings();
    assert!(
        matches!(&warnings[..], [one] if one.ends_with("no answer in 5s")),
        "{warnings:?}"
    );
    tokio::task::spawn_blocking(|| client.stop()).await.unwrap();
}

/// A UDM that nothing reached is searched for once more, and not a third time.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_udm_that_is_not_reached_is_tried_twice_3787() {
    let _one = ONE_AT_A_TIME.lock().await;
    let (udm, down) = (Peer::answering(204).await, down_port());
    let there = udm_at(udm.addr.port());
    let nrf_of_two = nrf(vec![udm_at(down.port()), there]).await;
    let client = start(nrf_of_two.addr).await;
    attach().await;
    assert_eq!(udm.asked(1).await, [reason()]);
    assert_eq!(searches(&nrf_of_two), 2);
    assert_eq!(warnings(), [""; 0]);
    tokio::task::spawn_blocking(|| client.stop()).await.unwrap();

    let nrf_of_none = nrf(vec![udm_at(down.port())]).await;
    let client = start(nrf_of_none.addr).await;
    attach().await;
    tokio::time::sleep(Duration::from_millis(2500)).await;
    assert_eq!(searches(&nrf_of_none), 2);
    let warnings = warnings();
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    tokio::task::spawn_blocking(|| client.stop()).await.unwrap();
}

/// An NRF that is silent holds up neither the start, nor S6a, nor the end for long.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_silent_nrf_holds_up_nobody_3787() {
    let _one = ONE_AT_A_TIME.lock().await;
    let nrf = Peer::start(|_| None).await;
    let at = Instant::now();
    let client = start(nrf.addr).await;
    attach().await;
    assert!(at.elapsed() < Duration::from_secs(2));
    // The search is open while the registration is.
    assert_eq!(nrf.asked(2).await.len(), 2);
    assert!(at.elapsed() < Duration::from_secs(2), "{:?}", at.elapsed());
    let at = Instant::now();
    tokio::task::spawn_blocking(|| client.stop()).await.unwrap();
    assert!(at.elapsed() < Duration::from_secs(3), "{:?}", at.elapsed());
    // The rest of it ends later, and is not for the next test.
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert_eq!(warnings().len(), 2, "the end, and the UE");
}

/// An NRF that ends the connection is asked once more: the UDM has nothing yet.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_search_that_fails_is_made_twice_3787() {
    let _one = ONE_AT_A_TIME.lock().await;
    let (nrf, _) = reset_after_receipt().await;
    let client = start(nrf).await;
    attach().await;
    tokio::time::sleep(Duration::from_millis(700)).await;
    assert_eq!(warnings(), [""; 0], "the second attempt is not made yet");
    tokio::time::sleep(Duration::from_millis(1000)).await;
    assert_eq!(warnings().len(), 1);
    tokio::task::spawn_blocking(|| client.stop()).await.unwrap();
}

/// Without an NRF, or with one that knows no UDM, an attach is as before.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_a_udm_an_attach_is_as_before_3787() {
    let _one = ONE_AT_A_TIME.lock().await;
    process().await;
    attach().await;
    assert_eq!(warnings(), [""; 0]);

    let other = json!({ "supiRanges": [{ "start": "999990000000000", "end": "999990000000001" }] });
    let mut of_others = profile("UDM", "nudm-uecm", 9);
    of_others["udmInfo"] = other;
    let nrf = nrf(vec![vec![], vec![of_others]]).await;
    let client = start(nrf.addr).await;
    for _ in 0..2 {
        attach().await;
        some_time().await;
        let warnings = warnings();
        assert!(
            matches!(&warnings[..], [one] if one.contains("knows no UDM for the subscriber")),
            "{warnings:?}"
        );
    }
    tokio::task::spawn_blocking(|| client.stop()).await.unwrap();
}

/// The UDM's own handler takes the request: the registration has its `purgeFlag`, and the AMF
/// is told the reason.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_real_udm_tells_the_amf_3787() {
    let _one = ONE_AT_A_TIME.lock().await;
    process().await;
    nextgcore_udmd::test_support::init_context();
    let amf = Peer::answering(204).await;
    let registration = json!({
        "amfInstanceId": "6b1d7e3c-0000-4000-8000-000000003787",
        "deregCallbackUri": format!("http://{}/dereg", amf.addr),
        "guami": { "plmnId": { "mcc": "001", "mnc": "01" }, "amfId": "020040" },
        "ratType": "NR",
    });
    let udr = Peer::start(move |request| match request.header.method.as_str() {
        "GET"
            if request
                .header
                .uri
                .ends_with("/context-data/amf-3gpp-access") =>
        {
            SbiResponse::ok().with_json_body(&registration).ok()
        }
        "GET" => Some(SbiResponse::with_status(404)),
        _ => Some(SbiResponse::with_status(204)),
    })
    .await;
    let (_udm, udm) = sbi_server_on_free_port(nextgcore_udmd::udm_sbi_request_handler).await;
    let mut both = udm_at(udm.port());
    both.push(profile("UDR", "nudr-dr", udr.addr.port()));
    let nrf = nrf(vec![both]).await;
    let client = start(nrf.addr).await;

    attach().await;
    let told = amf.asked(1).await;
    let [(line, body)] = &told[..] else {
        panic!("the AMF got {told:?}, the UDR {:?}", udr.got());
    };
    assert_eq!(line, "POST /dereg");
    let body: Value = serde_json::from_str(body).expect("DeregistrationData");
    assert_eq!(body["deregReason"], "5GS_TO_EPS_MOBILITY");
    let writes = udr.got();
    let purged = |(line, body): &(String, String)| {
        line.contains("/context-data/amf-3gpp-access") && body.contains("purgeFlag")
    };
    assert!(writes.iter().any(purged), "{writes:?}");
    warnings();
    tokio::task::spawn_blocking(|| client.stop()).await.unwrap();
}
