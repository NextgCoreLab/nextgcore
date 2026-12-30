//! #3548: the real nefd asks a UDM that serves the subscriber, and the UDR with the UE ID
//! mappings. Each test has a nefd and an NRF of its own.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::subscriber::ServedSubscribers;
use nextgcore_sbi::test_support::divided::{supis, Nrf, Peer};
use nextgcore_sbi::test_support::{NfProcess, NfSpawn};
use nextgcore_sbi::types::NfType;
use nextgcore_sbi::SbiClient;
use serde_json::{json, Value};

const SUBSCRIPTIONS: &str = "/3gpp-monitoring-event/v1/af1/subscriptions";
const OF_A: &str = "001010000000001";
const OF_B: &str = "001010000000501";
const OF_NOBODY: &str = "001010000000901";

/// A UDM: the SUPI of a GPSI has the same digits.
fn udm_answer(request: &SbiRequest) -> SbiResponse {
    let uri = &request.header.uri;
    let ue = uri.split('/').nth(3).unwrap_or_default();
    match request.header.method.as_str() {
        "GET" => {
            let supi = ue.replace("msisdn-", "imsi-");
            let supi = json!({ "supi": supi });
            SbiResponse::ok().with_json_body(&supi).unwrap()
        }
        "POST" => SbiResponse::with_status(201).with_header("Location", format!("{uri}/ee-1")),
        _ => SbiResponse::with_status(204),
    }
}

/// The profile of a UDM for the subscribers with these digits.
fn udm(peer: &Peer, id: &str, start: &str, end: &str) -> Value {
    let info = json!({"supiRanges": supis(start, end), "gpsiRanges": supis(start, end)});
    let mut profile = peer.profile(id, "UDM", "nudm-ee", json!({ "udmInfo": info }));
    let mut sdm = profile["nfServices"][0].clone();
    sdm["serviceName"] = json!("nudm-sdm");
    sdm["serviceInstanceId"] = json!("2");
    profile["nfServices"].as_array_mut().unwrap().push(sdm);
    profile
}

/// The searches since the last call. The NRF also gets the registration of the NEF.
fn searches(nrf: &Nrf) -> usize {
    let mut got = nrf.peer.got();
    got.retain(|line| line.contains("/nnrf-disc/"));
    for line in &got {
        assert!(!line.contains("00101"), "it names a subscriber: {line}");
        let services = match line.contains("target-nf-type=UDM") {
            true => "service-names=nudm-ee,nudm-sdm",
            false => "service-names=nudr-dr",
        };
        assert!(line.contains(services), "{line}");
    }
    got.len()
}

struct Nef {
    process: NfProcess,
    client: SbiClient,
}

impl Nef {
    async fn start(nrf: &Nrf, args: &[String], env: &[(&str, String)]) -> Self {
        let process = NfSpawn::new(env!("CARGO_BIN_EXE_nextgcore-nefd"), "nefd-3548")
            .ready_when_accepting(std::net::Ipv4Addr::LOCALHOST.into())
            .spawn_async(|cmd, port, dir| {
                let config = dir.join("nef.yaml");
                std::fs::write(&config, "nef: {}\n").unwrap();
                cmd.env("NEXTGCORE_SBI_PROFILE", "dev")
                    .env("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:1")
                    .env("NEF_METRICS_PORT", "0")
                    .env("RUST_LOG", "info")
                    .env("NEF_RECONCILE_INTERVAL_SECS", "1")
                    .env_remove("NEXTGCORE_SBI_OAUTH2_REQUIRE")
                    .env_remove("NEXTGCORE_SBI_ADVERTISE")
                    .env_remove("NEXTGCORE_SBI_SCP")
                    .env_remove("NEXTGCORE_SBI_SCP_DISCOVERY")
                    .env_remove("NEXTGCORE_NEF_STATE_FILE")
                    // Made at the first start. The SCP needs assertions signed with it.
                    .env("NEXTGCORE_SBI_CCA_SIGNING_KEY_FILE", dir.join("cca.key"))
                    .envs(env.iter().map(|(name, value)| (*name, value)));
                cmd.arg("-c")
                    .arg(&config)
                    .args(["--sbi-addr", "127.0.0.1", "--sbi-port", &port.to_string()])
                    .args(["--nrf-uri", &format!("http://{}", nrf.peer.addr)])
                    .args(args);
            })
            .await;
        let client = SbiClient::with_host_port("127.0.0.1", process.port());
        Self { process, client }
    }

    /// The status of a create for `ue`, and where the subscription is.
    async fn subscribe(&self, ue: (&str, &str)) -> (u16, String) {
        let mut body = json!({
            "monitoringType": "LOCATION_REPORTING",
            "monitorExpireTime": "2099-01-01T00:00:00Z",
            "notificationDestination": "http://127.0.0.1:1/reports",
        });
        body[ue.0] = json!(ue.1);
        let answer = self.client.post_json(SUBSCRIPTIONS, &body).await.unwrap();
        let location = answer.http.get_header("location").cloned();
        (answer.status, location.unwrap_or_default())
    }

    async fn unsubscribe(&self, location: &str) {
        let path = &location[location.find("/3gpp-").expect("a path")..];
        assert_eq!(self.client.delete(path).await.unwrap().status, 204);
    }

    /// The answer to an LMF that asks for the UE of an Application Layer ID.
    async fn ue_of(&self, app_layer_id: &str) -> (u16, String) {
        let wanted = json!({ "appLayerId": app_layer_id });
        let path = "/nnef-ueid/v1/get-ueid-mapping";
        let answer = self.client.post_json(path, &wanted).await.unwrap();
        (answer.status, answer.http.content.unwrap_or_default())
    }

    /// No subscriber is in the log.
    fn names_nobody(&self) {
        let log = self.process.log();
        assert!(!log.contains("00101000000"), "{log}");
    }
}

fn subscribed(digits: &str) -> String {
    format!("POST /nudm-ee/v1/imsi-{digits}/ee-subscriptions")
}

fn unsubscribed(digits: &str) -> String {
    format!("DELETE /nudm-ee/v1/imsi-{digits}/ee-subscriptions/ee-1")
}

fn resolved(digits: &str) -> String {
    format!("GET /nudm-sdm/v2/msisdn-{digits}/id-translation-result")
}

async fn told(peer: &Peer) -> Vec<String> {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let got = peer.got();
        if !got.is_empty() {
            return got;
        }
        assert!(Instant::now() < deadline, "it is asked nothing");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn mappings(request: &SbiRequest) -> SbiResponse {
    assert!(request.header.uri.ends_with("/ueid-mappings"));
    let found = json!([{"rsUeIdMappingInfo": {"appLayerId": "app-1", "gpsi": "msisdn-1"}}]);
    SbiResponse::ok().with_json_body(&found).unwrap()
}

const NOTHING: [&str; 0] = [];

#[tokio::test]
async fn the_udm_that_serves_the_subscriber_is_asked_3548() {
    let nrf = Nrf::start().await;
    let (a, b) = (Peer::start(udm_answer).await, Peer::start(udm_answer).await);
    let first = udm(&a, "a", "001010000000000", "001010000000499");
    let second = udm(&b, "b", "001010000000500", "001010000000899");
    let nef = Nef::start(&nrf, &[], &[]).await;
    let supi = |digits: &str| format!("imsi-{digits}");

    // No UDM is known yet: the subscriptions wait for one. Each pass over them, one in a
    // second, asks the NRF once.
    let mut waiting = Vec::new();
    for _ in 0..4 {
        let (status, location) = nef.subscribe(("supi", &supi(OF_B))).await;
        assert_eq!(status, 201);
        waiting.push(location);
    }
    searches(&nrf);
    tokio::time::sleep(Duration::from_millis(2500)).await;
    let passes = searches(&nrf);
    assert!((1..=4).contains(&passes), "{passes} searches");
    nrf.lists(vec![first.clone(), second.clone()]);
    let mut made = Vec::new();
    while made.len() < waiting.len() {
        made.extend(told(&b).await);
    }
    assert_eq!(made, vec![subscribed(OF_B); 4]);
    assert_eq!(a.got(), NOTHING);
    tokio::time::sleep(Duration::from_millis(100)).await; // the last answer is noted

    searches(&nrf);
    for _ in 0..4 {
        for (digits, asked, other) in [(OF_A, &a, &b), (OF_B, &b, &a)] {
            let (status, location) = nef.subscribe(("supi", &supi(digits))).await;
            assert_eq!(status, 201);
            assert_eq!(asked.got(), [subscribed(digits)]);
            nef.unsubscribe(&location).await;
            assert_eq!(asked.got(), [unsubscribed(digits)]);

            let (status, location) = nef.subscribe(("msisdn", digits)).await;
            assert_eq!(status, 201);
            assert_eq!(asked.got(), [resolved(digits), subscribed(digits)]);
            nef.unsubscribe(&location).await;
            assert_eq!(asked.got(), [unsubscribed(digits)]);
            assert_eq!(other.got(), NOTHING);
        }
    }
    assert_eq!(searches(&nrf), 0, "the profiles are kept");

    // Nobody serves it: the NRF is asked once more, and no UDM. So none has said that it does
    // not know the GPSI (#3883).
    for _ in 0..3 {
        let (status, _) = nef.subscribe(("supi", &supi(OF_NOBODY))).await;
        assert_eq!(status, 503);
        let (status, _) = nef.subscribe(("msisdn", OF_NOBODY)).await;
        assert_eq!(status, 503);
    }
    assert_eq!(searches(&nrf), 1);
    assert_eq!((a.got(), b.got()), (vec![], vec![]));

    // A UDM that is gone does not get its DELETE, and no other UDM does.
    b.stop().await;
    let (c, d) = (Peer::start(udm_answer).await, Peer::start(udm_answer).await);
    let of_b = |peer: &Peer, id: &str| udm(peer, id, "001010000000500", "001010000000999");
    nrf.lists(vec![first.clone(), second, of_b(&c, "c")]);
    nef.unsubscribe(&waiting[0]).await;
    assert_eq!(c.got(), NOTHING, "it was made at another UDM");

    // A new subscription goes to another UDM that serves the subscriber, and stays there.
    let (status, location) = nef.subscribe(("supi", &supi(OF_B))).await;
    assert_eq!(status, 201);
    assert_eq!(c.got(), [subscribed(OF_B)]);
    nef.unsubscribe(&location).await;
    assert_eq!(c.got(), [unsubscribed(OF_B)]);
    c.stop().await;
    nrf.lists(vec![first, of_b(&c, "c"), of_b(&d, "d")]);
    let (status, location) = nef.subscribe(("supi", &supi(OF_B))).await;
    assert_eq!(status, 201);
    assert_eq!(d.got(), [subscribed(OF_B)]);
    nef.unsubscribe(&location).await;
    assert_eq!(d.got(), [unsubscribed(OF_B)]);
    assert_eq!(a.got(), NOTHING, "it does not serve the subscriber");
    nef.names_nobody();
}

#[tokio::test]
async fn the_address_of_an_option_is_for_everybody_3548() {
    let nrf = Nrf::start().await;
    let (fixed, listed) = (Peer::start(udm_answer).await, Peer::start(udm_answer).await);
    let mapped = Peer::start(mappings).await;
    let uri = |peer: &Peer| format!("http://{}", peer.addr);
    let udr = listed.profile("r", "UDR", "nudr-dr", json!({}));
    nrf.lists(vec![udm(&listed, "a", OF_A, OF_A), udr]);
    let args = ["--udm-uri".to_string(), uri(&fixed)];
    let args = [&args[..], &["--udr-uri".to_string(), uri(&mapped)]].concat();
    let nef = Nef::start(&nrf, &args, &[]).await;
    for digits in [OF_A, OF_NOBODY] {
        let (status, location) = nef.subscribe(("msisdn", digits)).await;
        assert_eq!(status, 201);
        nef.unsubscribe(&location).await;
        let asked = [resolved(digits), subscribed(digits), unsubscribed(digits)];
        assert_eq!(fixed.got(), asked);
    }
    assert_eq!(nef.ue_of("app-1").await.0, 200);
    assert_eq!(mapped.got().len(), 1);
    assert_eq!((listed.got(), searches(&nrf)), (vec![], 0));

    // Nor is another one asked when it is down.
    fixed.stop().await;
    let (status, _) = nef.subscribe(("supi", &format!("imsi-{OF_A}"))).await;
    assert_eq!(status, 503);
    assert_eq!(listed.got(), NOTHING);
}

#[tokio::test]
async fn the_mappings_are_at_the_udr_with_application_data_3548() {
    let nrf = Nrf::start().await;
    let (other, with) = (Peer::start(mappings).await, Peer::start(mappings).await);
    let of = |peer: &Peer, id: &str, sets: Value| {
        let info = json!({"groupId": id, "supportedDataSets": sets});
        peer.profile(id, "UDR", "nudr-dr", json!({ "udrInfo": info }))
    };
    nrf.lists(vec![
        of(&other, "a", json!(["SUBSCRIPTION", "POLICY"])),
        of(&with, "b", json!(["APPLICATION"])),
    ]);
    let nef = Nef::start(&nrf, &[], &[]).await;
    for _ in 0..4 {
        let (status, body) = nef.ue_of("app-1").await;
        assert_eq!(status, 200, "{body}");
        assert!(body.contains("msisdn-1"), "{body}");
    }
    assert_eq!(with.got().len(), 4);
    assert_eq!((other.got(), searches(&nrf)), (vec![], 1));
}

/// #3602: of two UDR groups, the one with `any_ue` in its setting has the mappings.
#[tokio::test]
async fn the_mappings_are_at_the_udr_for_any_ue_3602() {
    let nrf = Nrf::start().await;
    let (other, with) = (Peer::start(mappings).await, Peer::start(mappings).await);
    let of = |peer: &Peer, id: &str, served: &str| {
        let served: ServedSubscribers = serde_yaml::from_str(served).unwrap();
        let info = served.info(NfType::Udr).unwrap();
        peer.profile(id, "UDR", "nudr-dr", json!({ "udrInfo": info }))
    };
    let plain = of(&other, "a", "group_id: a");
    nrf.lists(vec![plain.clone(), of(&with, "b", "group_id: b")]);
    let nef = Nef::start(&nrf, &[], &[]).await;
    let (status, body) = nef.ue_of("app-1").await;
    assert_ne!(status, 200, "nothing says which one: {body}");
    assert_eq!((other.got().len(), with.got().len()), (0, 0));

    nrf.lists(vec![plain, of(&with, "b", "{group_id: b, any_ue: true}")]);
    let nef = Nef::start(&nrf, &[], &[]).await;
    let (status, body) = nef.ue_of("app-1").await;
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("msisdn-1"), "{body}");
    assert_eq!((other.got().len(), with.got().len()), (0, 1));
}

/// The method and path of a request to the SCP, and what it says of the producer.
type Sent = (String, Vec<(String, String)>);

#[tokio::test]
async fn the_scp_finds_the_producers_3548() {
    const UDM: &str = "http://udm-a.invalid:81";
    let nrf = Nrf::start().await;
    let udr = Peer::start(mappings).await;
    let udm_of_nrf = Peer::start(udm_answer).await;
    let listed = udr.profile("udr-1", "UDR", "nudr-dr", json!({}));
    nrf.lists(vec![listed, udm(&udm_of_nrf, "a", OF_A, OF_A)]);

    let sent = Arc::<Mutex<Vec<Sent>>>::default();
    let kept = sent.clone();
    let scp = Peer::start(move |request| {
        let line = &request.header;
        let names = [
            "Target-apiRoot",
            "Discovery-target-nf-type",
            "Discovery-supi",
        ];
        let more = ["Discovery-gpsi", "Discovery-target-nf-instance-id"];
        let said = names.iter().chain(&more).filter_map(|name| {
            let value = request.http.get_header(&format!("3gpp-Sbi-{name}"))?;
            Some((name.to_string(), value.clone()))
        });
        let line = format!("{} {}", line.method, line.uri);
        kept.lock().unwrap().push((line, said.collect()));
        match request.header.uri.starts_with("/nudr-dr/") {
            true => mappings(request),
            false => udm_answer(request).with_header("3gpp-Sbi-Target-apiRoot", UDM),
        }
    })
    .await;
    let env = [
        ("NEXTGCORE_SBI_SCP", format!("http://{}", scp.addr)),
        ("NEXTGCORE_SBI_SCP_DISCOVERY", "scp".to_string()),
    ];
    let nef = Nef::start(&nrf, &[], &env).await;
    sent.lock().unwrap().clear();
    let (status, location) = nef.subscribe(("msisdn", OF_A)).await;
    assert_eq!(status, 201);
    nef.unsubscribe(&location).await;
    let of_ue = |line: String, said: &[(&str, &str)]| {
        let said = said.iter().map(|(k, v)| (k.to_string(), v.to_string()));
        (line, said.collect::<Vec<_>>())
    };
    let to_a_udm = ("Discovery-target-nf-type", "UDM");
    let (supi, gpsi) = (format!("imsi-{OF_A}"), format!("msisdn-{OF_A}"));
    let expected = [
        of_ue(resolved(OF_A), &[to_a_udm, ("Discovery-gpsi", &gpsi)]),
        of_ue(subscribed(OF_A), &[to_a_udm, ("Discovery-supi", &supi)]),
        // At the UDM that has it.
        of_ue(unsubscribed(OF_A), &[("Target-apiRoot", UDM)]),
    ];
    assert_eq!(std::mem::take(&mut *sent.lock().unwrap()), expected);
    assert_eq!(searches(&nrf), 0);

    assert_eq!(nef.ue_of("app-1").await.0, 200);
    let to_udr = [
        ("Discovery-target-nf-type", "UDR"),
        ("Discovery-target-nf-instance-id", "udr-1"),
    ];
    let path = "GET /nudr-dr/v2/application-data/ueid-mappings".to_string();
    assert_eq!(*sent.lock().unwrap(), [of_ue(path, &to_udr)]);
    assert_eq!(searches(&nrf), 1, "for the UDR");
    assert_eq!((udr.got(), udm_of_nrf.got()), (vec![], vec![]));
    nef.names_nobody();
}
