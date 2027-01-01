//! #3865: a message goes from one UE to another through the program, with the log at its most
//! detailed level. The receiver does not answer at first, and is reported to be reachable then.
//! Neither the text nor a number nor the token of a notification is in the log.

use nextgcore_sbi::client::{SbiClient, SbiClientConfig};
use nextgcore_sbi::message::{SbiPart, SbiRequest, SbiResponse};
use nextgcore_sbi::test_support::{poll_until, sbi_server_on_free_port, NfSpawn};
use nextgcore_sms::address::{Address, NumberingPlan, TypeOfNumber};
use nextgcore_sms::cp::{CpMessage, TransactionId};
use nextgcore_sms::rp::RpMessage;
use nextgcore_sms::tpdu::{Carrier, Submit, Tpdu};
use nextgcore_sms::user_data::UserData;
use nextgcore_sms::Direction;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::mpsc::{self, UnboundedReceiver};

const ALICE: &str = "imsi-999700000000001";
const BOB: &str = "imsi-999700000000002";
const NUMBERS: [&str; 2] = ["491700003861", "491700003862"];
const AMF: &str = "38650000-0000-4000-8000-0000000000a1";
const TEXT: &str = "a word nobody logs";

fn number(digits: &str) -> Address {
    Address::from_digits(TypeOfNumber::International, NumberingPlan::Isdn, digits).unwrap()
}

/// The NRF, the UDM and the AMF, which are all at `port`. `has_order`: the SMSF has asked to be
/// told when the UE can be reached.
fn answer(request: &SbiRequest, port: u16, has_order: bool) -> SbiResponse {
    let path = request.header.uri.split('?').next().unwrap();
    let ok = |body: Value| SbiResponse::ok().with_json_body(&body).unwrap();
    let last = path.rsplit('/').next().unwrap();
    match (request.header.method.as_str(), last) {
        (_, _) if path.starts_with("/nnrf-nfm/") => ok(json!({"heartBeatTimer": 10})),
        ("GET", "nf-instances") => {
            let nf_type = request.http.get_param("target-nf-type").unwrap();
            let names = ["nudm-sdm", "nudm-uecm", "nudm-ee", "namf-comm", "namf-mt"];
            let services = names.map(|name| {
                json!({"serviceInstanceId": name, "serviceName": name, "scheme": "http",
                    "nfServiceStatus": "REGISTERED",
                    "ipEndPoints": [{"ipv4Address": "127.0.0.1", "port": port}]})
            });
            let nf = json!({"nfInstanceId": AMF, "nfType": nf_type, "nfStatus": "REGISTERED",
                "ipv4Addresses": ["127.0.0.1"], "nfServices": services});
            ok(json!({"validityPeriod": 3600, "nfInstances": [nf]}))
        }
        ("PUT", _) => SbiResponse::with_status(201),
        ("GET", "sms-mng-data") => ok(json!({"moSmsSubscribed": true, "mtSmsSubscribed": true})),
        ("GET", "id-translation-result") => ok(json!({"supi": BOB})),
        ("POST", "send-routing-info-sm") => ok(json!({"supi": BOB})),
        ("POST", "ue-reachind") if !has_order => SbiResponse::with_status(504)
            .with_json_body(&json!({"status": 504, "cause": "UE_NOT_RESPONDING"}))
            .unwrap(),
        ("POST", "sdm-subscriptions" | "ee-subscriptions") => {
            SbiResponse::with_status(201).with_header("Location", format!("{path}/8"))
        }
        ("POST", _) => ok(json!({})),
        _ => SbiResponse::with_status(204),
    }
}

struct Smsf {
    client: SbiClient,
    downlink: UnboundedReceiver<(String, Vec<u8>)>,
}

impl Smsf {
    async fn activate(&self, supi: &str, number: &str) {
        let body = json!({"supi": supi, "amfId": AMF, "accessType": "3GPP_ACCESS",
            "gpsi": format!("msisdn-{number}")});
        let put = SbiRequest::put(format!("/nsmsf-sms/v2/ue-contexts/{supi}"));
        let put = put.with_json_body(&body).unwrap();
        let made = self.client.send_request(put).await.expect("an answer");
        assert_eq!(made.status, 201);
    }

    async fn uplink(&self, supi: &str, message: CpMessage) {
        let body = json!({"smsRecordId": "1", "smsPayload": {"contentId": "sms"}});
        let octets = message.encode().unwrap().into();
        let part = SbiPart::with_content("sms", "application/vnd.3gpp.sms", octets);
        let request = SbiRequest::post(format!("/nsmsf-sms/v2/ue-contexts/{supi}/sendsms"));
        let request = request.with_json_body(&body).unwrap().with_part(part);
        let taken = self.client.send_request(request).await.expect("an answer");
        assert_eq!(taken.status, 200);
    }

    /// The AMF reports that Bob can be reached, once it is asked to.
    async fn is_told_of_bob(&self, callbacks: &Mutex<Vec<String>>) {
        let order = poll_until(
            Duration::from_secs(20),
            Duration::from_millis(20),
            || async {
                let callbacks = callbacks.lock().unwrap();
                let mut orders = callbacks.iter().filter(|c| c.contains("/ue-reachability/"));
                orders.next().cloned()
            },
        );
        let order = order.await.expect("an order");
        let path = &order[order.find("/nsmsf-callback").unwrap()..];
        let report = json!({"reportList": [{"type": "REACHABILITY_REPORT",
            "reachability": "REACHABLE", "supi": BOB}]});
        let report = SbiRequest::post(path).with_json_body(&report).unwrap();
        let told = self.client.send_request(report).await.expect("an answer");
        assert_eq!(told.status, 204);
    }

    /// The RP message of the next CP-DATA for `supi`.
    async fn next(&mut self, supi: &str) -> (TransactionId, RpMessage) {
        loop {
            let next = tokio::time::timeout(Duration::from_secs(20), self.downlink.recv());
            let (to, octets) = next.await.expect("a message").unwrap();
            let message = CpMessage::decode(&octets).unwrap();
            if let (true, CpMessage::Data { ti, user_data }) = (to == supi, message) {
                let message = RpMessage::decode(Direction::NetworkToMs, &user_data);
                return (ti, message.unwrap());
            }
        }
    }
}

#[tokio::test]
async fn neither_the_text_nor_a_number_is_in_the_log() {
    let (sent, downlink) = mpsc::unbounded_channel();
    let port = Arc::new(std::sync::OnceLock::new());
    let own = port.clone();
    let callbacks: Arc<Mutex<Vec<String>>> = Arc::default();
    let asked = callbacks.clone();
    let (_peer, addr) = sbi_server_on_free_port(move |request: SbiRequest| {
        if let Some(part) = request.http.parts.first() {
            let supi = request.header.uri.split('/').nth(4).unwrap().to_string();
            sent.send((supi, part.data.to_vec())).unwrap();
        }
        let body: Value =
            serde_json::from_str(request.http.content.as_deref().unwrap_or("null")).unwrap();
        let mut asked = asked.lock().unwrap();
        asked.extend(body["callbackReference"].as_str().map(String::from));
        let is_order = |uri: &String| uri.contains("/ue-reachability/");
        let answer = answer(&request, *own.get().unwrap(), asked.iter().any(is_order));
        async move { answer }
    })
    .await;
    port.set(addr.port()).unwrap();
    let dir = tempfile::tempdir().expect("a directory");
    let process = NfSpawn::new(env!("CARGO_BIN_EXE_nextgcore-smsfd"), "smsf-log")
        .ready_when_logged("SBI server listening on")
        .spawn_async(|cmd, port, _| {
            cmd.env("NEXTGCORE_SBI_PROFILE", "dev")
                .env("RUST_LOG", "trace")
                .env("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:1")
                .env("SMSF_METRICS_PORT", "0")
                .args(["-c", "/nonexistent/smsf.yaml", "--sbi-addr", "127.0.0.1"])
                .args(["--service-centre", "+491700003860"])
                .args(["--nrf-uri", &format!("http://{addr}")])
                .args(["--sbi-port", &port.to_string()])
                .arg("--state-file")
                .arg(dir.path().join("state"));
        })
        .await;
    let client = SbiClient::new(SbiClientConfig::new("127.0.0.1", process.port()));
    let mut smsf = Smsf { client, downlink };
    smsf.activate(ALICE, NUMBERS[0]).await;
    smsf.activate(BOB, NUMBERS[1]).await;

    let text = UserData::from_ucs2(None, TEXT).unwrap();
    let submit = Submit::new(1, number(NUMBERS[1]), 8, text);
    let message = RpMessage::Data {
        reference: 1,
        service_centre: number("491700003860"),
        user_data: Tpdu::Submit(submit).encode().unwrap(),
    };
    let octets = message.encode(Direction::MsToNetwork).unwrap();
    let data = |ti, user_data| CpMessage::Data { ti, user_data };
    let ti = TransactionId::new(false, 1).unwrap();
    smsf.uplink(ALICE, data(ti, octets.clone())).await;
    smsf.is_told_of_bob(&callbacks).await;
    let (
        _,
        RpMessage::Data {
            reference,
            user_data,
            ..
        },
    ) = smsf.next(BOB).await
    else {
        panic!("no RP-DATA");
    };
    let got = Tpdu::decode(Direction::NetworkToMs, Carrier::RpData, &user_data);
    let Ok(Tpdu::Deliver(got)) = got else {
        panic!("no SMS-DELIVER");
    };
    assert_eq!(got.user_data.ucs2().unwrap(), TEXT);
    assert_eq!(got.originator, number(NUMBERS[0]));
    // Messages that cannot be read, and an answer of Bob that is none.
    smsf.uplink(ALICE, data(ti, octets[..octets.len() - 3].to_vec()))
        .await;
    let wrong = RpMessage::Ack {
        reference: reference.wrapping_add(1),
        user_data: None,
    };
    let wrong = wrong.encode(Direction::MsToNetwork).unwrap();
    smsf.uplink(BOB, data(TransactionId::new(true, 1).unwrap(), wrong))
        .await;
    tokio::time::sleep(Duration::from_millis(500)).await;

    let log = process.log();
    assert!(log.contains("TRACE") || log.contains("DEBUG"), "{log}");
    let ucs2: Vec<u8> = TEXT.encode_utf16().flat_map(u16::to_be_bytes).collect();
    let octets = |form: fn(&u8) -> String, between: &str| {
        let octets: Vec<String> = ucs2[..8].iter().map(form).collect();
        octets.join(between)
    };
    let hex = |octet: &u8| format!("{octet:02x}");
    let mut secrets = vec![
        TEXT.to_string(),
        octets(hex, ""),
        octets(hex, " "),
        octets(hex, ", "),
        octets(|octet| format!("{octet:x}"), ", "),
        octets(u8::to_string, ", "),
    ];
    secrets.extend(NUMBERS.map(String::from));
    let callbacks = callbacks.lock().unwrap();
    assert_eq!(
        callbacks.len(),
        3,
        "two for the data, one for the reachability"
    );
    let token = |uri: &String| uri.rsplit('/').next().unwrap().to_lowercase();
    secrets.extend(callbacks.iter().map(token));
    for (n, secret) in secrets.iter().enumerate() {
        let line = log.lines().find(|l| l.to_lowercase().contains(secret));
        assert!(line.is_none(), "secret {n} is in the log: {line:?}");
    }
}
