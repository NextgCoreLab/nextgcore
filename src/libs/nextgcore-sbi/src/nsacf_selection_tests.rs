use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use super::*;
use crate::message::SbiResponse;
use crate::security::sbi_peer_client_config;
use crate::server::SbiServer;
use crate::test_support::{sbi_server_on_free_port, use_dev_profile};

fn wanted(area: &str) -> Wanted {
    Wanted {
        sst: 1,
        sd: Some(0xa),
        plmn: Some(("001".into(), "01".into())),
        area: area.into(),
    }
}

/// An NSACF at port `port`, with `info` as its `nsacfInfo` and `more` members.
fn nsacf(port: u16, info: Value, more: Value) -> Value {
    let mut profile = json!({
        "nfInstanceId": format!("30080000-0000-4000-8000-{port:012}"),
        "nfType": "NSACF",
        "ipv4Addresses": ["192.0.2.1"],
        "nfServices": [{
            "serviceInstanceId": "1",
            "serviceName": "nnsacf-nsac",
            "ipEndPoints": [{ "ipv4Address": "192.0.2.1", "port": port }],
        }],
    });
    if !info.is_null() {
        profile["nsacfInfo"] = info;
    }
    for (name, value) in more.as_object().into_iter().flatten() {
        profile[name] = value.clone();
    }
    profile
}

fn of(areas: Value) -> Value {
    json!({ "nsacfCapability": { "supportUeSAC": true }, "nsacSaiList": areas })
}

/// The port of the NSACF that is chosen for the area `north`.
fn chosen(profiles: &[Value]) -> Option<u16> {
    choose(profiles, &wanted("north")).map(|(nsacf, _)| nsacf.port)
}

#[test]
fn the_nsacf_of_the_area_goes_first_3008() {
    let slice = json!([{ "sst": 1, "sd": "00000A" }]);
    let north = nsacf(9, of(json!(["south", "north"])), json!({}));
    let south = nsacf(1, of(json!(["south"])), json!({}));
    let no_list = nsacf(4, json!({}), json!({}));
    let no_info = nsacf(5, Value::Null, json!({}));
    let central = nsacf(2, of(json!([ENTIRE_PLMN])), json!({}));
    let primary = nsacf(3, json!({ "snssaiListForEntirePlmn": slice }), json!({}));
    let all = [&south, &central, &primary, &no_list, &no_info, &north].map(Clone::clone);
    assert_eq!(chosen(&all), Some(9));
    assert_eq!(chosen(&all[..5]), Some(4), "one that names no area");
    assert_eq!(chosen(&[all[0].clone(), no_info]), Some(5));
    assert_eq!(chosen(&all[..3]), Some(2), "the last choice");
    assert_eq!(chosen(&[south.clone(), primary]), Some(3));
    assert_eq!(chosen(&[south]), None, "it would count in the wrong area");
    // A primary NSACF of another slice is an NSACF that names no area.
    let other = json!({ "snssaiListForEntirePlmn": [{ "sst": 1 }] });
    let found = choose(&[nsacf(6, other, json!({}))], &wanted("north"));
    assert_eq!(found.map(|(_, serves)| serves), Some(Serves::AnyArea));
    // It is the primary one, and the one of the area too.
    let both = json!({ "nsacSaiList": ["north"], "snssaiListForEntirePlmn": [{ "sst": 1, "wildcardSd": true }] });
    let found = choose(&[nsacf(7, both.clone(), json!({}))], &wanted("north"));
    assert_eq!(found.map(|(_, serves)| serves), Some(Serves::Area));
    let found = choose(&[nsacf(7, both, json!({}))], &wanted("south"));
    assert_eq!(found.map(|(_, serves)| serves), Some(Serves::Plmn));
    // One of several NsacfInfos has the area.
    let list = json!({ "nsacfInfoList": { "1": of(json!(["south"])), "2": of(json!(["north"])) } });
    assert_eq!(chosen(&[nsacf(8, Value::Null, list)]), Some(8));
}

#[test]
fn an_nsacf_of_another_slice_is_not_taken_3008() {
    let north = || of(json!(["north"]));
    let slices = |s: Value| nsacf(1, north(), json!({ "sNssais": s }));
    let of_plmn = |mnc: &str| {
        let list = [json!({
            "plmnId": { "mcc": "001", "mnc": mnc },
            "sNssaiList": [{ "sst": 1, "sd": "00000a" }],
        })];
        nsacf(
            1,
            north(),
            json!({ "perPlmnSnssaiList": list, "sNssais": [{ "sst": 2 }] }),
        )
    };
    let mut service = slices(json!([{ "sst": 1, "wildcardSd": true }]));
    service["nfServices"][0]["sNssais"] = json!([{ "sst": 1, "sd": "00000b" }]);
    let ranges = |end: &str| json!([{ "sst": 1, "sd": "000001", "sdRanges": [{ "start": "000002", "end": end }] }]);
    for (profile, is_taken) in [
        (slices(json!([{ "sst": 1, "sd": "00000A" }])), true),
        (slices(json!([{ "sst": 1, "wildcardSd": true }])), true),
        (slices(ranges("00000a")), true),
        (slices(ranges("000009")), false),
        (slices(json!([{ "sst": 1 }])), false),
        (slices(json!([{ "sst": 2, "sd": "00000a" }])), false),
        (of_plmn("01"), true),
        (of_plmn("02"), false),
        (service, false),
    ] {
        assert_eq!(
            chosen(std::slice::from_ref(&profile)).is_some(),
            is_taken,
            "{profile}"
        );
    }
}

/// An NRF with these NSACFs, which looks at `nsac-sai` as TS 29.510 has it.
struct Nrf {
    _server: SbiServer,
    uri: String,
    client: SbiClient,
    nsacfs: Arc<Mutex<Vec<Value>>>,
    asked: Arc<Mutex<Vec<String>>>,
    fails: Arc<AtomicBool>,
    /// Milliseconds until it answers.
    slow: Arc<AtomicU64>,
}

impl Nrf {
    async fn with(nsacfs: Vec<Value>) -> Self {
        use_dev_profile();
        let nsacfs = Arc::new(Mutex::new(nsacfs));
        let asked = Arc::new(Mutex::new(Vec::new()));
        let fails = Arc::new(AtomicBool::new(false));
        let slow = Arc::new(AtomicU64::new(50));
        let (held, seen, down) = (nsacfs.clone(), asked.clone(), fails.clone());
        let time = slow.clone();
        let (server, addr) = sbi_server_on_free_port(move |request: SbiRequest| {
            let param = |name: &str| request.http.get_param(name).cloned().unwrap_or_default();
            assert_eq!(param("target-nf-type"), "NSACF");
            assert_eq!(param("requester-nf-type"), "AMF");
            let slices: Value = serde_json::from_str(&param("snssais")).unwrap();
            assert_eq!(slices, json!([{ "sst": 1, "sd": "00000a" }]));
            let area = param("nsac-sai");
            let found: Vec<Value> = held.lock().unwrap().iter().cloned().collect();
            let found: Vec<Value> = found
                .into_iter()
                .filter(|p| match p["nsacfInfo"]["nsacSaiList"].as_array() {
                    Some(areas) => areas.iter().any(|a| *a == *area),
                    None => area != ENTIRE_PLMN,
                })
                .collect();
            seen.lock().unwrap().push(area);
            let fails = down.load(Ordering::SeqCst);
            let time = Duration::from_millis(time.load(Ordering::SeqCst));
            async move {
                tokio::time::sleep(time).await;
                if fails {
                    return SbiResponse::with_status(503);
                }
                let body = json!({ "validityPeriod": 3600, "nfInstances": found });
                SbiResponse::with_status(200).with_json_body(&body).unwrap()
            }
        })
        .await;
        Self {
            _server: server,
            uri: format!("http://127.0.0.1:{}", addr.port()),
            client: SbiClient::new(sbi_peer_client_config("127.0.0.1", addr.port())),
            nsacfs,
            asked,
            fails,
            slow,
        }
    }

    async fn nsacf_for(&self, area: &str) -> Option<u16> {
        self.nsacf_in(area, Duration::from_secs(10)).await
    }

    async fn nsacf_in(&self, area: &str, wait: Duration) -> Option<u16> {
        let found = nsacf_for(&self.uri, &self.client, "AMF", &wanted(area), wait).await;
        found.map(|nsacf| nsacf.port)
    }

    /// The areas that it was asked for since the last time.
    fn asked(&self) -> Vec<String> {
        std::mem::take(&mut self.asked.lock().unwrap())
    }
}

#[tokio::test]
async fn a_search_is_for_more_than_one_ue_3008() {
    let nrf = Nrf::with(vec![
        nsacf(1, of(json!(["north"])), json!({})),
        nsacf(2, of(json!([ENTIRE_PLMN])), json!({})),
    ])
    .await;
    let all = tokio::join!(
        nrf.nsacf_for("north"),
        nrf.nsacf_for("north"),
        nrf.nsacf_for("north")
    );
    assert_eq!(all, (Some(1), Some(1), Some(1)));
    assert_eq!(nrf.asked(), ["north"]);
    // The last choice is asked for once too.
    for _ in 0..3 {
        assert_eq!(nrf.nsacf_for("south").await, Some(2));
    }
    assert_eq!(nrf.asked(), ["south", ENTIRE_PLMN]);
    // And so is none.
    nrf.nsacfs.lock().unwrap().pop();
    for _ in 0..3 {
        assert_eq!(nrf.nsacf_for("west").await, None);
    }
    assert_eq!(nrf.asked(), ["west", ENTIRE_PLMN]);
}

#[tokio::test]
async fn the_nrf_is_asked_again_when_the_nsacf_is_gone_3008() {
    let old = nsacf(11, of(json!(["north"])), json!({}));
    let nrf = Nrf::with(vec![old.clone()]).await;
    assert_eq!(nrf.nsacf_for("north").await, Some(11));
    *nrf.nsacfs.lock().unwrap() = vec![nsacf(12, of(json!(["north"])), json!({}))];
    // Not at once after a search, whatever fails.
    did_not_answer("192.0.2.1", 11);
    assert_eq!(nrf.nsacf_for("north").await, Some(11));
    tokio::time::sleep(PAUSE).await;
    did_not_answer("192.0.2.1", 99);
    assert_eq!(nrf.nsacf_for("north").await, Some(12));
    assert_eq!(nrf.asked().len(), 2);
    // The NRF tells about another one, and then about this one.
    nrf.nsacfs.lock().unwrap()[0] = nsacf(13, of(json!(["north"])), json!({}));
    has_changed(old["nfInstanceId"].as_str().unwrap());
    assert_eq!(nrf.nsacf_for("north").await, Some(12));
    has_changed("30080000-0000-4000-8000-000000000012");
    assert_eq!(nrf.nsacf_for("north").await, Some(13));
    assert_eq!(nrf.asked().len(), 1);
}

/// A request that was not tried says nothing of the NSACF.
#[tokio::test]
async fn an_nsacf_that_was_not_asked_stays_3967() {
    // What is known is one for all tests: this port is of this one only.
    let nrf = Nrf::with(vec![nsacf(15, of(json!(["north"])), json!({}))]).await;
    assert_eq!(nrf.nsacf_for("north").await, Some(15));
    // The NRF has started again, and the NSACF is not back.
    nrf.nsacfs.lock().unwrap().clear();
    tokio::time::sleep(PAUSE).await;
    for untried in [
        SbiError::AuthenticationFailed(String::new()),
        SbiError::OverloadShed(String::new()),
        SbiError::ScpUnreachable(String::new()),
    ] {
        failed("192.0.2.1", 15, &untried);
        assert_eq!(nrf.nsacf_for("north").await, Some(15), "{untried:?}");
    }
    failed("192.0.2.1", 15, &SbiError::Timeout);
    assert_eq!(nrf.nsacf_for("north").await, None);
}

#[tokio::test]
async fn what_the_nrf_said_stays_while_it_does_not_answer_3008() {
    let nrf = Nrf::with(vec![nsacf(21, of(json!(["north"])), json!({}))]).await;
    assert_eq!(nrf.nsacf_for("north").await, Some(21));
    nrf.fails.store(true, Ordering::SeqCst);
    has_changed("30080000-0000-4000-8000-000000000021");
    for _ in 0..3 {
        assert_eq!(nrf.nsacf_for("north").await, Some(21));
        assert_eq!(nrf.nsacf_for("south").await, None, "never known");
    }
    assert_eq!(nrf.asked(), ["north", "north", "south"]);
    nrf.fails.store(false, Ordering::SeqCst);
    nrf.nsacfs.lock().unwrap()[0] = nsacf(22, of(json!(["north", "south"])), json!({}));
    tokio::time::sleep(PAUSE).await;
    assert_eq!(nrf.nsacf_for("north").await, Some(22));
    assert_eq!(nrf.nsacf_for("south").await, Some(22));
}

/// The callers do not wait for it, and its answer is there for the next one.
#[tokio::test]
async fn a_slow_answer_is_for_the_next_caller_3008() {
    let nrf = Nrf::with(vec![nsacf(31, of(json!(["north"])), json!({}))]).await;
    let (short, long) = (Duration::from_millis(100), Duration::from_secs(10));
    nrf.slow.store(700, Ordering::SeqCst);
    assert_eq!(nrf.nsacf_in("north", short).await, None);
    // Another one meanwhile makes no search of its own, also after the pause.
    tokio::time::sleep(PAUSE).await;
    assert_eq!(nrf.nsacf_in("north", long).await, Some(31));
    assert_eq!(nrf.nsacf_in("north", Duration::ZERO).await, Some(31));
    assert_eq!(nrf.asked(), ["north"]);

    // What is known is for the caller that searches too.
    nrf.slow.store(60_000, Ordering::SeqCst);
    has_changed("30080000-0000-4000-8000-000000000031");
    let started = Instant::now();
    assert_eq!(nrf.nsacf_in("north", short).await, Some(31));
    assert!(started.elapsed() >= short, "it did not wait");
    assert_eq!(nrf.asked(), ["north"]);
}

#[test]
fn only_a_change_is_news_3008() {
    let one = |port: u16, serves| {
        let nsacf = Nsacf {
            instance: String::new(),
            host: "192.0.2.1".into(),
            port,
        };
        Some((nsacf, serves))
    };
    let mut known = Known {
        found: None,
        searched: false,
        until: Instant::now(),
        asked: Instant::now(),
        turn: Default::default(),
    };
    assert!(known.is_news(&None));
    known.searched = true;
    assert!(!known.is_news(&None));
    assert!(known.is_news(&one(1, Serves::Plmn)));
    known.found = one(1, Serves::Area);
    assert!(!known.is_news(&one(2, Serves::Area)));
    assert!(known.is_news(&one(1, Serves::Plmn)));
    assert!(known.is_news(&None));
}
