//! Home-routed selections through the request handler, with stand-ins for the NRF and the
//! NSSFs of the home PLMNs (#2982 #2983 #2984 #2985 #2986).

use super::*;
use home_nssf::{configured_address, HomeAnswers, NsiInformation, ANSWER_LIFETIME};
use nextgcore_sbi::test_support::sbi_server_on_free_port;
use serde_json::{json, Value};
use std::sync::Mutex;
use std::time::Instant;

type Queries = Arc<Mutex<Vec<HashMap<String, String>>>>;

/// A peer that gives every request the same answer and keeps the parameters.
struct Peer {
    server: SbiServer,
    port: u16,
    seen: Queries,
}

impl Peer {
    async fn start(status: u16, answer: Value) -> Self {
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let seen = Queries::default();
        let sink = seen.clone();
        let (server, addr) = sbi_server_on_free_port(move |req: SbiRequest| {
            sink.lock().expect("seen").push(req.http.params.clone());
            let answer = answer.clone();
            async move {
                SbiResponse::with_status(status)
                    .with_json_body(&answer)
                    .expect("encode")
            }
        })
        .await;
        let port = addr.port();
        Self { server, port, seen }
    }

    /// The home NSSF whose slices are at the NRF `nrf`.
    async fn nssf(nrf: &str) -> Self {
        Self::start(200, json!({ "nsiInformation": { "nrfId": nrf } })).await
    }

    fn queries(&self) -> Vec<HashMap<String, String>> {
        self.seen.lock().expect("seen").clone()
    }

    async fn stop(self) {
        self.server.stop().await.expect("stop");
    }
}

fn plmn(mnc: &str) -> context::PlmnId {
    context::PlmnId::new("001", mnc)
}

/// The serving slice SST 1, and the configured NSSFs per MNC of a home PLMN 001.
fn setup(configured: &[(&str, u16)]) {
    let address = |(mnc, port): &(&str, u16)| (plmn(mnc), ("127.0.0.1".to_string(), *port));
    with_nssf_context(|c| {
        c.nsi_add("http://nrf.visited", 1, None);
        c.set_home_nssfs(configured.iter().map(address).collect());
    })
    .expect("context");
}

/// A session of a UE of 001-`mnc`, on the serving SST 1 that maps to `home`.
async fn session(mnc: &str, home: Value, roaming: &str) -> (u16, Value) {
    let slice = json!({ "sNssai": { "sst": 1 }, "homeSnssai": home, "roamingIndication": roaming });
    let tai = json!({ "plmnId": { "mcc": "999", "mnc": "70" }, "tac": "000001" });
    let mut req = SbiRequest::get("/nnssf-nsselection/v2/network-slice-information");
    for (name, value) in [
        ("nf-type", "AMF".to_string()),
        ("nf-id", "amf-1".to_string()),
        ("slice-info-request-for-pdu-session", slice.to_string()),
        (
            "home-plmn-id",
            json!({ "mcc": "001", "mnc": mnc }).to_string(),
        ),
        ("tai", tai.to_string()),
    ] {
        req.http.params.insert(name.to_string(), value);
    }
    let resp = nssf_sbi_request_handler(req).await;
    let body = serde_json::from_str(resp.http.content.as_deref().unwrap_or("null"));
    (resp.status, body.expect("JSON"))
}

async fn home_routed(mnc: &str, sst: u8) -> (u16, Value) {
    session(mnc, json!({ "sst": sst }), ROAMING_HOME_ROUTED).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)]
async fn each_home_plmn_has_its_own_nssf_2982() {
    let _guard = context::nssf_test_guard(512);
    let one = Peer::nssf("http://nrf.one").await;
    let two = Peer::nssf("http://nrf.two").await;
    setup(&[("01", one.port), ("02", two.port)]);
    for (mnc, nrf) in [("01", "http://nrf.one"), ("02", "http://nrf.two")] {
        let (status, answer) = home_routed(mnc, 7).await;
        assert_eq!(status, 200, "{answer}");
        assert_eq!(answer["nsiInformation"]["nrfId"], nrf);
    }
    assert_eq!((one.queries().len(), two.queries().len()), (1, 1));
    // One that is in no list gets neither.
    let (status, answer) = home_routed("03", 7).await;
    assert_eq!(status, 504, "{answer}");
    assert_eq!(answer["cause"], "TARGET_NF_NOT_REACHABLE");
    let detail = answer["detail"].as_str().expect("detail");
    assert!(detail.contains("home PLMN 001-03"), "{detail}");
    assert_eq!((one.queries().len(), two.queries().len()), (1, 1));
    one.stop().await;
    two.stop().await;
}

/// #2983: `sNssai` is the home S-NSSAI, and nothing makes the home NSSF ask further.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)]
async fn the_home_nssf_is_asked_for_the_home_s_nssai_2983() {
    let _guard = context::nssf_test_guard(512);
    let home = Peer::nssf("http://nrf.home").await;
    setup(&[("01", home.port)]);
    let wanted = json!({ "sst": 7, "sd": "00ab07" });
    let (status, answer) = session("01", wanted.clone(), ROAMING_HOME_ROUTED).await;
    assert_eq!(status, 200, "{answer}");
    let allowed = &answer["allowedNssaiList"][0]["allowedSnssaiList"][0];
    assert_eq!(allowed["allowedSnssai"], json!({ "sst": 1 }));
    assert_eq!(allowed["mappedHomeSnssai"], wanted);

    let [query] = &home.queries()[..] else {
        panic!("one query")
    };
    let slice: Value =
        serde_json::from_str(&query["slice-info-request-for-pdu-session"]).expect("JSON");
    assert_eq!(slice["sNssai"], wanted);
    assert_eq!(slice["roamingIndication"], "HOME_ROUTED_ROAMING");
    assert!(slice.get("homeSnssai").is_none() && !query.contains_key("home-plmn-id"));
    home.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)]
async fn an_answer_is_passed_on_as_it_is_2984() {
    let _guard = context::nssf_test_guard(512);
    let full = json!({
        "nrfId": "http://nrf.home", "nsiId": "9", "nrfNfMgtUri": "http://nrf.home/nfm",
        "nrfAccessTokenUri": "http://nrf.home/token", "nrfOauth2Required": { "nnrf-disc": true }
    });
    for (sst, info) in [(1, json!({ "nrfId": "http://nrf.home" })), (2, full)] {
        let home = Peer::start(200, json!({ "nsiInformation": info })).await;
        setup(&[("01", home.port)]);
        // From the home NSSF, then from what was kept.
        for _ in 0..2 {
            let (status, answer) = home_routed("01", sst).await;
            assert_eq!(status, 200, "{answer}");
            assert_eq!(answer["nsiInformation"], info);
        }
        assert_eq!(home.queries().len(), 1);
        home.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)]
async fn only_home_routed_asks_the_home_nssf_2985() {
    let _guard = context::nssf_test_guard(512);
    let home = Peer::nssf("http://nrf.home").await;
    setup(&[("01", home.port)]);
    for (roaming, nrf) in [
        ("NON_ROAMING", "http://nrf.visited"),
        ("LOCAL_BREAKOUT", "http://nrf.visited"),
        ("HOME_ROUTED_ROAMING", "http://nrf.home"),
        // Also when the answer of the home NSSF is there.
        ("LOCAL_BREAKOUT", "http://nrf.visited"),
    ] {
        let (status, answer) = session("01", json!({ "sst": 7 }), roaming).await;
        assert_eq!(status, 200, "{answer}");
        assert_eq!(answer["nsiInformation"]["nrfId"], nrf, "{roaming}");
    }
    assert_eq!(home.queries().len(), 1);
    home.stop().await;
}

/// #2986: a failed query leaves nothing behind, and the next request asks again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)]
async fn an_answer_that_cannot_be_used_is_not_kept_2986() {
    let _guard = context::nssf_test_guard(512);
    let refusal = json!({ "status": 403, "cause": "SNSSAI_NOT_SUPPORTED" });
    let other = json!({ "status": 403, "cause": "UNAUTHORIZED_CONSUMER" });
    for (status, answer, told, cause) in [
        (403, refusal, 403, "SNSSAI_NOT_SUPPORTED"),
        (403, other, 504, "TARGET_NF_NOT_REACHABLE"),
        (500, json!({}), 504, "TARGET_NF_NOT_REACHABLE"),
        (200, json!({}), 504, "TARGET_NF_NOT_REACHABLE"),
        (
            200,
            json!({ "nsiInformation": { "nsiId": "9" } }),
            504,
            "TARGET_NF_NOT_REACHABLE",
        ),
        (
            200,
            json!({ "nsiInformation": { "nrfId": "" } }),
            504,
            "TARGET_NF_NOT_REACHABLE",
        ),
        (
            200,
            json!({ "nsiInformation": { "nrfId": "http://n", "nsiId": 9 } }),
            504,
            "TARGET_NF_NOT_REACHABLE",
        ),
    ] {
        let home = Peer::start(status, answer.clone()).await;
        setup(&[("01", home.port)]);
        for _ in 0..2 {
            let (status, seen) = home_routed("01", 7).await;
            assert_eq!(status, told, "{answer}: {seen}");
            assert_eq!(seen["cause"], cause, "{answer}");
        }
        assert_eq!(home.queries().len(), 2, "{answer}");
        assert_eq!(with_nssf_context(|c| c.home_count()), Some(0), "{answer}");
        home.stop().await;
    }
}

/// The second address of a home PLMN is used when the first is down or overloaded.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)]
async fn the_next_nssf_of_the_home_plmn_is_asked_2982() {
    let _guard = context::nssf_test_guard(512);
    let busy = Peer::start(503, json!({ "status": 503 })).await;
    let home = Peer::nssf("http://nrf.home").await;
    let down = nextgcore_sbi::test_support::down_port();
    setup(&[
        ("01", down.port()),
        ("02", home.port),
        ("01", busy.port),
        ("01", home.port),
    ]);
    let (status, answer) = home_routed("01", 7).await;
    assert_eq!(status, 200, "{answer}");
    assert_eq!((busy.queries().len(), home.queries().len()), (1, 1));
    busy.stop().await;
    home.stop().await;
}

/// #2986: more pairs than the table has room for all get their answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)]
async fn a_full_table_refuses_nobody_2986() {
    let _guard = context::nssf_test_guard(4);
    let home = Peer::nssf("http://nrf.home").await;
    setup(&[("01", home.port)]);
    for sst in 1..=6 {
        let (status, answer) = home_routed("01", sst).await;
        assert_eq!(status, 200, "sst {sst}: {answer}");
    }
    assert_eq!(with_nssf_context(|c| c.home_count()), Some(4));
    // The last one is kept, the first one is not.
    assert_eq!(home_routed("01", 6).await.0, 200);
    assert_eq!(home.queries().len(), 6);
    assert_eq!(home_routed("01", 1).await.0, 200);
    assert_eq!(home.queries().len(), 7);
    home.stop().await;
}

#[test]
fn an_old_answer_is_not_used_2986() {
    let (start, snssai) = (Instant::now(), context::SNssai::new(7, None));
    let info = |nrf: &str| NsiInformation::own(nrf, "1");
    let mut kept = HomeAnswers::default();
    kept.put(&plmn("01"), &snssai, info("http://old"), start, 2);
    let just_before = start + ANSWER_LIFETIME - Duration::from_secs(1);
    let get = |kept: &HomeAnswers, mnc: &str, at| kept.get(&plmn(mnc), &snssai, at);
    assert_eq!(get(&kept, "01", just_before), Some(info("http://old")));
    assert_eq!(get(&kept, "01", start + ANSWER_LIFETIME), None);
    assert_eq!(get(&kept, "02", start), None, "another home PLMN");

    // A new answer replaces the old one and is young again; it takes no second place.
    kept.put(&plmn("02"), &snssai, info("http://two"), start, 2);
    kept.put(&plmn("01"), &snssai, info("http://new"), just_before, 2);
    let later = start + ANSWER_LIFETIME;
    assert_eq!(get(&kept, "01", later), Some(info("http://new")));
    assert_eq!(kept.len(), 2);
    // The oldest goes for a third.
    kept.put(&plmn("03"), &snssai, info("http://three"), just_before, 2);
    assert_eq!(get(&kept, "02", start), None);
    assert!(get(&kept, "01", later).is_some() && get(&kept, "03", later).is_some());
}

/// A profile of an NSSF that listens on `port`.
fn profile(id: &str, plmns: Value, priority: u16, port: u16) -> Value {
    let end_points = json!([{ "ipv4Address": "127.0.0.1", "port": port }]);
    let mut profile = json!({
        "nfInstanceId": id, "nfType": "NSSF", "priority": priority,
        "nfServices": [
            { "serviceInstanceId": "1", "serviceName": "nnssf-nssaiavailability",
              "ipEndPoints": [{ "ipv4Address": "127.0.0.1", "port": 1 }] },
            { "serviceInstanceId": "2", "serviceName": "nnssf-nsselection",
              "ipEndPoints": end_points },
        ]
    });
    if !plmns.is_null() {
        profile["plmnList"] = plmns;
    }
    profile
}

/// Without a configured address the NRF is asked, for the home PLMN and at each query. An
/// NSSF of another PLMN, one that names none and this NSSF itself are not asked, also when
/// the NRF gives them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)]
async fn the_nrf_names_the_nssf_of_the_home_plmn_2982() {
    let _guard = context::nssf_test_guard(512);
    let home = Peer::nssf("http://nrf.home").await;
    let second = Peer::nssf("http://nrf.second").await;
    let wrong = Peer::nssf("http://nrf.wrong").await;
    let own = nextgcore_sbi::nf_instance_id::nf_instance_id(NfType::Nssf).to_string();
    let of = |mnc: &str| json!([{ "mcc": "001", "mnc": mnc }]);
    let answer = json!({ "validityPeriod": 1, "nfInstances": [
        profile("a", Value::Null, 1, wrong.port),
        profile("b", of("02"), 1, wrong.port),
        profile(&own, of("01"), 1, wrong.port),
        profile("c", of("01"), 9, second.port),
        profile("d", json!([{ "mcc": "002", "mnc": "01" }, of("01")[0]]), 5, home.port),
    ]});
    let nrf = Peer::start(200, answer).await;
    let sbi = nextgcore_sbi::context::global_context();
    let before = sbi.get_nrf_uri().await;
    sbi.set_nrf_uri(format!("http://127.0.0.1:{}", nrf.port))
        .await;
    setup(&[]);
    let mut seen = Vec::new();
    for (mnc, sst) in [("01", 7), ("01", 8), ("03", 7)] {
        seen.push(home_routed(mnc, sst).await);
    }
    let discoveries = nrf.queries();
    nrf.stop().await;
    seen.push(home_routed("01", 9).await);
    sbi.set_nrf_uri(before.unwrap_or_else(|| "http://127.0.0.1:1".to_string()))
        .await;

    for (status, answer) in &seen[..2] {
        assert_eq!(*status, 200, "{answer}");
        assert_eq!(answer["nsiInformation"]["nrfId"], "http://nrf.home");
    }
    for (status, answer) in &seen[2..] {
        assert_eq!(*status, 504, "{answer}");
        assert_eq!(answer["cause"], "TARGET_NF_NOT_REACHABLE");
    }
    assert_eq!((home.queries().len(), second.queries().len()), (2, 0));
    assert_eq!(wrong.queries().len(), 0);
    assert_eq!(discoveries.len(), 3);
    let list = |name: &str| serde_json::from_str::<Value>(&discoveries[0][name]).expect("JSON");
    assert_eq!(list("target-plmn-list"), of("01"));
    assert_eq!(
        list("requester-plmn-list"),
        json!([{ "mcc": "999", "mnc": "70" }])
    );
    assert_eq!(discoveries[0]["target-nf-type"], "NSSF");
    assert_eq!(discoveries[0]["service-names"], "nnssf-nsselection");
    for peer in [home, second, wrong] {
        peer.stop().await;
    }
}

#[test]
fn a_home_nssf_in_the_configuration_has_to_be_usable_2982() {
    let read = |entry: &str| {
        let good = "{ home_plmn: { mcc: \"001\", mnc: \"01\" }, uri: \"https://nssf.one\" }";
        let text = format!("nssf:\n  home_nssf:\n    - {good}\n    - {entry}\n");
        let file: NssfYaml = serde_yaml::from_str(&text).expect("YAML");
        home_nssfs_from_yaml(&file.nssf.expect("nssf").home_nssf.expect("home_nssf"))
    };
    let list =
        read("{ home_plmn: { mcc: \"001\", mnc: \"001\" }, uri: \"http://10.0.0.1:7777/\" }");
    let one = (plmn("01"), ("nssf.one".to_string(), 443));
    let other = (plmn("001"), ("10.0.0.1".to_string(), 7777));
    assert_eq!(list, Ok(vec![one, other]));
    for (entry, field) in [
        (
            "{ home_plmn: { mcc: 1, mnc: \"01\" }, uri: \"http://a\" }",
            "home_plmn.mcc",
        ),
        (
            "{ home_plmn: { mcc: \"001\" }, uri: \"http://a\" }",
            "home_plmn.mnc",
        ),
        (
            "{ home_plmn: { mcc: \"001\", mnc: \"02\" }, uri: \"nssf.two\" }",
            "uri",
        ),
    ] {
        let error = read(entry).expect_err(entry);
        assert!(
            error.contains(&format!("nssf.home_nssf[1].{field}")),
            "{error}"
        );
    }
    for wrong in [
        "",
        "http://",
        "http://:7777",
        "http://a:0",
        "http://a:x",
        "http://a/nssf",
        "http://a?b",
        "http://b@a",
    ] {
        assert_eq!(configured_address(wrong), None, "{wrong}");
    }
}

/// #3317: the token for the query names the serving and the home PLMN (TS 29.510 Table
/// 6.3.5.2.2-1), and each home PLMN is asked with its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)]
async fn the_token_for_a_home_nssf_names_both_plmns_3317() {
    use nextgcore_sbi::uri_encode::decode_form_value;
    let _guard = context::nssf_test_guard(512);
    let forms = Arc::new(Mutex::new(Vec::new()));
    let bearers = Arc::new(Mutex::new(Vec::new()));
    let (sink, seen) = (forms.clone(), bearers.clone());
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    // The NRF and the home NSSF.
    let (server, addr) = sbi_server_on_free_port(move |req: SbiRequest| {
        let answer = if req.header.uri.contains("/oauth2/token") {
            let body = req.http.content.clone().unwrap_or_default();
            let plmn = |name: &str| {
                let value = body.split('&').find_map(|p| p.strip_prefix(name))?;
                serde_json::from_str::<Value>(&decode_form_value(value)).ok()
            };
            let mut forms = sink.lock().expect("forms");
            forms.push((plmn("requesterPlmn="), plmn("targetPlmn=")));
            json!({ "access_token": format!("t{}", forms.len()), "token_type": "Bearer" })
        } else {
            let bearer = req.http.get_header("authorization").cloned();
            seen.lock().expect("bearers").push(bearer);
            json!({ "nsiInformation": { "nrfId": "http://nrf.home" } })
        };
        async move {
            SbiResponse::with_status(200)
                .with_json_body(&answer)
                .expect("encode")
        }
    })
    .await;
    let port = addr.port();
    setup(&[("01", port), ("02", port)]);
    let set_client = |client| {
        *OAUTH2_CLIENT_TEST_OVERRIDE
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = client;
    };
    set_client(Some(
        nextgcore_sbi::test_support::oauth2::oauth2_client_for(port, NfType::Nssf),
    ));
    let answers = [home_routed("01", 5).await, home_routed("02", 5).await];
    set_client(None);
    server.stop().await.expect("stop");

    assert!(answers.iter().all(|(status, _)| *status == 200));
    let id = |mcc: &str, mnc: &str| Some(json!({ "mcc": mcc, "mnc": mnc }));
    assert_eq!(
        *forms.lock().expect("forms"),
        [
            (id("999", "70"), id("001", "01")),
            (id("999", "70"), id("001", "02"))
        ]
    );
    let bearers: Vec<_> = bearers
        .lock()
        .expect("bearers")
        .iter()
        .flatten()
        .cloned()
        .collect();
    assert_eq!(bearers, ["Bearer t1", "Bearer t2"]);
}
