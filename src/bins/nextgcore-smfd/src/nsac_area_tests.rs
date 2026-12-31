//! The NRF and the NSACFs are HTTP servers.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use nextgcore_sbi::context::global_context;
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::server::SbiServer;
use nextgcore_sbi::test_support::{refused_port, sbi_server_on_free_port, use_dev_profile};
use serde_json::{json, Value};

use super::parse;
use crate::context::{smf_self, AmbientRestore, PROCESS_STATE_TEST_LOCK};
use crate::policy::{self, resolve_nsacf_endpoint, NsacAdmission, NsacfEndpoint};

type Seen<T> = Arc<Mutex<Vec<T>>>;

fn taken<T>(seen: &Seen<T>) -> Vec<T> {
    std::mem::take(&mut *seen.lock().expect("seen"))
}

/// This SMF belongs to the area while held, under `PROCESS_STATE_TEST_LOCK`.
struct InArea;

impl InArea {
    fn set(area: &str) -> Self {
        std::env::remove_var("NSACF_URI");
        Self::write(Some(area.to_string()));
        Self
    }

    fn write(area: Option<String>) {
        let ctx = smf_self();
        ctx.write()
            .unwrap_or_else(|e| e.into_inner())
            .nsac_service_area = area;
    }
}

impl Drop for InArea {
    fn drop(&mut self) {
        Self::write(None);
    }
}

/// An NSACF that admits every session, and what it is asked.
async fn nsacf() -> (SbiServer, u16, Seen<Value>) {
    let asked = Seen::<Value>::default();
    let sink = asked.clone();
    let (server, addr) = sbi_server_on_free_port(move |request: SbiRequest| {
        let body = request.http.content.as_deref().unwrap_or_default();
        let body = serde_json::from_str(body).expect("JSON");
        sink.lock().expect("sink").push(body);
        async { SbiResponse::with_status(204) }
    })
    .await;
    (server, addr.port(), asked)
}

/// An NRF that knows `nsacfs`, whatever it is asked, and the `nsac-sai` and requester of each
/// search.
struct Nrf {
    server: SbiServer,
    nsacfs: Arc<Mutex<Vec<Value>>>,
    asked: Seen<(Option<String>, Option<String>)>,
    /// It gives no answer while this is true.
    silent: tokio::sync::watch::Sender<bool>,
}

impl Nrf {
    async fn with(nsacfs: Vec<Value>) -> Self {
        use_dev_profile();
        let nsacfs = Arc::new(Mutex::new(nsacfs));
        let asked = Seen::default();
        let (known, sink) = (nsacfs.clone(), asked.clone());
        let (silent, is_silent) = tokio::sync::watch::channel(false);
        let (server, addr) = sbi_server_on_free_port(move |request: SbiRequest| {
            let of = |name| request.http.get_param(name).cloned();
            let query = (of("nsac-sai"), of("requester-nf-type"));
            sink.lock().expect("sink").push(query);
            let found = json!({
                "validityPeriod": 3600,
                "nfInstances": *known.lock().expect("NSACFs"),
            });
            let mut is_silent = is_silent.clone();
            async move {
                let _ = is_silent.wait_for(|silent| !silent).await;
                SbiResponse::with_status(200)
                    .with_json_body(&found)
                    .unwrap()
            }
        })
        .await;
        let uri = format!("http://127.0.0.1:{}", addr.port());
        global_context().set_nrf_uri(uri).await;
        Self {
            server,
            nsacfs,
            asked,
            silent,
        }
    }

    /// The `nsac-sai` of the searches since the last time.
    fn areas(&self) -> Vec<Option<String>> {
        let asked = taken(&self.asked).into_iter();
        let area = |(area, requester): (_, Option<String>)| {
            assert_eq!(requester.as_deref(), Some("SMF"));
            area
        };
        asked.map(area).collect()
    }

    async fn stop(self) {
        global_context().clear_nrf_uri().await;
        self.server.stop().await.ok();
    }
}

/// An NSACF of the areas for the slices with `sst`, at `port`.
fn profile(areas: &[&str], sst: u8, port: u16) -> Value {
    json!({
        "nfInstanceId": format!("30080000-0000-4000-9000-{port:012}"),
        "nfType": "NSACF",
        "ipv4Addresses": ["127.0.0.1"],
        "sNssais": [{ "sst": sst, "wildcardSd": true }],
        "nsacfInfo": { "nsacfCapability": {}, "nsacSaiList": areas },
        "nfServices": [{
            "serviceName": "nnsacf-nsac",
            "ipEndPoints": [{ "ipv4Address": "127.0.0.1", "port": port }],
        }],
    })
}

fn at(port: u16) -> Option<NsacfEndpoint> {
    let host = "127.0.0.1".to_string();
    Some(NsacfEndpoint { host, port })
}

/// `nsacServiceArea`, flag and S-NSSAI of each request since the last time.
fn requests(asked: &Seen<Value>) -> Vec<(Value, Value, Value)> {
    let one = |body: Value| {
        let operation = &body["pduACRequestInfo"][0]["acuOperationList"][0];
        let (flag, snssai) = (&operation["updateFlag"], &operation["snssai"]);
        (
            body["nsacServiceArea"].clone(),
            flag.clone(),
            snssai.clone(),
        )
    };
    taken(asked).into_iter().map(one).collect()
}

#[test]
fn the_area_is_read_from_the_file_3008() {
    let file = std::env::temp_dir().join(format!("n3008-smf-{}.yaml", std::process::id()));
    let loaded = |line: &str| {
        std::fs::write(&file, format!("smf:\n  mtu: 1400\n{line}")).unwrap();
        let config = crate::load_config(file.to_str().unwrap());
        let _ = std::fs::remove_file(&file);
        let area = config.map(|c| c.nsac_service_area);
        area.map_err(|e| e.to_string())
    };
    assert_eq!(loaded(""), Ok(None));
    let north = loaded("  nsac_service_area: ' north '\n");
    assert_eq!(north, Ok(Some("north".into())));
    for wrong in ["' '", "ENTIRE_PLMN"] {
        let e = loaded(&format!("  nsac_service_area: {wrong}\n")).expect_err(wrong);
        assert!(
            e.contains("smf.nsac_service_area is the name of one"),
            "{e}"
        );
    }
    assert_eq!(parse(None), Ok(None));
}

/// Also a session that comes from EPS, and both requests of a session have the area.
#[tokio::test]
async fn sessions_are_counted_at_the_nsacf_of_the_area_3008() {
    let held = PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = AmbientRestore::new(&held);
    let _area = InArea::set("north");
    let (server, port, asked) = nsacf().await;
    let other = profile(&["south"], 1, refused_port());
    let other_slice = profile(&["north"], 2, refused_port());
    let of_plmn = |mnc: &str, sd: &str, port| {
        let mut of = profile(&["north"], 1, port);
        of["perPlmnSnssaiList"] = json!([{
            "plmnId": { "mcc": "001", "mnc": mnc },
            "sNssaiList": [{ "sst": 1, "sd": sd }],
        }]);
        of
    };
    let other_plmn = of_plmn("02", "00000a", refused_port());
    let other_sd = of_plmn("01", "00000b", refused_port());
    let mut ours = of_plmn("01", "00000A", port);
    ours["priority"] = 9.into(); // the others go first
    let nrf = Nrf::with(vec![other, other_slice, other_plmn, other_sd, ours]).await;
    let (supi, sd) = ("imsi-001010030080201", Some("00000a"));
    let plmn = Some(("001", "01"));

    let found = resolve_nsacf_endpoint(1, sd, plmn).await;
    assert_eq!(found, at(port));
    let found = found.expect("an NSACF");
    let admitted = policy::nsac_pdu_session_admit(&found, "smf-1", supi, 5, 1, sd, None).await;
    assert_eq!(admitted, NsacAdmission::Admitted);
    assert!(policy::nsac_pdu_session_release(&found, "smf-1", supi, 5, 1, sd, None).await);
    let of = |flag: &str| -> (Value, Value, Value) {
        let snssai = json!({ "sst": 1, "sd": "00000a" });
        ("north".into(), flag.into(), snssai)
    };
    assert_eq!(requests(&asked), [of("INCREASE"), of("DECREASE")]);

    let moved = crate::nsac_admit_migrated_session(supi, 6, 1, sd, plmn).await;
    let (is_counted, _, nsacf) = moved.expect("not refused");
    assert_eq!((is_counted, nsacf), (true, at(port)));
    assert_eq!(requests(&asked), [of("INCREASE")]);
    assert_eq!(nrf.areas(), [Some("north".to_string())], "one search");
    nrf.stop().await;
    server.stop().await.ok();
}

/// The session is not counted then, and the next one makes no search.
#[tokio::test]
async fn an_nsacf_of_another_area_counts_no_session_3008() {
    let held = PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = AmbientRestore::new(&held);
    let _area = InArea::set("north");
    let nrf = Nrf::with(vec![profile(&["south"], 1, refused_port())]).await;
    for _ in 0..2 {
        assert_eq!(resolve_nsacf_endpoint(1, None, None).await, None);
    }
    let areas = ["north", "ENTIRE_PLMN"].map(|area| Some(area.to_string()));
    assert_eq!(nrf.areas(), areas);
    nrf.stop().await;
}

/// `NSACF_URI` goes first, as without an area.
#[tokio::test]
async fn the_nsacf_of_the_environment_is_told_the_area_3008() {
    let held = PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = AmbientRestore::new(&held);
    let _area = InArea::set("north");
    let (server, port, asked) = nsacf().await;
    let nrf = Nrf::with(vec![profile(&["north"], 1, refused_port())]).await;
    std::env::set_var("NSACF_URI", format!("http://127.0.0.1:{port}"));
    let found = resolve_nsacf_endpoint(1, None, None).await;
    assert_eq!(found, at(port));
    let found = found.expect("an NSACF");
    let supi = "imsi-001010030080202";
    policy::nsac_pdu_session_admit(&found, "smf-1", supi, 5, 1, None, None).await;
    let increase = ("north".into(), "INCREASE".into(), json!({ "sst": 1 }));
    assert_eq!(requests(&asked), [increase]);
    assert_eq!(nrf.areas(), []);
    nrf.stop().await;
    server.stop().await.ok();
}

#[tokio::test]
async fn an_nsacf_that_does_not_answer_is_replaced_3008() {
    let held = PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = AmbientRestore::new(&held);
    let _area = InArea::set("north");
    let (server, new, _) = nsacf().await;
    let gone = refused_port();
    let nrf = Nrf::with(vec![profile(&["north"], 1, gone)]).await;
    let found = resolve_nsacf_endpoint(1, None, None).await;
    assert_eq!(found, at(gone));
    *nrf.nsacfs.lock().expect("NSACFs") = vec![profile(&["north"], 1, new)];
    let found = found.expect("an NSACF");
    let supi = "imsi-001010030080203";
    let answer = policy::nsac_pdu_session_admit(&found, "smf-1", supi, 5, 1, None, None).await;
    assert_eq!(answer, NsacAdmission::Unavailable);
    // Not more often than every five seconds.
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(resolve_nsacf_endpoint(1, None, None).await, at(new));
    nrf.stop().await;
    server.stop().await.ok();
}

/// A session does not wait for an NRF that is slow, and the next one has its answer.
#[tokio::test]
async fn a_session_goes_on_without_the_answer_of_the_nrf_3008() {
    let held = PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = AmbientRestore::new(&held);
    let _area = InArea::set("north");
    let (old, new) = (refused_port(), 9);
    let nrf = Nrf::with(vec![profile(&["north"], 1, old)]).await;
    let resolve = || resolve_nsacf_endpoint(1, None, None);
    // The late answer comes while no session waits for it.
    let answered = |port: u16| {
        nrf.silent.send_replace(false);
        async move {
            for _ in 0..50 {
                if resolve().await == at(port) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            resolve().await
        }
    };

    nrf.silent.send_replace(true);
    assert_eq!(resolve().await, None, "nothing is known");
    let found = answered(old).await;
    assert_eq!(found, at(old), "the late answer");
    assert_eq!(nrf.areas().len(), 1);

    let found = found.expect("an NSACF");
    let supi = "imsi-001010030080205";
    policy::nsac_pdu_session_admit(&found, "smf-1", supi, 5, 1, None, None).await;
    *nrf.nsacfs.lock().expect("NSACFs") = vec![profile(&["north"], 1, new)];
    nrf.silent.send_replace(true);
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(resolve().await, at(old), "the one that is known");
    assert_eq!(answered(new).await, at(new));
    assert_eq!(nrf.areas().len(), 1);
    nrf.stop().await;
}

#[tokio::test]
async fn without_an_area_nothing_is_said_of_it_3008() {
    let held = PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = AmbientRestore::new(&held);
    std::env::remove_var("NSACF_URI");
    let (server, port, asked) = nsacf().await;
    let nrf = Nrf::with(vec![profile(&["south"], 1, port)]).await;
    let found = resolve_nsacf_endpoint(1, None, None).await;
    assert_eq!(found, at(port));
    let found = found.expect("an NSACF");
    let supi = "imsi-001010030080204";
    policy::nsac_pdu_session_admit(&found, "smf-1", supi, 5, 1, None, None).await;
    let increase = (Value::Null, "INCREASE".into(), json!({ "sst": 1 }));
    assert_eq!(requests(&asked), [increase]);
    assert_eq!(nrf.areas(), [None]);
    nrf.stop().await;
    server.stop().await.ok();
}
