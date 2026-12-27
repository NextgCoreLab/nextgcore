//! #3116: the `mbSmfInfo` at the NRF.

use crate::context::{MbSmfContext, PlmnId, TmgiRefusal};
use crate::n4mb_restore_test::wait;
use crate::n4mb_session_test::{create, send, tmgi, NEF};
use crate::nrf_info::{keep_up_to_date, load, Served};
use crate::{mbsmf_self, register_with_nrf, TEST_CONTEXT};
use nextgcore_sbi::context::global_context;
use nextgcore_sbi::heartbeat;
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::test_support::sbi_server_on_free_port;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex, RwLock};

fn plmn() -> PlmnId {
    PlmnId {
        mcc: "001".to_string(),
        mnc: "01".to_string(),
    }
}

fn served(yaml: &str) -> Result<Served, String> {
    let file = std::env::temp_dir().join(format!("mbsmf-3116-{}.yaml", uuid::Uuid::new_v4()));
    std::fs::write(&file, format!("mbsmf:\n  served: {yaml}\n")).unwrap();
    let served = load(file.to_str().unwrap(), &plmn());
    std::fs::remove_file(file).unwrap();
    served
}

const TMGIS: &str = "tmgi: {start: '3116A0', end: '3116a3'}";

#[test]
fn the_configuration_is_registered_3116() {
    let all = format!(
        "{{slices: [{{s_nssai: {{sst: 1}}}}, {{s_nssai: {{sst: 2, sd: 00000A}}, dnn: [tv]}}], \
          {TMGIS}, tai: [{{plmn_id: {{mcc: '001', mnc: '01'}}, \
          tac: ['000001', '000010-00001f', '0002']}}]}}"
    );
    let all = served(&all).unwrap();
    assert_eq!(all.tmgis, Some((0x3116a0, 0x3116a3)));
    let plmn = json!({ "mcc": "001", "mnc": "01" });
    let expected = json!({
        "sNssaiInfoList": {
            "1": { "sNssai": { "sst": 1, "sd": "ffffff", "wildcardSd": true },
                   "dnnInfoList": [{ "dnn": "*" }] },
            "2": { "sNssai": { "sst": 2, "sd": "00000a" }, "dnnInfoList": [{ "dnn": "tv" }] },
        },
        "tmgiRangeList": { "1": { "mbsServiceIdStart": "3116a0", "mbsServiceIdEnd": "3116a3",
                                  "plmnId": plmn } },
        "taiList": [{ "plmnId": plmn, "tac": "000001" }, { "plmnId": plmn, "tac": "0002" }],
        "taiRangeList": [{ "plmnId": plmn,
                           "tacRangeList": [{ "start": "000010", "end": "00001f" }] }],
    });
    assert_eq!(all.info(&[]), expected);

    // Nothing is configured: any slice, any area, and no TMGI range.
    assert_eq!(served("{}").unwrap().info(&[]), json!({}));
    assert_eq!(served("").unwrap(), Served::default());
    let no_file = load("/nonexistent/mbsmf.yaml", &PlmnId::default());
    assert_eq!(no_file, Ok(Served::default()));
}

#[test]
fn a_wrong_configuration_stops_the_start_3116() {
    let tai = |plmn: &str, tac: &str| format!("{{tai: [{{plmn_id: {plmn}, tac: {tac}}}]}}");
    let good = "{mcc: '001', mnc: '01'}";
    for (yaml, error) in [
        ("{slice: []}".to_string(), "unknown field `slice`"),
        (
            "{slices: [{s_nssai: {sst: 1, sd: '1'}}]}".to_string(),
            "entry 1: the sd",
        ),
        (
            "{slices: [{s_nssai: {sst: 1}, dnn: []}]}".to_string(),
            "entry 1: a DNN is empty",
        ),
        (
            "{tmgi: {start: '000002', end: '000001'}}".to_string(),
            "tmgi: start and end",
        ),
        (
            "{tmgi: {start: '1', end: '000001'}}".to_string(),
            "tmgi: start and end",
        ),
        (
            tai("{mcc: '1', mnc: '01'}", "['000001']"),
            "entry 1: the plmn_id",
        ),
        (tai(good, "[]"), "entry 1: there is no tac"),
        (tai(good, "['00001']"), "'00001' is not a TAC"),
        (tai(good, "['0001-000002']"), "is not a TAC"),
        (tai(good, "['000002-000001']"), "is not a TAC"),
    ] {
        let found = served(&yaml).unwrap_err();
        assert!(
            found.starts_with("mbsmf.served: ") && found.contains(error),
            "{found}"
        );
    }
}

/// TMGIs come from the registered range, each once. A request for more than are free gets
/// none, and changes nothing.
#[test]
fn tmgis_are_allocated_from_the_range_3116() {
    let mut ctx = MbSmfContext::new();
    ctx.set_served(served(&format!("{{{TMGIS}}}")).unwrap());
    let allocate = |count| ctx.tmgi_allocate_or_refresh(&plmn(), count, &[], 60, None, |_| true);
    let mut ids = Vec::new();
    for count in [1, 2] {
        ids.extend(allocate(count).unwrap().0);
    }
    assert_eq!(allocate(2), Err(TmgiRefusal::NoneLeft));
    ids.extend(allocate(1).unwrap().0);
    assert_eq!(allocate(1), Err(TmgiRefusal::NoneLeft));
    let mut ids: Vec<_> = ids.iter().map(|t| t.mbs_service_id).collect();
    ids.sort_unstable();
    let expected = [0xa0, 0xa1, 0xa2, 0xa3].map(|last| [0x31, 0x16, last]);
    assert_eq!(ids, expected);
}

/// A refused request leaves the expiry of the TMGIs that it wants refreshed, and takes none.
/// A request that only refreshes needs no free TMGI.
#[test]
fn a_refused_allocate_changes_nothing_3116() {
    let mut ctx = MbSmfContext::new();
    ctx.set_served(served(&format!("{{{TMGIS}}}")).unwrap());
    let ask = |count, refresh: &[_], ttl| {
        ctx.tmgi_allocate_or_refresh(&plmn(), count, refresh, ttl, None, |_| true)
    };
    let expiry = |tmgi| ctx.tmgi_expiry_of(tmgi).unwrap();
    let (held, before) = ask(3, &[], 60).unwrap();

    // One is free, and two are asked for.
    assert_eq!(ask(2, &held, 6000), Err(TmgiRefusal::NoneLeft));
    assert_eq!(ctx.tmgi_count(), 3);
    assert!(held.iter().all(|t| expiry(t) == before));

    // The one is still free. With none left, a refresh works.
    assert_eq!(ask(1, &[], 60).unwrap().0.len(), 1);
    let (refreshed, after) = ask(0, &held, 6000).unwrap();
    assert_eq!(refreshed, held);
    assert!(after > before + 5000 && held.iter().all(|t| expiry(t) == after));
}

/// An expired TMGI that a request wants refreshed is not given out as a fresh one by the same
/// request: the answer would have it twice.
#[test]
fn an_expired_tmgi_is_not_both_fresh_and_refreshed_3116() {
    let mut ctx = MbSmfContext::new();
    let one = "{tmgi: {start: '3116a0', end: '3116a0'}}";
    ctx.set_served(served(one).unwrap());
    let ask =
        |refresh: &[_], ttl| ctx.tmgi_allocate_or_refresh(&plmn(), 1, refresh, ttl, None, |_| true);
    let (expired, _) = ask(&[], 0).unwrap();
    assert_eq!(ask(&expired, 60), Err(TmgiRefusal::NoneLeft));
    assert_eq!(ask(&[], 60).unwrap().0, expired);
}

/// Through the registration and the SBI handler: the profile has the `mbSmfInfo`, and the
/// create and the release of a multicast session are one NFUpdate each, sent again when the
/// NRF fails. A broadcast session, and one in the TMGI range, are none.
#[tokio::test]
async fn the_nrf_is_told_of_multicast_sessions_3116() {
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    let received: Arc<Mutex<Vec<(String, Value)>>> = Arc::default();
    let log = received.clone();
    let next = Arc::new(AtomicU16::new(204));
    let answer = next.clone();
    let (_nrf, nrf) = sbi_server_on_free_port(move |r: SbiRequest| {
        let status = match r.header.method.as_str() {
            "PUT" => 201,
            "PATCH" => answer.swap(204, Ordering::SeqCst),
            _ => 404,
        };
        if status != 404 {
            let body = serde_json::from_str(r.http.content.as_deref().unwrap()).unwrap();
            log.lock().unwrap().push((r.header.method, body));
        }
        async move { SbiResponse::with_status(status) }
    })
    .await;
    global_context().set_nrf_uri(format!("http://{nrf}")).await;

    let mut ctx = MbSmfContext::new();
    ctx.set_served(served(&format!("{{{TMGIS}}}")).unwrap());
    let test = async {
        let id = "dddddddd-3116-4000-8000-0000000000d4";
        register_with_nrf(id, 7812, "127.0.0.1", nextgcore_sbi::types::UriScheme::Http)
            .await
            .unwrap();
        heartbeat::set_registered_nf_instance_id(id);
        let range = mbsmf_self().read().unwrap().served().info(&[]);
        assert_eq!(received.lock().unwrap()[0].1["mbSmfInfo"], range);

        let updates = || received.lock().unwrap()[1..].to_vec();
        let with = |list: Value| {
            let mut info = range.clone();
            info["mbsSessionList"] = list;
            info
        };
        let patch = |info: &Value| {
            let op = json!([{ "op": "add", "path": "/mbSmfInfo", "value": info }]);
            ("PATCH".to_string(), op)
        };
        let drive = async {
            assert_eq!(create("311601", "BROADCAST", json!({})).await.status, 201);
            assert_eq!(create("3116a1", "MULTICAST", json!({})).await.status, 201);
            let rsp = create("311602", "MULTICAST", json!({})).await;
            assert_eq!(rsp.status, 201, "{:?}", rsp.http.content);
            let session = rsp.http.get_header("location").unwrap().to_string();
            wait(|| !updates().is_empty()).await;
            let own = json!({ "mbsSessionId": { "tmgi": tmgi("311602") } });
            let there = with(json!({ "001-01-311602": own }));
            assert_eq!(updates(), [patch(&there)]);
            let recorded = || heartbeat::registered_profile().unwrap()["mbSmfInfo"].clone();
            assert_eq!(recorded(), there, "for a registration after a 404");

            next.store(500, Ordering::SeqCst);
            assert_eq!(send(SbiRequest::delete(session), NEF).await.status, 204);
            wait(|| updates().len() >= 3).await;
            assert_eq!(updates()[1..], [patch(&range), patch(&range)]);
            assert_eq!(recorded(), range);
        };
        tokio::select! {
            () = keep_up_to_date() => unreachable!(),
            () = drive => {}
        }
    };
    TEST_CONTEXT.scope(Arc::new(RwLock::new(ctx)), test).await;
    heartbeat::clear_registered_nf_instance_id();
    heartbeat::clear_registered_profile();
}

/// A session in the TMGI range is found by the range, and by its SSM only when it is listed.
#[tokio::test]
async fn a_session_with_an_ssm_is_listed_3116() {
    let mut ctx = MbSmfContext::new();
    ctx.set_served(served(&format!("{{{TMGIS}}}")).unwrap());
    let test = async {
        let ssm = json!({ "sourceIpAddr": { "ipv4Addr": "192.0.2.1" },
                          "destIpAddr": { "ipv4Addr": "232.1.1.1" } });
        let more = json!({ "mbsSessionId": { "tmgi": tmgi("3116a1"), "ssm": ssm } });
        assert_eq!(create("3116a1", "MULTICAST", more).await.status, 201);
        let listed = &crate::nrf_info::current()["mbsSessionList"]["001-01-3116a1"];
        assert_eq!(listed["mbsSessionId"]["ssm"], ssm);
    };
    TEST_CONTEXT.scope(Arc::new(RwLock::new(ctx)), test).await;
}
