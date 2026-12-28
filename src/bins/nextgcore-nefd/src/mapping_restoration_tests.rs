//! #3675: the NEF stores its UE ID mappings at the UDR again after a data loss there.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU16, AtomicUsize, Ordering::SeqCst};
use std::sync::Arc;

use nextgcore_sbi::context::global_context;
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::server::SbiServer;
use nextgcore_sbi::test_support::sbi_server_on_free_port;
use serde_json::json;

use super::*;
use crate::nef_sbi_request_handler;
use crate::tests::{block_on, lock_globals, reset_context, set_producers};

const OF_THE_UDR: &str = "Nudr_DataRepository_restorationNotification; apiversion=2";
const OF_THE_UDM: &str = "Nudm_UECM_dataRestorationNotification";
const STORED_AT: i64 = 1_700_000_000;

/// A UDR that holds each mapping 1:1, as udrd does. It answers `status` when that is not 0.
struct Udr {
    server: SbiServer,
    held: Arc<Mutex<BTreeMap<String, Value>>>,
    puts: Arc<AtomicUsize>,
    status: Arc<AtomicU16>,
}

async fn udr() -> Udr {
    let held = Arc::<Mutex<BTreeMap<String, Value>>>::default();
    let (puts, status) = (Arc::<AtomicUsize>::default(), Arc::<AtomicU16>::default());
    let (docs, count, answer) = (held.clone(), puts.clone(), status.clone());
    let (server, addr) = sbi_server_on_free_port(move |req: SbiRequest| {
        let put = |req: &SbiRequest| {
            let base = "/nudr-dr/v2/application-data/ueid-mappings/";
            let id = req.header.uri.strip_prefix(base)?.to_string();
            let body: Value = serde_json::from_str(req.http.content.as_deref()?).ok()?;
            Some((id, body)).filter(|_| req.header.method == "PUT")
        };
        let status = match (put(&req), answer.load(SeqCst)) {
            (None, _) => 404,
            (Some((id, body)), 0) => {
                let mut docs = docs.lock().unwrap();
                let same =
                    |a: &Value, m: &str| a["rsUeIdMappingInfo"][m] == body["rsUeIdMappingInfo"][m];
                let mut others = docs.iter().filter(|(other, _)| **other != id);
                if others.any(|(_, doc)| same(doc, "appLayerId") || same(doc, "gpsi")) {
                    403
                } else {
                    docs.insert(id, body);
                    201
                }
            }
            (Some(_), status) => status,
        };
        count.fetch_add(1, SeqCst);
        async move { SbiResponse::with_status(status) }
    })
    .await;
    let uri = format!("http://127.0.0.1:{}", addr.port());
    nef_self().write().unwrap().set_udr_uri(Some(uri));
    Udr {
        server,
        held,
        puts,
        status,
    }
}

impl Udr {
    /// The IDs of the mappings that it has, after which it has none.
    fn lose(&self) -> Vec<String> {
        std::mem::take(&mut *self.held.lock().unwrap())
            .into_keys()
            .collect()
    }

    fn has(&self, id: &str) -> Option<Value> {
        self.held.lock().unwrap().get(id).cloned()
    }
}

fn info(app: &str, n: u32) -> Value {
    json!({ "rsUeIdMappingInfo": { "appLayerId": app, "gpsi": format!("msisdn-49170{n:04}") } })
}

/// A provisioning at the NEF only.
fn hold(id: &str, info: Value) {
    let mapping = NefUeIdProvisioning {
        id: id.to_string(),
        af_id: "af1".to_string(),
        owner_id: None,
        info,
        synchronized_at: Some(STORED_AT),
    };
    let nef = nef_self();
    let nef = nef.read().unwrap();
    nef.ueid_provisioning_put(mapping).expect("room");
}

fn synchronized_at(id: &str) -> Option<i64> {
    let nef = nef_self();
    let nef = nef.read().unwrap();
    nef.ueid_provisioning_find(id).unwrap().synchronized_at
}

async fn tell(callback: &str, body: Value) -> u16 {
    let uri = crate::udm_restoration::subscribed(json!({}));
    let uri = &uri["defaultNotificationSubscriptions"][0]["callbackUri"];
    let path = uri.as_str().unwrap().split(":7817").nth(1).unwrap();
    let request = SbiRequest::post(path)
        .with_header("3gpp-sbi-callback", callback)
        .with_json_body(&body)
        .unwrap();
    nef_sbi_request_handler(request).await.status
}

async fn until(what: &str, is_so: impl Fn() -> bool) {
    for _ in 0..3000 {
        if is_so() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("not in time: {what}");
}

/// What a notification with `loss` starts, until all is done.
async fn restored_after(loss: Value) {
    begin(Loss::of(loss).unwrap()).await;
    assert!(!run().running);
}

fn counts() -> (u64, u64) {
    let run = run();
    (run.restored, run.given_up)
}

fn with_nef<F: std::future::Future<Output = ()>>(test: impl FnOnce() -> F) {
    let _guard = lock_globals();
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    udm_restoration::start_at_once_for_test();
    reset_context();
    set_producers(None, None);
    block_on(test());
    nef_self().write().unwrap().set_udr_uri(None);
    reset_context();
}

/// The mappings that the notification is about go to the UDR again, and no others.
#[test]
fn the_affected_mappings_are_stored_again_3675() {
    with_nef(|| async {
        let udr = udr().await;
        hold("a", info("app-a", 1));
        hold("b", info("app-b", 2));
        hold("c", info("app-c", 9));

        // The UDM's notification is about the event subscriptions.
        assert_eq!(tell(OF_THE_UDM, json!({})).await, 204);
        let digits = |n: u32| format!("49170{n:04}");
        let of_the_first = json!([{ "start": digits(1), "end": digits(5) }]);
        let of_nobody = json!([{ "start": "1", "end": "2" }]);
        // The SUPI of a mapping is not known, so it does not exclude it.
        let supis = json!([{ "pattern": "^imsi-00101$" }]);
        restored_after(json!({ "gpsiRanges": of_the_first, "supiRanges": supis })).await;
        assert_eq!(udr.has("a"), Some(info("app-a", 1)));
        assert_eq!(udr.lose(), ["a", "b"]);
        assert_eq!(udr.puts.load(SeqCst), 2);
        assert!(synchronized_at("a") > Some(STORED_AT));
        assert_eq!(synchronized_at("c"), Some(STORED_AT));

        // The UDR with the data of any UE.
        restored_after(json!({ "gpsiRanges": of_nobody, "anyUeInd": true })).await;
        assert_eq!(udr.lose(), ["a", "b", "c"]);
        restored_after(json!({ "gpsiRanges": of_nobody, "anyUeInd": false })).await;
        assert!(udr.lose().is_empty());

        // What was stored before the last replication is not lost.
        hold("c", info("app-c", 9));
        restored_after(json!({ "lastReplicationTime": "2024-01-01T00:00:00Z" })).await;
        assert_eq!(udr.lose(), ["a", "b"]);
        // What was stored after the recovery neither, unless the subscribers move to another UDR.
        let mut recovered = json!({ "recoveryTime": "2023-01-01T00:00:00Z" });
        restored_after(recovered.clone()).await;
        assert!(udr.lose().is_empty());
        recovered["udrRediscoveryInd"] = true.into();
        restored_after(recovered.clone()).await;
        assert_eq!(udr.lose(), ["a", "b", "c"]);
        recovered["noResynchronizationRequired"] = true.into();
        restored_after(recovered).await;
        assert!(udr.lose().is_empty());

        for ranges in ["supiRanges", "gpsiRanges"] {
            assert_eq!(tell(OF_THE_UDR, json!({ ranges: 1 })).await, 400);
        }
        udr.server.stop().await.ok();
    });
}

/// A mapping that took the place of a lost one stays. An older state of a mapping of this NEF
/// is replaced first, and then no longer in the way.
#[test]
fn another_mapping_is_not_replaced_3675() {
    with_nef(|| async {
        let udr = udr().await;
        let before = counts();
        hold("a", info("app-a", 1));
        hold("b", info("app-b", 2));
        let other = info("app-a", 7);
        let held = |id: &str, info: &Value| {
            let mut held = udr.held.lock().unwrap();
            held.insert(id.to_string(), info.clone());
        };
        held("other", &other);
        restored_after(json!({})).await;
        assert_eq!(udr.has("other"), Some(other));
        assert_eq!(udr.lose(), ["b", "other"]);
        assert_eq!(counts(), (before.0 + 1, before.1 + 1));

        // Both orders: one of them meets the old state of the other mapping.
        for (moved, new) in [("a", "b"), ("b", "a")] {
            hold(moved, info("app-new", 3));
            hold(new, info("app-old", 4));
            held(moved, &info("app-old", 3));
            restored_after(json!({})).await;
            assert_eq!(udr.has(moved), Some(info("app-new", 3)));
            assert_eq!(udr.has(new), Some(info("app-old", 4)));
            udr.lose();
        }
        assert_eq!(counts(), (before.0 + 5, before.1 + 1));
        udr.server.stop().await.ok();
    });
}

/// The mappings wait for a UDR that does not take them. Then each is stored as it is by then.
#[test]
fn a_mapping_is_stored_as_it_is_then_3675() {
    with_nef(|| async {
        let udr = udr().await;
        udr.status.store(503, SeqCst);
        for (n, id) in [(1, "a"), (2, "b"), (3, "c")] {
            hold(id, info(&format!("app-{id}"), n));
        }
        assert_eq!(tell(OF_THE_UDR, json!({})).await, 204);
        until("the first try", || udr.puts.load(SeqCst) == 1).await;
        until("the pause", || !run().sending).await;
        // Another notification adds nothing twice.
        assert_eq!(tell(OF_THE_UDR, json!({})).await, 204);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(run().count(), 3);
        assert_eq!(udr.puts.load(SeqCst), 1, "one run at a time");

        nef_self().read().unwrap().ueid_provisioning_remove("a");
        hold("b", info("app-changed", 2));
        udr.status.store(0, SeqCst);
        until("the end of the run", || !run().running).await;
        assert_eq!(udr.has("b"), Some(info("app-changed", 2)));
        assert_eq!(udr.lose(), ["b", "c"], "the deleted one does not come back");
        udr.server.stop().await.ok();
    });
}

/// The turns, when another loss is told while a mapping is sent or refused.
#[test]
fn each_mapping_has_one_turn_for_each_loss_3675() {
    let usual = Duration::from_millis(20);
    let (a, b) = (|| "a".to_string(), || "b".to_string());
    let mut run = Run::new();
    run.add(a());
    assert_eq!((run.next(), run.count()), (Some(a()), 1));
    run.add(a());
    assert_eq!(run.note(a(), Again::Refused, usual), usual);
    assert_eq!(run.count(), 1);
    assert_eq!(run.next(), Some(a()));
    run.note(a(), Again::Refused, usual);
    run.add(a());
    assert_eq!(run.count(), 1);

    // One that failed goes behind the others.
    run.add(b());
    let mut waits = Vec::new();
    for expected in [a(), b()].into_iter().cycle().take(8) {
        assert_eq!(run.next(), Some(expected.clone()));
        assert_eq!(run.count(), 2);
        let wait = run.note(expected, Again::Failed(String::new()), usual);
        waits.push(wait.as_secs());
    }
    assert_eq!(waits, [1, 2, 4, 8, 16, 32, 60, 60]);
    assert_eq!(run.next(), Some(a()));
    assert_eq!(run.note(a(), Again::Gone, usual), usual);
    assert_eq!(run.next(), Some(b()));
    let wait = run.note(b(), Again::Failed(String::new()), usual);
    assert_eq!(wait, FIRST_PAUSE);
    assert_eq!(run.next(), Some(b()));
    run.note(b(), Again::Stored, usual);
    assert_eq!((run.next(), run.count()), (None, 0));
    assert_eq!((run.restored, run.given_up), (1, 0));
}

/// "UDR rediscovery is required due to subscriber reallocation in a different UDR group".
#[test]
fn another_udr_group_is_looked_for_3675() {
    with_nef(|| async {
        let searches = Arc::<Mutex<Vec<String>>>::default();
        let seen = searches.clone();
        let (nrf, addr) = sbi_server_on_free_port(move |req: SbiRequest| {
            let of = req.http.get_param("target-nf-type").cloned();
            seen.lock().unwrap().extend(of);
            async { SbiResponse::with_status(200).with_body("{}", "application/json") }
        })
        .await;
        let sbi = global_context();
        let before = sbi.get_nrf_uri().await;
        sbi.set_nrf_uri(format!("http://127.0.0.1:{}", addr.port()))
            .await;
        for (moves, expected) in [(false, 0), (true, 1)] {
            restored_after(json!({ "udrRediscoveryInd": moves })).await;
            assert_eq!(*searches.lock().unwrap(), vec!["UDR"; expected]);
        }
        match before {
            Some(before) => sbi.set_nrf_uri(before).await,
            None => sbi.clear_nrf_uri().await,
        }
        nrf.stop().await.ok();
    });
}

#[test]
fn the_metrics_name_each_result_3675() {
    let _guard = lock_globals();
    let (restored, given_up) = counts();
    let mut out = String::new();
    render(&mut out);
    for line in [
        "nef_udr_restoration_waiting_mappings 0".to_string(),
        format!("nef_udr_restoration_mappings_total{{result=\"restored\"}} {restored}"),
        format!("nef_udr_restoration_mappings_total{{result=\"given_up\"}} {given_up}"),
    ] {
        assert!(out.lines().any(|l| l == line), "{line}\n{out}");
    }
}
