//! #3321: the data subscription of a consumer that another DCCF transfers to this one.

use super::*;
use crate::context::{dccf_context_get_subscription, DccfSubscription};
use crate::state;
use nextgcore_sbi::owner_binding::seed_nf_type_for_test;
use nextgcore_sbi::types::NfType;

const TRANSFER: &str = "/ndccf-datamanagement/v1/transfer-data-sub";
const SOURCE: &str = "33213321-0000-4000-8000-0000000000d1";
const OTHER_DCCF: &str = "33213321-0000-4000-8000-0000000000d2";
const FIRST: &str = "33213321-0000-4000-8000-0000000000a1";
const SECOND: &str = "33213321-0000-4000-8000-0000000000a2";
const UNKNOWN: &str = "33213321-0000-4000-8000-0000000000e1";

fn with_dccfs<F, Fut>(test: F)
where
    F: FnOnce(Network) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    seed_nf_type_for_test(SOURCE, NfType::Dccf);
    seed_nf_type_for_test(OTHER_DCCF, NfType::Dccf);
    seed_nf_type_for_test(FIRST, NfType::Nwdaf);
    seed_nf_type_for_test(SECOND, NfType::Nwdaf);
    with_network(&[("amf-1", "AMF"), ("smf-1", "SMF")], test);
}

fn data(corr: &str, supi: &str) -> Value {
    json!({
        "dataNotifCorrId": corr, "dataNotifUri": "http://127.0.0.1:9/cb",
        "dataSub": {"amfDataSub": {"eventList": [{"type": "LOCATION_REPORT"}], "supi": supi}}
    })
}

/// Transfer `body` as `SOURCE` does: the answer, and the path of the new subscription.
async fn transferred(body: Value) -> (Value, String) {
    let resp = call_as(SOURCE, SbiRequest::post(TRANSFER), Some(body)).await;
    assert_eq!(resp.status, 200, "{:?}", resp.http.content);
    let answer: Value = serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
    let uri = answer["newSubscriptionUri"].as_str().unwrap();
    let path = uri.strip_prefix("http://dccf").expect("the own address");
    assert!(path.starts_with(&format!("{}/", Collection::Data.path())));
    (answer.clone(), path.to_string())
}

async fn put(nf: &str, path: &str, body: Value) -> u16 {
    call_as(nf, SbiRequest::put(path), Some(body)).await.status
}

async fn delete(nf: &str, path: &str) -> u16 {
    call_as(nf, SbiRequest::delete(path), None).await.status
}

fn id_of(path: &str) -> &str {
    path.rsplit('/').next().unwrap()
}

fn stored(path: &str) -> DccfSubscription {
    dccf_context_get_subscription(id_of(path)).expect("it is stored")
}

#[test]
fn a_transferred_subscription_belongs_to_its_first_user_3321() {
    with_dccfs(|network| async move {
        let (server, uri, got) = consumer().await;
        let mut body = data("c", "imsi-1");
        body["dataNotifUri"] = json!(uri);
        body["suppFeat"] = json!("48");
        let (answer, path) = transferred(body.clone()).await;
        assert_eq!(answer["suppFeat"], "48");
        let sent = network.subscribed()[0]["subscription"].clone();
        assert!(!sent.to_string().contains(id_of(&path)), "only for two");

        // The data goes to the consumer, whoever it is.
        let report = json!({"reportList": [{"type": "LOCATION_REPORT"}]});
        assert_eq!(notify(&sent["eventNotifyUri"], report).await, 204);
        assert!(eventually(|| got.lock().unwrap().len() == 1).await);
        assert_eq!(got.lock().unwrap()[0]["dataNotifCorrId"], "c");

        // No DCCF, and nobody whose type is not known.
        for nf in [SOURCE, OTHER_DCCF, UNKNOWN] {
            assert_eq!(put(nf, &path, body.clone()).await, 403, "{nf}");
        }
        for nf in [OTHER_DCCF, UNKNOWN] {
            assert_eq!(delete(nf, &path).await, 403, "{nf}");
        }
        assert_eq!(stored(&path).transferred_by.as_deref(), Some(SOURCE));

        assert_eq!(put(FIRST, &path, body.clone()).await, 200);
        assert_eq!(stored(&path).owner.as_deref(), Some(FIRST));
        for nf in [SOURCE, OTHER_DCCF, SECOND, UNKNOWN] {
            assert_eq!(put(nf, &path, body.clone()).await, 403, "{nf}");
            assert_eq!(delete(nf, &path).await, 403, "{nf}");
        }
        assert_eq!(delete(FIRST, &path).await, 204);
        assert_eq!(network.deleted().len(), 1);
        server.stop().await.ok();
    });
}

#[test]
fn an_unused_subscription_can_be_deleted_by_two_3321() {
    with_dccfs(|network| async move {
        for (n, nf) in [SOURCE, FIRST].into_iter().enumerate() {
            let (answer, path) = transferred(data("c", "imsi-1")).await;
            assert_eq!(answer.get("suppFeat"), None);
            assert_eq!(delete(nf, &path).await, 204);
            assert_eq!(delete(nf, &path).await, 404);
            assert_eq!(network.deleted().len(), n + 1);
        }
    });
}

/// An update that is refused, by this DCCF or by the source of the data, makes no owner.
#[test]
fn a_refused_update_makes_no_owner_3321() {
    with_dccfs(|_network| async move {
        let (_, path) = transferred(data("c", "imsi-1")).await;
        assert_eq!(put(FIRST, &path, json!({"dataSub": {}})).await, 400);
        let mut elsewhere = data("c", "imsi-1");
        elsewhere["targetNfId"] = json!("amf-2");
        assert_ne!(put(FIRST, &path, elsewhere).await, 200);
        let held = stored(&path);
        assert_eq!(
            (held.owner, held.transferred_by.as_deref()),
            (None, Some(SOURCE))
        );
        assert_eq!(put(SECOND, &path, data("c", "imsi-1")).await, 200);
        assert_eq!(stored(&path).owner.as_deref(), Some(SECOND));
    });
}

/// Of those that use it at the same time one wins.
#[test]
fn only_one_becomes_the_owner_3321() {
    with_dccfs(|network| async move {
        let (_, path) = transferred(data("c", "imsi-1")).await;
        network.state().delay = Duration::from_millis(200);
        let slow = {
            let path = path.clone();
            tokio::spawn(async move { put(FIRST, &path, data("c", "imsi-2")).await })
        };
        assert!(eventually(|| network.subscribed().len() == 2).await);
        // The first one is being served. The other one asks for the data that is there.
        assert_eq!(put(SECOND, &path, data("c", "imsi-1")).await, 200);
        assert_eq!(slow.await.unwrap(), 403);
        assert_eq!(stored(&path).owner.as_deref(), Some(SECOND));

        // What was allowed before there was an owner is not after it.
        let (_, path) = transferred(data("d", "imsi-3")).await;
        let seen = stored(&path);
        assert_eq!(put(FIRST, &path, data("d", "imsi-3")).await, 200);
        let late = context::dccf_context_remove_held(&seen);
        assert_eq!(late, context::Replacement::Taken);
        assert_eq!(stored(&path).owner.as_deref(), Some(FIRST));
    });
}

#[test]
fn a_transfer_is_checked_as_a_create_3321() {
    with_dccfs(|network| async move {
        let post = |nf: &'static str, body: Value| async move {
            call_as(nf, SbiRequest::post(TRANSFER), Some(body)).await
        };
        for nf in [FIRST, UNKNOWN] {
            assert_eq!(post(nf, data("c", "imsi-1")).await.status, 403, "{nf}");
        }
        let with = |name: &str, value: Value| {
            let mut body = data("c", "imsi-1");
            body[name] = value;
            body
        };
        for (body, status) in [
            (with("dataNotifUri", json!("ftp://c/cb")), 400),
            (with("dataNotifCorrId", json!(null)), 400),
            (with("storeInd", json!(true)), 501),
            (with("timePeriod", window(-120, -60)), 501),
            (with("dataSub", json!({"nrfDataSub": {}})), 501),
        ] {
            let resp = post(SOURCE, body.clone()).await;
            assert_eq!(resp.status, status, "{body}");
        }
        assert!(network.subscribed().is_empty());
        assert!(dccf_context_subscription_ids().is_empty());
        let get = call_as(SOURCE, SbiRequest::get(TRANSFER), None).await;
        assert_eq!(get.status, 405);

        // One that runs since long goes on.
        let (_, path) = transferred(with("timePeriod", window(-7200, 60))).await;
        let kept = with("timePeriod", window(-7200, 90));
        assert_ne!(put(FIRST, &path, kept).await, 403);

        coordination::set_coordination_for_test(None);
        let resp = post(SOURCE, data("c", "imsi-1")).await;
        assert_eq!(resp.status, 501);
    });
}

/// The first reports are for the consumer, not for the DCCF that asks.
#[test]
fn the_first_reports_go_to_the_consumer_3321() {
    with_dccfs(|network| async move {
        let (server, uri, got) = consumer().await;
        let reports = json!([{"event": "PDU_SES_EST", "timeStamp": "now"}]);
        network.state().reports = json!({ "eventNotifs": reports });
        let mut body = data("s", "imsi-1");
        body["dataNotifUri"] = json!(uri);
        body["dataSub"] = json!({"smfDataSub": {
            "eventSubs": [{"event": "PDU_SES_EST"}], "ImmeRep": true
        }});
        let (answer, _) = transferred(body.clone()).await;
        assert_eq!(answer.as_object().unwrap().len(), 1);
        assert!(eventually(|| !got.lock().unwrap().is_empty()).await);
        let want = json!({"smfEventNotifs": [{"notifId": "s", "eventNotifs": reports}]});
        assert_eq!(got.lock().unwrap()[0]["dataNotif"], want);

        body["dataSub"] = data("s", "imsi-1")["dataSub"].clone();
        body["dataSub"]["amfDataSub"]["eventList"][0]["immediateFlag"] = json!(true);
        let reports = json!([{"type": "LOCATION_REPORT", "supi": "imsi-1"}]);
        network.state().reports = json!({ "reportList": reports });
        transferred(body.clone()).await;
        assert!(eventually(|| got.lock().unwrap().len() == 2).await);
        let want = json!({"amfEventNotifs": [{"reportList": reports}]});
        assert_eq!(got.lock().unwrap()[1]["dataNotif"], want);

        // Not yet asked for.
        body["timePeriod"] = window(60, 120);
        transferred(body).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(got.lock().unwrap().len(), 2);
        server.stop().await.ok();
    });
}

/// Whom it belongs to is kept over a restart, before and after its first use.
#[test]
fn a_transferred_subscription_goes_on_after_a_restart_3321() {
    with_dccfs(|_network| async move {
        let path = state_tests::new_file();
        state::attach(path.clone()).unwrap();
        let (_, used) = transferred(data("c", "imsi-1")).await;
        let (_, unused) = transferred(data("d", "imsi-1")).await;
        assert_eq!(put(FIRST, &used, data("c", "imsi-1")).await, 200);
        state_tests::restarted_with(&path);
        assert_eq!(delete(SOURCE, &used).await, 403);
        assert_eq!(delete(OTHER_DCCF, &unused).await, 403);
        assert_eq!(delete(SOURCE, &unused).await, 204);
        assert_eq!(delete(FIRST, &used).await, 204);
        state_tests::remove(&path);
    });
}

/// The ID is in no log line of this DCCF.
#[test]
fn no_log_line_has_the_id_of_a_subscription_3321() {
    let id = "0123-abcd";
    assert_eq!(context::log_id(id), context::log_id(id));
    assert_ne!(context::log_id(id), context::log_id("0123-abce"));
    assert_eq!(context::log_id(id).len(), 9);
    assert!(!context::log_id(id).contains("0123"));
    let mut lines = 0;
    for source in [
        include_str!("main.rs"),
        include_str!("transfer.rs"),
        include_str!("context.rs"),
        include_str!("coordination.rs"),
        include_str!("consent.rs"),
        include_str!("state.rs"),
    ] {
        for line in source.split("log::").skip(1) {
            let line = line.split(");\n").next().unwrap();
            let line = line
                .replace("log_id(&sub_id)", "")
                .replace("log_id(sub_id)", "");
            let line = line.replace("log_id(&sub.id)", "");
            for name in ["sub_id", "sub.id", "consumer_id", "stored.id"] {
                assert!(!line.contains(name), "{line}");
            }
            lines += 1;
        }
    }
    assert!(lines > 20, "{lines}");
}
