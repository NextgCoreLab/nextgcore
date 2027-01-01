//! #3628: the NEF gives a UDM its subscriptions again after a data loss at the UDR.

use std::sync::atomic::{AtomicU16, Ordering::SeqCst};
use std::time::Duration;

use nextgcore_sbi::context::{global_context, NfInstance, NfService};
use nextgcore_sbi::server::SbiServer;
use nextgcore_sbi::types::SbiServiceType;
use serde_json::json;

use super::*;
use crate::context::AfTarget;
use crate::tests::{block_on, lock_globals, reset_context, set_producers, Seen2102};
use crate::{nef_sbi_request_handler, southbound_reconcile, NorthboundApi};

fn supi(n: u32) -> String {
    format!("imsi-0010100036280{n:02}")
}

/// A UDM that answers a subscribe with `status`, after `delay`. A new subscription has the ID
/// `new`, or the one that the request names.
struct Udm {
    server: SbiServer,
    uri: String,
    port: u16,
    seen: Seen2102,
    status: Arc<AtomicU16>,
}

async fn udm(delay: Duration, new: Option<&'static str>) -> Udm {
    let (seen, status) = (Seen2102::default(), Arc::new(AtomicU16::new(201)));
    let (sink, answer) = (seen.clone(), status.clone());
    let (server, addr) =
        nextgcore_sbi::test_support::sbi_server_on_free_port(move |req: SbiRequest| {
            let (sink, status) = (sink.clone(), answer.load(SeqCst));
            async move {
                let body = req.http.content.as_deref().unwrap_or("null");
                let body: Value = serde_json::from_str(body).unwrap();
                let (method, path) = (req.header.method.clone(), req.header.uri.clone());
                sink.lock()
                    .unwrap()
                    .push((method.clone(), path.clone(), body.clone()));
                if method == "PATCH" && status == 404 {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    return SbiResponse::with_status(404);
                }
                if method != "POST" {
                    return SbiResponse::with_status(204);
                }
                tokio::time::sleep(delay).await;
                if status != 201 {
                    return SbiResponse::with_status(status);
                }
                let id = new.or(body["subscriptionId"].as_str()).unwrap();
                SbiResponse::with_status(201)
                    .with_header("location", format!("{path}/{id}"))
                    .with_json_body(&json!({ "eeSubscription": body }))
                    .unwrap()
            }
        })
        .await;
    Udm {
        server,
        uri: format!("http://127.0.0.1:{}", addr.port()),
        port: addr.port(),
        seen,
        status,
    }
}

impl Udm {
    /// The requests since the last call.
    fn took(&self) -> Vec<(String, String, Value)> {
        std::mem::take(&mut *self.seen.lock().unwrap())
    }

    /// The method and path of these.
    fn calls(&self) -> Vec<String> {
        let calls = self.took().into_iter();
        let mut calls: Vec<String> = calls.map(|(m, path, _)| format!("{m} {path}")).collect();
        calls.sort();
        calls
    }

    async fn list(&self, id: &str) {
        let mut service = NfService::new("nudm-ee", SbiServiceType::NudmEe);
        service.ip_addresses = vec!["127.0.0.1".to_string()];
        service.port = self.port;
        let mut udm = NfInstance::new(id, NfType::Udm);
        udm.services.push(service);
        global_context().add_nf_instance(udm).await;
    }
}

fn path(n: u32) -> String {
    format!("/nudm-ee/v1/{}/ee-subscriptions", supi(n))
}

/// A subscription for UE `n`, live at `producer` as `old-{n}`.
fn add(n: u32, producer: SouthboundProducer, base: Option<&str>) -> NefMonitoringSubscription {
    let mut sub = NefMonitoringSubscription::new(
        "af1",
        "LOSS_OF_CONNECTIVITY",
        "http://127.0.0.1:1/af",
        "{}",
    )
    .with_northbound_api(NorthboundApi::T8MonitoringEvent)
    .with_af_target(Some(AfTarget::Msisdn(format!("4917036280{n:02}"))));
    sub.southbound = Some(SouthboundRef {
        producer,
        subscription_id: format!("old-{n}"),
        delete_path: format!("{}/old-{n}", path(n)),
        producer_base: base.map(str::to_string),
        producer_id: None,
    });
    sub.southbound_expiry = Some(now_unix_secs() + 10);
    sub.synchronized_at = Some(1_700_000_000);
    let nef = nef_self();
    let nef = nef.read().unwrap();
    nef.subscription_insert(sub.clone()).expect("room");
    sub
}

fn stored(sub: &NefMonitoringSubscription) -> Option<NefMonitoringSubscription> {
    nef_self().read().unwrap().subscription_find(&sub.id)
}

fn change(sub: &NefMonitoringSubscription, change: impl FnOnce(&mut NefMonitoringSubscription)) {
    let mut now = stored(sub).unwrap();
    change(&mut now);
    let nef = nef_self();
    let nef = nef.read().unwrap();
    nef.subscription_remove(&sub.id);
    nef.subscription_insert(now).expect("room");
}

fn leg_id(sub: &NefMonitoringSubscription) -> String {
    stored(sub).unwrap().southbound.unwrap().subscription_id
}

async fn tell_at(token: &str, callback: &str, body: &str) -> u16 {
    let uri = format!("/nnef-eventexposure/v1/notify/{CALLBACK_SEGMENT}/{token}");
    let request = SbiRequest::post(uri)
        .with_header("3gpp-sbi-callback", callback)
        .with_body(body, "application/json");
    nef_sbi_request_handler(request).await.status
}

const OF_THE_UDM: &str = "Nudm_UECM_dataRestorationNotification";

async fn tell(body: Value) -> u16 {
    tell_at(TOKEN.as_str(), OF_THE_UDM, &body.to_string()).await
}

/// Of the UEs `from` to `to`.
fn lost(from: u32, to: u32) -> Value {
    let digits = |n| supi(n)[5..].to_string();
    json!({ "supiRanges": [{ "start": digits(from), "end": digits(to) }] })
}

/// Until nothing waits, and what follows is done too.
async fn settled() {
    tokio::time::sleep(Duration::from_millis(100)).await;
    for _ in 0..1500 {
        if RUN.counts().waiting == 0 {
            tokio::time::sleep(Duration::from_millis(200)).await;
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the restoration did not end");
}

fn with_nef<F: std::future::Future<Output = ()>>(test: impl FnOnce() -> F) {
    let _guard = lock_globals();
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    start_at_once_for_test();
    southbound_reconcile::clear_for_test();
    reset_context();
    block_on(test());
    southbound_reconcile::clear_for_test();
    reset_context();
}

/// The subscriptions of the named UEs at a UDM are made again, and no others: with the
/// callback, the limits and the ID that they have.
#[test]
fn the_affected_subscriptions_are_made_again_3628() {
    with_nef(|| async {
        let udm = udm(Duration::ZERO, None).await;
        set_producers(None, Some(&udm.uri));
        let inside = add(1, SouthboundProducer::Udm, Some(&udm.uri));
        let outside = add(5, SouthboundProducer::Udm, Some(&udm.uri));
        add(2, SouthboundProducer::Amf, Some(&udm.uri));
        change(&inside, |sub| sub.reports_left = Some(3));

        // Not for this NEF, or of the UDR: nothing is done.
        let others = json!({ "dataToResync": ["UDM_UECM_REGISTRATION"] });
        assert_eq!(tell(others).await, 204);
        let of_the_udr = "Nudr_DataRepository_restorationNotification; apiversion=2";
        assert_eq!(tell_at(TOKEN.as_str(), of_the_udr, "{}").await, 204);
        assert_eq!(tell_at("other", OF_THE_UDM, "{}").await, 404);
        assert_eq!(tell_at(TOKEN.as_str(), OF_THE_UDM, "").await, 400);
        assert_eq!(tell(json!([])).await, 400);
        settled().await;
        assert!(udm.took().is_empty());

        let before = RUN.counts().restored;
        assert_eq!(tell(lost(0, 4)).await, 204);
        settled().await;
        let took = udm.took();
        assert_eq!(took.len(), 1, "{took:?}");
        let (method, at, body) = &took[0];
        assert_eq!((method.as_str(), at), ("POST", &path(1)));
        assert_eq!(body["udrRestartInd"], true);
        assert_eq!(body["lastSynchronizationTime"], "2023-11-14T22:13:20Z");
        assert_eq!(body["subscriptionId"], "old-1");
        assert_eq!(body["reportingOptions"]["maxNumOfReports"], 3);
        assert!(body["reportingOptions"]["expiry"].is_string(), "{body}");
        let callback = crate::nef_notify_uri("http://127.0.0.1:7817", &inside);
        assert_eq!(body["callbackReference"], callback);
        assert_eq!(RUN.counts().restored, before + 1);
        let now = stored(&inside).unwrap();
        assert!(now.southbound_expiry > inside.southbound_expiry);
        assert!(now.synchronized_at > inside.synchronized_at);
        assert_eq!(
            stored(&outside).unwrap().synchronized_at,
            Some(1_700_000_000)
        );

        // What was stored after the recovery is not lost.
        let mut recovered = lost(0, 4);
        recovered["lastReplicationTime"] = "2023-01-01T00:00:00Z".into();
        recovered["recoveryTime"] = "2024-01-01T00:00:00Z".into();
        assert_eq!(tell(recovered).await, 204);
        settled().await;
        assert!(udm.took().is_empty());
        udm.server.stop().await.ok();
    });
}

/// The UDM makes another subscription: it takes the place of the old one, which is removed.
/// One whose subscription ended in the meantime is removed itself.
#[test]
fn another_id_takes_the_place_of_the_old_one_3628() {
    with_nef(|| async {
        let udm = udm(Duration::from_millis(300), Some("new")).await;
        set_producers(None, Some(&udm.uri));
        let sub = add(11, SouthboundProducer::Udm, Some(&udm.uri));
        assert_eq!(tell(lost(11, 11)).await, 204);
        settled().await;
        assert_eq!(leg_id(&sub), "new");
        let (made, at) = (format!("POST {}", path(11)), path(11));
        assert_eq!(udm.calls(), [format!("DELETE {at}/old-11"), made.clone()]);

        assert_eq!(tell(lost(11, 11)).await, 204);
        tokio::time::sleep(Duration::from_millis(150)).await;
        let nef = nef_self();
        nef.read().unwrap().subscription_remove(&sub.id);
        settled().await;
        assert_eq!(udm.calls(), [format!("DELETE {at}/new"), made]);
        assert!(stored(&sub).is_none(), "it does not come back");
        udm.server.stop().await.ok();
    });
}

/// While a subscription waits for its restoration it is not refreshed: the UDM that lost it
/// would answer 404, which ends it.
#[test]
fn a_waiting_subscription_is_not_refreshed_3628() {
    with_nef(|| async {
        let udm = udm(Duration::ZERO, None).await;
        set_producers(None, Some(&udm.uri));
        udm.status.store(503, SeqCst);
        let sub = add(21, SouthboundProducer::Udm, Some(&udm.uri));
        assert_eq!(tell(lost(21, 21)).await, 204);
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(udm.calls().len(), 1);
        let refresh = || crate::refresh_live_subscriptions_at(now_unix_secs() + 1);
        let report = refresh().await;
        assert_eq!((report.refreshed, report.skipped), (0, 1), "{report:?}");
        // Also when it is past its expiry.
        let report = crate::refresh_live_subscriptions_at(now_unix_secs() + 60).await;
        assert_eq!((report.lapsed, report.skipped), (0, 1), "{report:?}");
        assert!(udm.calls().iter().all(|call| call.starts_with("POST")));

        udm.status.store(201, SeqCst);
        settled().await;
        assert_eq!(leg_id(&sub), "old-21");
        udm.took();
        change(&sub, |sub| {
            sub.southbound_expiry = Some(now_unix_secs() + 10)
        });
        assert_eq!(refresh().await.refreshed, 1);
        assert_eq!(udm.calls(), [format!("PATCH {}/old-21", path(21))]);

        // The data loss is told while a refresh is on its way.
        change(&sub, |sub| {
            sub.southbound_expiry = Some(now_unix_secs() + 10);
        });
        udm.status.store(404, SeqCst);
        let (report, told) = tokio::join!(refresh(), async {
            tokio::time::sleep(Duration::from_millis(50)).await;
            tell(lost(21, 21)).await
        });
        assert_eq!((report.lapsed, report.failed, told), (0, 1, 204));
        udm.status.store(201, SeqCst);
        settled().await;
        assert_eq!(leg_id(&sub), "old-21");
        udm.server.stop().await.ok();
    });
}

/// The UDM that has the subscription is asked first, and another one when it does not answer.
#[test]
fn the_udm_of_the_subscription_comes_first_3628() {
    with_nef(|| async {
        let (one, two) = (
            udm(Duration::ZERO, None).await,
            udm(Duration::ZERO, None).await,
        );
        set_producers(None, None);
        one.list("udm-3628-1").await;
        two.list("udm-3628-2").await;
        for (n, first, other) in [(31, &one, &two), (32, &two, &one)] {
            add(n, SouthboundProducer::Udm, Some(&first.uri));
            assert_eq!(tell(lost(n, n)).await, 204);
            settled().await;
            assert_eq!((first.took().len(), other.took().len()), (1, 0));
        }
        two.server.stop().await.ok();
        let sub = add(33, SouthboundProducer::Udm, Some(&two.uri));
        assert_eq!(tell(lost(33, 33)).await, 204);
        settled().await;
        assert_eq!(one.calls().len(), 1);
        let leg = stored(&sub).unwrap().southbound.unwrap();
        assert_eq!(leg.producer_base, Some(one.uri.clone()), "it moved");
        for id in ["udm-3628-1", "udm-3628-2"] {
            global_context().remove_nf_instance(id).await;
        }
        one.server.stop().await.ok();
    });
}

/// An NRF that lists the UDMs that are set, each with its ID, port and NF set.
type Listed = Arc<std::sync::Mutex<Vec<(&'static str, u16, &'static str)>>>;

async fn nrf() -> (SbiServer, Listed) {
    let listed = Listed::default();
    let lists = listed.clone();
    let (nrf, addr) = nextgcore_sbi::test_support::sbi_server_on_free_port(move |_| {
        let udms = lists.lock().unwrap().clone().into_iter();
        let udms = udms.map(|(id, port, set)| {
            json!({ "nfInstanceId": id, "nfType": "UDM", "nfStatus": "REGISTERED",
                "ipv4Addresses": ["127.0.0.1"], "nfSetIdList": [set],
                "nfServices": [{ "serviceInstanceId": "ee", "serviceName": "nudm-ee",
                    "scheme": "http", "ipEndPoints": [{ "port": port }] }] })
        });
        let found = json!({ "validityPeriod": 3600, "nfInstances": udms.collect::<Vec<_>>() });
        async move {
            SbiResponse::with_status(200)
                .with_json_body(&found)
                .unwrap()
        }
    })
    .await;
    let uri = format!("http://127.0.0.1:{}", addr.port());
    global_context().set_nrf_uri(uri).await;
    producer::search_again_after_failures();
    (nrf, listed)
}

/// A UDM that was restarted has its subscriptions at another address. What the NEF sends for
/// them goes there, and not to a UDM that does not have them.
#[test]
fn a_subscription_follows_its_udm_to_a_new_address_4104() {
    with_nef(|| async {
        let sbi = global_context();
        let nrf_before = sbi.get_nrf_uri().await;
        let (nrf, listed) = nrf().await;
        set_producers(None, None);
        let other = udm(Duration::ZERO, Some("none")).await;
        let (id, sets) = ("udm-4104", ["set1", "set2"]);
        let elsewhere = ("udm-4104-other", other.port, sets[1]);
        // Whether the NEF starts again too: it knows the instance then, and no address of it.
        for (n, nef_restarts, by, set, arrives) in [
            (41, false, id, sets[0], true),
            (42, true, id, sets[0], true),
            (43, false, "udm-4104-peer", sets[0], true),
            (44, false, "udm-4104-peer", "set3", false),
        ] {
            let what = format!("restart of the NEF: {nef_restarts}, now {by} of {set}");
            let old = udm(Duration::ZERO, Some("made")).await;
            *listed.lock().unwrap() = vec![(id, old.port, sets[0])];
            assert!(producer::search(NfType::Udm).await);
            let subscribe = crate::SouthboundSubscribe {
                producer: SouthboundProducer::Udm,
                path: path(n),
                body: json!({}),
            };
            let peer = producer::of_new_leg(subscribe.producer, &subscribe.path).await;
            let made = crate::attempt_southbound_subscribe(peer, &subscribe, None).await;
            let crate::SouthboundOutcome::Live(mut leg, _) = made else {
                panic!("{what}: not made");
            };
            assert_eq!(leg.producer_base.as_ref(), Some(&old.uri), "{what}");
            assert_eq!(leg.producer_id.as_deref(), Some(id), "{what}");
            old.server.stop().await.ok();
            if nef_restarts {
                let gone = nextgcore_sbi::test_support::down_port();
                leg.producer_base = Some(format!("http://127.0.0.1:{}", gone.port()));
                sbi.replace_nf_instances(NfType::Udm, vec![], Duration::from_secs(60))
                    .await;
            }

            let now = udm(Duration::ZERO, None).await;
            *listed.lock().unwrap() = vec![elsewhere, (by, now.port, set)];
            let sub = add(n, SouthboundProducer::Udm, None);
            change(&sub, |sub| sub.southbound = Some(leg.clone()));
            let report = crate::refresh_live_subscriptions_at(now_unix_secs() + 1).await;
            assert_eq!(report.refreshed, usize::from(arrives), "{what}: {report:?}");
            nef_self().read().unwrap().subscription_remove(&sub.id);
            assert_eq!(crate::southbound_unsubscribe(leg).await, arrives, "{what}");
            let at = format!("{}/made", path(n));
            let expected = [format!("DELETE {at}"), format!("PATCH {at}")];
            let expected = if arrives { &expected[..] } else { &[] };
            assert_eq!(now.calls(), expected, "{what}");
            assert_eq!(other.calls(), [""; 0], "{what}");
            southbound_reconcile::clear_for_test();
            now.server.stop().await.ok();
        }
        sbi.replace_nf_instances(NfType::Udm, vec![], Duration::from_secs(60))
            .await;
        sbi.set_rediscovery_hook(Arc::new(|_, _| Box::pin(async { true })));
        match nrf_before {
            Some(before) => sbi.set_nrf_uri(before).await,
            None => sbi.clear_nrf_uri().await,
        }
        other.server.stop().await.ok();
        nrf.stop().await.ok();
    });
}

/// A state file of an earlier version has no instance ID of the producer.
#[test]
fn a_leg_without_the_id_of_its_producer_is_read_4104() {
    let leg = json!({ "producer": "Udm", "subscription_id": "1", "delete_path": "/x/1",
        "producer_base": "http://192.0.2.1:80" });
    let leg: SouthboundRef = serde_json::from_value(leg).unwrap();
    assert_eq!(leg.producer_id, None);
}

#[test]
fn the_profile_asks_for_the_notification_3628() {
    with_nef(|| async {
        let member = "defaultNotificationSubscriptions";
        assert_eq!(
            subscribed(json!({})),
            json!({}),
            "no address, no subscription"
        );
        set_producers(None, None);
        let profile = subscribed(json!({}));
        let entry = &profile[member][0];
        assert_eq!(entry["notificationType"], "DATA_RESTORATION_NOTIFICATION");
        let uri = format!(
            "http://127.0.0.1:7817/nnef-eventexposure/v1/notify/{CALLBACK_SEGMENT}/{}",
            TOKEN.as_str()
        );
        assert_eq!(entry["callbackUri"], uri);
    });
    let config = |text: &str| configure(&serde_yaml::from_str(text).unwrap());
    assert_eq!(config("nef: {}"), Ok(()));
    assert_eq!(config("nef: {udm_restoration: {per_second: 5}}"), Ok(()));
    for wrong in ["{at_once: 0}", "{per_secnd: 5}", "fast"] {
        let error = config(&format!("nef: {{udm_restoration: {wrong}}}")).unwrap_err();
        assert!(error.starts_with("nef.udm_restoration: "), "{error}");
    }
}

#[test]
fn the_metrics_name_each_result_3628() {
    let mut out = String::new();
    let counts = Counts {
        waiting: 2,
        restored: 3,
        outdated: 0,
        given_up: 1,
    };
    render_counts(&mut out, &counts);
    for line in [
        "nef_udm_restoration_waiting_subscriptions 2",
        "nef_udm_restoration_subscriptions_total{result=\"restored\"} 3",
        "nef_udm_restoration_subscriptions_total{result=\"given_up\"} 1",
    ] {
        assert!(out.lines().any(|l| l == line), "{line}\n{out}");
    }
}
