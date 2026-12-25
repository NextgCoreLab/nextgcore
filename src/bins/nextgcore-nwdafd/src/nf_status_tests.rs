//! #2889, #2895: the status of an NF over a period, and the end of the NRF subscription.

use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::types::UriScheme;
use serde_json::{json, Value};

use crate::analytics::{
    AnalyticsEngine, NfLoadSample, NfProfileMeta, ObservationWindow, TargetPeriod,
};
use crate::context::{
    unix_now, AnalyticsId, NrfCollectorConfig, NrfStatusSubscription, NwdafContext,
};
use crate::notification_dispatcher::{compute_event_infos, EventInfoFilter};
use crate::nrf_collector::{
    handle_nf_status_notify_with_ctx, maybe_renew_nrf_subscription, unsubscribe_nf_status,
};

const NF: &str = "00000000-0000-4000-8000-000000000001";

type Shared = Arc<RwLock<NwdafContext>>;

fn context() -> Shared {
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    let mut ctx = NwdafContext::new("nwdaf".to_string());
    ctx.init(256);
    Arc::new(RwLock::new(ctx))
}

fn status_from(engine: &mut AnalyticsEngine, status: &str, since: u64) {
    let meta = NfProfileMeta {
        nf_type: "SMF".to_string(),
        nf_status: status.to_string(),
        ..Default::default()
    };
    engine.upsert_nf_meta_at(NF, meta, since);
}

fn statistics(start: u64, end: u64) -> Option<TargetPeriod> {
    Some(TargetPeriod::Statistics(ObservationWindow::new(start, end)))
}

#[test]
fn each_status_has_its_attribute_2889() {
    for (status, attribute) in [
        ("REGISTERED", Some("statusRegistered")),
        ("CANARY_RELEASE", Some("statusRegistered")),
        ("SUSPENDED", Some("statusUnregistered")),
        ("UNDISCOVERABLE", Some("statusUndiscoverable")),
        ("SOMETHING_NEW", None),
    ] {
        let mut engine = AnalyticsEngine::new();
        status_from(&mut engine, status, 1000);
        let want = attribute.map(|name| vec![(name, 100)]);
        assert_eq!(engine.nf_status_shares(NF, None, 1100), want, "{status}");
        // Told in this very second.
        assert_eq!(engine.nf_status_shares(NF, None, 1000), want, "{status}");
    }
}

#[test]
fn the_shares_are_those_of_the_period_2889() {
    let mut engine = AnalyticsEngine::new();
    status_from(&mut engine, "REGISTERED", 1000);
    status_from(&mut engine, "SUSPENDED", 2000);
    // The same status again is no change.
    status_from(&mut engine, "SUSPENDED", 2050);
    let shares = |period| engine.nf_status_shares(NF, period, 2100);

    let half = vec![("statusRegistered", 50), ("statusUnregistered", 50)];
    assert_eq!(shares(statistics(1900, 2100)), Some(half));
    // Without a period: the last 300 s.
    let last = vec![("statusRegistered", 67), ("statusUnregistered", 33)];
    assert_eq!(shares(None), Some(last));
    assert_eq!(
        shares(statistics(1200, 1300)),
        Some(vec![("statusRegistered", 100)])
    );
    // What was before the first status is not known.
    assert_eq!(
        shares(statistics(500, 1500)),
        Some(vec![("statusRegistered", 100)])
    );
    assert_eq!(shares(statistics(500, 900)), None);
    // The status it has now goes on.
    let next = TargetPeriod::Prediction(ObservationWindow::new(2200, 2300));
    assert_eq!(shares(Some(next)), Some(vec![("statusUnregistered", 100)]));

    engine.remove_nf_instance(NF);
    assert_eq!(engine.nf_status_shares(NF, None, 2100), None);
}

/// A `SamplingRatio` is from 1 to 100, and the sum is not above 100.
#[test]
fn a_short_status_has_one_percent_2889() {
    let mut engine = AnalyticsEngine::new();
    status_from(&mut engine, "REGISTERED", 0);
    status_from(&mut engine, "SUSPENDED", 5000);
    status_from(&mut engine, "UNDISCOVERABLE", 5001);
    status_from(&mut engine, "REGISTERED", 5002);
    let shares = engine.nf_status_shares(NF, statistics(0, 10_000), 10_000);
    let want = vec![
        ("statusRegistered", 98),
        ("statusUnregistered", 1),
        ("statusUndiscoverable", 1),
    ];
    assert_eq!(shares, Some(want));
}

/// The status comes from the notifications of the NRF, with a profile or with the change
/// alone, and is in the analytics.
#[tokio::test]
async fn the_analytics_have_the_status_of_the_notifications_2889() {
    let ctx = context();
    let notify = |body: Value| {
        let ctx = ctx.clone();
        async move {
            let request = SbiRequest::post("/").with_json_body(&body).unwrap();
            let answer = handle_nf_status_notify_with_ctx(&ctx, &request).await;
            assert_eq!(answer.status, 204);
        }
    };
    let uri = format!("http://nrf/nnrf-nfm/v1/nf-instances/{NF}");
    let status = || {
        let guard = ctx.read().unwrap();
        let engine = guard.lock_engine();
        let infos = compute_event_infos(&engine, AnalyticsId::NfLoad, &EventInfoFilter::none());
        infos[0]["nfStatus"].clone()
    };
    {
        // A profile and a load of a minute ago, so that what follows is a change.
        let guard = ctx.read().unwrap();
        let mut engine = guard.lock_engine();
        status_from(&mut engine, "REGISTERED", unix_now() - 60);
        let mut sample = NfLoadSample::now("SMF", NF, 0.2, 0.0, 0);
        sample.timestamp -= 60;
        engine.ingest_nf_load(sample);
    }
    assert_eq!(status(), json!({"statusRegistered": 100}));

    notify(json!({
        "event": "NF_PROFILE_CHANGED", "nfInstanceUri": uri,
        "profileChanges": [{"op": "replace", "path": "/nfStatus", "newValue": "SUSPENDED"}],
    }))
    .await;
    let held = |ctx: &Shared| {
        let guard = ctx.read().unwrap();
        let engine = guard.lock_engine();
        engine.nf_meta(NF).unwrap().nf_status.clone()
    };
    assert_eq!(held(&ctx), "SUSPENDED");
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let now = status();
    assert!(now["statusRegistered"].as_u64().unwrap() >= 90, "{now}");
    assert!(now["statusUnregistered"].as_u64().unwrap() >= 1, "{now}");

    notify(json!({
        "event": "NF_PROFILE_CHANGED", "nfInstanceUri": uri,
        "nfProfile": {"nfInstanceId": NF, "nfType": "SMF", "nfStatus": "UNDISCOVERABLE"},
    }))
    .await;
    assert_eq!(held(&ctx), "UNDISCOVERABLE");
}

/// A context with an active subscription at `port`.
fn subscribed(port: u16) -> Shared {
    let ctx = context();
    {
        let guard = ctx.read().unwrap();
        guard.set_nrf_collector_config(NrfCollectorConfig {
            nrf_uri: format!("http://127.0.0.1:{port}"),
            callback_uri: crate::nf_status_callback_uri(UriScheme::Http, "nwdaf", 7777),
        });
        guard.set_nrf_status_subscription(Some(NrfStatusSubscription {
            subscription_id: "s-1".to_string(),
            validity_unix: None,
        }));
    }
    ctx
}

#[tokio::test]
async fn the_subscription_is_deleted_at_shutdown_2895() {
    let requests = Arc::new(Mutex::new(Vec::new()));
    let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
    let config = nextgcore_sbi::SbiServerConfig::new(addr);
    let nrf = nextgcore_sbi::SbiServer::on_listener(config, listener);
    let seen = requests.clone();
    let handler = move |request: SbiRequest| {
        let line = format!("{} {}", request.header.method, request.header.uri);
        seen.lock().unwrap().push(line);
        async { SbiResponse::with_status(204) }
    };
    nrf.start(handler).await.expect("NRF starts");

    let ctx = subscribed(addr.port());
    unsubscribe_nf_status(&ctx).await;
    // The dispatcher may still run: it makes no new subscription.
    maybe_renew_nrf_subscription(&ctx).await;
    unsubscribe_nf_status(&ctx).await;
    let seen = requests.lock().unwrap().clone();
    assert_eq!(seen, ["DELETE /nnrf-nfm/v1/subscriptions/s-1"]);
    nrf.stop().await.ok();
}

#[tokio::test]
async fn a_silent_nrf_does_not_hold_up_the_shutdown_2895() {
    // It takes the connection and says nothing.
    let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ctx = subscribed(silent.local_addr().unwrap().port());
    let start = Instant::now();
    unsubscribe_nf_status(&ctx).await;
    assert!(start.elapsed() < Duration::from_secs(4));
    assert!(ctx.read().unwrap().nrf_status_subscription().is_none());
}
