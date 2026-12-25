//! #2884, #2894: what a consumer gets at once, and what nwdafd knows after a start.

use std::sync::{Arc, Mutex, RwLock};

use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::types::UriScheme;
use serde_json::{json, Value};

use crate::analytics::NfLoadSample;
use crate::context::{unix_now, NrfCollectorConfig, NwdafContext, TerminationCause};
use crate::nrf_collector::{
    handle_nf_status_notify_with_ctx, subscribe_nf_status, TOKENS_TEST_LOCK,
};
use crate::sbi_handler::{
    handle_ml_prov_subscription_create_with_ctx, handle_subscription_create_with_ctx,
};

type Shared = Arc<RwLock<NwdafContext>>;

fn context() -> NwdafContext {
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    let mut ctx = NwdafContext::new("nwdaf".to_string());
    ctx.init(256);
    ctx
}

fn load(ctx: &NwdafContext, value: f64) {
    let mut sample = NfLoadSample::now("AMF", "amf-1", value, 0.0, 0);
    sample.timestamp -= 60;
    ctx.lock_engine().ingest_nf_load(sample);
}

/// Subscribe to NF_LOAD with `evt_req`; the body of the 201.
fn subscribe(ctx: &NwdafContext, evt_req: Value) -> Value {
    let body = json!({
        "notificationURI": "http://127.0.0.1:9/n",
        "eventSubscriptions": [{
            "event": "NF_LOAD", "nfLoadLvlThds": [{"nfLoadLevel": 80}], "matchingDir": "ASCENDING",
        }],
        "evtReq": evt_req,
    });
    let request = SbiRequest::post("/").with_json_body(&body).unwrap();
    let answer = handle_subscription_create_with_ctx(ctx, &request, false);
    assert_eq!(answer.status, 201);
    serde_json::from_str(answer.http.content.as_deref().unwrap()).unwrap()
}

fn held(ctx: &NwdafContext, answer: &Value) -> crate::context::AnalyticsSubscription {
    let id = answer["subscriptionId"].as_str().unwrap();
    ctx.get_subscription(id).unwrap()
}

#[test]
fn the_answer_has_the_reports_when_asked_2884() {
    let ctx = context();
    let periodic = json!({"notifMethod": "PERIODIC", "repPeriod": 60, "immRep": true});
    // Without data the subscription stands, and its first report is still due.
    let answer = subscribe(&ctx, periodic.clone());
    assert!(answer.get("eventNotifications").is_none());
    assert_eq!(answer["evtReq"]["immRep"], true);
    let sub = held(&ctx, &answer);
    assert_eq!(sub.reports_sent, 0);
    assert!(sub.event_is_due(0, unix_now()));

    load(&ctx, 0.9);
    let answer = subscribe(&ctx, periodic);
    let report = &answer["eventNotifications"][0];
    assert_eq!(report["event"], "NF_LOAD");
    assert_eq!(report["nfLoadLevelInfos"][0]["nfLoadLevelAverage"], 90);
    // It counts, and the period starts from it.
    let sub = held(&ctx, &answer);
    assert_eq!(sub.reports_sent, 1);
    assert!(!sub.event_is_due(0, unix_now()));
    assert!(sub.event_is_due(0, unix_now() + 60));

    for not_asked in [json!({}), json!({"immRep": false})] {
        let answer = subscribe(&ctx, not_asked);
        assert!(answer.get("eventNotifications").is_none());
        assert_eq!(held(&ctx, &answer).reports_sent, 0);
    }
}

#[test]
fn a_first_report_can_be_the_only_one_2884() {
    let ctx = context();
    load(&ctx, 0.9);
    for only in [
        json!({"maxReportNbr": 1, "immRep": true}),
        json!({"notifMethod": "ONE_TIME", "immRep": true}),
    ] {
        let answer = subscribe(&ctx, only);
        assert_eq!(answer["eventNotifications"].as_array().unwrap().len(), 1);
        let ended = held(&ctx, &answer).termination_cause();
        assert!(matches!(
            ended,
            Some(TerminationCause::MaxNumberOfReportsReached)
        ));
    }
}

/// A threshold reports the load at once, below the threshold too, and goes on from there.
#[test]
fn a_threshold_goes_on_from_the_first_report_2884() {
    for (value, percent) in [(0.3, 30), (0.9, 90)] {
        let ctx = context();
        load(&ctx, value);
        let answer = subscribe(&ctx, json!({"immRep": true}));
        let info = &answer["eventNotifications"][0]["nfLoadLevelInfos"][0];
        assert_eq!(info["nfLoadLevelAverage"], percent);
        let id = answer["subscriptionId"].as_str().unwrap();
        let level = ctx.get_event_level(id, crate::context::AnalyticsId::NfLoad, "amf-1");
        assert_eq!(level, Some(f64::from(percent)));
    }
}

#[test]
fn the_model_is_in_the_answer_when_asked_2884() {
    let ctx = context();
    let subscribe = |event_req: Value| -> (Value, bool) {
        let body = json!({
            "notifUri": "http://127.0.0.1:9/n",
            "mLEventSubscs": [{"mLEvent": "NF_LOAD", "mLEventFilter": {}}],
            "eventReq": event_req,
        });
        let request = SbiRequest::post("/").with_json_body(&body).unwrap();
        let answer = handle_ml_prov_subscription_create_with_ctx(&ctx, &request, false);
        assert_eq!(answer.status, 201);
        let location = answer.http.get_header("Location").unwrap();
        let id = location.rsplit('/').next().unwrap().to_string();
        let model = ctx.current_model_version().expect("a model");
        let pending = ctx.get_pending_ml_prov_subscriptions(&model.sha256);
        let body = serde_json::from_str(answer.http.content.as_deref().unwrap()).unwrap();
        (body, pending.iter().any(|s| s.subscription_id == id))
    };
    let (body, pending) = subscribe(json!({"immRep": true}));
    let report = &body["mLEventNotifs"][0];
    assert_eq!(report["event"], "NF_LOAD");
    assert!(report["mLFileAddr"]["mLModelUrl"].is_string());
    assert!(!pending, "the model is not sent again");
    let (body, pending) = subscribe(json!({}));
    assert!(body.get("mLEventNotifs").is_none());
    assert!(pending);
}

const IDLE: &str = "00000000-0000-4000-8000-000000000001";
const CHANGED: &str = "00000000-0000-4000-8000-000000000002";
const GONE: &str = "00000000-0000-4000-8000-000000000003";

/// What the NRF tells of `id` in a notification.
async fn notify(ctx: &Shared, event: &str, id: &str, load: u8) {
    let body = json!({
        "event": event,
        "nfInstanceUri": format!("http://nrf/nnrf-nfm/v1/nf-instances/{id}"),
        "nfProfile": {"nfInstanceId": id, "nfType": "SMF", "nfStatus": "REGISTERED", "load": load},
    });
    let request = SbiRequest::post("/").with_json_body(&body).unwrap();
    let answer = handle_nf_status_notify_with_ctx(ctx, &request).await;
    assert_eq!(answer.status, 204);
}

/// Three NFs were registered before nwdafd. While it reads them, the NRF notifies that one
/// has another load and that one is gone.
#[tokio::test]
async fn nfs_that_were_there_before_are_known_2894() {
    let _tokens = TOKENS_TEST_LOCK.lock().await;
    let ctx: Shared = Arc::new(RwLock::new(context()));
    let paths = Arc::new(Mutex::new(Vec::new()));
    let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
    let config = nextgcore_sbi::SbiServerConfig::new(addr);
    let nrf = nextgcore_sbi::SbiServer::on_listener(config, listener);
    let (notified, seen) = (ctx.clone(), paths.clone());
    let handler = move |request: SbiRequest| {
        let (ctx, seen) = (notified.clone(), seen.clone());
        async move {
            let path = request.header.uri.clone();
            seen.lock().unwrap().push(path.clone());
            let id = path.rsplit('/').next().unwrap().to_string();
            let (status, body) = match id.as_str() {
                "subscriptions" => (201, json!({"subscriptionId": "s-1"})),
                "nf-instances" => {
                    let link =
                        |id: &str| json!({"href": format!("/nnrf-nfm/v1/nf-instances/{id}")});
                    let mut item: Vec<_> = [CHANGED, GONE, IDLE].map(link).to_vec();
                    item.push(json!({"href": "http://elsewhere/../secret"}));
                    (200, json!({"_links": {"item": item}}))
                }
                _ => {
                    if id == CHANGED {
                        notify(&ctx, "NF_PROFILE_CHANGED", CHANGED, 70).await;
                        notify(&ctx, "NF_DEREGISTERED", GONE, 0).await;
                    }
                    let load = 0;
                    (
                        200,
                        json!({"nfInstanceId": id, "nfType": "SMF",
                                 "nfStatus": "REGISTERED", "load": load}),
                    )
                }
            };
            SbiResponse::with_status(status)
                .with_json_body(&body)
                .unwrap()
        }
    };
    nrf.start(handler).await.expect("NRF starts");
    ctx.read()
        .unwrap()
        .set_nrf_collector_config(NrfCollectorConfig {
            nrf_uri: format!("http://127.0.0.1:{}", addr.port()),
            callback_uri: crate::nf_status_callback_uri(UriScheme::Http, "nwdaf", 7777),
        });
    let known = |id: &str| {
        let guard = ctx.read().unwrap();
        let engine = guard.lock_engine();
        engine.nf_meta(id).map(|m| m.last_load)
    };

    subscribe_nf_status(&ctx).await;
    assert_eq!(known(IDLE), Some(Some(0)), "an idle NF is known");
    assert_eq!(known(CHANGED), Some(Some(70)), "the notification is newer");
    assert_eq!(known(GONE), None, "an NF that is gone does not come back");
    let infos = {
        let guard = ctx.read().unwrap();
        let engine = guard.lock_engine();
        crate::notification_dispatcher::compute_event_infos(
            &engine,
            crate::context::AnalyticsId::NfLoad,
            &crate::notification_dispatcher::EventInfoFilter {
                nf_instance_ids: vec![IDLE.to_string()],
                ..crate::notification_dispatcher::EventInfoFilter::none()
            },
        )
    };
    assert_eq!(infos[0]["nfLoadLevelAverage"], 0);
    assert_eq!(
        paths.lock().unwrap().len(),
        5,
        "the foreign link is not followed"
    );

    // The next read has forgotten the notifications of this one.
    notify(&ctx, "NF_DEREGISTERED", IDLE, 0).await;
    subscribe_nf_status(&ctx).await;
    assert_eq!(known(IDLE), Some(Some(0)));
    nrf.stop().await.ok();
}
