//! #2883, #2885, #2892: which NFs and which period a subscription is about, and what its
//! representation says.

use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use serde_json::{json, Value};

use crate::analytics::{NfLoadSample, NfProfileMeta};
use crate::context::{NwdafContext, SNssai};
use crate::notification_dispatcher::{compute_event_infos, EventInfoFilter};
use crate::sbi_handler::{
    events_subscription_echo, handle_subscription_create_with_ctx, parse_events_subscription,
    reported_period,
};

fn context() -> NwdafContext {
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    let mut ctx = NwdafContext::new("nwdaf".to_string());
    ctx.init(256);
    ctx
}

fn slice(sst: u8, sd: Option<u32>) -> SNssai {
    SNssai { sst, sd }
}

/// An AMF with the load 0.2 ten minutes ago and 0.8 in the last minute.
fn nf(ctx: &NwdafContext, id: &str, set: &str, snssais: Vec<SNssai>) {
    let mut engine = ctx.lock_engine();
    engine.upsert_nf_meta(
        id,
        NfProfileMeta {
            nf_type: "AMF".to_string(),
            nf_status: "REGISTERED".to_string(),
            nf_set_ids: vec![set.to_string()],
            snssais,
            ..Default::default()
        },
    );
    for (ago, load) in [(600, 0.2), (60, 0.8)] {
        let mut sample = NfLoadSample::now("AMF", id, load, 0.0, 0);
        sample.timestamp -= ago;
        engine.ingest_nf_load(sample);
    }
}

fn request(event: Value) -> SbiRequest {
    let mut event = event;
    event["event"] = json!("NF_LOAD");
    event["notificationMethod"] = json!("PERIODIC");
    event["repetitionPeriod"] = json!(10);
    let body = json!({"notificationURI": "http://c/n", "eventSubscriptions": [event]});
    SbiRequest::post("/").with_json_body(&body).unwrap()
}

fn create(ctx: &NwdafContext, event: Value) -> (u16, Value) {
    let answer: SbiResponse = handle_subscription_create_with_ctx(ctx, &request(event), false);
    let body = answer.http.content.as_deref().unwrap_or("null");
    (answer.status, serde_json::from_str(body).unwrap())
}

/// The NF instances, with their slice, that a subscription to `event` reports.
fn reported(ctx: &NwdafContext, event: Value) -> Vec<(String, Value)> {
    let sub = parse_events_subscription(&request(event), "s".to_string()).unwrap();
    let filter = EventInfoFilter::from_event_subscription(&sub.events[0], None);
    let infos = compute_event_infos(&ctx.lock_engine(), sub.events[0].event, &filter);
    let mut all: Vec<_> = infos
        .as_array()
        .unwrap()
        .iter()
        .map(|i| {
            let id = i["nfInstanceId"].as_str().unwrap().to_string();
            (id, i.get("snssai").cloned().unwrap_or(Value::Null))
        })
        .collect();
    all.sort_by(|a, b| a.0.cmp(&b.0));
    all
}

#[test]
fn the_representation_has_what_was_asked_for_2883() {
    nextgcore_sbi::test_support::use_dev_profile();
    let asked = json!({
        "nfInstanceIds": ["amf-1"],
        "nfTypes": ["AMF"],
        "nfSetIds": ["set-a"],
        "snssais": [{"sst": 1, "sd": "00000a"}, {"sst": 2}],
        "tgtUe": {"anyUe": true},
        "extraReportReq": {"offsetPeriod": -60},
    });
    let sub = parse_events_subscription(&request(asked.clone()), "s".to_string()).unwrap();
    let echo = events_subscription_echo(&sub);
    let event = &echo["eventSubscriptions"][0];
    for (name, value) in asked.as_object().unwrap() {
        assert_eq!(&event[name], value, "{name}");
    }
    assert_eq!(event["repetitionPeriod"], 10);
    assert_eq!(event["notificationMethod"], "PERIODIC");
}

#[test]
fn nf_sets_and_slices_limit_the_report_2892() {
    let ctx = context();
    nf(&ctx, "amf-1", "set-a", vec![slice(1, None)]);
    nf(&ctx, "amf-2", "set-b", vec![slice(2, Some(10))]);
    nf(&ctx, "amf-3", "set-b", vec![]); // serves any slice
    let none = Value::Null;
    let two = json!({"sst": 2, "sd": "00000a"});
    let named = |ids: &[&str], slice: &Value| -> Vec<(String, Value)> {
        ids.iter().map(|i| (i.to_string(), slice.clone())).collect()
    };
    assert_eq!(
        reported(&ctx, json!({"nfSetIds": ["set-a"]})),
        named(&["amf-1"], &none)
    );
    assert_eq!(
        reported(&ctx, json!({"nfSetIds": ["set-b"]})),
        named(&["amf-2", "amf-3"], &none)
    );
    assert!(reported(&ctx, json!({"nfSetIds": ["set-c"]})).is_empty());
    assert_eq!(
        reported(
            &ctx,
            json!({"nfSetIds": ["set-a"], "nfInstanceIds": ["amf-2"]})
        ),
        named(&["amf-1", "amf-2"], &none)
    );
    assert_eq!(
        reported(&ctx, json!({"snssais": [two.clone()]})),
        named(&["amf-2", "amf-3"], &two)
    );
    // The same SST with another SD is another slice.
    assert_eq!(
        reported(&ctx, json!({"snssais": [{"sst": 2}]})),
        named(&["amf-3"], &json!({"sst": 2}))
    );
}

#[test]
fn the_nfs_of_a_ue_are_reported_as_not_available_2892() {
    let ctx = context();
    nf(&ctx, "amf-1", "set-a", vec![]);
    let ue = json!({"supis": ["imsi-001010000000001"]});
    let (status, body) = create(&ctx, json!({"tgtUe": ue}));
    assert_eq!(status, 201);
    assert_eq!(
        body["failEventReports"],
        json!([{"event": "NF_LOAD", "failureCode": "UNAVAILABLE_DATA"}])
    );
    // With the NF named the UE is not needed.
    let (status, body) = create(&ctx, json!({"tgtUe": ue, "nfInstanceIds": ["amf-1"]}));
    assert_eq!(status, 201);
    assert!(body.get("failEventReports").is_none());
    let (status, body) = create(&ctx, json!({"tgtUe": {}}));
    assert_eq!(
        (status, &body["cause"]),
        (400, &json!("OPTIONAL_IE_INCORRECT"))
    );
}

#[test]
fn the_target_period_is_checked_as_in_a_query_2885() {
    let ctx = context();
    let at = |secs: i64| (chrono::Utc::now() + chrono::Duration::seconds(secs)).to_rfc3339();
    let period =
        |from: i64, to: i64| json!({"extraReportReq": {"startTs": at(from), "endTs": at(to)}});
    let (status, body) = create(&ctx, period(-60, 60));
    assert_eq!(
        (status, &body["cause"]),
        (400, &json!("BOTH_STAT_PRED_NOT_ALLOWED"))
    );
    let (status, body) = create(&ctx, json!({"extraReportReq": {"startTs": "yesterday"}}));
    assert_eq!(
        (status, &body["cause"]),
        (400, &json!("OPTIONAL_IE_INCORRECT"))
    );
    // Nothing is known of the past period, then something is.
    let (status, body) = create(&ctx, period(-300, -120));
    assert_eq!((status, &body["cause"]), (500, &json!("UNAVAILABLE_DATA")));
    nf(&ctx, "amf-1", "set-a", vec![]);
    assert_eq!(create(&ctx, period(-300, -120)).0, 201);
    assert_eq!(create(&ctx, period(60, 120)).0, 201);
}

#[test]
fn the_offset_is_taken_from_each_report_2885() {
    let ctx = context();
    nf(&ctx, "amf-1", "set-a", vec![]);
    let average = |offset: i64| {
        let event = json!({"extraReportReq": {"offsetPeriod": offset}});
        let sub = parse_events_subscription(&request(event), "s".to_string()).unwrap();
        let now = chrono::Utc::now();
        let period = reported_period(&sub.events[0], now).unwrap();
        let later = now + chrono::Duration::seconds(100);
        let next = reported_period(&sub.events[0], later).unwrap();
        assert_eq!(next.start - period.start, later - now);
        assert_eq!((period.end - period.start).num_seconds(), offset.abs());
        let filter =
            EventInfoFilter::from_event_subscription(&sub.events[0], Some(period.for_engine(now)));
        let infos = compute_event_infos(&ctx.lock_engine(), sub.events[0].event, &filter);
        (
            infos[0]["nfLoadLevelAverage"].as_u64().unwrap(),
            infos[0].get("confidence").is_some(),
        )
    };
    assert_eq!(average(-30), (80, false));
    let (ten_minutes, confident) = average(-540);
    assert!((20..40).contains(&ten_minutes), "{ten_minutes}");
    assert!(!confident);
    assert!(average(60).1, "a prediction has a confidence");
}

/// A future period that has begun is reported from now to its end, and as statistics later.
#[test]
fn a_fixed_period_goes_by_2885() {
    nextgcore_sbi::test_support::use_dev_profile();
    let start = chrono::Utc::now() + chrono::Duration::seconds(60);
    let end = start + chrono::Duration::seconds(60);
    let event = json!({"extraReportReq": {
        "startTs": start.to_rfc3339(), "endTs": end.to_rfc3339(),
    }});
    let sub = parse_events_subscription(&request(event), "s".to_string()).unwrap();
    let at = |now| {
        let p = reported_period(&sub.events[0], now).unwrap();
        (p.start, p.end)
    };
    let second = chrono::Duration::seconds(1);
    assert_eq!(at(start - second), (start, end));
    assert_eq!(at(start + second), (start + second, end));
    assert_eq!(at(end + second), (start, end));
}

/// The sets and slices come from the profile that the NRF sends.
#[tokio::test]
async fn sets_and_slices_are_read_from_the_nrf_2892() {
    let ctx = std::sync::Arc::new(std::sync::RwLock::new(context()));
    let id = "4947a69a-f61b-4bc1-b9da-47c9c5d14b64";
    let body = json!({
        "event": "NF_REGISTERED",
        "nfInstanceUri": format!("http://nrf/nnrf-nfm/v1/nf-instances/{id}"),
        "nfProfile": {
            "nfInstanceId": id, "nfType": "SMF", "nfStatus": "REGISTERED", "load": 7,
            "nfSetIdList": ["set1.smfset.5gc.mnc001.mcc001"],
            "sNssais": [{"sst": 1}],
            "perPlmnSnssaiList": [{
                "plmnId": {"mcc": "001", "mnc": "01"},
                "sNssaiList": [{"sst": 2, "sd": "0000ff"}],
            }],
        },
    });
    let request = SbiRequest::post("/").with_json_body(&body).unwrap();
    let answer = crate::nrf_collector::handle_nf_status_notify_with_ctx(&ctx, &request).await;
    assert_eq!(answer.status, 204);
    let guard = ctx.read().unwrap();
    let engine = guard.lock_engine();
    let meta = engine.nf_meta(id).unwrap();
    assert_eq!(meta.nf_set_ids, ["set1.smfset.5gc.mnc001.mcc001"]);
    assert_eq!(meta.snssais, [slice(1, None), slice(2, Some(255))]);
}
