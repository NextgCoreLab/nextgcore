//! One of each resource that the PCF creates, and its `Location` (#4145).

use nextgcore_pcfd::pcf_sbi_request_handler;
use nextgcore_sbi::message::SbiRequest;
use serde_json::{json, Value};

/// Create with `request` and `body`: the Location of the 201.
async fn created(request: SbiRequest, body: &Value) -> String {
    let uri = request.header.uri.clone();
    let answer = pcf_sbi_request_handler(request.with_json_body(body).unwrap()).await;
    assert_eq!(answer.status, 201, "{uri}: {:?}", answer.http.content);
    answer
        .http
        .get_header("location")
        .expect("Location")
        .clone()
}

/// One of each resource, for the `n`th UE: the name and the Location.
pub async fn one_of_each(n: u8) -> Vec<(&'static str, String)> {
    let plmn = json!({ "mcc": "001", "mnc": "01" });
    let supi = format!("imsi-0010100000041{n:02}");
    let address = format!("10.45.41.{n}");
    let association = json!({
        "notificationUri": "http://127.0.0.1:9/amf", "supi": supi, "suppFeat": "0",
        "servingPlmn": plmn, "guami": { "plmnId": plmn, "amfId": "020040" },
    });
    let session = json!({
        "notificationUri": "http://127.0.0.1:9/smf", "supi": supi, "suppFeat": "0",
        "pduSessionId": 5, "pduSessionType": "IPV4", "dnn": "internet",
        "ipv4Address": address, "sliceInfo": { "sst": 1 }, "servingNetwork": plmn,
    });
    let app = json!({ "ascReqData": {
        "notifUri": "http://127.0.0.1:9/af", "suppFeat": "0", "ueIpv4": address,
        "medComponents": { "1": { "medCompN": 1, "medType": "AUDIO", "medSubComps": { "1": {
            "fNum": 1, "fDescs": ["permit out 17 from 192.0.2.1 5004 to assigned"] } } } },
    }});
    let exposure = json!({
        "notifUri": "http://127.0.0.1:9/nef", "notifId": "n-1", "eventSubs": ["AC_TY_CH"],
    });
    let mut all = Vec::new();
    for (name, path, body) in [
        ("am", "/npcf-am-policy-control/v1/policies", &association),
        ("ue", "/npcf-ue-policy-control/v1/policies", &association),
        ("sm", "/npcf-smpolicycontrol/v1/sm-policies", &session),
        ("app", "/npcf-policyauthorization/v1/app-sessions", &app),
        (
            "exposure",
            "/npcf-eventexposure/v1/subscriptions",
            &exposure,
        ),
    ] {
        all.push((name, created(SbiRequest::post(path), body).await));
    }
    let app = &all[3].1;
    let events = &app[app.find("/npcf-").expect("a path of a PCF")..];
    let events = SbiRequest::put(format!("{events}/events-subscription"));
    let body = json!({
        "events": [{ "event": "ACCESS_TYPE_CHANGE" }], "notifUri": "http://127.0.0.1:9/af" });
    all.push(("events", created(events, &body).await));
    all
}

pub fn assert_all_at(root: &str, all: &[(&str, String)]) {
    for (name, location) in all {
        let collection = match *name {
            "am" => "npcf-am-policy-control/v1/policies",
            "ue" => "npcf-ue-policy-control/v1/policies",
            "sm" => "npcf-smpolicycontrol/v1/sm-policies",
            "exposure" => "npcf-eventexposure/v1/subscriptions",
            _ => "npcf-policyauthorization/v1/app-sessions",
        };
        let id = location.strip_prefix(&format!("{root}/{collection}/"));
        let id = match *name {
            "events" => id.and_then(|id| id.strip_suffix("/events-subscription")),
            _ => id,
        };
        let one = id.is_some_and(|id| !id.is_empty() && !id.contains('/'));
        assert!(one, "{name}: {location}, not at {root}");
    }
}
