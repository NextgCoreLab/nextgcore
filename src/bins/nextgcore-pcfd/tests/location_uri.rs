//! #4145: the `Location` of each resource that the PCF creates is the whole URI of it,
//! `{apiRoot}/<apiName>/<apiVersion>/...`, at the address that the PCF advertises. TS 29.507,
//! TS 29.512, TS 29.514, TS 29.523 and TS 29.525, table 5.3.2.3.1-4 of each, and TS 29.514
//! table 5.3.4.3.1-4 for the events subscription.

use nextgcore_pcfd::sbi_path::set_sbi_tls_active;
use nextgcore_pcfd::{pcf_sbi_request_handler, pcf_self_info_set, PcfSelfInfo};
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
async fn one_of_each(n: u8) -> Vec<(&'static str, String)> {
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

fn assert_all_at(root: &str, all: &[(&str, String)]) {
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

/// The identity of a process is set once, so its three states are one test, in their order.
#[tokio::test]
async fn each_created_resource_is_named_by_its_whole_uri() {
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    nextgcore_pcfd::test_support::init_context();

    // A PCF that listens on a wildcard address and was given none to advertise.
    assert_all_at("", &one_of_each(1).await);

    assert!(pcf_self_info_set(PcfSelfInfo {
        sbi_addr: "192.0.2.13".into(),
        sbi_port: 7777,
        fqdn: Some("pcf.example.org".into()),
        nf_instance_id: "0d2c5f1e-0000-4000-8000-000000000041".into(),
    }));
    assert_all_at("http://pcf.example.org:7777", &one_of_each(2).await);

    set_sbi_tls_active(true);
    assert_all_at("https://pcf.example.org:7777", &one_of_each(3).await);
}
