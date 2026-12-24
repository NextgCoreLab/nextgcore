//! The limits of an NF profile and of a patch on it (#2704).

use super::*;
use nextgcore_nrfd::json_limits::{
    json_bytes, json_depth, MAX_PATCH_OPERATIONS, MAX_PROFILE_BYTES, MAX_PROFILE_DEPTH,
};
use serde_json::{json, Value};

const JSON_PATCH: &str = "application/json-patch+json";
const MERGE_PATCH: &str = "application/merge-patch+json";

/// `request` from the AF `id`, by its client certificate.
fn from_af(id: &str, mut request: SbiRequest) -> SbiRequest {
    request.peer_cert_nf_instance_id = Some(id.to_string());
    request.peer_cert_nf_types = vec!["AF".to_string()];
    request
}

async fn register(id: &str, extra: Value) -> SbiResponse {
    let mut profile = json!({
        "nfInstanceId": id,
        "nfType": "AF",
        "nfStatus": "REGISTERED",
        "ipv4Addresses": ["192.0.2.1"],
        "customInfo": {},
    });
    json_merge_patch(&mut profile, &extra);
    let request = SbiRequest::put(format!("/nnrf-nfm/v1/nf-instances/{id}"))
        .with_body(profile.to_string(), "application/json");
    handle_nf_register(id, &from_af(id, request)).await
}

async fn patch(id: &str, content_type: &str, body: &Value) -> SbiResponse {
    let request = SbiRequest::patch(format!("/nnrf-nfm/v1/nf-instances/{id}"))
        .with_body(body.to_string(), content_type);
    handle_nf_update(id, &from_af(id, request)).await
}

fn stored(id: &str) -> Value {
    nf_manager().get(id).expect("registered").to_json()
}

/// `levels` objects in each other.
fn nested(levels: usize) -> Value {
    (0..levels).fold(json!(1), |inner, _| json!({ "n": inner }))
}

fn cause(response: &SbiResponse) -> String {
    let body: Value = response.json_body().expect("ProblemDetails");
    body["cause"].as_str().expect("cause").to_string()
}

/// `body` is refused with `status` and the stored profile is as it was.
async fn assert_refused(id: &str, content_type: &str, body: &Value, status: u16) {
    let before = stored(id);
    let response = patch(id, content_type, body).await;
    assert_eq!(response.status, status, "{:?}", response.http.content);
    let expected = match status {
        413 => "MAX_JSON_SIZE_EXCEEDED",
        _ => "INVALID_MSG_FORMAT",
    };
    assert_eq!(cause(&response), expected);
    assert_eq!(stored(id), before, "the stored profile changed");
}

#[tokio::test]
async fn a_patch_has_a_limited_number_of_operations() {
    let id = "27040000-0000-4000-8000-000000000001";
    assert_eq!(register(id, json!({})).await.status, 201);
    let operations = |n| -> Value {
        (0..n)
            .map(|i| json!({"op": "add", "path": "/customInfo/i", "value": i}))
            .collect()
    };
    assert_refused(id, JSON_PATCH, &operations(MAX_PATCH_OPERATIONS + 1), 400).await;
    let most = operations(MAX_PATCH_OPERATIONS);
    assert_eq!(patch(id, JSON_PATCH, &most).await.status, 200);
}

/// Each copy doubles the document: 40 of them would make a small one a terabyte.
#[tokio::test]
async fn copies_cannot_grow_a_profile_over_the_limit() {
    let id = "27040000-0000-4000-8000-000000000002";
    assert_eq!(register(id, json!({})).await.status, 201);
    let doubling: Value = (0..40)
        .map(|i| {
            let path = format!("/customInfo/c{i}");
            json!({"op": "copy", "from": "/customInfo", "path": path})
        })
        .collect();
    assert_refused(id, JSON_PATCH, &doubling, 413).await;

    // One copy is an ordinary operation.
    let one = json!([{"op": "copy", "from": "/ipv4Addresses", "path": "/customInfo/a"}]);
    assert_eq!(patch(id, JSON_PATCH, &one).await.status, 200);
    assert_eq!(stored(id)["customInfo"]["a"], json!(["192.0.2.1"]));
}

/// What is removed again is not given back: the work is limited, not only the result.
#[tokio::test]
async fn removing_a_copy_does_not_allow_another() {
    let id = "27040000-0000-4000-8000-000000000003";
    let big = "x".repeat(MAX_PROFILE_BYTES / 4);
    let response = register(id, json!({ "customInfo": { "big": big } })).await;
    assert_eq!(response.status, 201);
    let mut operations = Vec::new();
    for _ in 0..4 {
        operations.push(json!({"op": "copy", "from": "/customInfo/big", "path": "/b"}));
        operations.push(json!({"op": "remove", "path": "/b"}));
    }
    assert_refused(id, JSON_PATCH, &Value::Array(operations), 413).await;
    nf_manager().deregister(id).expect("registered");
}

#[tokio::test]
async fn no_operation_nests_a_profile_too_deep() {
    let id = "27040000-0000-4000-8000-000000000004";
    // `customInfo` is the second level of the profile.
    let deepest = nested(MAX_PROFILE_DEPTH - 1);
    let extra = json!({ "customInfo": deepest, "flat": 1 });
    assert_eq!(register(id, extra).await.status, 201);
    assert_eq!(json_depth(&stored(id)), MAX_PROFILE_DEPTH);

    let deeper = nested(MAX_PROFILE_DEPTH);
    for refused in [
        json!([{"op": "add", "path": "/customInfo", "value": deeper}]),
        json!([{"op": "replace", "path": "/flat", "value": deeper}]),
        json!([{"op": "add", "path": "/m", "value": {}},
               {"op": "copy", "from": "/customInfo", "path": "/m/c"}]),
        json!([{"op": "add", "path": "/m", "value": {}},
               {"op": "move", "from": "/customInfo", "path": "/m/c"}]),
    ] {
        assert_refused(id, JSON_PATCH, &refused, 400).await;
    }
    assert_refused(id, MERGE_PATCH, &json!({ "flat": deeper }), 400).await;
}

/// A merge patch as large as a request may be, onto a profile that is not small.
#[tokio::test]
async fn a_merge_patch_cannot_grow_a_profile_over_the_limit() {
    let id = "27040000-0000-4000-8000-000000000005";
    let half = "x".repeat(MAX_PROFILE_BYTES / 2);
    let extra = json!({ "customInfo": { "a": half } });
    assert_eq!(register(id, extra).await.status, 201);
    let more = json!({ "customInfo": { "b": half } });
    assert_refused(id, MERGE_PATCH, &more, 413).await;
    nf_manager().deregister(id).expect("registered");
}

#[tokio::test]
async fn a_registration_is_held_to_the_same_limits() {
    let id = "27040000-0000-4000-8000-000000000006";
    let deep = json!({ "customInfo": nested(MAX_PROFILE_DEPTH) });
    let response = register(id, deep).await;
    assert_eq!(response.status, 400);
    assert_eq!(cause(&response), "INVALID_MSG_FORMAT");
    let large = json!({ "customInfo": "x".repeat(MAX_PROFILE_BYTES) });
    let response = register(id, large).await;
    assert_eq!(response.status, 413);
    assert_eq!(cause(&response), "MAX_JSON_SIZE_EXCEEDED");
    assert!(nf_manager().get(id).is_none(), "nothing is stored");
}

/// A profile restored from before the limits keeps its heartbeats, and cannot grow.
#[tokio::test]
async fn a_restored_profile_over_a_limit_keeps_its_heartbeat() {
    let id = "27040000-0000-4000-8000-000000000007";
    let restored = NfProfile::from_json(&json!({
        "nfInstanceId": id,
        "nfType": "AF",
        "nfStatus": "REGISTERED",
        "ipv4Addresses": ["192.0.2.1"],
        "heartBeatTimer": 10,
        "customInfo": { "deep": nested(MAX_PROFILE_DEPTH + 5), "big": "x".repeat(MAX_PROFILE_BYTES) },
    }))
    .expect("profile");
    nf_manager().register(restored).expect("restored");

    let heartbeat = json!([{"op": "replace", "path": "/nfStatus", "value": "REGISTERED"}]);
    assert_eq!(patch(id, JSON_PATCH, &heartbeat).await.status, 200);
    let more = json!([{"op": "add", "path": "/customInfo/more", "value": "y"}]);
    assert_refused(id, JSON_PATCH, &more, 413).await;
    let smaller = json!([{"op": "remove", "path": "/customInfo/big"}]);
    assert_eq!(patch(id, JSON_PATCH, &smaller).await.status, 200);
    nf_manager().deregister(id).expect("registered");
}

/// A profile far larger than one of ours: 100 services with 30 allowed NF types and 20
/// addresses each, and an SMF that serves 5000 tracking areas. It registers, and an
/// update of every service passes.
#[tokio::test]
async fn a_large_real_profile_is_within_the_limits() {
    let id = "27040000-0000-4000-8000-000000000008";
    let services: Vec<Value> = (0..100)
        .map(|i| {
            json!({
                "serviceInstanceId": format!("{id}-nsmf-pdusession-{i}"),
                "serviceName": "nsmf-pdusession",
                "versions": [{"apiVersionInUri": "v1", "apiFullVersion": "1.3.0"}],
                "scheme": "https",
                "nfServiceStatus": "REGISTERED",
                "fqdn": format!("smf-{i}.5gc.mnc001.mcc001.3gppnetwork.org"),
                "allowedNfTypes": vec!["NWDAF"; 30],
                "ipEndPoints": vec![json!({"ipv4Address": "192.0.2.10", "port": 7777}); 20],
            })
        })
        .collect();
    let areas: Vec<Value> = (0..5000)
        .map(|i| json!({"plmnId": {"mcc": "001", "mnc": "01"}, "tac": format!("{i:06x}")}))
        .collect();
    let extra = json!({ "nfServices": services, "smfInfo": { "taiList": areas } });
    assert_eq!(register(id, extra).await.status, 201);

    let profile = stored(id);
    assert!(json_bytes(&profile) < MAX_PROFILE_BYTES / 2);
    assert!(json_depth(&profile) < MAX_PROFILE_DEPTH / 4);
    let suspend: Value = (0..100)
        .map(|i| {
            let path = format!("/nfServices/{i}/nfServiceStatus");
            json!({"op": "replace", "path": path, "value": "SUSPENDED"})
        })
        .collect();
    assert_eq!(patch(id, JSON_PATCH, &suspend).await.status, 200);
    nf_manager().deregister(id).expect("registered");
}
