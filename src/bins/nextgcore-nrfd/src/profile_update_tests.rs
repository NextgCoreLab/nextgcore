//! NFUpdate against a version of the profile, and on attributes it does not have (TS 29.510
//! §5.2.2.3.1B, §5.2.2.3.2).

use super::*;
use serde_json::{json, Value};

const JSON_PATCH: &str = "application/json-patch+json";

/// An NF of its own for each test.
struct Nf(&'static str);

impl Nf {
    fn asks(&self, mut request: SbiRequest) -> SbiRequest {
        request.peer_cert_nf_instance_id = Some(self.0.to_string());
        request.peer_cert_nf_types = vec!["AF".to_string()];
        request
    }

    async fn register(&self, load: u32) -> SbiResponse {
        let profile = json!({
            "nfInstanceId": self.0, "nfType": "AF", "nfStatus": "REGISTERED",
            "ipv4Addresses": ["192.0.2.1"], "load": load,
            "nfServices": [{"serviceInstanceId": "s", "serviceName": "svc-2706"}],
        });
        let request = SbiRequest::put(format!("/nnrf-nfm/v1/nf-instances/{}", self.0))
            .with_body(profile.to_string(), "application/json");
        handle_nf_register(self.0, &self.asks(request)).await
    }

    async fn patch(&self, patch: Value, if_match: Option<&str>) -> SbiResponse {
        let media = if patch.is_array() {
            JSON_PATCH
        } else {
            "application/merge-patch+json"
        };
        let mut request = SbiRequest::patch(format!("/nnrf-nfm/v1/nf-instances/{}", self.0))
            .with_body(patch.to_string(), media);
        if let Some(tag) = if_match {
            request.http.set_header("If-Match", tag);
        }
        handle_nf_update(self.0, &self.asks(request)).await
    }

    async fn get(&self, features: &str) -> SbiResponse {
        let mut request = SbiRequest::get(format!("/nnrf-nfm/v1/nf-instances/{}", self.0));
        request.http.set_param("requester-features", features);
        handle_nf_profile_retrieval(self.0, &request).await
    }

    fn stored(&self) -> Value {
        nf_manager().get(self.0).expect("registered").to_json()
    }
}

impl Drop for Nf {
    fn drop(&mut self) {
        let _ = nf_manager().deregister(self.0);
        disarm_heartbeat_timer(self.0);
    }
}

fn tag(response: &SbiResponse) -> String {
    let tag = response.http.get_header("etag").expect("an ETag").clone();
    assert!(
        tag.starts_with('"') && tag.ends_with('"'),
        "not strong: {tag}"
    );
    tag
}

fn set_priority(value: u32) -> Value {
    json!([{"op": "add", "path": "/priority", "value": value}])
}

#[tokio::test]
async fn an_update_of_another_version_is_refused_2706() {
    let nf = Nf("27060000-0000-4000-8000-000000000001");
    let created = nf.register(1).await;
    assert_eq!(created.status, 201);
    let first = tag(&created);
    assert_eq!(tag(&nf.get("").await), first, "the same version");

    let updated = nf.patch(set_priority(5), Some(&first)).await;
    assert_eq!(updated.status, 200);
    let second = tag(&updated);
    assert_ne!(second, first);

    for old in [first.as_str(), "\"other\"", "", &format!("W/{second}")] {
        let refused = nf.patch(set_priority(9), Some(old)).await;
        assert_eq!(refused.status, 412, "If-Match: {old}");
        assert_eq!(refused.json_body::<Value>().expect("JSON")["status"], 412);
        assert_eq!(nf.stored()["priority"], 5, "nothing changed");
    }
    let any = format!("{first}, {second}");
    for (value, wanted) in [(6, Some(any.as_str())), (7, Some("*")), (8, None)] {
        assert_eq!(nf.patch(set_priority(value), wanted).await.status, 200);
        assert_eq!(nf.stored()["priority"], value);
    }

    // A replacement has a tag too, and the content alone decides it.
    let replaced = nf.register(1).await;
    assert_eq!(replaced.status, 200);
    assert_eq!(tag(&replaced), first);
}

/// Each form of the profile has a tag of its own, and an update takes either.
#[tokio::test]
async fn the_tag_of_each_form_is_accepted_2706() {
    let nf = Nf("27060000-0000-4000-8000-000000000002");
    let as_array = tag(&nf.register(1).await);
    let as_map = tag(&nf.get("1").await);
    assert_ne!(as_map, as_array);
    let answer = nf.patch(set_priority(1), Some(&as_map)).await;
    assert_eq!(answer.status, 200);
    assert_eq!(nf.patch(set_priority(2), Some(&as_map)).await.status, 412);
}

/// The answer to a heartbeat has no tag, and one that changes nothing leaves the tag.
#[tokio::test]
async fn a_heartbeat_gets_no_tag_2706() {
    let nf = Nf("27060000-0000-4000-8000-000000000003");
    let first = tag(&nf.register(1).await);
    let alive = json!({"op": "replace", "path": "/nfStatus", "value": "REGISTERED"});
    let load = |path: &str, v: u32| json!({"op": "add", "path": path, "value": v});
    let has_tag = |response: SbiResponse| {
        assert_eq!(response.status, 200);
        response.http.get_header("etag").is_some()
    };
    assert!(!has_tag(nf.patch(json!([alive]), None).await));
    assert_eq!(tag(&nf.get("").await), first);
    for heartbeat in [
        json!([alive, load("/load", 2)]),
        json!([alive, load("/nfServices/0/load", 3)]),
        json!({"nfStatus": "REGISTERED", "load": 4}),
    ] {
        assert!(
            !has_tag(nf.patch(heartbeat.clone(), None).await),
            "{heartbeat}"
        );
    }
    // The load is a part of the profile.
    assert_ne!(tag(&nf.get("").await), first);
    let asleep = json!({"op": "replace", "path": "/nfStatus", "value": "SUSPENDED"});
    for update in [
        json!([alive, load("/priority", 1)]),
        json!([load("/load", 5)]),
        json!({"nfStatus": "REGISTERED", "priority": 2}),
        json!([asleep]),
    ] {
        assert!(has_tag(nf.patch(update.clone(), None).await), "{update}");
    }
}

/// #2715: 409 for a location that is not there, 400 for a patch that is wrong in itself.
#[tokio::test]
async fn a_patch_of_an_absent_attribute_is_a_conflict_2715() {
    let nf = Nf("27150000-0000-4000-8000-000000000001");
    assert_eq!(nf.register(1).await.status, 201);
    let before = nf.stored();
    let first = json!({"op": "replace", "path": "/load", "value": 99});
    for (status, operation) in [
        (
            409,
            json!({"op": "replace", "path": "/capacity", "value": 1}),
        ),
        (409, json!({"op": "remove", "path": "/capacity"})),
        (409, json!({"op": "remove", "path": "/nfServices/1"})),
        (
            409,
            json!({"op": "replace", "path": "/nfServices/1/priority", "value": 1}),
        ),
        (
            409,
            json!({"op": "add", "path": "/nfServices/2", "value": {}}),
        ),
        (409, json!({"op": "add", "path": "/smfInfo/x", "value": 1})),
        (409, json!({"op": "add", "path": "/load/x", "value": 1})),
        (409, json!({"op": "remove", "path": "/load/x/y"})),
        (
            409,
            json!({"op": "move", "from": "/capacity", "path": "/priority"}),
        ),
        (
            409,
            json!({"op": "copy", "from": "/capacity", "path": "/priority"}),
        ),
        (409, json!({"op": "test", "path": "/capacity", "value": 1})),
        (409, json!({"op": "test", "path": "/load", "value": 1})),
        (400, json!({"op": "merge", "path": "/load", "value": 1})),
        (400, json!({"op": "replace", "path": "/load"})),
        (400, json!({"op": "remove"})),
        (400, json!({"op": "move", "path": "/load"})),
        (400, json!({"op": "remove", "path": "load"})),
        (400, json!({"op": "remove", "path": "/nfServices/x"})),
    ] {
        let answer = nf.patch(json!([first, operation]), None).await;
        assert_eq!(answer.status, status, "{operation}");
        let problem: Value = answer.json_body().expect("JSON");
        assert_eq!(problem["status"], status, "{operation}");
        assert_eq!(nf.stored(), before, "{operation}: nothing changed");
    }
}

/// #2702: the ID in use cannot be changed; a flag without a value asks for nothing.
#[test]
fn a_late_instance_id_stops_the_start_2702() {
    let own = nrf_instance_id();
    assert!(pin_instance_id(None).is_ok());
    assert!(pin_instance_id(Some(" ")).is_ok());
    let late = pin_instance_id(Some("27020000-0000-4000-8000-000000000009"));
    let error = late.expect_err("the ID is in use").to_string();
    assert!(error.contains(own), "{error}");
    assert_eq!(nrf_instance_id(), own);
}
