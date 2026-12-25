//! #3042: the EEC context of an EEC registered here, through the request handler.

use crate::served_tests::{Rig, APP, EAS, EEC, OTHER};
use crate::tests::{bearer_sub, block_on, signing_key};
use crate::*;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};

const API: &str = "eees-eecregistration";

fn send(who: &str, api: &str, method: &str, path: &str, body: Value) -> (u16, Value) {
    let mut request = SbiRequest::post(path)
        .with_header("Authorization", bearer_sub(&signing_key(), "k1", api, who))
        .with_body(body.to_string(), "application/json");
    request.header.method = method.to_string();
    let answer = block_on(ees_sbi_request_handler(request));
    let body = answer.http.content.as_deref().unwrap_or("null");
    (answer.status, serde_json::from_str(body).unwrap())
}

fn registration(more: Value) -> Value {
    let mut body = json!({"eecId": "eec-2", "ueId": "msisdn-2",
        "acProfs": [{"acId": "ac-1", "eass": [{"easId": APP}]}]});
    for (name, value) in more.as_object().unwrap() {
        body[name] = value.clone();
    }
    body
}

/// Register at this EES: the path of the registration and its context ID.
fn register(more: Value) -> (String, String) {
    let path = "/eees-eecregistration/v1/registrations";
    let (status, reg) = send(EEC, API, "POST", path, registration(more));
    assert_eq!(status, 201, "{reg}");
    let id = reg["registrationId"].as_str().unwrap();
    let cntx = reg["eecCntxId"].as_str().unwrap();
    (format!("{path}/{id}"), cntx.to_string())
}

/// What a peer EES gets for `cntx`.
fn pull(cntx: &str) -> Option<Value> {
    let ctx = ees_self().read().unwrap().eec_context_pull(cntx)?;
    Some(serde_json::to_value(ctx).unwrap())
}

/// Every registration has its own context, made from what the EEC registered and
/// subscribed to.
#[test]
fn a_registration_gets_a_context_of_its_own_3042() {
    let _rig = Rig::new();
    let subscribe = |who: &str| {
        let body = json!({"eecId": "eec-2", "ueId": "msisdn-2", "easIds": [APP],
            "eventIds": "ACR_COMPLETE", "notificationDestination": "http://eec/cb"});
        let path = "/eees-acrevents/v1/subscriptions";
        send(who, "eees-acrevents", "POST", path, body).0
    };
    let (_, first) = register(json!({"eecSvcContSupp": ["EEC_INITIATED"], "ueMobilityReq": true}));
    assert_eq!(subscribe(EEC), 201);
    let mut ctx = pull(&first).expect("the context of the registration");
    let subs = ctx.as_object_mut().unwrap().remove("e1Subs").unwrap();
    assert_eq!(subs.as_array().unwrap().len(), 1);
    let expected = json!({"eecId": "eec-2", "cntxId": first, "ueId": "msisdn-2",
        "acProfs": [{"acId": "ac-1", "eass": [{"easId": APP}]}],
        "eecSrvContSupp": {"srvContSupp": true, "acrScenarios": ["EEC_INITIATED"]},
        "ueMobSuppInd": true});
    assert_eq!(ctx, expected);

    // An ID the EEC sends without a source EES is not taken over.
    let (_, second) = register(json!({"eecCntxId": "chosen-by-the-eec"}));
    assert!(second != first && second != "chosen-by-the-eec");
    assert_eq!(pull("chosen-by-the-eec"), None);
    let of_second = pull(&second).unwrap();
    assert_eq!(of_second.get("eecSrvContSupp"), None);
    assert!(pull(&first).is_some());
}

/// The context has the registration's updates, under the same ID, and ends with it.
#[test]
fn the_context_follows_its_registration_3042() {
    let _rig = Rig::new();
    let (path, cntx) = register(json!({}));
    let put = registration(json!({"eecCntxId": "another", "ueMobilityReq": true}));
    let (status, reg) = send(EEC, API, "PUT", &path, put);
    assert_eq!((status, &reg["eecCntxId"]), (200, &json!(cntx)));
    assert_eq!(pull(&cntx).unwrap()["ueMobSuppInd"], true);
    let patch = json!({"eecCntxId": null, "ueMobilityReq": false});
    let (status, reg) = send(EEC, API, "PATCH", &path, patch);
    assert_eq!((status, &reg["eecCntxId"]), (200, &json!(cntx)));
    assert_eq!(pull(&cntx).unwrap()["ueMobSuppInd"], false);
    assert_eq!(pull("another"), None);
    let (_, got) = send(EEC, API, "GET", &path, json!(null));
    assert_eq!(got["eecCntxId"], json!(cntx));

    assert_eq!(send(EEC, API, "DELETE", &path, json!(null)).0, 204);
    assert_eq!(pull(&cntx), None);
}

/// An EEC that leaves while its UE is relocated: the T-EES still gets the context, for
/// the lifetime of a relocation. The same when the registration expires.
#[test]
fn the_context_stays_for_an_acr_in_progress_3042() {
    let rig = Rig::new();
    let (path, cntx) = register(json!({}));
    let initiate = json!({"requestorId": "eec-2", "easId": APP, "ueId": "msisdn-2",
        "easNotifInd": false, "tEasEndpoint": {"fqdn": "t-eas"}});
    assert_eq!(rig.acr(EEC, "initiate", initiate), 204);
    let before = pull(&cntx).unwrap();
    let (_, short) = register(json!({"expTime": types::epoch_to_rfc3339(types::now_epoch() + 60)}));
    assert_eq!(send(EEC, API, "DELETE", &path, json!(null)).0, 204);
    assert_eq!(pull(&cntx), Some(before));

    let sweep = |after: i64| {
        let now = types::now_epoch() + after;
        ees_self().read().unwrap().sweep_expired(now);
    };
    sweep(120);
    assert!(pull(&short).is_some(), "expired during the ACR");
    sweep(context::RelocationLimits::default().lifetime_secs + 120);
    assert_eq!((pull(&cntx), pull(&short)), (None, None));
}

/// Register at the first EES, then at a second one with that context ID and the first
/// as the source: the second has the context, under its own new ID as well.
#[test]
fn the_context_arrives_at_the_second_ees_3042() {
    // The global lock first, as in every test that takes both.
    let rig = Rig::new();
    let _hook = relocation::lock_pull_hook();
    relocation::set_peers(relocation::test_peers());
    let (path, at_first) = register(json!({}));
    let session = json!({"easId": APP, "endPt": {"fqdn": "s-eas"}});
    // What the first EES answers, with a session.
    let mut answer = pull(&at_first).unwrap();
    answer["sessCntxs"] = json!({"sessCntxs": [session]});
    assert_eq!(send(EEC, API, "DELETE", &path, json!(null)).0, 204);

    let asked = Arc::new(Mutex::new(Vec::new()));
    let seen = asked.clone();
    relocation::set_pull_hook(Arc::new(move |req: &relocation::PullRequest| {
        seen.lock().unwrap().push(req.eec_cntx_id.clone());
        let ctx = serde_json::from_value(answer.clone()).unwrap();
        relocation::PullOutcome::Retrieved(Box::new(ctx))
    }));
    let source = json!({"eecCntxId": at_first, "srcEesId": "s-ees.example.com"});
    let (_, at_second) = register(source);
    assert_eq!(
        asked.lock().unwrap().as_slice(),
        std::slice::from_ref(&at_first)
    );
    assert_ne!(at_second, at_first);
    let own = pull(&at_second).unwrap();
    assert_eq!(own["sessCntxs"], json!({"sessCntxs": [session]}));
    assert_eq!(own["acProfs"][0]["acId"], "ac-1");
    assert_eq!(pull(&at_first).unwrap()["sessCntxs"], own["sessCntxs"]);

    // The own context is no evidence of a relocation to this EES (nextgcore#3038).
    let ees = ees_self();
    assert!(!ees
        .read()
        .unwrap()
        .eec_context_any(|c| c.cntx_id == at_second));
    relocation::clear_pull_hook();
    drop(rig);
}

/// The subscriptions another consumer made in the name of the EEC are not in its context.
#[test]
fn the_context_has_no_subscription_of_another_consumer_3042() {
    let _rig = Rig::new();
    let (_, cntx) = register(json!({}));
    for (who, count) in [(OTHER, 0), (EAS, 0), (EEC, 1)] {
        let body = json!({"eecId": "eec-2", "easEventType": "EAS_AVAILABILITY_CHANGE",
            "notificationDestination": "http://eec/cb"});
        let path = "/eees-easdiscovery/v1/subscriptions";
        let (status, answer) = send(who, "eees-easdiscovery", "POST", path, body);
        assert_eq!(status, 201, "{answer}");
        let subs = pull(&cntx).unwrap()["e1Subs"]
            .as_array()
            .map_or(0, Vec::len);
        assert_eq!(subs, count, "{who}");
    }
}
