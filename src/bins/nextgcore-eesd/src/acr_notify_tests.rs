//! #3034, #3035: which ACR management events are accepted, and who is told of an ACR.

use crate::notifier::{self, Notifier, QueueNotifier, QueuedNotification};
use crate::served_tests::{Rig, APP, EAS, EEC, OTHER, UE};
use crate::tests::block_on;
use crate::*;
use serde_json::{json, Value};
use std::sync::Arc;

const API: &str = "eees-acrmgntevent";

/// A [`Rig`] whose notifications are caught.
struct Told {
    rig: Rig,
    sent: Arc<QueueNotifier>,
}

impl Told {
    fn new() -> Self {
        let rig = Rig::new();
        let sent = Arc::new(QueueNotifier::default());
        notifier::set_notifier(sent.clone());
        Self { rig, sent }
    }

    fn subscribe(&self, who: &str, eas_id: &str, events: &[&str], to: &str) -> u16 {
        let events: Vec<Value> = events.iter().map(|e| json!({ "event": e })).collect();
        let body = json!({"easId": eas_id, "eventSubscs": events,
            "notificationDestination": format!("http://{to}/cb")});
        self.rig.post(who, API, "subscriptions", body)
    }

    /// What was sent since the last call: the host told, and the reports.
    fn reports(&self) -> Vec<(String, Value)> {
        let queued: Vec<QueuedNotification> = self.sent.drain();
        let mut out: Vec<(String, Value)> = queued
            .into_iter()
            .map(|q| {
                assert_eq!(q.kind, "AcrMgntEventsNotification");
                assert!(q.body["subpId"].as_str().is_some_and(|id| !id.is_empty()));
                let host = q.callback_uri.trim_start_matches("http://");
                let mut reports = q.body["eventReports"].clone();
                for report in reports.as_array_mut().unwrap() {
                    let at = report.as_object_mut().unwrap().remove("timeStamp");
                    assert!(at.is_some());
                }
                (host.trim_end_matches("/cb").to_string(), reports)
            })
            .collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }
}

impl Drop for Told {
    fn drop(&mut self) {
        notifier::set_notifier(Arc::new(QueueNotifier::default()));
    }
}

/// The Initiate of the EEC, with `more` members.
fn initiate(more: Value) -> Value {
    let mut body = json!({"requestorId": "eec-1", "easId": APP, "ueId": UE, "acId": "ac-1",
        "easNotifInd": true, "sEasEndpoint": {"fqdn": "s-eas"}, "tEasEndpoint": {"fqdn": "t-eas"}});
    for (name, value) in more.as_object().unwrap() {
        body[name] = value.clone();
    }
    body
}

fn act(status: &str, peer: &str, ue: &str) -> Value {
    json!({"event": "ACT_START_STOP", "actStatus": status, "acId": "ac-1",
        "easEndPoint": {"fqdn": peer}, "ueId": {"gpsi": ue}})
}

/// Of three subscribers the one of the S-EAS is told, and it learns the UE, the AC and
/// the T-EAS. The other EAS of the application and a consumer that registered neither
/// are not.
#[test]
fn an_initiate_tells_the_s_eas_to_start_3035() {
    let told = Told::new();
    let t_eas = "6b1d7e3c-0000-4000-8000-00000000a004";
    for (who, to) in [(EAS, "s"), (t_eas, "t"), (OTHER, "other")] {
        assert_eq!(told.subscribe(who, APP, &["ACT_START_STOP"], to), 201);
    }
    assert_eq!(told.subscribe(EAS, APP, &["ACR_SELECTION"], "s-else"), 201);

    assert_eq!(told.rig.acr(EEC, "initiate", initiate(json!({}))), 204);
    let start = json!([act("ACT_START", "t-eas", UE)]);
    assert_eq!(told.reports(), [("s".to_string(), start.clone())]);

    // The S-EAS can also be named by its endpoint alone, and the ACR has parameters.
    let more = json!({"easId": null, "acrParams": {"predictExpTime": "2030-01-01T00:00:00Z"}});
    assert_eq!(told.rig.acr(EEC, "initiate", initiate(more)), 204);
    let mut with_params = start.clone();
    with_params[0]["acrParams"] = json!({"predictExpTime": "2030-01-01T00:00:00Z"});
    assert_eq!(told.reports(), [("s".to_string(), with_params)]);

    // Without the indication, and for a refused Initiate, nobody is told.
    let quiet = initiate(json!({"easNotifInd": false}));
    assert_eq!(told.rig.acr(EEC, "initiate", quiet), 204);
    assert_eq!(told.rig.acr(OTHER, "initiate", initiate(json!({}))), 403);
    assert_eq!(told.reports(), []);
}

/// A changed T-EAS: the transfer to the previous one is stopped, before the new starts.
#[test]
fn a_change_of_the_t_eas_stops_the_previous_transfer_3035() {
    let told = Told::new();
    assert_eq!(told.subscribe(EAS, APP, &["ACT_START_STOP"], "s"), 201);
    let previous = json!({"prevEasNotifInd": true, "prevTEasEndpoint": {"fqdn": "old-eas"}});
    assert_eq!(told.rig.acr(EEC, "initiate", initiate(previous)), 204);
    let stop = act("ACT_STOP", "old-eas", UE);
    let both = json!([stop, act("ACT_START", "t-eas", UE)]);
    assert_eq!(told.reports(), [("s".to_string(), both)]);

    let only_stop = json!({"easNotifInd": false, "prevEasNotifInd": true,
        "prevTEasEndpoint": {"fqdn": "old-eas"}});
    assert_eq!(told.rig.acr(EEC, "initiate", initiate(only_stop)), 204);
    assert_eq!(told.reports(), [("s".to_string(), json!([stop]))]);

    // Without the indication or the endpoint there is nothing to stop.
    for more in [
        json!({"easNotifInd": false, "prevTEasEndpoint": {"fqdn": "old-eas"}}),
        json!({"easNotifInd": false, "prevEasNotifInd": true}),
    ] {
        assert_eq!(told.rig.acr(EEC, "initiate", initiate(more)), 204);
        assert_eq!(told.reports(), []);
    }
}

/// No subscription, an S-EAS that is not registered, or one that two registrations fit:
/// the Initiate stands and nobody is told.
#[test]
fn an_s_eas_that_is_not_known_is_not_guessed_3035() {
    let told = Told::new();
    assert_eq!(told.rig.acr(EEC, "initiate", initiate(json!({}))), 204);
    assert_eq!(told.reports(), [], "no subscription");
    assert_eq!(told.subscribe(EAS, APP, &["ACT_START_STOP"], "s"), 201);
    for more in [
        json!({"sEasEndpoint": {"fqdn": "elsewhere"}}),
        json!({"easId": "app.none.example.com"}),
        // s-eas and t-eas are of the same application.
        json!({"sEasEndpoint": null}),
        json!({"sEasEndpoint": null, "easId": null}),
    ] {
        assert_eq!(told.rig.acr(EEC, "initiate", initiate(more.clone())), 204);
        assert_eq!(told.reports(), [], "{more}");
    }
}

/// Every UE of the request is reported once.
#[test]
fn each_ue_has_its_report_3035() {
    let told = Told::new();
    told.rig.eec("eec-1", Some("msisdn-second"), APP, EEC);
    assert_eq!(told.subscribe(EAS, APP, &["ACT_START_STOP"], "s"), 201);
    let group = initiate(json!({"ueIds": [UE, "msisdn-second"]}));
    assert_eq!(told.rig.acr(EEC, "initiate", group), 204);
    let start = |ue: &str| act("ACT_START", "t-eas", ue);
    let both = json!([start(UE), start("msisdn-second")]);
    assert_eq!(told.reports(), [("s".to_string(), both)]);
}

/// The scenarios an EEC announces, and those it has the EES select, go to the EAS it
/// names. Nothing is sent for the EEC of another consumer.
#[test]
fn the_selected_scenarios_are_told_to_the_eas_3034() {
    let told = Told::new();
    assert_eq!(told.subscribe(EAS, APP, &["ACR_SELECTION"], "s"), 201);
    assert_eq!(told.subscribe(OTHER, APP, &["ACR_SELECTION"], "other"), 201);
    let declare = |who: &str, kind: &str, scenarios: Value| {
        let body = json!({"eecId": "eec-1", "acId": "ac-1", "selEasIds": [APP], "reqType": kind,
            "selAcrScenarios": scenarios});
        told.rig.post(who, "eees-easinfoprov", "declare", body)
    };
    let report = |scenarios: Value| {
        json!([{"event": "ACR_SELECTION", "acId": "ac-1", "ueId": {"gpsi": UE},
            "selACRScen": [{"acrList": scenarios, "acId": "ac-1", "ueId": UE}]}])
    };
    let announce = "ACR_SCENARIO_SELECTION_ANNOUNCEMENT";
    assert_eq!(declare(EEC, announce, json!(["EEC_INITIATED"])), 204);
    let expected = report(json!(["EEC_INITIATED"]));
    assert_eq!(told.reports(), [("s".to_string(), expected)]);

    let ask = json!(["SOURCE_EAS_DECIDED", "SOURCE_EES_EXECUTED"]);
    assert_eq!(declare(EEC, "ACR_SCENARIO_SELECTION_REQUEST", ask), 200);
    let expected = report(json!(["SOURCE_EAS_DECIDED"]));
    assert_eq!(told.reports(), [("s".to_string(), expected)]);

    assert_eq!(declare(OTHER, announce, json!(["EEC_INITIATED"])), 204);
    assert_eq!(declare(EEC, announce, json!([])), 204);
    assert_eq!(told.reports(), []);
}

/// An event that is never observed: refused alone, reported as failed next to one that
/// is; so at create, PUT and PATCH.
#[test]
fn an_event_without_a_source_is_no_subscription_3034() {
    let told = Told::new();
    for event in [
        "UP_PATH_CHG",
        "ACR_MONITORING",
        "ACR_FACILITATION",
        "OUT_OF_SERVICE_AREA",
        "SOMETHING_NEW",
    ] {
        assert_eq!(told.subscribe(EAS, APP, &[event], "s"), 501, "{event}");
    }
    let send = |method: &str, path: &str, body: Value| {
        let bearer = tests::bearer_sub(&tests::signing_key(), "k1", API, EAS);
        let mut request = SbiRequest::post(path)
            .with_header("Authorization", bearer)
            .with_body(body.to_string(), "application/json");
        request.header.method = method.to_string();
        let answer = block_on(ees_sbi_request_handler(request));
        let body = answer.http.content.as_deref().unwrap_or("null");
        (answer.status, serde_json::from_str::<Value>(body).unwrap())
    };
    let events = |names: &[&str]| -> Value {
        let events: Vec<Value> = names.iter().map(|e| json!({ "event": e })).collect();
        json!({"easId": APP, "eventSubscs": events, "notificationDestination": "http://s/cb"})
    };
    let mixed = events(&["UP_PATH_CHG", "ACT_START_STOP", "OUT_OF_SERVICE_AREA", "X"]);
    let failed = json!([
        {"event": "UP_PATH_CHG", "failureCode": "3GPP_UP_PATH_CHANGE_MON_NOT_AVAILABLE"},
        {"event": "OUT_OF_SERVICE_AREA", "failureCode": "3GPP_SERVICE_AREA_MON_NOT_AVAILABLE"},
        {"event": "X", "failureCode": "OTHER_REASONS"},
    ]);
    let (status, created) = send("POST", ACRMGNTEVENT_SUBSCRIPTIONS_PATH, mixed.clone());
    assert_eq!(status, 201);
    assert_eq!(created["eventSubscs"], json!([{"event": "ACT_START_STOP"}]));
    assert_eq!(created["failEventReports"], failed);
    let path = created["self"].as_str().unwrap();

    // Another change leaves the list of failed events as it is.
    let moved = json!({"notificationDestination": "http://s2/cb"});
    assert_eq!(send("PATCH", path, moved).1["failEventReports"], failed);
    let one = json!({"eventSubscs": [{"event": "ACR_SELECTION"}]});
    let (status, patched) = send("PATCH", path, one);
    assert_eq!((status, patched.get("failEventReports")), (200, None));
    let none = json!({"eventSubscs": [{"event": "UP_PATH_CHG"}]});
    assert_eq!(send("PATCH", path, none).0, 501);
    assert_eq!(send("PUT", path, events(&["UP_PATH_CHG"])).0, 501);
    assert_eq!(send("GET", path, json!(null)).1, patched, "unchanged");
    let (status, replaced) = send("PUT", path, mixed);
    assert_eq!((status, &replaced["failEventReports"]), (200, &failed));
}
