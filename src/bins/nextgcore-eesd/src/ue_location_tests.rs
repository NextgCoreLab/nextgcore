//! [`crate::ue_location`] over the router, with a NEF that listens on a real socket (#3044).

use super::served_tests::{Rig, APP, EAS, EEC, OTHER, UE};
use super::tests::{bearer_sub, signing_key};
use super::*;
use nextgcore_sbi::server::SbiServerConfig;
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::sync::Mutex;
use tokio::sync::oneshot;

/// #3709
mod notifications;

const API: &str = "eees-uelocation";
const CB: &str = "http://eas-3044.example/location";

/// What the NEF was asked, and how it answers.
#[derive(Default)]
struct NefState {
    created: Vec<Value>,
    deleted: Vec<String>,
    /// Instead of 201.
    refuse: Option<u16>,
    /// Reported at once, before the 201.
    location: Option<Value>,
    /// The next answers wait for these.
    held: VecDeque<oneshot::Receiver<()>>,
}

struct Stack {
    rig: Rig,
    rt: tokio::runtime::Runtime,
    nef: Arc<Mutex<NefState>>,
    _server: SbiServer,
}

impl Drop for Stack {
    fn drop(&mut self) {
        ue_location::clear_for_test();
        auth::set_callback_exemptions(Vec::new());
    }
}

fn cell(id: &str) -> Value {
    json!({"cellId": id, "trackingAreaId": "00101-1"})
}

/// The report of the NEF, over the router and without a bearer.
async fn report(token: &str, body: Value) -> u16 {
    let path = format!("/{}/{token}", ue_location::ROUTE_ROOT);
    let request = SbiRequest::post(path).with_body(body.to_string(), "application/json");
    ees_sbi_request_handler(request).await.status
}

fn located(location: Value) -> Value {
    json!({
        "subscription": "/3gpp-monitoring-event/v1/ees/subscriptions/1",
        "monitoringEventReports": [
            {"monitoringType": "LOCATION_REPORTING", "locationInfo": location},
        ],
    })
}

fn token_in(asked: &Value) -> String {
    let destination = asked["notificationDestination"].as_str().unwrap();
    let base = "http://ees.example:7777/ees-ue-location-notify/";
    destination.strip_prefix(base).unwrap().to_string()
}

async fn answer_as_nef(nef: Arc<Mutex<NefState>>, request: SbiRequest) -> SbiResponse {
    let path = request.header.uri.clone();
    let collection = "/3gpp-monitoring-event/v1/ees/subscriptions";
    if request.header.method == "DELETE" {
        nef.lock().unwrap().deleted.push(path);
        return SbiResponse::with_status(204);
    }
    assert!(path.ends_with(collection), "{path}");
    let asked: Value = serde_json::from_str(request.http.content.as_deref().unwrap()).unwrap();
    let (n, refuse, location, wait) = {
        let mut nef = nef.lock().unwrap();
        nef.created.push(asked.clone());
        let wait = nef.held.pop_front();
        (nef.created.len(), nef.refuse, nef.location.clone(), wait)
    };
    if let Some(wait) = wait {
        let _ = wait.await;
    }
    if let Some(status) = refuse {
        return SbiResponse::with_status(status);
    }
    if let Some(location) = location {
        assert_eq!(report(&token_in(&asked), located(location)).await, 204);
    }
    SbiResponse::with_status(201)
        .with_header("Location", format!("https://nef.example{collection}/{n}"))
}

impl Stack {
    fn new() -> Self {
        let rig = Rig::new();
        ue_location::clear_for_test();
        disc_notify::clear_for_test();
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let nef: Arc<Mutex<NefState>> = Arc::default();
        let server = SbiServer::on_listener(SbiServerConfig::new(addr), listener);
        let state = nef.clone();
        rt.block_on(server.start(move |request| answer_as_nef(state.clone(), request)))
            .unwrap();
        let config = format!("ees: {{ue_location: {{nef_uri: 'http://{addr}/exposed'}}}}");
        let config = ue_location::Config::from_root(&serde_yaml::from_str(&config).unwrap());
        ue_location::set_config(config.unwrap());
        ue_location::start(false, "ees.example", 7777);
        auth::set_callback_exemptions(oauth2_callback_exemptions());
        notifier::notifier().drain();
        Self {
            rig,
            rt,
            nef,
            _server: server,
        }
    }

    fn call(&self, who: &str, method: &str, path: &str, body: Value) -> (SbiResponse, Value) {
        let mut request = SbiRequest::get(format!("/{API}/v1/{path}"))
            .with_header("Authorization", bearer_sub(&signing_key(), "k1", API, who))
            .with_body(body.to_string(), "application/json");
        request.header.method = method.into();
        let answer = self.rt.block_on(ees_sbi_request_handler(request));
        let body = answer.http.content.as_deref().unwrap_or("null");
        let body = serde_json::from_str(body).unwrap();
        (answer, body)
    }

    fn subscribe(&self, extra: Value) -> String {
        let mut body = json!({"easId": APP, "ueId": UE, "notificationDestination": CB});
        for (k, v) in extra.as_object().unwrap() {
            body[k] = v.clone();
        }
        let (answer, stored) = self.call(EAS, "POST", "subscriptions", body.clone());
        assert_eq!(answer.status, 201, "{stored}");
        assert_eq!(stored, body);
        let location = answer.http.get_header("location").unwrap();
        let id = location.strip_prefix("/eees-uelocation/v1/").unwrap();
        id.to_string()
    }

    fn report(&self, token: &str, location: Value) -> u16 {
        self.rt.block_on(report(token, located(location)))
    }

    fn sweep(&self) {
        self.rt.block_on(ue_location::sweep());
    }

    fn token(&self, n: usize) -> String {
        token_in(&self.nef.lock().unwrap().created[n])
    }

    /// The places that the EAS was told since the last call.
    fn told(&self) -> Vec<Value> {
        let sent = notifier::notifier().drain().into_iter();
        sent.filter(|n| n.kind == "LocationNotification" && n.callback_uri == CB)
            .map(|n| {
                let events = n.body["locEvs"].as_array().unwrap();
                assert_eq!(events.len(), 1);
                assert!(n.body["subId"].is_string());
                events[0]["locInf"]["cellId"].clone()
            })
            .collect()
    }

    /// The paths deleted at the NEF, once there are `n`.
    fn deleted(&self, n: usize) -> Vec<String> {
        for _ in 0..500 {
            let deleted = self.nef.lock().unwrap().deleted.clone();
            if deleted.len() >= n {
                return deleted;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("not deleted at the NEF");
    }
}

#[test]
fn an_eas_reads_where_its_ue_is_3044() {
    let stack = Stack::new();
    stack.nef.lock().unwrap().location = Some(cell("c1"));
    let (answer, body) = stack.call(
        EAS,
        "POST",
        "fetch",
        json!({"ueId": UE, "gran": "CGI_ECGI", "suppFeat": "1"}),
    );
    assert_eq!(answer.status, 200, "{body}");
    assert_eq!(body, json!({"ueLocation": cell("c1"), "suppFeat": "0"}));
    let asked = stack.nef.lock().unwrap().created[0].clone();
    assert_eq!(asked["msisdn"], "served");
    assert_eq!(asked["monitoringType"], "LOCATION_REPORTING");
    assert_eq!(asked["accuracy"], "CGI_ECGI");
    assert_eq!(asked["maximumNumberOfReports"], 1);
    assert!(asked["monitorExpireTime"].is_string());
    // The token was for this one report.
    assert_eq!(stack.report(&token_in(&asked), cell("c2")), 401);

    // The edgeUeId that this EES gave the EAS names the UE too.
    let id = edge_ue_id::key().unwrap().id(UE, APP);
    let (answer, _) = stack.call(EAS, "POST", "fetch", json!({"ueId": id}));
    assert_eq!(answer.status, 200);
    let other = edge_ue_id::key().unwrap().id(UE, "app.other.example.com");
    let (answer, _) = stack.call(EAS, "POST", "fetch", json!({"ueId": other}));
    assert_eq!(answer.status, 403);
}

#[test]
fn a_location_is_only_for_the_eas_that_serves_the_ue_3044() {
    let stack = Stack::new();
    stack.nef.lock().unwrap().location = Some(cell("c1"));
    let other_ue = "msisdn-491700000009";
    for (who, ue) in [(OTHER, UE), (EAS, other_ue)] {
        let (answer, _) = stack.call(who, "POST", "fetch", json!({"ueId": ue}));
        assert_eq!(answer.status, 403);
        let body = json!({"easId": APP, "ueId": ue, "notificationDestination": CB});
        let (answer, _) = stack.call(who, "POST", "subscriptions", body);
        assert_eq!(answer.status, 403);
    }
    assert!(stack.nef.lock().unwrap().created.is_empty(), "not asked");

    let id = stack.subscribe(json!({}));
    for method in ["GET", "PUT", "PATCH", "DELETE"] {
        assert_eq!(stack.call(OTHER, method, &id, json!({})).0.status, 403);
    }
    assert_eq!(stack.told(), ["c1"]);

    // Its registration is gone: no report goes out, and the NEF is told.
    {
        let ctx = ees_self();
        let ctx = ctx.read().unwrap();
        for (registration, _, _) in ctx.live_eas() {
            ctx.eas_deregister(&registration);
        }
    }
    assert_eq!(stack.report(&stack.token(0), cell("c2")), 204);
    assert!(stack.told().is_empty());
    stack.sweep();
    assert_eq!(stack.deleted(1).len(), 1);
    assert_eq!(stack.call(EAS, "GET", &id, json!({})).0.status, 404);
}

#[test]
fn the_failures_of_the_nef_are_told_3044() {
    let stack = Stack::new();
    let subscription = json!({"easId": APP, "ueId": UE, "notificationDestination": CB});
    for (nef, eas) in [(403, 403), (404, 404), (400, 503), (503, 503)] {
        stack.nef.lock().unwrap().refuse = Some(nef);
        let (answer, _) = stack.call(EAS, "POST", "fetch", json!({"ueId": UE}));
        assert_eq!(answer.status, eas);
        let (answer, _) = stack.call(EAS, "POST", "subscriptions", subscription.clone());
        assert_eq!(answer.status, eas);
        assert!(answer.http.get_header("location").is_none());
    }
    // It accepts, but no report comes.
    stack.nef.lock().unwrap().refuse = None;
    let (answer, _) = stack.call(EAS, "POST", "fetch", json!({"ueId": UE}));
    assert_eq!(answer.status, 503);
}

#[test]
fn a_subscription_reports_each_new_place_once_3044() {
    let stack = Stack::new();
    stack.nef.lock().unwrap().location = Some(cell("c1"));
    let id = stack.subscribe(json!({"locGran": "CGI_ECGI"}));
    assert_eq!(stack.told(), ["c1"], "where the UE is now");
    let token = stack.token(0);
    let mut aged = cell("c1");
    aged["ageOfLocationInfo"] = json!(3);
    assert_eq!(stack.report(&token, aged), 204);
    assert_eq!(stack.report(&token, cell("c2")), 204);
    assert_eq!(stack.told(), ["c2"]);
    let without_a_place = json!({"monitoringEventReports": [
        {"monitoringType": "UE_REACHABILITY"},
        {"monitoringType": "LOCATION_REPORTING"},
    ]});
    assert_eq!(stack.rt.block_on(report(&token, without_a_place)), 204);
    assert!(stack.told().is_empty());
    let unknown = "0".repeat(32);
    assert_eq!(stack.report(&unknown, cell("c9")), 401);

    // A fetch of the same accuracy needs no NEF.
    let (answer, body) = stack.call(
        EAS,
        "POST",
        "fetch",
        json!({"ueId": UE, "gran": "CGI_ECGI"}),
    );
    assert_eq!((answer.status, &body["ueLocation"]), (200, &cell("c2")));
    assert_eq!(stack.nef.lock().unwrap().created.len(), 1);

    // The NEF ended it: the next sweep asks again, and the same place is not told again.
    stack.nef.lock().unwrap().location = Some(cell("c2"));
    let ended = json!({"cancelInd": true});
    assert_eq!(stack.rt.block_on(report(&token, ended)), 204);
    stack.sweep();
    assert_eq!(stack.nef.lock().unwrap().created.len(), 2);
    assert!(stack.told().is_empty());
    assert_eq!(stack.report(&token, cell("c3")), 401, "the old token");
    assert_eq!(stack.report(&stack.token(1), cell("c3")), 204);
    assert_eq!(stack.told(), ["c3"]);

    assert_eq!(stack.call(EAS, "DELETE", &id, json!({})).0.status, 204);
    let deleted = stack.deleted(1);
    assert_eq!(
        deleted,
        ["/exposed/3gpp-monitoring-event/v1/ees/subscriptions/2"]
    );
    assert_eq!(stack.call(EAS, "DELETE", &id, json!({})).0.status, 404);
}

#[test]
fn a_subscription_ends_as_it_asks_3044() {
    let stack = Stack::new();
    let id = stack.subscribe(json!({"eventReq": {"maxReportNbr": 2}}));
    for place in ["c1", "c2", "c3"] {
        stack.report(&stack.token(0), cell(place));
    }
    assert_eq!(stack.told(), ["c1", "c2"]);
    assert_eq!(stack.call(EAS, "GET", &id, json!({})).0.status, 404);
    assert_eq!(stack.deleted(1).len(), 1);

    let once = stack.subscribe(json!({"eventReq": {"notifMethod": "ONE_TIME"}}));
    for place in ["c1", "c2"] {
        stack.report(&stack.token(1), cell(place));
    }
    assert_eq!(stack.told(), ["c1"]);
    assert_eq!(stack.call(EAS, "GET", &once, json!({})).0.status, 404);

    let past = types::epoch_to_rfc3339(types::now_epoch() - 5);
    for (n, end) in [
        json!({"expTime": past}),
        json!({"eventReq": {"monDur": past}}),
    ]
    .into_iter()
    .enumerate()
    {
        let id = stack.subscribe(end);
        assert_eq!(stack.report(&stack.token(2 + n), cell("c1")), 204);
        assert!(stack.told().is_empty());
        assert_eq!(stack.call(EAS, "GET", &id, json!({})).0.status, 404);
        stack.sweep();
        assert_eq!(stack.deleted(3 + n).len(), 3 + n);
    }
}

#[test]
fn a_subscription_is_changed_3044() {
    let stack = Stack::new();
    let id = stack.subscribe(json!({"eventReq": {"maxReportNbr": 2}}));
    stack.report(&stack.token(0), cell("c1"));
    let later = types::epoch_to_rfc3339(types::now_epoch() + 500);
    let patch = json!({"expTime": later, "ueId": "msisdn-1"});
    let (answer, body) = stack.call(EAS, "PATCH", &id, patch);
    assert_eq!((answer.status, &body["expTime"]), (200, &json!(later)));
    assert_eq!(body["ueId"], UE, "no member of the patch");
    assert_eq!(stack.nef.lock().unwrap().created.len(), 1);

    // Another accuracy is another request at the NEF; the reports are still counted.
    let (answer, body) = stack.call(EAS, "PATCH", &id, json!({"locGran": "TA_RA"}));
    assert_eq!((answer.status, &body["locGran"]), (200, &json!("TA_RA")));
    assert_eq!(stack.nef.lock().unwrap().created[1]["accuracy"], "TA_RA");
    assert_eq!(stack.deleted(1).len(), 1);
    assert_eq!(stack.call(EAS, "GET", &id, json!({})).1, body);

    // The NEF refuses: nothing has changed.
    stack.nef.lock().unwrap().refuse = Some(403);
    let refused = stack.call(EAS, "PATCH", &id, json!({"locGran": "CGI_ECGI"}));
    assert_eq!(refused.0.status, 403);
    assert_eq!(stack.call(EAS, "GET", &id, json!({})).1, body);
    stack.nef.lock().unwrap().refuse = None;

    let put = json!({"easId": APP, "ueId": UE, "notificationDestination": CB, "locGran": "TA_RA"});
    let (answer, body) = stack.call(EAS, "PUT", &id, put.clone());
    assert_eq!((answer.status, &body), (200, &put));
    for place in ["c2", "c3", "c4"] {
        stack.report(&stack.token(1), cell(place));
    }
    assert_eq!(stack.told(), ["c1", "c2", "c3", "c4"], "no limit any more");

    let mut other_ue = put;
    other_ue["ueId"] = json!("msisdn-2");
    stack.rig.eec(
        "eec-2",
        Some("msisdn-2"),
        APP,
        "6b1d7e3c-0000-4000-8000-00000000a009",
    );
    let (answer, body) = stack.call(EAS, "PUT", &id, other_ue);
    assert_eq!(answer.status, 403);
    assert_eq!(body["cause"], "MODIFICATION_NOT_ALLOWED");
}

#[test]
fn a_wrong_request_is_refused_3044() {
    let stack = Stack::new();
    let good = json!({"easId": APP, "ueId": UE, "notificationDestination": CB});
    for (member, value, status) in [
        ("easId", Value::Null, 400),
        ("ueId", Value::Null, 400),
        ("notificationDestination", Value::Null, 400),
        ("notificationDestination", json!("eas/cb"), 400),
        ("expTime", json!("tomorrow"), 400),
        ("locGran", json!(7), 400),
        ("eventReq", json!({"maxReportNbr": 0}), 400),
        ("eventReq", json!({"monDur": 5}), 400),
        ("eventReq", json!({"notifMethod": "PERIODIC"}), 501),
        ("extGrpId", json!("g@example.com"), 501),
    ] {
        let mut bad = good.clone();
        bad[member] = value;
        let (answer, _) = stack.call(EAS, "POST", "subscriptions", bad.clone());
        assert_eq!(answer.status, status, "{bad}");
    }
    assert_eq!(stack.call(EAS, "POST", "fetch", json!({})).0.status, 400);
    assert_eq!(stack.call(EAS, "GET", "fetch", json!({})).0.status, 405);
    assert_eq!(
        stack.call(EAS, "POST", "elsewhere", json!({})).0.status,
        404
    );
    let unknown = stack.call(EAS, "GET", "subscriptions/none", json!({}));
    assert_eq!(unknown.0.status, 404);
    assert!(stack.nef.lock().unwrap().created.is_empty());
}

#[test]
fn the_nef_is_configured_3044() {
    let read = |text: &str| ue_location::Config::from_root(&serde_yaml::from_str(text).unwrap());
    assert_eq!(read("ees: {}"), Ok(None));
    assert!(read("ees: {ue_location: {nef_uri: 'https://nef:7777', scs_as_id: ees-1}}").is_ok());
    for bad in [
        "ees: {ue_location: [nef]}",
        "ees: {ue_location: {scs_as_id: ees-1}}",
        "ees: {ue_location: {nef_uri: nef}}",
        "ees: {ue_location: {nef_uri: 'https://nef', scs_as_id: a/b}}",
        "ees: {ue_location: {nef_uri: 'https://nef', nef: x}}",
    ] {
        assert!(read(bad).is_err(), "{bad}");
    }
}

/// The report that ends the subscription comes before the 201 of the NEF: it is deleted there.
#[test]
fn a_subscription_that_ends_before_the_nef_answers_is_deleted_there_3044() {
    let stack = Stack::new();
    stack.nef.lock().unwrap().location = Some(cell("c1"));
    let once = stack.subscribe(json!({"eventReq": {"notifMethod": "ONE_TIME"}}));
    assert_eq!(stack.told(), ["c1"]);
    assert_eq!(stack.call(EAS, "GET", &once, json!({})).0.status, 404);
    assert_eq!(
        stack.deleted(1),
        ["/exposed/3gpp-monitoring-event/v1/ees/subscriptions/1"]
    );
}

/// A renewal and a PATCH at the same time, answered in either order: the PATCH is kept.
#[test]
fn of_two_requests_at_once_the_later_one_is_kept_3044() {
    for renewal_first in [true, false] {
        let stack = Stack::new();
        let id = stack.subscribe(json!({}));
        ue_location::age_for_test(false);
        let ((renewal, one), (patch, two)) = (oneshot::channel(), oneshot::channel());
        stack.nef.lock().unwrap().held.extend([one, two]);
        let asked = |nef: Arc<Mutex<NefState>>, n: usize| async move {
            while nef.lock().unwrap().created.len() < n {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        let sweep = stack.rt.spawn(ue_location::sweep());
        stack.rt.block_on(asked(stack.nef.clone(), 2));
        let nef = stack.nef.clone();
        let sweep = stack.rt.spawn(async move {
            asked(nef, 3).await;
            if renewal_first {
                renewal.send(()).unwrap();
                sweep.await.unwrap();
                patch.send(()).unwrap();
                return None;
            }
            patch.send(()).unwrap();
            Some((renewal, sweep))
        });
        let (answer, _) = stack.call(EAS, "PATCH", &id, json!({"locGran": "TA_RA"}));
        assert_eq!(answer.status, 200);
        stack.rt.block_on(async {
            if let Some((renewal, sweep)) = sweep.await.unwrap() {
                renewal.send(()).unwrap();
                sweep.await.unwrap();
            }
        });
        assert_eq!(stack.nef.lock().unwrap().created[2]["accuracy"], "TA_RA");
        let mut deleted = stack.deleted(2);
        deleted.sort();
        let path = "/exposed/3gpp-monitoring-event/v1/ees/subscriptions";
        assert_eq!(deleted, [format!("{path}/1"), format!("{path}/2")]);
        assert_eq!(stack.report(&stack.token(1), cell("c1")), 401);
        assert_eq!(stack.report(&stack.token(2), cell("c1")), 204);
        assert_eq!(stack.told(), ["c1"]);
    }
}

#[test]
fn a_subscription_without_a_request_at_the_nef_gets_one_3044() {
    let stack = Stack::new();
    stack.subscribe(json!({}));
    stack.sweep();
    assert_eq!(stack.nef.lock().unwrap().created.len(), 1, "not due");
    ue_location::age_for_test(true);
    stack.sweep();
    assert_eq!(stack.nef.lock().unwrap().created.len(), 2);
    assert_eq!(stack.report(&stack.token(1), cell("c1")), 204);
    assert_eq!(stack.told(), ["c1"]);
}

/// What the NEF reported is not given out after the NEF ended or refused the monitoring.
#[test]
fn a_location_is_not_given_out_after_the_nef_ended_it_3044() {
    let stack = Stack::new();
    stack.subscribe(json!({}));
    let fetch = || {
        let (answer, body) = stack.call(EAS, "POST", "fetch", json!({"ueId": UE}));
        (answer.status, body["ueLocation"]["cellId"].clone())
    };
    let refuse = |status| stack.nef.lock().unwrap().refuse = status;
    let place = |n: usize, id: &str| {
        assert_eq!(stack.report(&stack.token(n), cell(id)), 204);
        assert_eq!(fetch(), (200, json!(id)));
    };
    place(0, "c1");
    let ended = json!({"cancelInd": true});
    assert_eq!(stack.rt.block_on(report(&stack.token(0), ended)), 204);
    refuse(Some(403));
    assert_eq!(fetch(), (403, Value::Null));
    // A new request that has reported nothing yet does not bring the old location back.
    refuse(None);
    stack.sweep();
    let renewed = stack.nef.lock().unwrap().created.len() - 1;
    refuse(Some(403));
    assert_eq!(fetch(), (403, Value::Null));
    place(renewed, "c1");

    // A renewal that is accepted keeps it, one that is refused does not.
    refuse(None);
    ue_location::age_for_test(false);
    stack.sweep();
    assert_eq!(fetch(), (200, json!("c1")));
    for status in [403, 404] {
        let last = stack.nef.lock().unwrap().created.len() - 1;
        refuse(Some(status));
        ue_location::age_for_test(false);
        stack.sweep();
        assert_eq!(fetch(), (status, Value::Null));
        refuse(None);
        stack.sweep();
        assert!(stack.nef.lock().unwrap().created.len() > last + 2);
        let last = stack.nef.lock().unwrap().created.len() - 1;
        place(last, "c2");
    }
}

/// Where the EASs for the choice of one are: a TAC, and `None` for one without a service area.
fn tac_area(tac: &str) -> Value {
    let tai = json!({"plmnId": {"mcc": "999", "mnc": "70"}, "tac": tac});
    json!({"topServAr": {"tais": [tai]}})
}

fn in_tac(tac: &str) -> Value {
    json!({"plmnId": "99970", "trackingAreaId": format!("99970{tac}")})
}

impl Stack {
    /// An EAS of `app` that serves `area` only.
    fn eas_in(&self, app: &str, at: &str, area: Value) {
        let body = json!({"easProf": {"easId": app, "endPt": {"fqdn": at}, "svcArea": area}});
        let made = self
            .rig
            .post(EAS, "eees-easregistration", "registrations", body);
        assert_eq!(made, 201);
    }

    /// The status, and the EASs found, for a discovery of `app` with `extra` in the body.
    fn discover(&self, who: &str, app: &str, extra: Value) -> (u16, Vec<String>) {
        let api = "eees-easdiscovery";
        let mut body = json!({
            "requestorId": "eec-1",
            "ueId": UE,
            "easDiscoveryFilter": {"easChars": [{"easId": app}]},
        });
        for (k, v) in extra.as_object().unwrap() {
            body[k] = v.clone();
        }
        let request = SbiRequest::post(format!("/{api}/v1/eas-profiles/request-discovery"))
            .with_header("Authorization", bearer_sub(&signing_key(), "k1", api, who))
            .with_body(body.to_string(), "application/json");
        let answer = self.rt.block_on(ees_sbi_request_handler(request));
        let body = answer.http.content.as_deref().filter(|b| !b.is_empty());
        let body: Value = body.map_or(Value::Null, |b| serde_json::from_str(b).unwrap());
        let found = body["discoveredEas"].as_array().into_iter().flatten();
        let at = |e: &Value| e["eas"]["endPt"]["fqdn"].as_str().unwrap().to_string();
        (answer.status, found.map(at).collect())
    }

    fn asked(&self) -> usize {
        self.nef.lock().unwrap().created.len()
    }

    /// The T-EAS that the EES determines with `extra` in the body, or the status.
    fn t_eas(&self, extra: Value) -> Result<String, u16> {
        let api = "eees-appctxtreloc";
        let mut body = json!({
            "requestorId": "eec-1", "ueId": UE, "easId": ROAD, "sEasEndpoint": {"fqdn": "s"},
        });
        for (k, v) in extra.as_object().unwrap() {
            body[k] = v.clone();
        }
        let request = SbiRequest::post(format!("/{api}/v1/determine"))
            .with_header("Authorization", bearer_sub(&signing_key(), "k1", api, EEC))
            .with_body(body.to_string(), "application/json");
        let answer = self.rt.block_on(ees_sbi_request_handler(request));
        if answer.status != 204 {
            return Err(answer.status);
        }
        let ctx = ees_self();
        let state = ctx.read().unwrap().acr_find(Some(UE), None).unwrap();
        Ok(state.t_eas_endpoint.unwrap().fqdn.unwrap())
    }
}

const ROAD: &str = "app.road.example.com";

#[test]
fn a_discovery_leaves_out_an_eas_that_does_not_serve_where_the_ue_is_3044() {
    let stack = Stack::new();
    stack.nef.lock().unwrap().location = Some(in_tac("00000a"));
    // No service area to compare with: the NEF is not asked.
    assert_eq!(stack.discover(EEC, APP, json!({})).0, 200);
    assert_eq!(stack.asked(), 0);

    let own = |at: &str| at.to_string();
    stack.eas_in(ROAD, "b", tac_area("00000b"));
    stack.eas_in(ROAD, "b2", tac_area("00000b"));
    assert_eq!(
        stack.discover(EEC, ROAD, json!({})),
        (204, vec![]),
        "none serves the UE: as for any discovery without a match"
    );
    assert_eq!(stack.asked(), 1, "once, however many match");
    stack.rig.eas(ROAD, "anywhere", EAS);
    stack.eas_in(ROAD, "a", tac_area("00000a"));
    // The one that is known to serve it comes first.
    let here = (200, vec![own("a"), own("anywhere")]);
    assert_eq!(stack.discover(EEC, ROAD, json!({})), here);
    let asked = stack.nef.lock().unwrap().created[0].clone();
    assert_eq!(asked["msisdn"], "served");
    assert_eq!(asked["maximumNumberOfReports"], 1);
    assert!(asked.get("accuracy").is_none(), "tracking areas will do");
    assert_eq!(stack.asked(), 2);

    // What the request says counts before the NEF: a location, or where the EAS must serve.
    let there = stack.discover(EEC, ROAD, json!({"locInf": in_tac("00000c")}));
    assert_eq!(there, (200, vec![own("anywhere")]));
    let tai = json!({"plmnId": {"mcc": "999", "mnc": "70"}, "tac": "00000b"});
    let route = json!({"easDiscoveryFilter": {"easChars": [
        {"easId": ROAD, "svcArea": {"nwAreaInfo": {"tais": [tai]}}},
    ]}});
    let (status, mut found) = stack.discover(EEC, ROAD, route);
    found.sort();
    assert_eq!((status, found), (200, vec![own("b"), own("b2")]));
    assert_eq!(stack.asked(), 2);
}

/// Nobody learns by the choice of an EAS where the UE of another is, and a location that does
/// not come changes nothing.
#[test]
fn without_a_location_a_discovery_finds_every_eas_3044() {
    let stack = Stack::new();
    stack.eas_in(ROAD, "b", tac_area("00000b"));
    let all = (200, vec!["b".to_string()]);
    stack.nef.lock().unwrap().location = Some(in_tac("00000a"));
    assert_eq!(stack.discover(OTHER, ROAD, json!({})), all);
    let none = json!({"ueId": null});
    assert_eq!(stack.discover(EEC, ROAD, none), all);
    assert_eq!(stack.asked(), 0);

    stack.nef.lock().unwrap().refuse = Some(403);
    assert_eq!(stack.discover(EEC, ROAD, json!({})), all);
    // The NEF accepts, and reports nothing.
    {
        let mut nef = stack.nef.lock().unwrap();
        (nef.refuse, nef.location) = (None, None);
    }
    let start = std::time::Instant::now();
    assert_eq!(stack.discover(EEC, ROAD, json!({})), all);
    assert!(start.elapsed() < Duration::from_secs(4), "a short wait");
    assert_eq!(stack.asked(), 2);
    ue_location::clear_for_test();
    assert_eq!(stack.discover(EEC, ROAD, json!({})), all, "no NEF");
}

/// The cell is asked for when an EAS serves cells. A location that a subscription has is used
/// without the NEF.
#[test]
fn the_choice_of_an_eas_asks_for_what_the_areas_need_3044() {
    let stack = Stack::new();
    let cell = |id: &str| json!({"plmnId": {"mcc": "999", "mnc": "70"}, "nrCellId": id});
    let area = json!({"topServAr": {"ncgis": [cell("000000010")]}});
    stack.eas_in(APP, "cell", area);
    let mut at = in_tac("00000a");
    at["cellId"] = json!("99970000000020");
    stack.nef.lock().unwrap().location = Some(at);
    stack.subscribe(json!({"locGran": "CGI_ECGI"}));
    assert_eq!(stack.asked(), 1);
    let (status, found) = stack.discover(EEC, APP, json!({}));
    assert!(status == 200 && !found.contains(&"cell".to_string()));
    assert_eq!(stack.asked(), 1, "the subscription has it");

    // For the EAS that serves the UE too, which knows it by the edgeUeId.
    let id = edge_ue_id::key().unwrap().id(UE, APP);
    let by_eas = json!({"requestorId": APP, "ueId": id});
    assert!(!stack
        .discover(EAS, APP, by_eas)
        .1
        .contains(&"cell".to_string()));

    ue_location::age_for_test(true);
    stack.discover(EEC, APP, json!({}));
    let asked = stack.nef.lock().unwrap().created[1].clone();
    assert_eq!(asked["accuracy"], "CGI_ECGI");
}

#[test]
fn a_t_eas_serves_where_the_ue_is_or_will_be_3044() {
    let stack = Stack::new();
    stack.nef.lock().unwrap().location = Some(in_tac("00000a"));
    stack.eas_in(ROAD, "s", tac_area("00000a"));
    stack.eas_in(ROAD, "b", tac_area("00000b"));
    assert_eq!(stack.t_eas(json!({})), Err(503), "none serves the UE");
    stack.rig.eas(ROAD, "anywhere", EAS);
    assert_eq!(stack.t_eas(json!({})).as_deref(), Ok("anywhere"));
    stack.eas_in(ROAD, "a", tac_area("00000a"));
    assert_eq!(stack.t_eas(json!({})).as_deref(), Ok("a"));
    let asked = stack.asked();
    assert_eq!(asked, 3, "once for each");

    // The expected location goes first.
    let tai = json!({"plmnId": {"mcc": "999", "mnc": "70"}, "tac": "00000b"});
    for expected in [
        json!({"locInfo": in_tac("00000b")}),
        json!({"svcArea": {"nwAreaInfo": {"tais": [tai]}}}),
    ] {
        let found = stack.t_eas(json!({"expectedLocArea": expected}));
        assert_eq!(found.as_deref(), Ok("b"), "{expected}");
    }
    assert_eq!(stack.asked(), asked);
}
