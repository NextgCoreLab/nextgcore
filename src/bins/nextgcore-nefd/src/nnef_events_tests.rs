//! The bodies here are written from `TS29591_Nnef_EventExposure.yaml` (TS 29.591 v19.7.0),
//! and what the NEF says is checked against [`SCHEMAS`], transcribed from the same file.

use super::*;
use crate::context::{NefContext, SouthboundProducer, SouthboundRef};
use crate::tests::{as_scs_as, block_on, lock_globals, reset_context, set_producers, verified};
use crate::{nef_sbi_request_handler, refresh_live_subscriptions_at};
use nextgcore_sbi::server::SbiServer;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const COLLECTION: &str = "/nnef-eventexposure/v1/subscriptions";
const UE1: &str = "imsi-001010000003019";
const UE2: &str = "imsi-001010000003020";
/// The producer takes no subscription for this one.
const REFUSED: &str = "imsi-001010000003999";
/// A refresh of this one's subscription is answered 404.
const FORGOTTEN: &str = "imsi-001010000003404";
/// A refresh of this one's subscription is answered 500.
const STUCK: &str = "imsi-001010000003500";

/// `(type, required, members)`; a member is `(name, type of it or of its elements)`, where
/// "" is one that is not looked into.
type Schema = (
    &'static str,
    &'static [&'static str],
    &'static [(&'static str, &'static str)],
);
const SCHEMAS: &[Schema] = &[
    (
        "NefEventExposureSubsc",
        &["eventsSubs", "notifId", "notifUri"],
        &[
            ("dataAccProfId", ""),
            ("eventsSubs", "NefEventSubs"),
            ("eventsRepInfo", ""),
            ("notifUri", ""),
            ("notifId", ""),
            ("eventNotifs", "NefEventNotification"),
            ("suppFeat", ""),
        ],
    ),
    (
        "NefEventSubs",
        &["event"],
        &[
            ("event", ""),
            ("eventFilter", "NefEventFilter"),
            ("eventRepInfo", ""),
        ],
    ),
    (
        "NefEventFilter",
        &["tgtUe"],
        &[
            ("tgtUe", "TargetUeIdentification"),
            ("appIds", ""),
            ("locArea", ""),
            ("collAttrs", ""),
            ("tws", ""),
        ],
    ),
    (
        "TargetUeIdentification",
        &[],
        &[
            ("supis", ""),
            ("interGroupIds", ""),
            ("anyUeId", ""),
            ("ueIpAddr", ""),
        ],
    ),
    (
        "NefEventExposureNotif",
        &["notifId", "eventNotifs"],
        &[("notifId", ""), ("eventNotifs", "NefEventNotification")],
    ),
    (
        "NefEventNotification",
        &["event", "timeStamp"],
        &[
            ("event", ""),
            ("timeStamp", ""),
            ("ueMobilityInfos", "UeMobilityInfo"),
        ],
    ),
    (
        "UeMobilityInfo",
        &["supi", "ueTrajs"],
        &[
            ("supi", ""),
            ("appId", ""),
            ("ueTrajs", "UeTrajectoryInfo"),
            ("areas", ""),
        ],
    ),
    (
        "UeTrajectoryInfo",
        &["ts", "location"],
        &[("ts", ""), ("location", "UserLocation")],
    ),
    (
        "UserLocation",
        &[],
        &[
            ("nrLocation", "NrLocation"),
            ("eutraLocation", "EutraLocation"),
        ],
    ),
    (
        "EutraLocation",
        &["tai", "ecgi"],
        &[
            ("tai", ""),
            ("ecgi", ""),
            ("ignoreEcgi", ""),
            ("ageOfLocationInformation", ""),
            ("ueLocationTimestamp", ""),
        ],
    ),
    (
        "NrLocation",
        &["tai", "ncgi"],
        &[
            ("tai", ""),
            ("ncgi", ""),
            ("ignoreNcgi", ""),
            ("ageOfLocationInformation", ""),
            ("ueLocationTimestamp", ""),
        ],
    ),
];

/// `value` has every mandatory member of `of`, and no member that `of` does not have.
fn conforms(value: &Value, of: &str) {
    if of.is_empty() {
        return;
    }
    let (_, required, members) = SCHEMAS.iter().find(|(name, ..)| *name == of).unwrap();
    let object = value.as_object().unwrap_or_else(|| panic!("{of}: {value}"));
    for name in *required {
        assert!(object.contains_key(*name), "{of} without {name}: {value}");
    }
    for (name, value) in object {
        let member = members.iter().find(|(member, _)| member == name);
        let (_, inner) = member.unwrap_or_else(|| panic!("{of} has no {name}"));
        match value {
            Value::Array(items) => {
                assert!(!items.is_empty(), "{of}.{name}: minItems 1");
                items.iter().for_each(|item| conforms(item, inner));
            }
            _ => conforms(value, inner),
        }
    }
}

fn event(name: &str, supis: &[&str]) -> Value {
    json!({ "event": name, "eventFilter": { "tgtUe": { "supis": supis } } })
}

type Seen = Arc<Mutex<Vec<(String, String, Value)>>>;

/// The AMF and the UDM, and the consumer under `/consumer`.
struct Peer {
    server: SbiServer,
    uri: String,
    seen: Seen,
}

impl Peer {
    async fn start(delay: Duration) -> Self {
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let seen: Seen = Arc::default();
        let (sink, ids) = (seen.clone(), Arc::new(AtomicU64::new(0)));
        let answer = move |request: SbiRequest| {
            let (sink, ids) = (sink.clone(), ids.clone());
            async move {
                let body = request.http.content.as_deref().unwrap_or("null");
                let body: Value = serde_json::from_str(body).unwrap();
                let (method, uri) = (request.header.method.clone(), request.header.uri.clone());
                sink.lock()
                    .unwrap()
                    .push((method.clone(), uri.clone(), body.clone()));
                if method == "PATCH" && uri.contains("gone") {
                    return SbiResponse::with_status(404);
                }
                if method == "PATCH" && uri.contains("stuck") {
                    return SbiResponse::with_status(500);
                }
                if method != "POST" || uri.starts_with("/consumer") {
                    return SbiResponse::with_status(204);
                }
                tokio::time::sleep(delay).await;
                let of = format!("{uri} {body}");
                if of.contains(REFUSED) {
                    return SbiResponse::with_status(403);
                }
                let n = ids.fetch_add(1, Ordering::SeqCst);
                let name = match () {
                    () if of.contains(FORGOTTEN) => "gone",
                    () if of.contains(STUCK) => "stuck",
                    () => "s",
                };
                SbiResponse::with_status(201).with_header("Location", format!("{uri}/{name}-{n}"))
            }
        };
        let (server, addr) = nextgcore_sbi::test_support::sbi_server_on_free_port(answer).await;
        let uri = format!("http://127.0.0.1:{}", addr.port());
        set_producers(Some(&uri), Some(&uri));
        Self { server, uri, seen }
    }

    fn body(&self, events: Vec<Value>) -> Value {
        json!({
            "eventsSubs": events,
            "notifUri": format!("{}/consumer/one", self.uri),
            "notifId": "corr-3019",
        })
    }

    fn of(&self, method: &str, uri: &str) -> Vec<(String, Value)> {
        let seen = self.seen.lock().unwrap();
        let of = seen
            .iter()
            .filter(|(m, u, _)| m == method && u.contains(uri));
        of.map(|(_, u, b)| (u.clone(), b.clone())).collect()
    }

    /// What was subscribed at the producers.
    fn subscribes(&self) -> usize {
        self.of("POST", "/n").len()
    }

    /// The paths of the producer subscriptions that were deleted.
    fn deletes(&self) -> Vec<String> {
        self.of("DELETE", "/").into_iter().map(|(u, _)| u).collect()
    }

    /// The notifications that `path` has got, once there are `n`, and no more come.
    async fn notified(&self, path: &str, n: usize) -> Vec<Value> {
        for _ in 0..200 {
            if self.of("POST", path).len() >= n {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        let got = self.of("POST", path);
        assert_eq!(got.len(), n, "{path}: {got:?}");
        got.into_iter().map(|(_, b)| b).collect()
    }
}

/// Run `test` against a fresh NEF whose listener has verified every consumer.
fn with_peer<F, Fut>(delay: Duration, test: F)
where
    F: FnOnce(Arc<Peer>) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    let _guard = lock_globals();
    southbound_reconcile::clear_for_test();
    reset_context();
    as_scs_as(async {
        let peer = Arc::new(Peer::start(delay).await);
        test(peer.clone()).await;
        let _ = peer.server.stop().await;
    });
    southbound_reconcile::clear_for_test();
    reset_context();
}

fn json_of(response: &SbiResponse) -> Value {
    serde_json::from_str(response.http.content.as_deref().unwrap_or("null")).unwrap()
}

async fn send(who: &str, method: &str, uri: &str, body: Option<&Value>) -> SbiResponse {
    let mut request = SbiRequest::post(uri);
    request.header.method = method.to_string();
    request.http.content = body.map(Value::to_string);
    nef_sbi_request_handler(verified(request, who)).await
}

/// Subscribe as `nwdaf`: the URI of the subscription.
async fn subscribed(body: &Value) -> String {
    conforms(body, "NefEventExposureSubsc");
    let created = send("nwdaf", "POST", COLLECTION, Some(body)).await;
    assert_eq!(created.status, 201, "{:?}", created.http.content);
    created.http.get_header("location").unwrap().clone()
}

fn id_of(uri: &str) -> &str {
    uri.rsplit('/').next().unwrap()
}

fn legs(uri: &str) -> Vec<NefMonitoringSubscription> {
    nef_self().read().unwrap().nnef_legs(id_of(uri))
}

fn leg_of(uri: &str, event: &str, supi: &str) -> NefMonitoringSubscription {
    let is = |l: &NefMonitoringSubscription| {
        l.nnef.as_ref().unwrap().event == event && supi_of(l).unwrap() == supi
    };
    legs(uri).into_iter().find(is).unwrap()
}

/// The producer of `leg` reports `report`.
async fn report(leg: &NefMonitoringSubscription, report: Value) {
    let uri = crate::nef_notify_uri("", leg);
    let request = SbiRequest::post(uri)
        .with_json_body(&json!({ "reportList": [report] }))
        .unwrap();
    assert_eq!(nef_sbi_request_handler(request).await.status, 204);
}

fn at_tac(tac: &str) -> Value {
    let plmn = json!({ "mcc": "001", "mnc": "01" });
    json!({
        "type": "LOCATION_REPORT",
        "supi": "imsi-001010000000666",
        "timeStamp": "2026-12-26T10:00:01Z",
        "location": { "nrLocation": {
            "tai": { "plmnId": plmn, "tac": tac },
            "ncgi": { "plmnId": plmn, "nrCellId": "0000000a7" },
            "ueLocationTimestamp": "2026-12-26T10:00:00Z",
            "globalGnbId": { "plmnId": plmn, "gNbId": { "bitLength": 24, "gNBValue": "0000a7" } },
        }},
    })
}

fn stored() -> usize {
    nef_self().read().unwrap().subscription_count()
}

/// Subscribe, notify, read and unsubscribe with bodies of the OpenAPI file: two UEs, each
/// with a producer subscription of its own, in one subscription.
#[test]
fn a_consumer_of_the_specification_is_served() {
    with_peer(Duration::ZERO, |peer| async move {
        let mut body = peer.body(vec![event("UE_MOBILITY", &[UE1, UE2])]);
        // ServiceExperience, UeMobility and the last feature of the table.
        body["suppFeat"] = json!("20000003");
        let created = send("nwdaf", "POST", COLLECTION, Some(&body)).await;
        assert_eq!(created.status, 201);
        let mut granted = body.clone();
        granted["suppFeat"] = json!("2");
        assert_eq!(json_of(&created), granted);
        conforms(&granted, "NefEventExposureSubsc");
        let uri = created.http.get_header("location").unwrap().clone();
        assert!(uri.starts_with(&format!("{COLLECTION}/")), "{uri}");
        assert_eq!(peer.subscribes(), 2);

        let read = send("nwdaf", "GET", &uri, None).await;
        assert_eq!((read.status, json_of(&read)), (200, granted));

        report(&leg_of(&uri, "UE_MOBILITY", UE2), at_tac("0002")).await;
        let got = peer.notified("/consumer/one", 1).await;
        conforms(&got[0], "NefEventExposureNotif");
        let tai = json!({ "plmnId": { "mcc": "001", "mnc": "01" }, "tac": "0002" });
        assert_eq!(
            got[0],
            json!({ "notifId": "corr-3019", "eventNotifs": [{
                "event": "UE_MOBILITY",
                "timeStamp": "2026-12-26T10:00:01Z",
                "ueMobilityInfos": [{ "supi": UE2, "ueTrajs": [{
                    "ts": "2026-12-26T10:00:00Z",
                    "location": { "nrLocation": {
                        "tai": tai,
                        "ncgi": { "plmnId": { "mcc": "001", "mnc": "01" }, "nrCellId": "000000000" },
                        "ignoreNcgi": true,
                        "ueLocationTimestamp": "2026-12-26T10:00:00Z",
                    }},
                }]}],
            }]})
        );
        // A location that says nothing is not a UE_MOBILITY event.
        report(
            &leg_of(&uri, "UE_MOBILITY", UE1),
            json!({ "type": "LOCATION_REPORT", "location": {} }),
        )
        .await;
        peer.notified("/consumer/one", 1).await;

        assert_eq!(send("nwdaf", "DELETE", &uri, None).await.status, 204);
        assert_eq!(peer.deletes().len(), 2);
        assert_eq!(stored(), 0);
        assert_eq!(send("nwdaf", "GET", &uri, None).await.status, 404);
    });
}

/// A UE in an E-UTRA cell of the 5GC: the tracking area goes to the consumer, the cell does
/// not (#3667).
#[test]
fn a_ue_in_an_e_utra_cell_has_mobility_events_3667() {
    with_peer(Duration::ZERO, |peer| async move {
        let uri = subscribed(&peer.body(vec![event("UE_MOBILITY", &[UE1])])).await;
        let leg = leg_of(&uri, "UE_MOBILITY", UE1);
        let plmn = json!({ "mcc": "001", "mnc": "01" });
        let tai = json!({ "plmnId": plmn, "tac": "000003" });
        let eutra = json!({
            "tai": tai,
            "ecgi": { "plmnId": plmn, "eutraCellId": "00000a7" },
            "ageOfLocationInformation": 2,
            "ueLocationTimestamp": "2026-12-26T10:00:00Z",
            "globalNgenbId": { "plmnId": plmn, "ngeNbId": "MacroNGeNB-0000a" },
        });
        let at = |location: Value| {
            let mut report = at_tac("0002");
            report["location"] = location;
            report
        };
        // None of these says a tracking area.
        for (member, value) in [("tai", Value::Null), ("ignoreTai", json!(true))] {
            let mut without = eutra.clone();
            without[member] = value;
            report(&leg, at(json!({ "eutraLocation": without }))).await;
        }
        report(&leg, at(json!({ "eutraLocation": eutra }))).await;
        let got = peer.notified("/consumer/one", 1).await;
        conforms(&got[0], "NefEventExposureNotif");
        let trajectory = |n: usize| &got[n]["eventNotifs"][0]["ueMobilityInfos"][0]["ueTrajs"][0];
        assert_eq!(
            trajectory(0),
            &json!({
                "ts": "2026-12-26T10:00:00Z",
                "location": { "eutraLocation": {
                    "tai": tai,
                    "ecgi": { "plmnId": plmn, "eutraCellId": "0000000" },
                    "ignoreEcgi": true,
                    "ageOfLocationInformation": 2,
                    "ueLocationTimestamp": "2026-12-26T10:00:00Z",
                }},
            })
        );
        // With both, the NR one, as for an NR cell alone.
        let mut both = at_tac("0002");
        both["location"]["eutraLocation"] = eutra;
        report(&leg, both).await;
        let got = peer.notified("/consumer/one", 2).await;
        let location = &got[1]["eventNotifs"][0]["ueMobilityInfos"][0]["ueTrajs"][0]["location"];
        assert_eq!(location["nrLocation"]["tai"]["tac"], "0002");
        assert_eq!(location.as_object().unwrap().len(), 1);
    });
}

/// Several events, the extensions of this NEF among them, for one UE.
#[test]
fn several_events_are_one_subscription() {
    with_peer(Duration::ZERO, |peer| async move {
        let names = [
            "UE_MOBILITY",
            "LOCATION_REPORT",
            "UE_REACHABILITY",
            "LOSS_OF_CONNECTIVITY",
        ];
        let body = peer.body(names.map(|name| event(name, &[UE1])).to_vec());
        let uri = subscribed(&body).await;
        assert_eq!(peer.subscribes(), 4);
        report(
            &leg_of(&uri, "UE_REACHABILITY", UE1),
            json!({ "type": "REACHABILITY_REPORT", "reachability": "REACHABLE",
                    "timeStamp": "2026-12-26T10:00:00Z" }),
        )
        .await;
        let got = peer.notified("/consumer/one", 1).await;
        conforms(&got[0], "NefEventExposureNotif");
        assert_eq!(
            got[0]["eventNotifs"],
            json!([{ "event": "UE_REACHABILITY", "timeStamp": "2026-12-26T10:00:00Z" }])
        );
        report(&leg_of(&uri, "LOCATION_REPORT", UE1), at_tac("0001")).await;
        let got = peer.notified("/consumer/one", 2).await;
        assert_eq!(
            got[1]["eventNotifs"],
            json!([{ "event": "LOCATION_REPORT", "timeStamp": "2026-12-26T10:00:01Z" }])
        );
        // A part of it is no T8 resource.
        let leg = leg_of(&uri, "UE_MOBILITY", UE1).id;
        for of in ["corr-3019", "nwdaf"] {
            let t8 = format!("/3gpp-monitoring-event/v1/{of}/subscriptions/{leg}");
            assert_eq!(send("nwdaf", "DELETE", &t8, None).await.status, 404);
        }
        let as_nnef = format!("{COLLECTION}/{leg}");
        assert_eq!(send("nwdaf", "DELETE", &as_nnef, None).await.status, 404);
        assert_eq!(stored(), 4);
    });
}

/// Every body that cannot be served as it is gets an answer that names the member, and no
/// producer is asked. The same on a PUT, which leaves the subscription as it was.
#[test]
fn what_is_not_served_is_refused_by_name() {
    with_peer(Duration::ZERO, |peer| async move {
        let good = peer.body(vec![event("UE_MOBILITY", &[UE1])]);
        let uri = subscribed(&good).await;
        let many: Vec<String> = (0..65).map(|n| format!("imsi-00101{n:010}")).collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        let events = |events: Value| ("eventsSubs", events);
        let filter = |name: &str, value: Value| {
            let mut sub = event("UE_MOBILITY", &[UE1]);
            sub["eventFilter"][name] = value;
            events(json!([sub]))
        };
        let target = |target: Value| {
            events(json!([{ "event": "UE_MOBILITY", "eventFilter": { "tgtUe": target } }]))
        };
        let info = |info: Value| ("eventsRepInfo", info);
        let cases: Vec<((&str, Value), &str, &str)> = vec![
            (("eventsSubs", Value::Null), MISSING, "/eventsSubs"),
            (("notifId", Value::Null), MISSING, "/notifId"),
            (("notifUri", Value::Null), MISSING, "/notifUri"),
            (("notifUri", json!("nwdaf")), INCORRECT, "/notifUri"),
            (("notifId", json!(7)), INCORRECT, "/notifId"),
            (events(json!([])), INCORRECT, "/eventsSubs"),
            (events(json!({})), INCORRECT, "/eventsSubs"),
            // The names of before.
            (
                events(json!([{ "eventId": "LOCATION_REPORT", "supi": UE1 }])),
                MISSING,
                "/eventsSubs/0/event",
            ),
            // Mixed lists: of the specification, and unknown to it.
            (
                events(json!([
                    event("UE_MOBILITY", &[UE1]),
                    event("UE_COMM", &[UE1])
                ])),
                INCORRECT,
                "/eventsSubs/1/event",
            ),
            (
                events(json!([
                    event("PDN_CONNECTIVITY_STATUS", &[UE1]),
                    event("UE_MOBILITY", &[UE1])
                ])),
                INCORRECT,
                "/eventsSubs/0/event",
            ),
            (
                events(json!([event("UE_MOBILITY", &[UE1, UE1])])),
                INCORRECT,
                "/eventsSubs/0",
            ),
            (
                events(json!([
                    event("UE_MOBILITY", &[UE2]),
                    event("UE_REACHABILITY", &[UE1])
                ])),
                INCORRECT,
                "/eventsSubs",
            ),
            (
                events(json!([event("UE_MOBILITY", &many)])),
                INCORRECT,
                "/eventsSubs",
            ),
            (
                events(json!([{ "event": "UE_MOBILITY" }])),
                MISSING,
                "/eventsSubs/0/eventFilter/tgtUe/supis",
            ),
            (
                target(json!({ "supis": [] })),
                INCORRECT,
                "/eventsSubs/0/eventFilter/tgtUe/supis",
            ),
            (
                target(json!({ "supis": [UE1, "../x"] })),
                INCORRECT,
                "/eventsSubs/0/eventFilter/tgtUe/supis",
            ),
            (
                target(json!({ "anyUeId": true })),
                INCORRECT,
                "/eventsSubs/0/eventFilter/tgtUe/anyUeId",
            ),
            (
                target(json!({ "supis": [UE1], "interGroupIds": ["g"] })),
                INCORRECT,
                "/eventsSubs/0/eventFilter/tgtUe/interGroupIds",
            ),
            (
                filter("appIds", json!(["app"])),
                OPTIONAL,
                "/eventsSubs/0/eventFilter/appIds",
            ),
            (
                filter("locArea", json!({})),
                OPTIONAL,
                "/eventsSubs/0/eventFilter/locArea",
            ),
            (
                info(json!({ "repPeriod": 60 })),
                OPTIONAL,
                "/eventsRepInfo/repPeriod",
            ),
            (
                info(json!({ "sampRatio": 50 })),
                OPTIONAL,
                "/eventsRepInfo/sampRatio",
            ),
            (
                info(json!({ "notifMethod": "PERIODIC" })),
                OPTIONAL,
                "/eventsRepInfo/notifMethod",
            ),
            (
                info(json!({ "maxReportNbr": 0 })),
                OPTIONAL,
                "/eventsRepInfo/maxReportNbr",
            ),
            (
                info(json!({ "monDur": "2020-01-01T00:00:00Z" })),
                OPTIONAL,
                "/eventsRepInfo/monDur",
            ),
            (
                info(json!({ "monDur": 60 })),
                OPTIONAL,
                "/eventsRepInfo/monDur",
            ),
            (info(json!([])), OPTIONAL, "/eventsRepInfo"),
            (
                info(json!({ "notifFlag": "DEACTIVATE" })),
                "MUTING_INSTR_NOT_ACCEPTED",
                "/eventsRepInfo/notifFlag",
            ),
            (
                info(json!({ "immRep": true })),
                OPTIONAL,
                "/eventsRepInfo/immRep",
            ),
            (
                info(json!({ "mutingSetting": {} })),
                "MUTING_INSTR_NOT_ACCEPTED",
                "/eventsRepInfo/mutingSetting",
            ),
            (("dataAccProfId", json!("p")), OPTIONAL, "/dataAccProfId"),
            (("suppFeat", json!("xyz")), OPTIONAL, "/suppFeat"),
        ];
        for (method, uri) in [("POST", COLLECTION), ("PUT", uri.as_str())] {
            for ((name, value), cause, param) in &cases {
                let mut body = good.clone();
                match value {
                    Value::Null => drop(body.as_object_mut().unwrap().remove(*name)),
                    value => body[*name] = value.clone(),
                }
                let refused = send("nwdaf", method, uri, Some(&body)).await;
                let status = if cause.starts_with("MUTING") {
                    403
                } else {
                    400
                };
                let problem = json_of(&refused);
                assert_eq!(
                    (
                        refused.status,
                        &problem["cause"],
                        &problem["invalidParams"][0]["param"]
                    ),
                    (status, &json!(cause), &json!(param)),
                    "{method} {name}={value}"
                );
                assert!(!problem.to_string().contains("imsi-"), "{problem}");
            }
            for body in [None, Some(json!([]))] {
                let refused = send("nwdaf", method, uri, body.as_ref()).await;
                assert_eq!(refused.status, 400);
                assert_eq!(json_of(&refused)["cause"], "INVALID_MSG_FORMAT");
            }
        }
        assert_eq!((peer.subscribes(), stored()), (1, 1));
        assert!(peer.deletes().is_empty());
        assert_eq!(json_of(&send("nwdaf", "GET", &uri, None).await), good);
    });
}

/// The refusal says which events there are, so that a consumer can choose.
#[test]
fn the_refusal_of_an_event_names_the_served_ones() {
    let body = json!({
        "eventsSubs": [event("UE_COMM", &[UE1])], "notifUri": "http://c/n", "notifId": "n",
    });
    let why = Wanted::of_body(&body, 0).unwrap_err().reason;
    assert_eq!(
        why,
        "\"UE_COMM\" is not served by this NEF. It serves UE_MOBILITY and, as extensions, \
         LOCATION_REPORT, UE_REACHABILITY, LOSS_OF_CONNECTIVITY"
    );
}

/// Of a subscription that a producer refuses in part, nothing is left.
#[test]
fn a_leg_that_fails_takes_the_others_with_it() {
    with_peer(Duration::ZERO, |peer| async move {
        let body = peer.body(vec![event("UE_MOBILITY", &[UE1, UE2, REFUSED])]);
        let refused = send("nwdaf", "POST", COLLECTION, Some(&body)).await;
        assert_eq!(refused.status, 500);
        assert_eq!(json_of(&refused)["cause"], "SUBSCRIPTION_NOT_ESTABLISHED");
        crate::assert_shows_nothing_internal(&refused);
        assert_eq!((peer.deletes().len(), stored()), (2, 0));
    });
}

/// A PUT with other events, other UEs and another notification target. What stays is not
/// subscribed again; what goes is unsubscribed.
#[test]
fn a_put_changes_the_events() {
    with_peer(Duration::ZERO, |peer| async move {
        let events = |names: &[&str]| names.iter().map(|n| event(n, &[UE1])).collect();
        let uri = subscribed(&peer.body(events(&["UE_MOBILITY", "UE_REACHABILITY"]))).await;
        let kept = leg_of(&uri, "UE_MOBILITY", UE1);
        let gone = leg_of(&uri, "UE_REACHABILITY", UE1);

        let mut new = peer.body(events(&["UE_MOBILITY", "LOSS_OF_CONNECTIVITY"]));
        new["notifUri"] = json!(format!("{}/consumer/two", peer.uri));
        new["notifId"] = json!("corr-two");
        let changed = send("nwdaf", "PUT", &uri, Some(&new)).await;
        assert_eq!((changed.status, json_of(&changed)), (200, new.clone()));
        assert_eq!(json_of(&send("nwdaf", "GET", &uri, None).await), new);
        assert_eq!(peer.subscribes(), 3);
        assert_eq!(peer.deletes(), [gone.southbound.unwrap().delete_path]);
        assert_eq!(leg_of(&uri, "UE_MOBILITY", UE1).id, kept.id);
        assert_eq!(legs(&uri).len(), 2);

        // The kept one, with the callback it has, goes to the new target.
        report(&kept, at_tac("0001")).await;
        let got = peer.notified("/consumer/two", 1).await;
        assert_eq!(got[0]["notifId"], "corr-two");
        peer.notified("/consumer/one", 0).await;

        // The same again asks nobody anything.
        assert_eq!(send("nwdaf", "PUT", &uri, Some(&new)).await.status, 200);
        assert_eq!((peer.subscribes(), peer.deletes().len()), (3, 1));

        // One that a producer refuses changes nothing.
        let mut refused = peer.body(vec![event("UE_MOBILITY", &[UE2, REFUSED])]);
        refused["notifId"] = json!("corr-three");
        assert_eq!(send("nwdaf", "PUT", &uri, Some(&refused)).await.status, 500);
        assert_eq!(json_of(&send("nwdaf", "GET", &uri, None).await), new);
        assert_eq!((peer.deletes().len(), legs(&uri).len()), (2, 2));
        report(&kept, at_tac("0002")).await;
        let got = peer.notified("/consumer/two", 2).await;
        assert_eq!(got[1]["notifId"], "corr-two");
    });
}

/// Members that ask for nothing are no reason to refuse.
#[test]
fn a_member_that_asks_for_nothing_is_taken() {
    with_peer(Duration::ZERO, |peer| async move {
        let mut body = peer.body(vec![event("UE_MOBILITY", &[UE1])]);
        body["eventsSubs"][0]["eventFilter"]["tgtUe"]["anyUeId"] = json!(false);
        body["eventsRepInfo"] = json!({ "immRep": false });
        let uri = subscribed(&body).await;
        body["eventsSubs"][0] = event("UE_MOBILITY", &[UE1]);
        assert_eq!(json_of(&send("nwdaf", "GET", &uri, None).await), body);
    });
}

/// Other limits for an event at a UE: the same producer subscription goes on, so there is no
/// moment with none or with two. A later end is asked for there.
#[test]
fn a_put_with_other_limits_keeps_the_leg() {
    with_peer(Duration::ZERO, |peer| async move {
        let now = now_unix_secs();
        let at = |s: u64| nextgcore_sbi::datetime::epoch_to_rfc3339(now + s);
        let mut body = peer.body(vec![event("UE_MOBILITY", &[UE1])]);
        body["eventsRepInfo"] = json!({ "maxReportNbr": 2, "monDur": at(100) });
        let uri = subscribed(&body).await;
        // Only the NEF counts, or a PUT could not raise the maximum.
        assert!(!peer.of("POST", "/n")[0]
            .1
            .to_string()
            .contains("maxReports"));
        let leg = leg_of(&uri, "UE_MOBILITY", UE1);
        report(&leg, at_tac("0001")).await;

        body["eventsRepInfo"] = json!({ "maxReportNbr": 3, "monDur": at(200) });
        assert_eq!(send("nwdaf", "PUT", &uri, Some(&body)).await.status, 200);
        let path = leg.southbound.as_ref().unwrap().delete_path.clone();
        let asked = peer.of("PATCH", &path);
        assert_eq!(asked.len(), 1);
        assert!(asked[0].1.to_string().contains(&at(200)), "{asked:?}");
        // A sooner end is the NEF's to keep.
        body["eventsRepInfo"] = json!({ "maxReportNbr": 3, "monDur": at(150) });
        assert_eq!(send("nwdaf", "PUT", &uri, Some(&body)).await.status, 200);
        assert_eq!(peer.of("PATCH", &path).len(), 1);
        let kept = leg_of(&uri, "UE_MOBILITY", UE1);
        assert_eq!((&kept.id, kept.expires_at), (&leg.id, Some(now + 150)));
        assert_eq!((peer.subscribes(), peer.deletes().len()), (1, 0));

        // The maximum counts from the PUT.
        for n in 2..=4 {
            assert_eq!(send("nwdaf", "GET", &uri, None).await.status, 200, "{n}");
            report(&leg, at_tac("0002")).await;
        }
        assert_eq!(send("nwdaf", "GET", &uri, None).await.status, 404);
        peer.notified("/consumer/one", 4).await;
    });
}

/// A producer that does not take the later end: the PUT fails and changes nothing.
#[test]
fn a_put_that_a_producer_does_not_extend_changes_nothing() {
    with_peer(Duration::ZERO, |peer| async move {
        let now = now_unix_secs();
        let until =
            |s: u64| json!({ "monDur": nextgcore_sbi::datetime::epoch_to_rfc3339(now + s) });
        let mut body = peer.body(vec![event("UE_MOBILITY", &[STUCK])]);
        body["eventsRepInfo"] = until(100);
        let uri = subscribed(&body).await;
        let mut later = peer.body(vec![event("UE_MOBILITY", &[STUCK, UE1])]);
        later["eventsRepInfo"] = until(200);
        let refused = send("nwdaf", "PUT", &uri, Some(&later)).await;
        assert_eq!(refused.status, 503);
        crate::assert_shows_nothing_internal(&refused);
        assert_eq!(json_of(&send("nwdaf", "GET", &uri, None).await), body);
        let left = legs(&uri);
        assert_eq!((left.len(), left[0].expires_at), (1, Some(now + 100)));
        assert_eq!((peer.subscribes(), peer.deletes().len()), (2, 1));
        report(&left[0], at_tac("0001")).await;
        peer.notified("/consumer/one", 1).await;
    });
}

/// The leg for `supi` of the create or PUT under way, once its producer has answered.
async fn leg_under_way(supi: &str) -> NefMonitoringSubscription {
    for _ in 0..200 {
        let all = nef_self().read().unwrap().subscriptions_live();
        let is = |l: &NefMonitoringSubscription| {
            l.southbound.is_some() && supi_of(l).as_deref() == Some(supi)
        };
        if let Some(leg) = all.into_iter().find(is) {
            return leg;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("no leg");
}

/// What a new leg reports before its create or PUT is finished comes after it, once, and
/// not at all when the create or PUT fails. The old leg reports all the time.
#[test]
fn reports_during_a_change_are_held() {
    with_peer(Duration::from_millis(300), |peer| async move {
        let body = peer.body(vec![event("UE_MOBILITY", &[UE1, UE2])]);
        let during = async {
            report(&leg_under_way(UE1).await, at_tac("0001")).await;
            peer.notified("/consumer/one", 0).await;
        };
        let (created, ()) = tokio::join!(send("nwdaf", "POST", COLLECTION, Some(&body)), during);
        assert_eq!(created.status, 201);
        let uri = created.http.get_header("location").unwrap().clone();
        peer.notified("/consumer/one", 1).await;

        let third = "imsi-001010000003021";
        for (last, status, more) in [(REFUSED, 500, 0), ("imsi-001010000003022", 200, 1)] {
            let mut new = peer.body(vec![event("UE_MOBILITY", &[UE1, third, last])]);
            let path = format!("/consumer/{status}");
            new["notifUri"] = json!(format!("{}{path}", peer.uri));
            let before = peer.of("POST", "/consumer/one").len();
            let during = async {
                report(&leg_under_way(third).await, at_tac("0002")).await;
                report(&leg_of(&uri, "UE_MOBILITY", UE1), at_tac("0003")).await;
                peer.notified("/consumer/one", before + 1).await;
                peer.notified(&path, 0).await;
            };
            let (put, ()) = tokio::join!(send("nwdaf", "PUT", &uri, Some(&new)), during);
            assert_eq!(put.status, status);
            peer.notified("/consumer/one", before + 1).await;
            peer.notified(&path, more).await;
        }
    });
}

/// A leg whose last report comes during the PUT that would keep it is made again.
#[test]
fn a_leg_that_ends_during_a_put_is_made_again() {
    with_peer(Duration::from_millis(150), |peer| async move {
        let mut body = peer.body(vec![event("UE_MOBILITY", &[UE1, UE2])]);
        body["eventsSubs"][0]["eventRepInfo"] = json!({ "maxReportNbr": 1 });
        let uri = subscribed(&body).await;
        let first = leg_of(&uri, "UE_MOBILITY", UE1);
        let third = "imsi-001010000003021";
        let new = peer.body(vec![event("UE_MOBILITY", &[UE1, UE2, third])]);
        let during = async {
            // The producer has been asked, and does not answer yet.
            while peer.subscribes() < 3 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            report(&first, at_tac("0001")).await;
        };
        let (put, ()) = tokio::join!(send("nwdaf", "PUT", &uri, Some(&new)), during);
        assert_eq!(put.status, 200);
        assert_eq!((peer.subscribes(), legs(&uri).len()), (4, 3));
        assert_ne!(leg_of(&uri, "UE_MOBILITY", UE1).id, first.id);
        report(&leg_of(&uri, "UE_MOBILITY", UE1), at_tac("0002")).await;
        peer.notified("/consumer/one", 2).await;
    });
}

/// Of what one change holds there is a limit, and the oldest go first.
#[test]
fn what_is_held_is_limited() {
    let mut c = NefContext::new();
    c.init(16, 16);
    let sub = NnefSubscription::new(None, json!({}));
    let id = sub.id.clone();
    let of = NnefLeg::new(&id, UE_MOBILITY, sub.change);
    c.nnef_insert(sub);
    for n in 0..300 {
        assert_eq!(c.nnef_hold(&of, "leg", json!(n)), None);
    }
    let NnefCommit::Done(held) = c.nnef_commit(&id, &NnefChange::default()) else {
        panic!("not done");
    };
    assert_eq!((held.len(), &held[0].1), (256, &json!(44)));
    assert_eq!(c.nnef_hold(&of, "leg", json!(300)), Some(json!(300)));
}

/// Two PUTs at once come one after the other: the last one's events are there, once.
#[test]
fn puts_at_once_leave_one_state() {
    with_peer(Duration::from_millis(30), |peer| async move {
        let uri = subscribed(&peer.body(vec![event("UE_MOBILITY", &[UE1])])).await;
        let (a, b) = (
            // The slower one, so that it would end last without a turn.
            peer.body(vec![
                event("LOCATION_REPORT", &[UE1]),
                event("LOSS_OF_CONNECTIVITY", &[UE1]),
            ]),
            peer.body(vec![event("UE_REACHABILITY", &[UE1])]),
        );
        let (first, second) = tokio::join!(
            send("nwdaf", "PUT", &uri, Some(&a)),
            send("nwdaf", "PUT", &uri, Some(&b))
        );
        assert_eq!((first.status, second.status), (200, 200));
        let now = json_of(&send("nwdaf", "GET", &uri, None).await);
        let legs = legs(&uri);
        assert_eq!(legs.len(), 1);
        assert_eq!(
            now["eventsSubs"][0]["event"],
            legs[0].nnef.as_ref().unwrap().event
        );
        assert_eq!(peer.deletes().len(), 3);
    });
}

/// Another consumer, or one without an identity, sees no difference between a subscription
/// that is not its own and one that does not exist, whatever it sends.
#[test]
fn a_foreign_consumer_finds_nothing() {
    with_peer(Duration::ZERO, |peer| async move {
        let body = peer.body(vec![event("UE_MOBILITY", &[UE1])]);
        let uri = subscribed(&body).await;
        let mut theirs = body.clone();
        theirs["notifUri"] = json!(format!("{}/consumer/evil", peer.uri));
        let absent = format!("{COLLECTION}/absent");
        for method in ["GET", "PUT", "DELETE"] {
            for sent in [Some(&theirs), Some(&json!([])), None] {
                let refused = send("other", method, &uri, sent).await;
                let unknown = send("other", method, &absent, sent).await;
                assert_eq!((refused.status, unknown.status), (404, 404), "{method}");
                let said = refused.http.content.unwrap().replace(id_of(&uri), "absent");
                assert_eq!(Some(said), unknown.http.content, "{method}");
            }
        }
        assert_eq!(json_of(&send("nwdaf", "GET", &uri, None).await), body);
        assert_eq!((peer.subscribes(), peer.deletes().len()), (1, 0));
        for (method, uri) in [("GET", COLLECTION), ("PATCH", &uri)] {
            assert_eq!(send("nwdaf", method, uri, None).await.status, 405);
        }
    });
}

/// `maxReportNbr` counts for each UE and event, one in `eventRepInfo` goes before the
/// common one, and the subscription ends with its last leg, without a T8 cancellation.
#[test]
fn the_report_limits_are_kept() {
    with_peer(Duration::ZERO, |peer| async move {
        let mut body = peer.body(vec![
            event("UE_MOBILITY", &[UE1]),
            event("UE_MOBILITY", &[UE2]),
        ]);
        body["eventsRepInfo"] = json!({ "maxReportNbr": 2, "repPeriod": null });
        body["eventsSubs"][1]["eventRepInfo"] = json!({ "notifMethod": "ONE_TIME" });
        let uri = subscribed(&body).await;
        let (one, two) = (
            leg_of(&uri, "UE_MOBILITY", UE1),
            leg_of(&uri, "UE_MOBILITY", UE2),
        );
        report(&two, at_tac("0001")).await;
        assert_eq!(legs(&uri).len(), 1);
        report(&one, at_tac("0001")).await;
        assert_eq!(send("nwdaf", "GET", &uri, None).await.status, 200);
        report(&one, at_tac("0002")).await;
        assert_eq!(send("nwdaf", "GET", &uri, None).await.status, 404);
        let got = peer.notified("/consumer/one", 3).await;
        got.iter()
            .for_each(|n| conforms(n, "NefEventExposureNotif"));
        assert_eq!(stored(), 0);
        assert!(!exists(id_of(&uri)));
        for _ in 0..200 {
            if peer.deletes().len() == 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(peer.deletes().len(), 2);
    });
}

/// At its `monDur` a subscription is over, before the sweep and after it. A PUT can put the
/// end off.
#[test]
fn a_subscription_ends_at_its_mon_dur() {
    with_peer(Duration::ZERO, |peer| async move {
        let now = now_unix_secs();
        let until = |at: u64| json!({ "monDur": nextgcore_sbi::datetime::epoch_to_rfc3339(at) });
        let mut body = peer.body(vec![event("UE_MOBILITY", &[UE1])]);
        body["eventsRepInfo"] = until(now + 100);
        let uri = subscribed(&body).await;
        let asked = &peer.of("POST", "/namf-evts")[0].1;
        assert_eq!(
            asked["subscription"]["options"]["expiry"],
            nextgcore_sbi::datetime::epoch_to_rfc3339(now + 100)
        );
        body["eventsRepInfo"] = until(now + 200);
        assert_eq!(send("nwdaf", "PUT", &uri, Some(&body)).await.status, 200);
        refresh_live_subscriptions_at(now + 150).await;
        assert_eq!(send("nwdaf", "GET", &uri, None).await.status, 200);
        refresh_live_subscriptions_at(now + 200).await;
        assert_eq!(send("nwdaf", "GET", &uri, None).await.status, 404);
        assert!(!exists(id_of(&uri)));

        let uri = subscribed(&body).await;
        let mut leg = legs(&uri).remove(0);
        leg.expires_at = Some(now - 1);
        nef_self().read().unwrap().subscription_insert(leg).unwrap();
        for method in ["GET", "DELETE"] {
            assert_eq!(send("nwdaf", method, &uri, None).await.status, 404);
        }
    });
}

/// A producer that no longer has the subscription of one leg: all of it ends, so that no
/// GET tells of an event that nobody watches.
#[test]
fn a_lost_leg_ends_the_subscription() {
    with_peer(Duration::ZERO, |peer| async move {
        let uri = subscribed(&peer.body(vec![event("UE_MOBILITY", &[UE1, FORGOTTEN])])).await;
        let mut leg = leg_of(&uri, "UE_MOBILITY", FORGOTTEN);
        let left = leg_of(&uri, "UE_MOBILITY", UE1)
            .southbound
            .unwrap()
            .delete_path;
        let now = now_unix_secs();
        leg.southbound_expiry = Some(now + 5);
        nef_self().read().unwrap().subscription_insert(leg).unwrap();
        refresh_live_subscriptions_at(now).await;
        assert_eq!(send("nwdaf", "GET", &uri, None).await.status, 404);
        assert_eq!(stored(), 0);
        for _ in 0..200 {
            if peer.deletes().contains(&left) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(peer.deletes().contains(&left), "{:?}", peer.deletes());
        peer.notified("/consumer", 0).await;
    });
}

/// With a producer that does not answer, a DELETE is answered after one attempt, and the
/// other unsubscribes are owed.
#[test]
fn a_dead_producer_does_not_hold_a_delete() {
    with_peer(Duration::ZERO, |peer| async move {
        let supis: Vec<String> = (0..20).map(|n| format!("{UE1}{n:02}")).collect();
        let supis: Vec<&str> = supis.iter().map(String::as_str).collect();
        let uri = subscribed(&peer.body(vec![event("UE_MOBILITY", &supis)])).await;
        let dead = nextgcore_sbi::test_support::refused_port();
        for mut leg in legs(&uri) {
            let southbound = leg.southbound.as_mut().unwrap();
            southbound.producer_base = Some(format!("http://127.0.0.1:{dead}"));
            nef_self().read().unwrap().subscription_insert(leg).unwrap();
        }
        let tried = || southbound_reconcile::PARKED.get(&["amf"]);
        let before = tried();
        assert_eq!(send("nwdaf", "DELETE", &uri, None).await.status, 204);
        assert_eq!((stored(), southbound_reconcile::pending_count()), (0, 20));
        assert!(tried() - before <= 4, "{}", tried() - before);
    });
}

/// #1877 for this API: the consumer went away before its 201, so nothing is left.
#[test]
fn an_abandoned_create_leaves_nothing() {
    with_peer(Duration::from_millis(40), |peer| async move {
        let body = peer.body(vec![event("UE_MOBILITY", &[UE1, UE2])]);
        let create = send("nwdaf", "POST", COLLECTION, Some(&body));
        assert!(tokio::time::timeout(Duration::from_millis(50), create)
            .await
            .is_err());
        for _ in 0..200 {
            if peer.deletes().len() == 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!((peer.deletes().len(), stored()), (2, 0));
    });
}

/// No SUPI in a log line at info or above, in what succeeds and in what fails.
#[test]
fn no_supi_is_logged() {
    nextgcore_core::test_log::init();
    let logged = nextgcore_core::test_log::watch("imsi-00101000000");
    with_peer(Duration::ZERO, |peer| async move {
        let uri = subscribed(&peer.body(vec![event("UE_MOBILITY", &[UE1, UE2])])).await;
        report(&leg_of(&uri, "UE_MOBILITY", UE1), at_tac("0001")).await;
        peer.notified("/consumer/one", 1).await;
        for events in [
            json!([event("UE_MOBILITY", &[UE2, REFUSED])]),
            json!([event("UE_COMM", &[UE1])]),
            json!([event("UE_MOBILITY", &[UE2])]),
        ] {
            let mut body = peer.body(vec![]);
            body["eventsSubs"] = events;
            send("nwdaf", "PUT", &uri, Some(&body)).await;
        }
        assert_eq!(send("nwdaf", "DELETE", &uri, None).await.status, 204);
    });
    let debug = |line: &String| line.starts_with("DEBUG") || line.starts_with("TRACE");
    let loud: Vec<String> = logged.records().into_iter().filter(|l| !debug(l)).collect();
    assert_eq!(loud, Vec::<String>::new());
}

fn live(mut sub: NefMonitoringSubscription, name: &str) -> NefMonitoringSubscription {
    sub.southbound = Some(SouthboundRef {
        producer: SouthboundProducer::Amf,
        subscription_id: name.to_string(),
        delete_path: format!("/namf-evts/v1/subscriptions/{name}"),
        producer_base: Some("http://127.0.0.1:9".to_string()),
        producer_id: None,
    });
    sub
}

fn shown_as_wanted(supi: &str) -> Wanted {
    let body = json!({
        "eventsSubs": [event("UE_MOBILITY", &[supi])], "notifUri": "http://c/n", "notifId": "n",
    });
    Wanted::of_body(&body, 0).unwrap()
}

/// The state file keeps a subscription with its legs, but not what a create has not
/// finished. A record from before #3019 is served under its old id; a leg whose
/// subscription is not in the file is dropped, and its producer subscription owed a DELETE.
#[test]
fn a_restart_keeps_the_subscriptions() {
    let _guard = lock_globals();
    southbound_reconcile::clear_for_test();
    let leg = |of: Option<NnefLeg>, name: &str, raw: Value| {
        let sub = NefMonitoringSubscription::new(
            "corr",
            "LOCATION_REPORTING",
            "http://c/n",
            raw.to_string(),
        );
        let sub = sub
            .with_northbound_api(NorthboundApi::NnefEventExposure)
            .with_owner_id(Some("nwdaf".into()));
        NefMonitoringSubscription {
            nnef: of,
            ..live(sub, name)
        }
    };
    let supi = json!({ "supi": UE1 });
    let before = NefContext::new();
    let mut before_init = before;
    before_init.init(16, 16);
    let before = before_init;
    let shown = json!({ "eventsSubs": [event("UE_MOBILITY", &[UE1])], "notifUri": "http://c/n", "notifId": "corr" });
    let done = NnefSubscription::new(Some("nwdaf".into()), shown.clone());
    let half = NnefSubscription::new(Some("nwdaf".into()), json!({}));
    let (done_id, half_id) = (done.id.clone(), half.id.clone());
    before.nnef_insert(done);
    before.nnef_insert(half);
    let empty = NnefSubscription::new(None, json!({}));
    let empty_id = empty.id.clone();
    before.nnef_insert(empty);
    let commit = |id: &str, representation: &Value, made: Vec<String>| {
        let change = NnefChange {
            representation: representation.clone(),
            made,
            ..Default::default()
        };
        assert_eq!(before.nnef_commit(id, &change), NnefCommit::Done(vec![]));
    };
    commit(&empty_id, &json!({}), vec![]);
    let first = leg(
        Some(NnefLeg::new(&done_id, UE_MOBILITY, 1)),
        "first",
        supi.clone(),
    );
    let first_id = first.id.clone();
    let mut old = leg(None, "old", supi);
    old.reports_left = Some(2);
    let old_gpsi = leg(None, "old-gpsi", json!({ "msisdn": "491700000001" }));
    let (old_id, gpsi_id) = (old.id.clone(), old_gpsi.id.clone());
    let lone = NnefLeg {
        uncommitted: false,
        ..NnefLeg::new("lost", UE_MOBILITY, 1)
    };
    for sub in [
        first,
        old,
        old_gpsi,
        leg(Some(lone), "lone", json!({})),
        // Of a change that is not finished.
        leg(
            Some(NnefLeg::new(&done_id, "UE_REACHABILITY", 1)),
            "second",
            json!({}),
        ),
        leg(
            Some(NnefLeg::new(&half_id, UE_MOBILITY, 1)),
            "half",
            json!({}),
        ),
    ] {
        before.subscription_insert(sub).unwrap();
    }
    commit(&done_id, &shown, vec![first_id]);

    let mut after = NefContext::new();
    after.init(16, 16);
    after.restore_from(&before.snapshot());
    let of = |id: &str| {
        after
            .nnef_find(id)
            .map(|s| (s.owner_id, s.representation, after.nnef_legs(id).len()))
    };
    let owner = Some("nwdaf".to_string());
    assert_eq!(of(&done_id), Some((owner.clone(), shown.clone(), 1)));
    assert_eq!(of(&half_id), None);
    assert_eq!(of(&empty_id), None);
    let mut old_shown = shown.clone();
    old_shown["eventsSubs"][0]["event"] = json!("LOCATION_REPORT");
    assert_eq!(of(&old_id), Some((owner.clone(), old_shown, 1)));
    let mut gpsi_shown = shown;
    gpsi_shown["eventsSubs"] = json!([{ "event": "LOCATION_REPORT" }]);
    conforms(&gpsi_shown, "NefEventExposureSubsc");
    assert_eq!(of(&gpsi_id), Some((owner, gpsi_shown, 1)));
    assert_eq!(after.subscription_count(), 3);
    // Its producer counts its reports, so a PUT with another maximum makes it again.
    let counted = |id: &str| after.nnef_legs(id)[0].nnef.clone().unwrap().limited_there;
    assert_eq!((counted(&old_id), counted(&done_id)), (true, false));
    let mut wanted = shown_as_wanted(UE1);
    let leg = wanted.legs.remove(0);
    let mut stored = after.nnef_legs(&done_id).remove(0);
    assert!(leg.is(&stored));
    stored.nnef.as_mut().unwrap().limited_there = true;
    assert!(!leg.is(&stored));
    let owed: Vec<String> = southbound_reconcile::snapshot()
        .into_iter()
        .map(|s| s.subscription_id)
        .collect();
    assert_eq!(owed, ["lone"]);
    southbound_reconcile::clear_for_test();
}

/// Without a verified identity, as in `dev`, the id is all there is to know.
#[test]
fn without_an_identity_the_id_is_enough() {
    let _guard = lock_globals();
    reset_context();
    block_on(async {
        let body = json!({
            "eventsSubs": [event("UE_MOBILITY", &[UE1])], "notifUri": "http://c/n", "notifId": "n",
        });
        let post = SbiRequest::post(COLLECTION).with_json_body(&body).unwrap();
        let created = nef_sbi_request_handler(post).await;
        assert_eq!(created.status, 201);
        let uri = created.http.get_header("location").unwrap().clone();
        let read = nef_sbi_request_handler(SbiRequest::get(&uri)).await;
        assert_eq!((read.status, json_of(&read)), (200, body));
        assert_eq!(
            nef_sbi_request_handler(SbiRequest::delete(&uri))
                .await
                .status,
            204
        );
    });
    reset_context();
}
