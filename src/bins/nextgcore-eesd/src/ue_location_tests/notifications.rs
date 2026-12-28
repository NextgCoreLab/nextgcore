//! The location of the UE in the notifications of a discovery subscription (#3709).

use super::*;

const TOLD: &str = "http://eec-3709.example/discovery";
const DISCOVERY: &str = "eees-easdiscovery";
const REGISTRATION: &str = "eees-easregistration";

impl Stack {
    /// A request on the runtime of the stack, where a lookup goes on after the answer.
    fn ask(&self, who: &str, method: &str, path: &str, body: Value) -> (u16, Value) {
        let api = path.split('/').nth(1).unwrap();
        let mut request = SbiRequest::get(path)
            .with_header("Authorization", bearer_sub(&signing_key(), "k1", api, who))
            .with_body(body.to_string(), "application/json");
        request.header.method = method.into();
        let answer = self.rt.block_on(ees_sbi_request_handler(request));
        let body = answer.http.content.as_deref().filter(|b| !b.is_empty());
        let body = body.map_or(Value::Null, |b| serde_json::from_str(b).unwrap());
        (answer.status, body)
    }

    /// A discovery subscription of `who` for `ROAD`, with `extra` in it: its path.
    fn follow(&self, who: &str, extra: Value) -> String {
        let mut body = json!({
            "eecId": "eec-1",
            "ueId": UE,
            "easEventType": "EAS_AVAILABILITY_CHANGE",
            "notificationDestination": TOLD,
            "easDiscoveryFilter": {"easChars": [{"easId": ROAD}]},
        });
        for (k, v) in extra.as_object().unwrap() {
            body[k] = v.clone();
        }
        let path = format!("/{DISCOVERY}/v1/subscriptions");
        let (status, made) = self.ask(who, "POST", &path, body);
        assert_eq!(status, 201, "{made}");
        format!("{path}/{}", made["subscriptionId"].as_str().unwrap())
    }

    /// Register the EAS `app` at `at`: its path.
    fn come(&self, app: &str, at: &str, area: Value) -> String {
        let path = format!("/{REGISTRATION}/v1/registrations");
        let body = json!({"easProf": {"easId": app, "endPt": {"fqdn": at}, "svcArea": area}});
        let (status, made) = self.ask(EAS, "POST", &path, body);
        assert_eq!(status, 201, "{made}");
        let id = made["registrationId"].as_str().unwrap();
        format!("{path}/{id}")
    }

    fn change(&self, eas: &str, change: Value) {
        assert_eq!(self.ask(EAS, "PATCH", eas, change).0, 200);
    }

    fn go(&self, eas: &str) {
        assert_eq!(self.ask(EAS, "DELETE", eas, json!({})).0, 204);
    }

    /// The EASs notified to `uri` since the last call, a gone one with a `-`, once nothing
    /// waits any more.
    fn heard_at(&self, uri: &str) -> Vec<String> {
        self.until(|| disc_notify::waiting_for_test() == 0);
        let sent = notifier::notifier().drain().into_iter();
        sent.filter(|n| n.callback_uri == uri)
            .map(|n| {
                let eas = &n.body["discoveredEas"][0]["eas"];
                let gone = if eas["statusVal"] == "DISABLED" {
                    "-"
                } else {
                    ""
                };
                format!("{gone}{}", eas["endPt"]["fqdn"].as_str().unwrap())
            })
            .collect()
    }

    fn heard(&self) -> Vec<String> {
        self.heard_at(TOLD)
    }

    fn until(&self, done: impl Fn() -> bool) {
        for _ in 0..1000 {
            if done() {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("it does not happen");
    }

    fn ue_is_in(&self, tac: &str) {
        self.nef.lock().unwrap().location = Some(in_tac(tac));
    }

    /// The next answer of the NEF waits for the returned sender.
    fn hold(&self) -> oneshot::Sender<()> {
        let (free, held) = oneshot::channel();
        self.nef.lock().unwrap().held.push_back(held);
        free
    }
}

fn a() -> Value {
    tac_area("00000a")
}

fn b() -> Value {
    tac_area("00000b")
}

#[test]
fn only_an_eas_that_serves_the_place_of_the_ue_is_notified_3709() {
    let stack = Stack::new();
    stack.ue_is_in("00000a");
    stack.follow(EEC, json!({}));
    let here = stack.come(ROAD, "here", a());
    assert_eq!(stack.heard(), ["here"]);
    let asked = stack.nef.lock().unwrap().created[0].clone();
    assert_eq!(asked["msisdn"], "served");
    assert_eq!(asked["maximumNumberOfReports"], 1);
    let there = stack.come(ROAD, "there", b());
    assert_eq!(stack.heard(), [""; 0]);
    assert_eq!(stack.asked(), 1, "the location is used again");

    // The area moves: away from the UE, to it, and somewhere else.
    stack.change(&here, json!({"easProf": {"svcArea": b()}}));
    stack.change(&there, json!({"easProf": {"svcArea": a()}}));
    stack.change(&here, json!({"easProf": {"svcArea": tac_area("00000c")}}));
    assert_eq!(stack.heard(), ["-here", "there"]);
    // Removed: one that the UE was told of, and one that it was not.
    stack.go(&here);
    stack.go(&there);
    assert_eq!(stack.heard(), ["-there"]);
}

/// The NEF is asked only when its answer can change something.
#[test]
fn the_nef_is_not_asked_without_need_3709() {
    let stack = Stack::new();
    stack.ue_is_in("00000b");
    stack.follow(EEC, json!({}));
    stack.come(ROAD, "anywhere", json!({}));
    let mut with_circle = a();
    with_circle["geoServAr"] = json!({"geoArs": [{"shape": "POINT"}]});
    let circle = stack.come(ROAD, "circle", with_circle);
    stack.come(APP, "not-asked-for", a());
    assert_eq!(stack.heard(), ["anywhere", "circle"], "cannot be compared");
    stack.go(&circle);
    assert_eq!(stack.heard(), ["-circle"]);

    // No UE, a UE that is not the subscriber's, one that the NEF cannot name, and a filter
    // that says itself where the EAS must serve.
    let tai = a()["topServAr"]["tais"][0].clone();
    let route = json!({"easChars": [{"easId": ROAD, "svcArea": {"nwAreaInfo": {"tais": [tai]}}}]});
    stack.rig.eec("eec-imsi", Some("imsi-1"), APP, EEC);
    for (who, extra) in [
        (EEC, json!({"ueId": null})),
        (OTHER, json!({})),
        (EEC, json!({"ueId": "imsi-1", "eecId": "eec-imsi"})),
        (EEC, json!({"eecId": "eec-2"})),
        (EEC, json!({"easDiscoveryFilter": route})),
    ] {
        ees_self().read().unwrap().forget_disc_subs_for_test();
        stack.follow(who, extra.clone());
        let eas = stack.come(ROAD, "e", a());
        assert_eq!(stack.heard(), ["e"], "{extra}");
        stack.go(&eas);
        assert_eq!(stack.heard(), ["-e"], "{extra}");
    }
    assert_eq!(stack.asked(), 0);

    // Without a NEF nothing changes.
    ees_self().read().unwrap().forget_disc_subs_for_test();
    stack.follow(EEC, json!({}));
    ue_location::clear_for_test();
    stack.come(ROAD, "e", a());
    assert_eq!(stack.heard(), ["e"]);
}

/// A new EAS is not notified, and one that is gone is.
#[test]
fn without_a_location_only_a_loss_is_notified_3709() {
    let stack = Stack::new();
    stack.follow(EEC, json!({}));
    for (status, asked) in [(500, 2), (403, 1), (404, 1)] {
        stack.nef.lock().unwrap().refuse = Some(status);
        let before = stack.asked();
        let eas = stack.come(ROAD, "e", a());
        assert_eq!(stack.heard(), [""; 0], "{status}");
        assert_eq!(
            stack.asked() - before,
            asked,
            "{status}: a refusal is final"
        );
        stack.change(&eas, json!({"easProf": {"statusVal": "DISABLED"}}));
        assert_eq!(stack.heard(), ["-e"], "{status}");
        stack.go(&eas);
        assert_eq!(stack.heard(), ["-e"], "{status}");
    }
    // The second try has it.
    stack.nef.lock().unwrap().refuse = Some(500);
    let first = stack.hold();
    let asked = stack.asked();
    stack.come(ROAD, "late", a());
    stack.until(|| stack.asked() == asked + 1);
    stack.nef.lock().unwrap().refuse = None;
    stack.ue_is_in("00000a");
    first.send(()).unwrap();
    assert_eq!(stack.heard(), ["late"]);
    assert_eq!(stack.asked(), asked + 2);
}

/// A place that cannot be compared with the area leaves out nothing.
#[test]
fn a_place_that_says_nothing_is_no_failure_3709() {
    let stack = Stack::new();
    stack.follow(EEC, json!({}));
    stack.nef.lock().unwrap().location = Some(json!({"geographicArea": {"shape": "POINT"}}));
    stack.come(ROAD, "e", a());
    assert_eq!(stack.heard(), ["e"]);
    assert_eq!(stack.asked(), 1);
}

/// The answer to the EAS does not wait for the NEF, nor does another UE. The notifications of
/// one subscription stay in order.
#[test]
fn a_slow_nef_holds_up_one_subscription_only_3709() {
    let stack = Stack::new();
    let second = "http://eec-3709.example/second";
    let owner = "6b1d7e3c-0000-4000-8000-00000000a009";
    stack.rig.eec("eec-2", Some("msisdn-2"), APP, owner);
    stack.ue_is_in("00000a");
    let free = stack.hold();
    stack.follow(EEC, json!({}));
    let e1 = stack.come(ROAD, "e1", a());
    stack.until(|| stack.asked() == 1);
    // These need no location, or have the same one.
    stack.come(ROAD, "e2", json!({}));
    stack.go(&e1);
    let of_two = json!({"ueId": "msisdn-2", "eecId": "eec-2", "notificationDestination": second});
    stack.follow(owner, of_two);
    stack.come(ROAD, "e3", a());
    stack.until(|| stack.asked() == 2);
    let sent = std::cell::RefCell::new(Vec::new());
    stack.until(|| {
        let mut sent = sent.borrow_mut();
        sent.extend(notifier::notifier().drain());
        !sent.is_empty()
    });
    let sent = sent.into_inner();
    assert!(sent.len() == 1 && sent[0].callback_uri == second);

    free.send(()).unwrap();
    assert_eq!(stack.heard(), ["e1", "e2", "-e1", "e3"]);
    assert_eq!(stack.asked(), 2);
}

/// Two subscriptions of one UE: one request at the NEF, also when it fails.
#[test]
fn the_nef_is_asked_once_for_a_ue_3709() {
    let stack = Stack::new();
    stack.follow(EEC, json!({}));
    stack.follow(EEC, json!({}));
    let free = stack.hold();
    stack.nef.lock().unwrap().refuse = Some(403);
    let eas = stack.come(ROAD, "e", a());
    stack.until(|| stack.asked() == 1 && ue_location::waiting_for_test() == 2);
    free.send(()).unwrap();
    assert_eq!(stack.heard(), [""; 0]);
    assert_eq!(stack.asked(), 1);
    stack.nef.lock().unwrap().refuse = None;
    stack.ue_is_in("00000a");
    stack.go(&eas);
    assert_eq!(stack.heard(), ["-e", "-e"]);
    assert_eq!(stack.asked(), 2, "a failure is not kept");
    // An EAS with cells needs more than the last answer has.
    let cell = json!({"plmnId": {"mcc": "999", "mnc": "70"}, "nrCellId": "000000010"});
    stack.come(ROAD, "cell", json!({"topServAr": {"ncgis": [cell]}}));
    stack.heard();
    let asked = stack.nef.lock().unwrap().created.clone();
    assert_eq!(asked.len(), 3);
    assert_eq!(asked[2]["accuracy"], "CGI_ECGI");
    assert!(asked[1].get("accuracy").is_none());
}

/// One that waits behind another EAS and needs the cell gets it.
#[test]
fn an_eas_with_cells_waits_for_the_cell_3709() {
    let stack = Stack::new();
    let cell = |id: &str| json!({"plmnId": {"mcc": "999", "mnc": "70"}, "nrCellId": id});
    stack.follow(EEC, json!({}));
    stack.ue_is_in("00000a");
    let free = stack.hold();
    stack.come(ROAD, "e", a());
    stack.until(|| stack.asked() == 1);
    let area = |id: &str| json!({"topServAr": {"ncgis": [cell(id)]}});
    stack.come(ROAD, "elsewhere", area("000000010"));
    stack.come(ROAD, "here", area("000000020"));
    let mut at = in_tac("00000a");
    at["cellId"] = json!("99970000000020");
    stack.nef.lock().unwrap().location = Some(at);
    free.send(()).unwrap();
    assert_eq!(stack.heard(), ["e", "here"]);
    assert_eq!(stack.asked(), 2);
}

/// The location that a subscription of an EAS has is used without the NEF.
#[test]
fn a_known_location_is_used_3709() {
    let stack = Stack::new();
    stack.ue_is_in("00000a");
    stack.subscribe(json!({}));
    assert_eq!(stack.asked(), 1);
    stack.follow(EEC, json!({}));
    stack.come(ROAD, "e", a());
    stack.come(ROAD, "there", b());
    assert_eq!(stack.heard(), ["e"]);
    assert_eq!(stack.asked(), 1);
}

/// A subscription that is gone, at its end or of another UE gets nothing from an open request.
#[test]
fn an_open_request_is_for_the_ue_it_was_made_for_3709() {
    let stack = Stack::new();
    stack.ue_is_in("00000a");
    for ends in ["DELETE", "PUT", "PATCH"] {
        let subscription = stack.follow(EEC, json!({}));
        let free = stack.hold();
        let asked = stack.asked();
        let eas = stack.come(ROAD, "e", a());
        stack.until(|| stack.asked() == asked + 1);
        let other = json!({
            "eecId": "eec-1", "ueId": "msisdn-2", "easEventType": "EAS_AVAILABILITY_CHANGE",
            "notificationDestination": TOLD,
        });
        let past = json!({"expTime": "2020-01-01T00:00:00Z"});
        let body = if ends == "PATCH" { past } else { other };
        let (status, _) = stack.ask(EEC, ends, &subscription, body);
        assert!(matches!(status, 200 | 204), "{ends} {status}");
        free.send(()).unwrap();
        assert_eq!(stack.heard(), [""; 0], "{ends}");
        ees_self().read().unwrap().forget_disc_subs_for_test();
        stack.go(&eas);
        ue_location::forget_located_for_test();
    }
}

#[test]
fn at_most_eight_requests_are_open_at_the_nef_3709() {
    let stack = Stack::new();
    let mut held: Vec<_> = (0..10).map(|_| stack.hold()).collect();
    stack.ue_is_in("00000a");
    for n in 0..10 {
        let (eec, ue) = (format!("eec-n{n}"), format!("msisdn-10{n}"));
        stack.rig.eec(&eec, Some(&ue), APP, EEC);
        stack.follow(EEC, json!({"eecId": eec, "ueId": ue}));
    }
    stack.come(ROAD, "e", a());
    stack.until(|| stack.asked() == 8 && ue_location::waiting_for_test() == 10);
    // Nobody else gets through before one has its answer.
    std::thread::sleep(Duration::from_millis(50));
    assert_eq!(stack.asked(), 8);
    held.remove(0).send(()).unwrap();
    stack.until(|| stack.asked() == 9);
    held.into_iter().for_each(|free| free.send(()).unwrap());
    assert_eq!(stack.heard(), ["e"; 10]);
}

/// A subscription to dynamic information.
#[test]
fn a_change_of_an_eas_elsewhere_is_not_notified_3709() {
    let stack = Stack::new();
    stack.ue_is_in("00000a");
    let filter = json!({"dynInfoFilter": [{"eecId": ROAD, "easStatus": true, "easFeature": true}]});
    let kind = json!({"easEventType": "EAS_DYNAMIC_INFO_CHANGE", "easDynInfoFilter": filter});
    stack.follow(EEC, kind);
    let here = stack.come(ROAD, "here", a());
    let there = stack.come(ROAD, "there", b());
    assert_eq!(stack.heard(), ["here"]);
    let feature = json!({"easProf": {"easFeats": ["f"]}});
    stack.change(&here, feature.clone());
    stack.change(&there, feature);
    assert_eq!(stack.heard(), ["here"]);
    stack.change(&here, json!({"easProf": {"svcArea": b()}}));
    stack.change(&there, json!({"easProf": {"svcArea": a()}}));
    assert_eq!(stack.heard(), ["-here", "there"]);
    stack.go(&here);
    stack.go(&there);
    assert_eq!(stack.heard(), ["-there"]);
}

/// What waits behind a slow NEF has a limit, and the newest state is not lost.
#[test]
fn a_long_queue_keeps_the_newest_state_3709() {
    let stack = Stack::new();
    stack.ue_is_in("00000a");
    stack.follow(EEC, json!({}));
    let free = stack.hold();
    let eas = stack.come(ROAD, "e0", a());
    stack.until(|| stack.asked() == 1);
    for n in 1..=40 {
        let status = if n % 2 == 1 { "DISABLED" } else { "ENABLED" };
        let endpoint = json!({"fqdn": format!("e{n}")});
        stack.change(
            &eas,
            json!({"easProf": {"statusVal": status, "endPt": endpoint}}),
        );
    }
    assert_eq!(disc_notify::changes_for_test(), 32);
    free.send(()).unwrap();
    let heard = stack.heard();
    assert_eq!(heard.first().unwrap(), "-e9", "the first ones are one now");
    assert_eq!(heard.last().unwrap(), "e40");
    assert_eq!(heard.len(), 32);
}

/// A lookup ends, also when no place for it gets free.
#[test]
fn the_wait_for_a_location_has_an_end_3709() {
    let _stack = Stack::new();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .unwrap();
    rt.block_on(async {
        let _all = ue_location::take_lookups_for_test().await;
        let start = tokio::time::Instant::now();
        let limit = ue_location::LOCATE_LIMIT;
        let located = tokio::time::timeout(2 * limit, ue_location::locate(UE, false));
        assert_eq!(located.await, Ok(None));
        assert_eq!(start.elapsed().as_secs(), limit.as_secs());
    });
}
