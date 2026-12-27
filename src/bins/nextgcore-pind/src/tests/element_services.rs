use super::role_change::{Home, OWNER};
use super::*;
use crate::context::services::{ElementService, ServiceChange};
use serde_json::{json, Value};

const PEMC: &str = "imsi-pemc-3731";

/// A PIN with a PEMC, which has a UE of its own, and an element of a friend.
struct Tv<'a> {
    home: Home<'a>,
    tv: String,
}

impl Tv<'_> {
    fn new() -> Self {
        let home = Home::new();
        let pemc = home.element(OWNER, "MANAGEMENT", "", json!([]));
        let context = pin_self();
        context.read().unwrap().set_host_for_test(&pemc, Some(PEMC));
        let tv = home.element("friend", "ELEMENT", "", json!(["display"]));
        Self { home, tv }
    }

    fn path(&self) -> String {
        format!("pins/{}/elements/{}/services", self.home.pin, self.tv)
    }

    fn register(&self, caller: Option<&str>, services: Value) -> (u16, Value) {
        let body = json!({ "services": services });
        self.home.call("POST", &self.path(), caller, body)
    }

    fn deregister(&self, caller: Option<&str>, services: Value) -> (u16, Value) {
        let path = format!("{}/deregistration", self.path());
        let body = json!({ "services": services });
        self.home.call("POST", &path, caller, body)
    }

    /// The services as the element shows them, alone and in the list of the PIN.
    fn shown(&self) -> Value {
        let elements = format!("pins/{}/elements", self.home.pin);
        let path = format!("{elements}/{}", self.tv);
        let (_, element) = self.home.call("GET", &path, Some("friend"), json!({}));
        let (_, all) = self.home.call("GET", &elements, Some(OWNER), json!({}));
        let all = all["elements"].as_array().unwrap();
        let listed = all.iter().find(|e| e["elementId"] == self.tv.as_str());
        assert_eq!(listed.unwrap()["services"], element["services"]);
        element["services"].clone()
    }
}

fn ids(services: &Value) -> Vec<&str> {
    let services = services.as_array().unwrap().iter();
    services.map(|s| s["serviceId"].as_str().unwrap()).collect()
}

#[test]
fn a_pemc_tells_the_services_of_an_element_3731() {
    let t = Tv::new();
    assert_eq!(t.shown(), json!([]));
    let before = now_epoch_secs();
    let new = json!([
        {"serviceId": "cast", "serviceType": "video", "serviceDescription": "Shows a film",
         "validityDuration": 3600},
        {"serviceId": "radio"},
    ]);
    let (status, answer) = t.register(Some(PEMC), new);
    assert_eq!(status, 200, "{answer}");
    assert_eq!(answer["pinId"], t.home.pin.as_str());
    assert_eq!(answer["elementId"], t.tv.as_str());
    let end = answer["services"][0]["validityEndTime"].as_u64().unwrap();
    assert!((before + 3600..=now_epoch_secs() + 3600).contains(&end));
    let wanted = json!([
        {"serviceId": "cast", "serviceType": "video", "serviceDescription": "Shows a film",
         "validityEndTime": end},
        {"serviceId": "radio", "serviceType": null, "serviceDescription": null,
         "validityEndTime": null},
    ]);
    assert_eq!(answer["services"], wanted);
    assert_eq!(t.shown(), wanted);

    // The new one takes the place of the old one, and the owner may do it too.
    let (status, _) = t.register(Some(OWNER), json!([{"serviceId": "cast"}]));
    assert_eq!(status, 200);
    let shown = t.shown();
    assert_eq!(ids(&shown), ["radio", "cast"]);
    assert_eq!(shown[1]["serviceType"], Value::Null);

    // One that is not there is no error.
    let gone = json!([{"serviceId": "radio"}, {"serviceId": "print"}]);
    let (status, answer) = t.deregister(Some(PEMC), gone);
    assert_eq!((status, ids(&answer["services"])), (200, vec!["cast"]));
    assert_eq!(ids(&t.shown()), ["cast"]);
}

#[test]
fn only_the_owner_and_a_pemc_change_the_services_3731() {
    let t = Tv::new();
    assert_eq!(t.register(Some(PEMC), json!([{"serviceId": "a"}])).0, 200);
    for caller in [Some("friend"), Some("imsi-other"), None] {
        for answer in [
            t.register(caller, json!([{"serviceId": "b"}])),
            t.deregister(caller, json!([{"serviceId": "a"}])),
        ] {
            assert_eq!(answer.0, 403, "{caller:?}");
            assert_eq!(answer.1["cause"], "PEMC_REQUIRES_OWNER");
        }
    }
    assert_eq!(ids(&t.shown()), ["a"]);

    // An unknown PIN, an unknown element, and an element of another PIN of the owner.
    let other = json!({"ueId": OWNER, "securityCredentials": "tok"});
    let (_, other) = t.home.call("POST", "pins", Some(OWNER), other);
    let (pin, tv) = (&t.home.pin, &t.tv);
    let other = other["pinId"].as_str().unwrap();
    for (path, cause) in [
        (format!("pins/pin-0/elements/{tv}"), "PIN_NOT_FOUND"),
        (format!("pins/{pin}/elements/pe-0"), "ELEMENT_NOT_FOUND"),
        (format!("pins/{other}/elements/{tv}"), "ELEMENT_NOT_FOUND"),
    ] {
        for end in ["services", "services/deregistration"] {
            let body = json!({"services": [{"serviceId": "a"}]});
            let path = format!("{path}/{end}");
            let (status, answer) = t.home.call("POST", &path, Some(OWNER), body);
            assert_eq!((status, &answer["cause"]), (404, &json!(cause)), "{path}");
        }
    }
    let (status, _) = t.home.call("GET", &t.path(), Some(OWNER), json!({}));
    assert_eq!(status, 405);
    let path = format!("{}/deregistration", t.path());
    assert_eq!(t.home.call("GET", &path, Some(OWNER), json!({})).0, 405);
    assert_eq!(ids(&t.shown()), ["a"]);
}

#[test]
fn a_wrong_list_of_services_changes_nothing_3731() {
    let t = Tv::new();
    assert_eq!(t.register(Some(PEMC), json!([{"serviceId": "a"}])).0, 200);
    let many = |n: usize| -> Value {
        (0..n)
            .map(|i| json!({"serviceId": i.to_string()}))
            .collect()
    };
    for wrong in [
        json!(null),
        json!({"serviceId": "b"}),
        json!([]),
        many(65),
        json!(["b"]),
        json!([{"serviceId": "b"}, {}]),
        json!([{"serviceId": "b"}, {"serviceId": ""}]),
        json!([{"serviceId": "b"}, {"serviceId": "c d"}]),
        json!([{"serviceId": "b"}, {"serviceId": "x".repeat(257)}]),
        json!([{"serviceId": "b"}, {"serviceId": "b"}]),
        json!([{"serviceId": "b", "serviceType": 1}]),
        json!([{"serviceId": "b", "serviceDescription": " "}]),
        json!([{"serviceId": "b", "serviceDescription": "two\nlines"}]),
        json!([{"serviceId": "b", "serviceDescription": "x".repeat(257)}]),
        json!([{"serviceId": "b", "validityDuration": 0}]),
        json!([{"serviceId": "b", "validityDuration": "1"}]),
    ] {
        let (status, answer) = t.register(Some(PEMC), wrong.clone());
        assert_eq!(status, 400, "{wrong}: {answer}");
    }
    let (status, answer) = t.home.call("POST", &t.path(), Some(PEMC), json!({}));
    assert_eq!(status, 400);
    assert_eq!(answer["cause"], "MANDATORY_IE_MISSING");

    // 64 are the most that an element has.
    let (status, answer) = t.register(Some(PEMC), many(64));
    assert_eq!(status, 403);
    assert_eq!(answer["cause"], "MAX_SERVICES_REACHED");
    assert_eq!(ids(&t.shown()), ["a"]);
    assert_eq!(t.register(Some(PEMC), many(63)).0, 200);
    assert_eq!(
        t.register(Some(PEMC), many(63)).0,
        200,
        "the same ones again"
    );
    assert_eq!(ids(&t.shown()).len(), 64);
}

#[test]
fn an_inactive_pin_takes_no_service_3731() {
    let t = Tv::new();
    let two = json!([{"serviceId": "a"}, {"serviceId": "b"}]);
    assert_eq!(t.register(Some(PEMC), two).0, 200);
    let path = format!("pins/{}", t.home.pin);
    let off = json!({"active": false});
    assert_eq!(t.home.call("PATCH", &path, Some(OWNER), off).0, 200);
    let (status, answer) = t.register(Some(PEMC), json!([{"serviceId": "c"}]));
    assert_eq!((status, &answer["cause"]), (409, &json!("PIN_NOT_ACTIVE")));
    // It gives one back.
    assert_eq!(t.deregister(Some(PEMC), json!([{"serviceId": "a"}])).0, 200);
    assert_eq!(ids(&t.shown()), ["b"]);
}

#[test]
fn a_service_ends_with_its_time_3731() {
    let t = Tv::new();
    let service = |id: &str, valid_until| ElementService {
        service_id: id.into(),
        service_type: None,
        description: None,
        valid_until,
    };
    let change = |change: ServiceChange, now: u64| {
        let context = pin_self();
        let context = context.read().unwrap();
        context
            .services_change(&t.home.pin, &t.tv, change, Some(OWNER), now)
            .unwrap()
    };
    let new = vec![service("short", Some(20)), service("long", None)];
    let element = change(ServiceChange::Register(new), 10);
    assert_eq!(element.services_at(19).count(), 2);
    assert_eq!(element.services_at(20).count(), 1, "the end is not in it");
    assert_eq!(ids(&t.shown()), ["long"], "its time is over long ago");

    // The next change drops it from the memory, so it does not count for the limit.
    let element = change(ServiceChange::Deregister(Vec::new()), 20);
    assert_eq!(element.services, [service("long", None)]);
}
