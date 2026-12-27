use super::role_change::{Home, OWNER};
use super::*;
use crate::application_server;
use serde_json::{json, Value};

const AS: &str = "as-3586";
const OTHER: &str = "as-3586-other";
const ALL: &str = "service-switch-subscriptions";

/// A PIN with a PEMC, the phone that has the session, and a television.
struct Room {
    home: Home<'static>,
    pemc: String,
    phone: Value,
    tv: Value,
}

impl Room {
    /// The PEMC listens at `pemc`.
    fn new(pemc: &str) -> Self {
        let home = Home::new();
        application_server::init([AS.to_string(), OTHER.to_string()]);
        let pemc = home.element(OWNER, "MANAGEMENT", pemc, json!([]));
        let client = |caller, capabilities| {
            let id = home.element(caller, "ELEMENT", "", capabilities);
            let path = format!("pins/{}/elements/{id}", home.pin);
            let element = home.call("GET", &path, Some(caller), json!({})).1;
            assert!(element["pinClientId"].is_string(), "{element}");
            element
        };
        let phone = client("friend", json!(["player"]));
        client(OWNER, json!(["lamp"]));
        let tv = client(OWNER, json!(["player"]));
        Self {
            home,
            pemc,
            phone,
            tv,
        }
    }

    fn subscription(&self, caller: &str, name: &str) -> Value {
        json!({
            "asId": caller, "securityCredentials": "tok", "pinId": self.home.pin,
            "subscribedEvent": "SERVICE_SWITCH",
            "notificationUri": format!("{}/{name}", self.home.base),
        })
    }

    fn subscribe(&self, caller: &str, name: &str) -> String {
        let new = self.subscription(caller, name);
        let (status, answer) = self.home.call("POST", ALL, Some(caller), new);
        assert_eq!(status, 201, "{answer}");
        answer["subscriptionId"].as_str().unwrap().into()
    }

    fn request(&self) -> Value {
        json!({
            "pinClientId": self.phone["pinClientId"], "securityCredentials": "tok",
            "applicationClientId": "player", "applicationServerId": AS,
            "applicationSessionId": "film-7",
        })
    }

    /// The answer to a request with `more`: its status and cause.
    fn refusal(&self, caller: Option<&str>, more: Value) -> (u16, String) {
        let mut request = self.request();
        for (name, value) in more.as_object().unwrap() {
            request[name] = value.clone();
        }
        let path = format!("pins/{}/service-switch", self.home.pin);
        let (status, answer) = self.home.call("POST", &path, caller, request);
        (status, answer["cause"].as_str().unwrap_or("").into())
    }

    fn sent(&self) -> usize {
        self.home.seen.lock().unwrap().len()
    }
}

/// The PEMC is asked first, and then the subscriptions of the application server get the
/// switch. Without a target the server takes the element that has the application client.
#[test]
fn a_session_goes_to_another_element_3586() {
    let room = Room::new("pemc");
    let id = room.subscribe(AS, "as");
    room.subscribe(OTHER, "other");
    let path = format!("pins/{}/service-switch", room.home.pin);
    let mut request = room.request();
    request["applicationSessionDescriptor"] = "192.0.2.1:5000-198.51.100.7:443".into();
    let (status, answer) = room.home.call("POST", &path, Some("friend"), request);
    assert_eq!(status, 200, "{answer}");
    let tv = &room.tv["pinClientId"];
    assert_eq!(
        answer,
        json!({"pinId": room.home.pin, "targetPinClientId": tv})
    );
    let mut wanted = json!({
        "pinId": room.home.pin, "requestorId": "pin-server",
        "applicationClientId": "player", "applicationSessionId": "film-7",
        "applicationSessionDescriptor": "192.0.2.1:5000-198.51.100.7:443",
        "targetPinClientId": tv, "subscriptionId": id, "event": "SERVICE_SWITCH",
    });
    assert_eq!(room.home.sent_to("as"), [wanted.clone()]);
    let members = wanted.as_object_mut().unwrap();
    members.remove("subscriptionId");
    members.remove("event");
    members.insert("requestType".into(), "SERVICE_SWITCH_CONFIGURE".into());
    members.insert("applicationServerId".into(), AS.into());
    assert_eq!(room.home.sent_to("pemc"), [wanted]);

    // With a target the answer does not name it again.
    let mut request = room.request();
    request["targetPinClientId"] = tv.clone();
    let (status, answer) = room.home.call("POST", &path, Some("friend"), request);
    assert_eq!((status, answer), (200, json!({"pinId": room.home.pin})));
    let to_other = |(path, _): &(String, Value)| path == "other";
    assert!(!room.home.seen.lock().unwrap().iter().any(to_other));
}

#[test]
fn a_switch_that_cannot_be_is_refused_3586() {
    let room = Room::new("pemc");
    let friend = Some("friend");
    let refused = |cause: &str| (409, cause.to_string());
    assert_eq!(
        room.refusal(friend, json!({})),
        refused("AS_NOT_SUBSCRIBED")
    );
    room.subscribe(AS, "as");
    // The element of another UE, and one that is not in the PIN.
    let not_allowed = (403, "PIN_CLIENT_NOT_ALLOWED".to_string());
    for caller in [Some(OWNER), Some("stranger"), None] {
        assert_eq!(room.refusal(caller, json!({})), not_allowed, "{caller:?}");
    }
    let none = json!({"pinClientId": "pinc-none"});
    assert_eq!(room.refusal(friend, none), not_allowed);
    // Nobody can speak for an element of which no UE is known.
    let new = PinElementRegistration::new(PinElementType::Element, "192.0.2.9", 3586);
    let context = pin_self();
    let unknown = context.read().unwrap();
    let unknown = unknown.element_register(&room.home.pin, new, Some(OWNER));
    let unknown = unknown.unwrap_or_else(|e| panic!("{}", e.detail()));
    assert_eq!(unknown.host_supi, None);
    let of_nobody = json!({"pinClientId": unknown.pin_client_id});
    assert_eq!(room.refusal(None, of_nobody), not_allowed);
    for more in [
        json!({"targetPinClientId": room.phone["pinClientId"]}),
        json!({"targetPinClientId": "pinc-none"}),
        json!({"applicationClientId": "game"}),
    ] {
        assert_eq!(
            room.refusal(friend, more.clone()),
            refused("NO_TARGET"),
            "{more}"
        );
    }
    for name in [
        "pinClientId",
        "applicationClientId",
        "applicationServerId",
        "applicationSessionId",
        "applicationSessionDescriptor",
        "targetPinClientId",
    ] {
        assert_eq!(room.refusal(friend, json!({name: 7})).0, 400, "{name}");
    }
    let nowhere = "pins/pin-none/service-switch";
    let answer = room.home.call("POST", nowhere, friend, room.request());
    assert_eq!(
        (answer.0, &answer.1["cause"]),
        (404, &json!("PIN_NOT_FOUND"))
    );
    let path = format!("pins/{}/service-switch", room.home.pin);
    let answer = room.home.call("POST", &path, friend, json!({}));
    assert_eq!(answer.1["cause"], "MANDATORY_IE_MISSING");
    assert_eq!(room.home.call("GET", &path, friend, json!({})).0, 405);

    let element = |id: &str| format!("pins/{}/elements/{id}/availability", room.home.pin);
    let available = |id: &str, is: bool| {
        let body = json!({"available": is});
        let status = room.home.call("PUT", &element(id), Some(OWNER), body).0;
        assert!((200..300).contains(&status));
    };
    let tv = room.tv["elementId"].as_str().unwrap();
    available(tv, false);
    assert_eq!(room.refusal(friend, json!({})), refused("NO_TARGET"));
    available(tv, true);
    available(&room.pemc, false);
    assert_eq!(
        room.refusal(friend, json!({})),
        refused("PEMC_NOT_REACHABLE")
    );
    available(&room.pemc, true);
    let pin = format!("pins/{}", room.home.pin);
    let active = |is: bool| {
        let body = json!({"active": is});
        assert_eq!(room.home.call("PATCH", &pin, Some(OWNER), body).0, 200);
    };
    active(false);
    assert_eq!(room.refusal(friend, json!({})), refused("PIN_NOT_ACTIVE"));
    active(true);
    assert_eq!(room.sent(), 0, "nobody was asked or told");
    assert_eq!(room.refusal(friend, json!({})).0, 200);
}

/// A subscription is for one PIN: it says nothing about the switches in another one.
#[test]
fn a_subscription_is_for_one_pin_3586() {
    let room = Room::new("pemc");
    let new = json!({"ueId": OWNER, "securityCredentials": "tok"});
    let (status, pin) = room.home.call("POST", "pins", Some(OWNER), new);
    assert_eq!(status, 201, "{pin}");
    let mut elsewhere = room.subscription(AS, "elsewhere");
    elsewhere["pinId"] = pin["pinId"].clone();
    assert_eq!(room.home.call("POST", ALL, Some(AS), elsewhere).0, 201);
    let refusal = room.refusal(Some("friend"), json!({}));
    assert_eq!(refusal, (409, "AS_NOT_SUBSCRIBED".to_string()));
}

/// The application server is not told of a switch that the PEMC did not configure.
#[test]
fn a_pemc_can_refuse_a_switch_3586() {
    for pemc in ["no", "odd", ""] {
        let room = Room::new(pemc);
        room.subscribe(AS, "as");
        let cause = match pemc {
            "" => "PEMC_NOT_REACHABLE",
            _ => "SWITCH_REFUSED",
        };
        let refusal = room.refusal(Some("friend"), json!({}));
        assert_eq!(refusal, (409, cause.to_string()), "{pemc}");
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(room.sent(), usize::from(!pemc.is_empty()), "{pemc}");
    }
}

#[test]
fn a_subscription_belongs_to_its_server_and_ends_3586() {
    let room = Room::new("pemc");
    let home = &room.home;
    let new = |more: Value| {
        let mut new = room.subscription(AS, "as");
        for (name, value) in more.as_object().unwrap() {
            new[name] = value.clone();
        }
        let (status, answer) = home.call("POST", ALL, Some(AS), new);
        (status, answer["cause"].as_str().unwrap_or("").to_string())
    };
    let incorrect = (400, "OPTIONAL_IE_INCORRECT".to_string());
    for more in [
        json!({"subscribedEvent": "OTHER"}),
        json!({"notificationUri": "ftp://192.0.2.1/x"}),
        json!({"notificationUri": null}),
        json!({"expirationTime": 5}),
        json!({"asId": 5}),
    ] {
        assert_eq!(new(more.clone()), incorrect, "{more}");
    }
    assert_eq!(new(json!({"asId": OTHER})), (403, "AS_NOT_ALLOWED".into()));
    assert_eq!(
        new(json!({"pinId": "pin-none"})),
        (404, "PIN_NOT_FOUND".into())
    );
    for name in ["asId", "pinId", "subscribedEvent", "notificationUri"] {
        let mut new = room.subscription(AS, "as");
        new.as_object_mut().unwrap().remove(name);
        let (status, answer) = home.call("POST", ALL, Some(AS), new);
        let missing = json!("MANDATORY_IE_MISSING");
        assert_eq!((status, &answer["cause"]), (400, &missing), "{name}");
    }
    for caller in [Some(OWNER), None] {
        let new = room.subscription(OWNER, "as");
        assert_eq!(home.call("POST", ALL, caller, new).0, 403);
    }

    let own = format!("{ALL}/{}", room.subscribe(AS, "as"));
    for method in ["PATCH", "DELETE"] {
        for caller in [Some(OTHER), Some(OWNER), None] {
            assert_eq!(home.call(method, &own, caller, json!({})).0, 403);
        }
        let none = format!("{ALL}/none");
        assert_eq!(home.call(method, &none, Some(AS), json!({})).0, 404);
    }
    // It moves to another address, and is renewed for a shorter time.
    let soon = now_epoch_secs() + 60;
    let uri = format!("{}/moved", home.base);
    let change = json!({"notificationUri": uri, "expirationTime": soon});
    let (status, answer) = home.call("PATCH", &own, Some(AS), change);
    assert_eq!((status, &answer["expirationTime"]), (200, &json!(soon)));
    assert_eq!(answer["pinId"], home.pin.as_str());
    assert_eq!(room.refusal(Some("friend"), json!({})).0, 200);
    assert_eq!(home.sent_to("moved").len(), 1);
    let (_, answer) = home.call("PATCH", &own, Some(AS), json!({}));
    let lifetime = answer["expirationTime"].as_u64().unwrap() - now_epoch_secs();
    assert!((86_390..=86_400).contains(&lifetime), "{lifetime}");

    let over = |id: &str| {
        application_server::with_registry(0, |r| {
            r.subscriptions.get_mut(id).unwrap().expires_at = 1
        });
    };
    over(own.rsplit('/').next().unwrap());
    let ended = (409, "AS_NOT_SUBSCRIBED".to_string());
    assert_eq!(room.refusal(Some("friend"), json!({})), ended);
    assert_eq!(home.call("PATCH", &own, Some(AS), json!({})).0, 404);
    let own = format!("{ALL}/{}", room.subscribe(AS, "as"));
    assert_eq!(home.call("DELETE", &own, Some(AS), json!({})).0, 204);
    assert_eq!(room.refusal(Some("friend"), json!({})), ended);
}

#[test]
fn subscriptions_are_limited_and_end_with_their_pin_3586() {
    let room = Room::new("pemc");
    let first = room.subscribe(AS, "as");
    for _ in 1..256 {
        room.subscribe(AS, "as");
    }
    let new = room.subscription(AS, "as");
    let (status, answer) = room.home.call("POST", ALL, Some(AS), new);
    let full = json!("MAX_SUBSCRIPTIONS_REACHED");
    assert_eq!((status, &answer["cause"]), (403, &full));
    room.subscribe(OTHER, "other");

    let pin = format!("pins/{}", room.home.pin);
    let deleted = room.home.call("DELETE", &pin, Some(OWNER), json!({})).0;
    assert!((200..300).contains(&deleted));
    let own = format!("{ALL}/{first}");
    for cause in ["PIN_NOT_FOUND", "SUBSCRIPTION_NOT_FOUND"] {
        let (status, answer) = room.home.call("PATCH", &own, Some(AS), json!({}));
        assert_eq!((status, &answer["cause"]), (404, &json!(cause)));
    }
}
