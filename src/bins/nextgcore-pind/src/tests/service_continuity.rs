use super::role_change::{Home, OWNER};
use super::*;
use crate::application_server;
use serde_json::{json, Value};

const AS: &str = "as-3137";
const OTHER: &str = "as-3137-other";
const ALL: &str = "service-continuity-subscriptions";

/// A PIN with a PEMC, two gateways and a camera that goes through the first one.
struct Room {
    home: Home<'static>,
    pemc: String,
    first: String,
    second: String,
    camera: String,
}

impl Room {
    fn new() -> Self {
        let home = Home::new();
        application_server::init([AS.to_string(), OTHER.to_string()]);
        let pemc = home.element("friend", "ELEMENT", "", json!(["PEMC"]));
        let owner = home.element(OWNER, "MANAGEMENT", "", json!([]));
        let make_pemc = json!({
            "requesterPineId": owner, "authorizationType": "PEMC_ROLE_CHANGE",
            "predecessorPineId": owner, "successorPineId": pemc,
        });
        let path = format!("pins/{}/configuration", home.pin);
        assert_eq!(home.call("POST", &path, Some(OWNER), make_pemc).0, 200);
        let first = home.element(OWNER, "GATEWAY", "", json!([]));
        let second = home.element(OWNER, "GATEWAY", "", json!([]));
        let camera = home.element(OWNER, "ELEMENT", "", json!([]));
        let room = Self {
            home,
            pemc,
            first,
            second,
            camera,
        };
        assert_eq!(room.gateway(), room.first);
        room
    }

    fn gateway(&self) -> String {
        let path = format!("pins/{}/elements/{}", self.home.pin, self.camera);
        let element = self.home.call("GET", &path, Some(OWNER), json!({})).1;
        element["gatewayId"].as_str().unwrap_or("").into()
    }

    fn available(&self, id: &str, is: bool) {
        let path = format!("pins/{}/elements/{id}/availability", self.home.pin);
        let body = json!({"available": is});
        let status = self.home.call("PUT", &path, Some(OWNER), body).0;
        assert!((200..300).contains(&status), "{status}");
    }

    fn subscribe(&self, collection: &str, event: &str, caller: &str, name: &str) -> String {
        let new = json!({
            "asId": caller, "securityCredentials": "tok", "pinId": self.home.pin,
            "subscribedEvent": event,
            "notificationUri": format!("{}/{name}", self.home.base),
        });
        let (status, answer) = self.home.call("POST", collection, Some(caller), new);
        assert_eq!(status, 201, "{answer}");
        assert_eq!(answer["subscribedEvent"], event);
        answer["subscriptionId"].as_str().unwrap().into()
    }

    /// The answer to a request that differs in `more`; null leaves a member out.
    fn update(&self, caller: Option<&str>, more: Value) -> (u16, Value) {
        let mut request = json!({
            "requesterPineId": self.pemc, "securityCredentials": "tok", "pineId": self.camera,
            "sourcePegcId": self.first, "targetPegcId": self.second,
            "applicationClientId": "viewer", "applicationServerId": AS,
            "applicationSessionId": "stream-7",
        });
        for (name, value) in more.as_object().unwrap() {
            match value {
                Value::Null => request.as_object_mut().unwrap().remove(name),
                value => request
                    .as_object_mut()
                    .unwrap()
                    .insert(name.clone(), value.clone()),
            };
        }
        let path = format!("pins/{}/service-continuity", self.home.pin);
        self.home.call("POST", &path, caller, request)
    }

    fn refusal(&self, caller: Option<&str>, more: Value) -> (u16, String) {
        let (status, answer) = self.update(caller, more);
        (status, answer["cause"].as_str().unwrap_or("").into())
    }
}

const PEMC: Option<&str> = Some("friend");

/// The element gets the target as its gateway, and the application server that subscribed is
/// told: not another one, nor a subscription to service switches.
#[test]
fn a_session_goes_through_another_gateway_3137() {
    let room = Room::new();
    let id = room.subscribe(ALL, "SERVICE_CONTINUITY", AS, "as");
    room.subscribe(ALL, "SERVICE_CONTINUITY", OTHER, "other");
    let switches = "service-switch-subscriptions";
    room.subscribe(switches, "SERVICE_SWITCH", AS, "switches");
    let traffic = "192.0.2.1:5000-198.51.100.7:443";
    let described = json!({"applicationSessionDescriptor": traffic});
    let (status, answer) = room.update(PEMC, described);
    let pin = &room.home.pin;
    let wanted = json!({"pinId": pin, "pineId": room.camera, "pegcId": room.second});
    assert_eq!((status, answer), (200, wanted));
    assert_eq!(room.gateway(), room.second);
    let wanted = json!({
        "subscriptionId": id, "event": "SERVICE_CONTINUITY", "requestorId": "pin-server",
        "pinId": pin, "pineIds": [room.camera], "pegcId": room.second,
        "applicationClientId": "viewer", "applicationSessionId": "stream-7",
        "applicationSessionDescriptor": traffic,
    });
    assert_eq!(room.home.sent_to("as"), [wanted]);
    // The three messages would have left at the same moment.
    std::thread::sleep(Duration::from_millis(50));
    let to_as = |(path, _): &(String, Value)| path == "as";
    assert!(room.home.seen.lock().unwrap().iter().all(to_as));

    // The next session of the camera: it is at the target already. No server subscribed.
    let of_nobody = json!({"applicationServerId": "as-3137-none"});
    assert_eq!(room.update(PEMC, of_nobody).0, 200);
    assert_eq!(room.gateway(), room.second);
}

/// The given gateway stays while it serves the PIN, whatever happens to the others; then the
/// default one is used, also when the given one comes back.
#[test]
fn an_element_keeps_the_gateway_it_was_given_3137() {
    let room = Room::new();
    assert_eq!(room.update(PEMC, json!({})).0, 200);
    let third = room.home.element(OWNER, "GATEWAY", "", json!([]));
    assert_eq!(room.gateway(), room.second);
    room.available(&room.first, false);
    room.available(&room.first, true);
    assert_eq!(room.gateway(), room.second);
    room.available(&room.second, false);
    let default = room.gateway();
    assert!(default == room.first || default == third, "{default}");
    room.available(&room.second, true);
    assert_eq!(room.gateway(), default);
}

/// The source may be out of reach or gone when the PEMC asks (§8.9.2.1.4, pre-condition 2).
#[test]
fn a_gateway_that_is_gone_can_be_the_source_3137() {
    let room = Room::new();
    let third = room.home.element(OWNER, "GATEWAY", "", json!([]));
    room.available(&room.first, false);
    let to_third = json!({"targetPegcId": third});
    assert_eq!(room.update(PEMC, to_third).0, 200);
    assert_eq!(room.gateway(), third);
    let from_none = json!({"sourcePegcId": "pe-none"});
    assert_eq!(room.update(PEMC, from_none).0, 200);
    assert_eq!(room.gateway(), room.second);
}

#[test]
fn an_update_that_cannot_be_is_refused_3137() {
    let room = Room::new();
    room.subscribe(ALL, "SERVICE_CONTINUITY", AS, "as");
    let refused = |status: u16, cause: &str| (status, cause.to_string());
    // The owner has no PEMC of its own that asks, and an element that is no PEMC cannot ask.
    let not_allowed = refused(403, "PEMC_REQUIRED");
    for caller in [Some(OWNER), Some("stranger"), None] {
        assert_eq!(room.refusal(caller, json!({})), not_allowed, "{caller:?}");
    }
    for requester in [room.camera.as_str(), "pe-none"] {
        let more = json!({"requesterPineId": requester});
        for caller in [PEMC, Some(OWNER)] {
            assert_eq!(room.refusal(caller, more.clone()), not_allowed);
        }
    }
    // Nobody can speak for a PEMC of which no UE is known.
    pin_self()
        .read()
        .unwrap()
        .set_host_for_test(&room.pemc, None);
    assert_eq!(room.refusal(None, json!({})), not_allowed);
    pin_self()
        .read()
        .unwrap()
        .set_host_for_test(&room.pemc, PEMC);

    let third = room.home.element(OWNER, "GATEWAY", "", json!([]));
    for (more, wanted) in [
        (
            json!({"pineId": "pe-none"}),
            refused(404, "ELEMENT_NOT_FOUND"),
        ),
        (
            json!({"targetPegcId": room.first}),
            refused(409, "NO_TARGET"),
        ),
        (
            json!({"targetPegcId": room.camera}),
            refused(409, "NO_TARGET"),
        ),
        (
            json!({"targetPegcId": room.pemc}),
            refused(409, "NO_TARGET"),
        ),
        (
            json!({"targetPegcId": "pe-none"}),
            refused(409, "NO_TARGET"),
        ),
        (json!({"pineId": room.second}), refused(409, "NO_TARGET")),
        (
            json!({"sourcePegcId": third}),
            refused(409, "NOT_ITS_GATEWAY"),
        ),
    ] {
        assert_eq!(room.refusal(PEMC, more.clone()), wanted, "{more}");
    }
    for name in [
        "requesterPineId",
        "pineId",
        "sourcePegcId",
        "targetPegcId",
        "applicationClientId",
        "applicationServerId",
        "applicationSessionId",
    ] {
        let missing = refused(400, "MANDATORY_IE_MISSING");
        assert_eq!(room.refusal(PEMC, json!({name: null})), missing, "{name}");
        assert_eq!(room.refusal(PEMC, json!({name: 7})).0, 400, "{name}");
    }
    let odd = json!({"applicationSessionDescriptor": 7});
    assert_eq!(room.refusal(PEMC, odd).0, 400);

    room.available(&room.second, false);
    assert_eq!(room.refusal(PEMC, json!({})), refused(409, "NO_TARGET"));
    room.available(&room.second, true);
    let pin = format!("pins/{}", room.home.pin);
    let active = |is: bool| {
        let body = json!({"active": is});
        assert_eq!(room.home.call("PATCH", &pin, Some(OWNER), body).0, 200);
    };
    active(false);
    assert_eq!(
        room.refusal(PEMC, json!({})),
        refused(409, "PIN_NOT_ACTIVE")
    );
    active(true);
    let path = format!("{pin}/service-continuity");
    assert_eq!(room.home.call("GET", &path, PEMC, json!({})).0, 405);

    assert_eq!(room.gateway(), room.first);
    assert_eq!(room.home.seen.lock().unwrap().len(), 0, "nobody was told");
    assert_eq!(room.refusal(PEMC, json!({})).0, 200);
}

/// A gateway of another PIN is no target, and a PIN that does not exist is said.
#[test]
fn a_target_is_a_gateway_of_the_pin_3137() {
    let room = Room::new();
    let new = json!({"ueId": OWNER, "securityCredentials": "tok"});
    let (status, other) = room.home.call("POST", "pins", Some(OWNER), new);
    assert_eq!(status, 201);
    let other = other["pinId"].as_str().unwrap();
    let new = PinElementRegistration::new(PinElementType::Gateway, "192.0.2.9", 3137);
    let new = new.with_host_supi(Some(OWNER.to_string()));
    let context = pin_self();
    let gateway = context
        .read()
        .unwrap()
        .element_register(other, new, Some(OWNER));
    let gateway = gateway
        .unwrap_or_else(|e| panic!("{}", e.detail()))
        .element_id;
    let more = json!({"targetPegcId": gateway});
    assert_eq!(room.refusal(PEMC, more), (409, "NO_TARGET".to_string()));

    let nowhere = "pins/pin-none/service-continuity";
    let request = json!({
        "requesterPineId": room.pemc, "pineId": room.camera, "sourcePegcId": room.first,
        "targetPegcId": room.second, "applicationClientId": "viewer",
        "applicationServerId": AS, "applicationSessionId": "stream-7",
    });
    let (status, answer) = room.home.call("POST", nowhere, PEMC, request);
    assert_eq!((status, &answer["cause"]), (404, &json!("PIN_NOT_FOUND")));
}

/// The default PEGC of a PIN can be a gateway of another PIN of the owner (#3134): it is a
/// target too. The other elements there are not of this PIN.
#[test]
fn the_default_gateway_of_another_pin_is_a_target_3137() {
    let room = Room::new();
    let new = json!({"ueId": OWNER, "securityCredentials": "tok"});
    let (status, two) = room.home.call("POST", "pins", Some(OWNER), new);
    assert_eq!(status, 201);
    let two = two["pinId"].as_str().unwrap();
    let context = pin_self();
    let context = context.read().unwrap();
    assert_eq!(
        context.pin_find(two).unwrap().default_pegc_id.as_ref(),
        Some(&room.first)
    );
    let add = |kind| {
        let new = PinElementRegistration::new(kind, "192.0.2.9", 3137);
        let new = new.with_host_supi(Some(OWNER.to_string()));
        let element = context.element_register(two, new, Some(OWNER));
        element
            .unwrap_or_else(|e| panic!("{}", e.detail()))
            .element_id
    };
    let pemc = add(PinElementType::ManagementEntity);
    let own = add(PinElementType::Gateway);
    let sensor = add(PinElementType::Element);
    let change = |element: &str, source: &str, target: &str| {
        let change = continuity::GatewayChange {
            requester: pemc.clone(),
            element: element.into(),
            source: source.into(),
            target: target.into(),
        };
        context.gateway_change(two, &change, Some(OWNER))
    };
    let gateway = || context.element_find(&sensor).unwrap().gateway_id.unwrap();
    assert_eq!(gateway(), room.first);
    assert_eq!(change(&sensor, &room.first, &own), Ok(()));
    assert_eq!(gateway(), own);
    assert_eq!(change(&sensor, &own, &room.first), Ok(()));
    assert_eq!(gateway(), room.first);
    assert_eq!(
        change(&sensor, &room.first, &room.second),
        Err(PinContextError::NoTargetGateway)
    );
    assert_eq!(
        change(&room.camera, &room.first, &own),
        Err(PinContextError::ElementNotFound)
    );
}

/// A subscription is of one collection: its event and its limit are its own.
#[test]
fn the_two_kinds_of_subscriptions_are_apart_3137() {
    let room = Room::new();
    let switches = "service-switch-subscriptions";
    let id = room.subscribe(ALL, "SERVICE_CONTINUITY", AS, "as");
    let wrong = json!({
        "asId": AS, "pinId": room.home.pin, "subscribedEvent": "SERVICE_SWITCH",
        "notificationUri": format!("{}/as", room.home.base),
    });
    assert_eq!(room.home.call("POST", ALL, Some(AS), wrong).0, 400);
    let own = format!("{ALL}/{id}");
    let elsewhere = format!("{switches}/{id}");
    for method in ["PATCH", "DELETE"] {
        let answer = room.home.call(method, &elsewhere, Some(AS), json!({}));
        assert_eq!(answer.0, 404, "{method}");
        let answer = room.home.call(method, &own, Some(OTHER), json!({}));
        assert_eq!(answer.0, 403, "{method}");
    }
    let change = json!({"subscribedEvent": "SERVICE_SWITCH"});
    assert_eq!(room.home.call("PATCH", &own, Some(AS), change).0, 400);
    for _ in 1..256 {
        room.subscribe(ALL, "SERVICE_CONTINUITY", AS, "as");
    }
    room.subscribe(switches, "SERVICE_SWITCH", AS, "as");
    let one_more = json!({
        "asId": AS, "pinId": room.home.pin, "subscribedEvent": "SERVICE_CONTINUITY",
        "notificationUri": format!("{}/as", room.home.base),
    });
    let answer = room.home.call("POST", ALL, Some(AS), one_more);
    assert_eq!(answer.1["cause"], "MAX_SUBSCRIPTIONS_REACHED");
    assert_eq!(room.home.call("PATCH", &own, Some(AS), json!({})).0, 200);
    assert_eq!(room.home.call("DELETE", &own, Some(AS), json!({})).0, 204);
    assert_eq!(room.home.call("PATCH", &own, Some(AS), json!({})).0, 404);
}
