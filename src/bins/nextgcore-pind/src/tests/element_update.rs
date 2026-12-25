use super::*;
use serde_json::{json, Value};

const OWNER: &str = "imsi-owner-3372";
const FRIEND: &str = "imsi-friend-3372";

/// A PIN of the owner with an element of the friend: its path, and the ID.
fn joined() -> (String, String) {
    let (status, pin) = create(OWNER, json!({"allowedUeIds": [FRIEND, "imsi-other"]}));
    assert_eq!(status, 201);
    let pin = pin["pinId"].as_str().unwrap().to_string();
    let new = json!({
        "ueIdentifier": FRIEND, "securityCredentials": "tok", "elementType": "ELEMENT",
        "pineAddress": "192.0.2.7", "port": 5000, "vendorName": "acme",
        "capabilities": ["camera"],
    });
    let elements = format!("pins/{pin}/elements");
    let (status, element) = call("POST", &elements, Some(FRIEND), new);
    assert_eq!(status, 201);
    let id = element["elementId"].as_str().unwrap().to_string();
    (elements, id)
}

fn read(elements: &str, id: &str) -> Value {
    let (status, element) = call("GET", &format!("{elements}/{id}"), Some(OWNER), json!({}));
    assert_eq!(status, 200);
    element
}

#[test]
fn an_element_updates_its_registration_3372() {
    let _lab = Lab::new();
    let (elements, id) = joined();
    let before = read(&elements, &id);
    let path = format!("{elements}/{id}");
    let change = json!({
        "pineAddress": "192.0.2.8", "port": 5001, "vendorName": null, "macAddress": "02:00",
        "capabilities": ["camera", "PEMC"],
    });
    let (status, answer) = call("PATCH", &path, Some(FRIEND), change);
    assert_eq!(status, 200);
    let after = read(&elements, &id);
    assert_eq!(answer, after);
    let mut wanted = before;
    wanted["pineAddress"] = json!("192.0.2.8");
    wanted["port"] = json!(5001);
    wanted["vendorName"] = Value::Null;
    wanted["macAddress"] = json!("02:00");
    wanted["capabilities"] = json!(["camera", "PEMC"]);
    assert_eq!(after, wanted, "the IDs, the role and the rest stay");

    // The others find it by what it says now.
    let find = |capability: &str| {
        let path = format!("{elements}?capability={capability}");
        let (_, found) = call("GET", &path, Some(OWNER), json!({}));
        found["elements"].as_array().unwrap().len()
    };
    assert_eq!((find("PEMC"), find("printer")), (1, 0));

    // The owner may do it for the element.
    let (status, answer) = call("PATCH", &path, Some(OWNER), json!({"port": 5002}));
    assert_eq!((status, &answer["port"]), (200, &json!(5002)));
}

#[test]
fn only_its_own_people_update_an_element_3372() {
    let _lab = Lab::new();
    let (elements, id) = joined();
    let (_, other) = joined();
    let before = read(&elements, &id);
    let path = format!("{elements}/{id}");
    let change = json!({"pineAddress": "192.0.2.66"});
    for caller in [Some("imsi-other"), None] {
        let (status, answer) = call("PATCH", &path, caller, change.clone());
        assert_eq!(
            (status, &answer["cause"]),
            (403, &json!("PEMC_REQUIRES_OWNER"))
        );
    }
    // Not registered, in another PIN, and in no PIN.
    for path in [
        format!("{elements}/pe-0"),
        format!("{elements}/{other}"),
        format!("pins/pin-0/elements/{id}"),
    ] {
        let (status, _) = call("PATCH", &path, Some(OWNER), change.clone());
        assert_eq!(status, 404, "{path}");
    }
    assert_eq!(read(&elements, &id), before);
}

#[test]
fn a_wrong_update_changes_nothing_3372() {
    let _lab = Lab::new();
    let (elements, id) = joined();
    let before = read(&elements, &id);
    let path = format!("{elements}/{id}");
    for wrong in [
        json!({}),
        json!([]),
        json!({"port": 0}),
        json!({"port": 65536}),
        json!({"port": null}),
        json!({"pineAddress": null}),
        json!({"pineAddress": " "}),
        json!({"vendorName": 1}),
        json!({"deviceDescription": "x".repeat(257)}),
        json!({"capabilities": "PEMC"}),
        json!({"capabilities": ["a", 1]}),
        json!({"notificationUri": "ftp://x"}),
        json!({"hostSupi": OWNER}),
        json!({"elementType": "MANAGEMENT"}),
    ] {
        let mut change = wrong.clone();
        if let Some(change) = change.as_object_mut().filter(|c| !c.is_empty()) {
            change.entry("pineAddress").or_insert(json!("192.0.2.9"));
        }
        let (status, _) = call("PATCH", &path, Some(FRIEND), change);
        assert_eq!(status, 400, "{wrong}");
    }
    assert_eq!(read(&elements, &id), before);
}
