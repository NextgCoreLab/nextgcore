use super::*;
use crate::application_server;
use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
use serde_json::{json, Value};

const OWNER: &str = "imsi-owner-3373";
const AS: &str = "as-3373";
const OTHER: &str = "as-3373-other";
const ALL: &str = "application-servers";

/// The lab with two application servers and a PIN of the owner.
fn lab() -> Lab<'static> {
    let lab = Lab::new();
    application_server::init([AS.to_string(), OTHER.to_string()]);
    assert_eq!(create(OWNER, json!({})).0, 201);
    lab
}

fn new(caller: &str, service: &str) -> Value {
    json!({
        "asId": caller, "securityCredentials": "tok", "serviceId": service,
        "connectivityInfo": "https://video.example:8443/v1",
    })
}

fn register(caller: &str, service: &str) -> Value {
    let (status, answer) = call("POST", ALL, Some(caller), new(caller, service));
    assert_eq!(status, 201, "{answer}");
    answer
}

fn path(registration: &Value) -> String {
    format!("{ALL}/{}", registration["registrationId"].as_str().unwrap())
}

fn discover(caller: Option<&str>, service: &str) -> (u16, Value) {
    call(
        "GET",
        &format!("{ALL}?service-id={service}"),
        caller,
        json!({}),
    )
}

#[test]
fn a_pemc_finds_the_server_of_a_service_3373() {
    let _lab = lab();
    let made = register(AS, "video/hd");
    let lifetime = made["expirationTime"].as_u64().unwrap() - now_epoch_secs();
    assert!((86_390..=86_400).contains(&lifetime), "{lifetime}");
    register(OTHER, "music");

    let (status, answer) = discover(Some(OWNER), "video%2Fhd");
    assert_eq!(status, 200);
    let found = json!([{
        "asId": AS, "serviceId": "video/hd",
        "connectivityInfo": "https://video.example:8443/v1",
    }]);
    assert_eq!(answer["applicationServers"], found);
    let (status, answer) = discover(Some(OWNER), "games");
    assert_eq!((status, &answer["cause"]), (404, &json!("AS_NOT_FOUND")));
    let (status, _) = call("GET", ALL, Some(OWNER), json!({}));
    assert_eq!(status, 400, "no service-id");
    // An application server and a stranger manage no PIN.
    for caller in [Some(AS), Some("imsi-stranger"), None] {
        assert_eq!(discover(caller, "music").0, 403);
    }
}

#[test]
fn a_registration_belongs_to_its_server_3373() {
    let _lab = lab();
    let made = register(AS, "video");
    let own = path(&made);
    for method in ["GET", "PATCH", "DELETE"] {
        for caller in [Some(OTHER), Some(OWNER), None] {
            let (status, _) = call(method, &own, caller, json!({"serviceId": "x"}));
            assert_eq!(status, 403, "{method} {caller:?}");
        }
        let (status, _) = call(method, &format!("{ALL}/none"), Some(AS), json!({}));
        assert_eq!(status, 404, "{method}");
    }
    assert_eq!(call("GET", &own, Some(AS), json!({})), (200, made));

    let soon = now_epoch_secs() + 60;
    let change = json!({"connectivityInfo": "192.0.2.5", "expirationTime": soon});
    let (status, answer) = call("PATCH", &own, Some(AS), change);
    assert_eq!((status, &answer["expirationTime"]), (200, &json!(soon)));
    let (_, answer) = discover(Some(OWNER), "video");
    assert_eq!(
        answer["applicationServers"][0]["connectivityInfo"],
        "192.0.2.5"
    );

    assert_eq!(call("DELETE", &own, Some(AS), json!({})).0, 204);
    assert_eq!(discover(Some(OWNER), "video").0, 404);
    assert_eq!(call("DELETE", &own, Some(AS), json!({})).0, 404);
}

#[test]
fn a_registration_ends_unless_it_is_updated_3373() {
    let _lab = lab();
    let (kept, ended) = (register(AS, "kept"), register(AS, "ended"));
    // At most the lifetime of the server.
    let change = json!({"expirationTime": u64::MAX});
    let (status, answer) = call("PATCH", &path(&kept), Some(AS), change);
    assert_eq!(status, 200);
    assert!(answer["expirationTime"].as_u64().unwrap() <= now_epoch_secs() + 86_400);
    application_server::expire_for_test(ended["registrationId"].as_str().unwrap());
    assert_eq!(discover(Some(OWNER), "ended").0, 404);
    assert_eq!(call("PATCH", &path(&ended), Some(AS), json!({})).0, 404);
    assert_eq!(discover(Some(OWNER), "kept").0, 200);
}

#[test]
fn a_registration_is_refused_3373() {
    let _lab = lab();
    let post = |caller, body| {
        let (status, answer) = call("POST", ALL, caller, body);
        (status, answer["cause"].as_str().unwrap_or("").to_string())
    };
    let not_allowed = (403, "AS_NOT_ALLOWED".to_string());
    assert_eq!(post(None, new(AS, "s")), not_allowed);
    assert_eq!(post(Some(OWNER), new(OWNER, "s")), not_allowed);
    assert_eq!(post(Some(AS), new(OTHER, "s")), not_allowed, "for another");
    for name in ["asId", "serviceId", "connectivityInfo"] {
        let mut body = new(AS, "s");
        body.as_object_mut().unwrap().remove(name);
        let answer = post(Some(AS), body);
        assert_eq!(answer, (400, "MANDATORY_IE_MISSING".into()), "{name}");
    }
    for (name, wrong) in [
        ("serviceId", json!("")),
        ("serviceId", json!("a b")),
        ("serviceId", json!("x".repeat(257))),
        ("connectivityInfo", json!("192.0.2.1\r\n")),
        ("connectivityInfo", json!(7)),
        ("expirationTime", json!(1)),
        ("expirationTime", json!("soon")),
    ] {
        let mut body = new(AS, "s");
        body[name] = wrong;
        assert_eq!(post(Some(AS), body).0, 400, "{name}");
    }
    for _ in 0..64 {
        register(AS, "s");
    }
    let full = (403, "MAX_REGISTRATIONS_REACHED".into());
    assert_eq!(post(Some(AS), new(AS, "s")), full);
    register(OTHER, "s");
    // Without a configured one nobody registers.
    application_server::init([]);
    assert_eq!(post(Some(AS), new(AS, "s")), not_allowed);
}

/// Through the real server, which takes the query out of the path.
#[test]
fn a_query_filters_on_the_wire_3373() {
    let _lab = lab();
    register(AS, "video/hd");
    let (_, pin) = create(OWNER, json!({}));
    let elements = format!("pins/{}/elements", pin["pinId"].as_str().unwrap());
    for capability in ["camera", "printer"] {
        let element = json!({
            "ueIdentifier": OWNER, "securityCredentials": "tok", "elementType": "ELEMENT",
            "pineAddress": "192.0.2.7", "port": 5000, "capabilities": [capability],
        });
        assert_eq!(call("POST", &elements, Some(OWNER), element).0, 201);
    }
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let server = SbiServer::on_listener(SbiServerConfig::new(addr), listener);
        server.start(pin_sbi_request_handler).await.unwrap();
        let config = nextgcore_sbi::client::SbiClientConfig::new("127.0.0.1", addr.port());
        let client = nextgcore_sbi::client::SbiClient::new(config);
        for (path, name) in [
            (format!("{elements}?capability=camera"), "elements"),
            (format!("{ALL}?service-id=video%2Fhd"), "applicationServers"),
        ] {
            let request = SbiRequest::get(format!("/pinapp/v1/{path}"));
            let request = request.with_header("x-caller-supi", OWNER);
            let answer = client.send_request(request).await.unwrap();
            assert_eq!(answer.status, 200, "{path}");
            let body: Value =
                serde_json::from_str(answer.http.content.as_deref().unwrap()).unwrap();
            assert_eq!(body[name].as_array().unwrap().len(), 1, "{path}: {body}");
        }
        server.stop().await.unwrap();
    });
}
