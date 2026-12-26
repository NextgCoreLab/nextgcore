use super::*;
use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
use serde_json::{json, Value};
use std::sync::Arc;

pub(super) type Seen = Arc<Mutex<Vec<(String, Value)>>>;

/// A PIN with elements that listen at one address, each at a path of its own. `/no…` refuses
/// a role, `/odd…` answers without a decision, every other path accepts.
pub(super) struct Home<'a> {
    rt: tokio::runtime::Runtime,
    pub(super) base: String,
    pub(super) seen: Seen,
    pub(super) pin: String,
    _server: SbiServer,
    _lab: Lab<'a>,
}

pub(super) const OWNER: &str = "imsi-owner-3368";

impl Home<'_> {
    pub(super) fn new() -> Self {
        let lab = Lab::new();
        PRODUCTION.store(false, Ordering::Relaxed);
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let seen = Seen::default();
        let log = seen.clone();
        let _entered = rt.enter();
        let server = SbiServer::on_listener(SbiServerConfig::new(addr), listener);
        let answer = move |request: SbiRequest| {
            let path = request.header.uri.rsplit('/').next().unwrap().to_string();
            let body = request.http.content.as_deref().unwrap_or("null");
            let body = serde_json::from_str(body).unwrap();
            log.lock().unwrap().push((path.clone(), body));
            let answer = match path.as_str() {
                p if p.starts_with("no") => json!({"response": "DENY"}),
                p if p.starts_with("odd") => json!({}),
                _ => json!({"response": "ACCEPT"}),
            };
            async move {
                SbiResponse::with_status(200)
                    .with_json_body(&answer)
                    .unwrap()
            }
        };
        rt.block_on(server.start(answer)).unwrap();
        drop(_entered);
        let mut home = Self {
            rt,
            base: format!("http://{addr}"),
            seen,
            pin: String::new(),
            _server: server,
            _lab: lab,
        };
        let new = json!({"ueId": OWNER, "securityCredentials": "tok", "allowedUeIds": ["friend"]});
        let (status, pin) = home.call("POST", "pins", Some(OWNER), new);
        assert_eq!(status, 201);
        home.pin = pin["pinId"].as_str().unwrap().into();
        home
    }

    pub(super) fn call(
        &self,
        method: &str,
        path: &str,
        caller: Option<&str>,
        body: Value,
    ) -> (u16, Value) {
        let mut request = SbiRequest::get(format!("/pinapp/v1/{path}"));
        request.header.method = method.into();
        if let Some(caller) = caller {
            request = request.with_header("x-caller-supi", caller);
        }
        let request = request.with_json_body(&body).unwrap();
        let answer = self.rt.block_on(pin_sbi_request_handler(request));
        let body = answer.http.content.as_deref().unwrap_or("null");
        (answer.status, serde_json::from_str(body).unwrap())
    }

    /// Register an element that listens at `name`; without a name it has no address.
    pub(super) fn element(
        &self,
        caller: &str,
        kind: &str,
        name: &str,
        capabilities: Value,
    ) -> String {
        let mut body = full_registration(json!({
            "elementType": kind,
            "capabilities": capabilities,
        }));
        if !name.is_empty() {
            body["notificationUri"] = format!("{}/{name}", self.base).into();
        }
        let path = format!("pins/{}/elements", self.pin);
        let (status, element) = self.call("POST", &path, Some(caller), body);
        assert_eq!(status, 201, "{element}");
        element["elementId"].as_str().unwrap().into()
    }

    fn configure(&self, caller: Option<&str>, body: Value) -> (u16, Value) {
        let path = format!("pins/{}/configuration", self.pin);
        self.call("POST", &path, caller, body)
    }

    fn pin(&self) -> Value {
        let path = format!("pins/{}", self.pin);
        self.call("GET", &path, Some(OWNER), json!({})).1
    }

    /// What was sent to `name`, once there is something.
    pub(super) fn sent_to(&self, name: &str) -> Vec<Value> {
        for _ in 0..500 {
            let seen = self.seen.lock().unwrap().clone();
            let to: Vec<Value> = seen
                .into_iter()
                .filter(|(path, _)| path == name)
                .map(|(_, body)| body)
                .collect();
            if !to.is_empty() {
                return to;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("nothing was sent to {name}");
    }
}

fn change(requester: &str, kind: &str, from: &str, to: Option<&str>) -> Value {
    json!({
        "requesterPineId": requester,
        "authorizationType": kind,
        "predecessorPineId": from,
        "successorPineId": to,
    })
}

/// A plain element that can manage a PIN takes the role over: it is asked with the profile,
/// and the others are told where it is.
#[test]
fn a_pemc_hands_its_role_over_3368() {
    let home = Home::new();
    let first = home.element(OWNER, "MANAGEMENT", "first", json!([]));
    let next = home.element("friend", "ELEMENT", "next", json!(["pemc"]));
    let more = home.element(OWNER, "ELEMENT", "more", json!(["PEMC"]));
    let plain = home.element(OWNER, "ELEMENT", "plain", json!([]));
    assert_eq!(home.pin()["primaryPemcId"], first.as_str());

    let mut request = change(&first, "PEMC_ROLE_CHANGE", &first, Some(&next));
    request["additionalPemcIds"] = json!([more, plain, "pe-none", more]);
    let (status, answer) = home.configure(Some(OWNER), request);
    assert_eq!(status, 200, "{answer}");
    assert_eq!(answer["successorPineId"], next.as_str());
    assert_eq!(answer["pinProfile"]["primaryPemcId"], next.as_str());
    assert_eq!(answer["additionalPemcIds"], json!([more]));
    let role = |id: &str| {
        let elements = answer["elements"].as_array().unwrap();
        let element = elements.iter().find(|e| e["elementId"] == id).unwrap();
        element["role"].as_str().unwrap().to_string()
    };
    assert_eq!(role(&next), "Pemc");
    assert_eq!(role(&more), "Pemc");
    assert_eq!(role(&plain), "Regular");

    let asked = &home.sent_to("next")[0];
    assert_eq!(asked["modificationType"], "PEMC_ASSIGNMENT");
    assert_eq!(asked["requestorId"], "pin-server");
    assert_eq!(asked["pinId"], home.pin.as_str());
    assert_eq!(asked["pinProfile"]["primaryPemcId"], first.as_str());
    assert_eq!(asked["elements"].as_array().unwrap().len(), 4);
    let told = &home.sent_to("plain")[0];
    assert_eq!(told["event"], "PEMC_CHANGED");
    assert_eq!(told["elementId"], next.as_str());
    assert!(told["pineAddress"].is_string() && told["port"].is_number());

    // The new PEMC manages the PIN.
    let path = format!("pins/{}", home.pin);
    let named = home.call("PATCH", &path, Some("friend"), json!({"name": "Cabin"}));
    assert_eq!(named.0, 200);
}

/// Without a proposal the server asks the elements that have the role, until one accepts.
#[test]
fn the_server_finds_the_next_gateway_3368() {
    let home = Home::new();
    let pemc = home.element(OWNER, "MANAGEMENT", "", json!([]));
    let first = home.element(OWNER, "GATEWAY", "first", json!([]));
    home.element(OWNER, "ELEMENT", "able", json!(["PEGC"]));
    home.element(OWNER, "GATEWAY", "no", json!([]));
    home.element(OWNER, "GATEWAY", "odd", json!([]));
    let quiet = home.element(OWNER, "GATEWAY", "", json!([]));
    let request = change(&pemc, "PEGC_ROLE_CHANGE", &first, None);
    let (status, answer) = home.configure(Some(OWNER), request);
    assert_eq!(status, 200, "{answer}");
    assert_eq!(answer["successorPineId"], quiet.as_str());
    assert_eq!(home.pin()["defaultPegcId"], quiet.as_str());
    let asked = &home.sent_to("no")[0];
    assert_eq!(asked["modificationType"], "PEGC_ASSIGNMENT");
    assert!(asked.get("pinProfile").is_none(), "for a PEMC only");
    let able = home.sent_to("able");
    assert_eq!(able.len(), 1, "told, not asked");
    assert_eq!(able[0]["event"], "PEGC_CHANGED");
    assert!(answer["elements"]
        .as_array()
        .unwrap()
        .iter()
        .all(|e| e["gatewayId"] == quiet.as_str()));
}

#[test]
fn a_role_change_is_refused_3368() {
    let home = Home::new();
    let first = home.element(OWNER, "MANAGEMENT", "first", json!([]));
    let no = home.element(OWNER, "MANAGEMENT", "no", json!([]));
    let odd = home.element(OWNER, "MANAGEMENT", "odd", json!([]));
    let plain = home.element("friend", "ELEMENT", "plain", json!([]));
    let gateway = home.element(OWNER, "GATEWAY", "gateway", json!(["PEMC"]));
    let before = home.pin();
    let pemc = "PEMC_ROLE_CHANGE";
    let ask = |caller, by: &str, from: &str, to: &str| {
        let (status, answer) = home.configure(caller, change(by, pemc, from, Some(to)));
        (status, answer["cause"].as_str().unwrap_or("").to_string())
    };
    let owner = Some(OWNER);
    let not_allowed = PinContextError::PemcRequiresOwner.cause();
    // Neither owner nor PEMC, no identity, and an element of somebody else.
    for (caller, by) in [(Some("friend"), &plain), (None, &first), (owner, &plain)] {
        assert_eq!(ask(caller, by, &first, &no), (403, not_allowed.into()));
    }
    assert_eq!(ask(owner, &first, &no, &odd), (409, "NOT_IN_ROLE".into()));
    // No capability, another role, the same element, no member.
    for to in [plain.as_str(), &gateway, &first, "pe-none"] {
        let answer = ask(owner, &first, &first, to);
        assert_eq!(answer, (409, "NO_SUCCESSOR".into()), "{to}");
    }
    assert!(home.seen.lock().unwrap().is_empty(), "nobody was asked");
    for to in [&no, &odd] {
        let answer = ask(owner, &first, &first, to);
        assert_eq!(answer, (409, "ROLE_REFUSED".into()));
    }
    let away = format!("pins/{}/elements/{no}/availability", home.pin);
    let gone = home.call("PUT", &away, owner, json!({"available": false}));
    assert_eq!(gone.0, 204);
    assert_eq!(ask(owner, &first, &first, &no).1, "NO_SUCCESSOR");
    assert_eq!(home.pin(), before);

    let good = change(&first, pemc, &first, Some(&odd));
    for (name, value) in [
        ("requesterPineId", Value::Null),
        ("predecessorPineId", json!("")),
        ("authorizationType", json!("PIN_ROLE_CHANGE")),
        ("successorPineId", json!(7)),
        ("additionalPemcIds", json!("pe-1")),
        ("additionalPemcIds", json!([7])),
        ("additionalPemcIds", json!(vec!["pe-1"; 17])),
    ] {
        let mut bad = good.clone();
        bad[name] = value;
        assert_eq!(home.configure(owner, bad.clone()).0, 400, "{bad}");
    }
    let unknown = home.call("POST", "pins/pin-none/configuration", owner, good.clone());
    assert_eq!(
        (unknown.0, &unknown.1["cause"]),
        (404, &json!("PIN_NOT_FOUND"))
    );
    let path = format!("pins/{}/configuration", home.pin);
    assert_eq!(home.call("GET", &path, owner, json!({})).0, 405);
}
