use super::*;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use nextgcore_sbi::message::SbiResponse;
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use serde_json::{json, Value};

use crate::served_tests::Rig;
use crate::tests::{bearer_sub, block_on, jwks_for, signing_key};

const ECS: &str = "ecs.operator.example";
const EES: &str = "ees1.operator.example";
const CLIENT: &str = "eec-of-ue";
const UE: &str = "msisdn-491701234567";
const REGISTRATIONS: &str = "/eees-eecregistration/v1/registrations";

fn ecs_key() -> SigningKey {
    SigningKey::from_slice(&[7; 32]).unwrap()
}

fn now() -> i64 {
    crate::types::now_epoch()
}

/// The claims of TS 33.558 §6.2, for all services of an EEC.
fn claims() -> Value {
    json!({"iss": ECS, "client_id": CLIENT, "sub": UE, "scope": EEC_SERVICES.join(" "),
           "aud": EES, "exp": now() + 600})
}

/// [`claims`] with `value` for `name`; null leaves it out.
fn with(name: &str, value: Value) -> Value {
    let mut claims = claims();
    claims[name] = value;
    claims
        .as_object_mut()
        .unwrap()
        .retain(|_, value| !value.is_null());
    claims
}

fn token(key: &SigningKey, alg: &str, claims: &Value) -> String {
    let header = json!({"alg": alg, "kid": "k1"});
    let [header, claims] = [&header, claims].map(|part| URL_SAFE_NO_PAD.encode(part.to_string()));
    let signature: Signature = key.sign(format!("{header}.{claims}").as_bytes());
    let signature = URL_SAFE_NO_PAD.encode(signature.to_bytes());
    format!("{header}.{claims}.{signature}")
}

fn write(dir: &std::path::Path, name: &str, content: &str) -> String {
    let file = dir.join(name);
    std::fs::write(&file, content).unwrap();
    file.to_str().unwrap().to_string()
}

fn block(audience: &str, issuers: Value) -> serde_yaml::Value {
    let block = json!({"ees": {"eec_tokens": {"audience": audience, "issuers": issuers}}});
    serde_yaml::from_str(&block.to_string()).unwrap()
}

/// The [`Rig`], whose other tokens are of `signing_key()`, in production without
/// `ees.eec_policy`, and the ECS of [`ecs_key`].
struct Ecs {
    _rig: Rig,
}

impl Ecs {
    fn new() -> Self {
        let rig = Rig::new();
        let dir = tempfile::tempdir().unwrap();
        let keys = jwks_for(&ecs_key(), "k1").to_string();
        let file = write(dir.path(), "ecs.jwks", &keys);
        let root = block(EES, json!([{"issuer": ECS, "jwks_file": file}]));
        set_tokens(EecTokens::from_root(&root, auth::auth_keys().as_ref()).unwrap());
        let policies = crate::eec_policy::EecPolicies::from_root(&root, true);
        crate::eec_policy::set_policies(policies.unwrap());
        Self { _rig: rig }
    }
}

impl Drop for Ecs {
    fn drop(&mut self) {
        set_tokens(EecTokens::default());
    }
}

fn request(method: &str, path: &str, token: &str, body: &Value) -> SbiRequest {
    let mut request = SbiRequest::post(path)
        .with_header("Authorization", format!("Bearer {token}"))
        .with_body(body.to_string(), "application/json");
    request.header.method = method.to_string();
    request
}

fn send(request: SbiRequest) -> SbiResponse {
    block_on(crate::ees_sbi_request_handler(request))
}

fn registration() -> Value {
    json!({"eecId": CLIENT, "ueId": UE})
}

fn registered() -> usize {
    let context = crate::ees_self();
    let context = context.read().unwrap();
    let all = context.eec_list_visible(&|_: Option<&str>| true);
    all.iter().filter(|reg| reg.eec_id == CLIENT).count()
}

/// The token says which UE the EEC is on, so no entry in `ees.eec_policy` is needed. What
/// the EEC creates is its own with its next token too, and of no other EEC or UE.
#[test]
fn an_eec_acts_for_the_ue_of_its_token_3186() {
    let _ecs = Ecs::new();
    let first = token(&ecs_key(), "ES256", &claims());
    let created = send(request("POST", REGISTRATIONS, &first, &registration()));
    assert_eq!(created.status, 201, "{:?}", created.http.content);
    let location = created.http.get_header("location").unwrap().clone();

    let get = |claims: &Value| {
        let token = token(&ecs_key(), "ES256", claims);
        send(request("GET", &location, &token, &Value::Null)).status
    };
    assert_eq!(get(&with("exp", json!(now() + 900))), 200);
    assert_eq!(get(&with("sub", json!("msisdn-491709999999"))), 403);
    assert_eq!(get(&with("client_id", json!("another-eec"))), 403);

    let change = |method, body: Value| {
        let next = token(&ecs_key(), "ES256", &claims());
        send(request(method, &location, &next, &body)).status
    };
    assert_eq!(change("PATCH", json!({"ueId": "msisdn-491709999999"})), 403);
    assert_eq!(change("PUT", registration()), 200);
    assert_eq!(change("DELETE", Value::Null), 204);

    let discovery = "/eees-easdiscovery/v1/eas-profiles/request-discovery";
    let discover = |requestor: Value, ue: &str| {
        let body = json!({"requestorId": requestor, "ueId": ue});
        send(request("POST", discovery, &first, &body)).status
    };
    assert_eq!(discover(json!(CLIENT), UE), 200);
    assert_eq!(discover(json!({"eecId": CLIENT}), UE), 200);
    assert_eq!(discover(json!({"eecId": "another-eec"}), UE), 403);
    assert_eq!(discover(json!({"easId": CLIENT}), UE), 403);
    assert_eq!(discover(json!("another-eec"), UE), 403);
    assert_eq!(discover(json!(CLIENT), "msisdn-491709999999"), 403);
}

/// TS 33.558 §6.2 and RFC 7519 §4.1. Nothing is stored, and the answer says neither what is
/// in the token nor the token.
#[test]
fn a_token_that_does_not_hold_is_refused_3186() {
    let _ecs = Ecs::new();
    let good = |claims: Value| token(&ecs_key(), "ES256", &claims);
    let unsigned = |claims: Value| {
        let token = token(&ecs_key(), "none", &claims);
        token[..=token.rfind('.').unwrap()].to_string()
    };
    for (token, status, what) in [
        (token(&signing_key(), "ES256", &claims()), 401, "signature"),
        (token(&ecs_key(), "none", &claims()), 401, "alg none"),
        (token(&ecs_key(), "HS256", &claims()), 401, "alg HS256"),
        (unsigned(claims()), 401, "no signature"),
        (good(with("iss", json!("ecs.other.example"))), 401, "iss"),
        (good(with("iss", Value::Null)), 401, "no iss"),
        (good(with("sub", Value::Null)), 401, "no sub"),
        (good(with("sub", json!(" "))), 401, "empty sub"),
        (good(with("client_id", Value::Null)), 401, "no client_id"),
        (good(with("client_id", json!(""))), 401, "empty client_id"),
        (good(with("client_id", json!(7))), 401, "client_id"),
        (good(with("exp", json!(now() - 1))), 401, "ended"),
        (good(with("exp", Value::Null)), 401, "no exp"),
        (good(with("nbf", json!(now() + 60))), 401, "not yet"),
        (good(with("nbf", json!("soon"))), 401, "nbf"),
        (good(with("aud", Value::Null)), 401, "no aud"),
        (
            good(with("aud", json!("ees2.operator.example"))),
            403,
            "aud",
        ),
        (good(with("scope", Value::Null)), 401, "no scope"),
        (
            good(with("scope", json!("eees-easdiscovery"))),
            403,
            "scope",
        ),
        (good(with("client_id", json!("eec-2"))), 403, "another EEC"),
        (good(with("sub", json!("msisdn-2"))), 403, "another UE"),
    ] {
        let answer = send(request("POST", REGISTRATIONS, &token, &registration()));
        assert_eq!(answer.status, status, "{what}");
        let challenge = answer.http.get_header("www-authenticate");
        let text = format!("{challenge:?} {:?}", answer.http.content);
        let parts = token.split('.').filter(|part| !part.is_empty());
        for secret in parts.chain([UE, CLIENT, "msisdn-2", "eec-2"]) {
            assert!(!text.contains(secret), "{what}: {text}");
        }
        assert_eq!(registered(), 0, "{what}");
    }
    for fits in [
        claims(),
        with("aud", json!([EES, "ees2.operator.example"])),
        with("nbf", json!(now() - 1)),
    ] {
        let answer = send(request("POST", REGISTRATIONS, &good(fits), &registration()));
        assert_eq!(answer.status, 201);
    }
    // The token of an EEC over the client certificate of an NF.
    let mut request = request("POST", REGISTRATIONS, &good(claims()), &registration());
    request.peer_cert_present = true;
    request.peer_cert_nf_instance_id = Some("6b1d7e3c-0000-4000-8000-00000000a001".into());
    request.peer_cert_nf_types = vec!["AF".into()];
    assert_eq!(send(request).status, 401);
}

/// The keys of an ECS open the services for an EEC only, and those of the other issuers are
/// never taken for an EEC.
#[test]
fn the_two_sources_of_trust_stay_apart_3186() {
    let _ecs = Ecs::new();
    let status = |path: &str, token: &str| send(request("GET", path, token, &Value::Null)).status;
    // Whatever the ECS writes into the scope.
    for (scope, path) in [
        (
            "eees-easregistration",
            "/eees-easregistration/v1/registrations",
        ),
        ("eees-uelocation", "/eees-uelocation/v1/subscriptions/1"),
        (
            "eees-eeccontextreloc",
            "/eees-eeccontextreloc/v1/eec-contexts",
        ),
        (
            "eees-appclientinformation",
            "/eees-appclientinformation/v1/subscriptions/1",
        ),
    ] {
        for aud in [EES, "AF", "EES"] {
            let mut claims = with("scope", json!(scope));
            claims["aud"] = json!(aud);
            let status = status(path, &token(&ecs_key(), "ES256", &claims));
            assert_eq!(status, 403, "{scope} {aud}");
        }
    }
    // The key of one source with the issuer of the other.
    let of_nrf = with("iss", json!("CAPIF"));
    for (key, claims) in [(signing_key(), claims()), (ecs_key(), of_nrf)] {
        assert_eq!(status(REGISTRATIONS, &token(&key, "ES256", &claims)), 401);
    }
    // A token of the other issuers with what stands for an EEC here as its `sub`.
    let post = |sub: &str| {
        let bearer = bearer_sub(&signing_key(), "k1", auth::SCOPE_EECREGISTRATION, sub);
        let token = bearer.trim_start_matches("Bearer ");
        send(request("POST", REGISTRATIONS, token, &registration())).status
    };
    let eec = identity(ECS, CLIENT, UE);
    assert_eq!(post(&eec), 401);
    assert_eq!(post(&format!(" {}", eec.to_uppercase())), 401);
    // One without that is for `ees.eec_policy` as before.
    assert_eq!(post("6b1d7e3c-0000-4000-8000-00000000a002"), 403);

    // The tokens of the EECs do not need the other keys, and the others do not become open.
    auth::clear_auth_jwks();
    let own = token(&ecs_key(), "ES256", &claims());
    assert_eq!(status(REGISTRATIONS, &own), 200);
    let other = bearer_sub(&signing_key(), "k1", auth::SCOPE_EECREGISTRATION, "eec-1");
    assert_eq!(
        status(REGISTRATIONS, other.trim_start_matches("Bearer ")),
        401
    );
}

/// Every member of TS 24.558 with which a request of an EEC names an EEC or a UE.
#[test]
fn a_request_names_the_eec_and_the_ue_of_its_token_3186() {
    for (body, want) in [
        (json!({"eecId": CLIENT, "ueId": UE, "ueIds": [UE]}), None),
        (json!({"requestorId": CLIENT, "ueId": null}), None),
        (json!({"easId": "app"}), None),
        (json!({"eecId": "eec-2"}), Some("client_id")),
        (json!({"eecId": [CLIENT]}), Some("client_id")),
        (json!({"requestorId": "eec-2"}), Some("client_id")),
        (json!({"requestorId": {"eecId": CLIENT}}), None),
        (
            json!({"requestorId": {"eecId": "eec-2"}}),
            Some("client_id"),
        ),
        (json!({"requestorId": {"easId": CLIENT}}), Some("client_id")),
        (json!({"requestorId": {"eesId": CLIENT}}), Some("client_id")),
        (json!({"ueId": "msisdn-2"}), Some("sub")),
        (json!({"ueIds": [UE, "msisdn-2"]}), Some("sub")),
        (json!({"ueIds": {"0": "msisdn-2"}}), Some("sub")),
        (json!({"appGrpUeIds": ["msisdn-2"]}), Some("sub")),
    ] {
        let body = body.to_string();
        assert_eq!(other_than(&body, CLIENT, UE), want, "{body}");
    }
    assert_eq!(other_than("", CLIENT, UE), None);
}

#[test]
fn an_identity_is_of_one_ecs_eec_and_ue_3186() {
    let eec = identity(ECS, CLIENT, UE);
    assert_eq!(eec, identity(ECS, CLIENT, UE));
    assert!(is_eec(&eec) && !is_eec("6b1d7e3c-0000-4000-8000-00000000a002") && !is_eec("é"));
    for other in [
        identity("ecs2.operator.example", CLIENT, UE),
        identity(ECS, "another-eec", UE),
        identity(ECS, CLIENT, "msisdn-491709999999"),
    ] {
        assert_ne!(eec, other);
    }
    assert_ne!(identity("ab", "c", "d"), identity("a", "bc", "d"));
    // Not a hash that anyone can make for all phone numbers.
    let mut plain = Hmac::<sha2::Sha256>::new_from_slice(&[]).unwrap();
    for part in [ECS, CLIENT, UE] {
        plain.update(&(part.len() as u64).to_be_bytes());
        plain.update(part.as_bytes());
    }
    let plain = plain.finalize().into_bytes();
    let plain: String = plain.iter().map(|b| format!("{b:02x}")).collect();
    assert_ne!(eec, format!("{PREFIX}{plain}"));
}

#[test]
fn a_config_that_is_not_clear_fails_start_up_3186() {
    let dir = tempfile::tempdir().unwrap();
    let keys = |key: &SigningKey| jwks_for(key, "k1");
    let good = write(dir.path(), "good", &keys(&ecs_key()).to_string());
    let shared = write(dir.path(), "shared", &keys(&signing_key()).to_string());
    let text = write(dir.path(), "text", "s3cret");
    let empty = write(dir.path(), "empty", r#"{"keys": []}"#);
    let mut mixed = keys(&ecs_key());
    let rsa = json!({"kty": "RSA", "n": "s3cret"});
    mixed["keys"].as_array_mut().unwrap().push(rsa.clone());
    let mixed = write(dir.path(), "mixed", &mixed.to_string());
    let missing = dir.path().join("missing").to_str().unwrap().to_string();

    // A key of another kind among the others does not hide the one after it.
    let mut others = keys(&signing_key());
    others["keys"].as_array_mut().unwrap().insert(0, rsa);
    let from = |root: &serde_yaml::Value| EecTokens::from_root(root, Some(&others));
    let one = |issuer: &str, file: &str| json!([{"issuer": issuer, "jwks_file": file}]);

    let tokens = from(&block(EES, one(ECS, &good))).unwrap();
    assert_eq!(tokens.issuers(), [ECS]);
    let twice = json!([{"issuer": ECS, "jwks_file": good}, {"issuer": ECS, "jwks_file": good}]);
    let unknown = json!([{"issuer": ECS, "jwks_file": good, "alg": "none"}]);
    for (audience, issuers, want) in [
        ("", one(ECS, &good), "audience is empty"),
        (EES, json!([]), "issuers is empty"),
        (EES, one(" ", &good), "empty or there twice"),
        (EES, twice, "empty or there twice"),
        (EES, unknown, "unknown field"),
        (EES, one(ECS, &missing), "missing"),
        (EES, one(ECS, &text), "not JSON"),
        (EES, one(ECS, &empty), "no JWK Set of ES256 keys"),
        (EES, one(ECS, &mixed), "no JWK Set of ES256 keys"),
        (EES, one(ECS, &shared), "in --oauth2-jwks-file too"),
    ] {
        let error = from(&block(audience, issuers)).err().expect(want);
        assert!(error.contains(want) && !error.contains("s3cret"), "{error}");
    }
    for nothing in ["{}", "ees: {}", "ees: {eec_tokens: }"] {
        let tokens = from(&serde_yaml::from_str(nothing).unwrap()).unwrap();
        assert!(tokens.issuers().is_empty());
    }
}
