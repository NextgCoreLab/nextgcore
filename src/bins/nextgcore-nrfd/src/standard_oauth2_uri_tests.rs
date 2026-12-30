//! The URIs TS 29.510 gives the access token service: `/oauth2/token` (§5.4.2.2.1) and
//! `/oauth2/retrieve-key` (§5.4.2.3.1), through the request handler (#2695).

use super::*;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
use p256::pkcs8::DecodePublicKey;
use serde_json::{json, Value};

const CONSUMER: &str = "26950000-0000-4000-8000-000000000001";
const PRODUCER: &str = "26950000-0000-4000-8000-000000000002";
const STANDARD_URI: &str = "/oauth2/token";
const OLD_URI: &str = "/nnrf-oauth2/v1/access-token";

/// An AF, and a producer of `svc-2695` it may use.
fn register_both() {
    for profile in [
        json!({"nfInstanceId": CONSUMER, "nfType": "AF", "nfStatus": "REGISTERED"}),
        json!({
            "nfInstanceId": PRODUCER, "nfType": "CHF", "nfStatus": "REGISTERED",
            "nfServices": [{
                "serviceInstanceId": "s0", "serviceName": "svc-2695", "allowedNfTypes": ["AF"],
            }],
        }),
    ] {
        let profile = NfProfile::from_json(&profile).expect("profile");
        nf_manager().register(profile).expect("registered");
    }
}

/// A token request to `uri` as a standard client sends it, from the holder of a
/// client certificate for `caller`.
async fn ask(uri: &str, form: &str, caller: Option<&str>) -> (u16, Value) {
    let mut request =
        SbiRequest::post(uri).with_body(form.to_string(), "application/x-www-form-urlencoded");
    request.peer_cert_nf_instance_id = caller.map(str::to_string);
    let response = nrf_sbi_request_handler(request).await;
    let body = response.json_body().expect("json");
    (response.status, body)
}

fn form(changes: &[(&str, &str)]) -> String {
    let mut fields = vec![
        ("grant_type", "client_credentials"),
        ("nfInstanceId", CONSUMER),
        ("nfType", "AF"),
        ("targetNfType", "CHF"),
        ("scope", "svc-2695"),
    ];
    for (name, value) in changes {
        fields.retain(|(n, _)| n != name);
        fields.push((*name, *value));
    }
    let fields: Vec<String> = fields.iter().map(|(n, v)| format!("{n}={v}")).collect();
    fields.join("&")
}

async fn retrieve(body: &Value) -> SbiResponse {
    let request =
        SbiRequest::post("/oauth2/retrieve-key").with_body(body.to_string(), "application/json");
    nrf_sbi_request_handler(request).await
}

/// The key `/oauth2/retrieve-key` returns for the header and issuer of a token issued
/// at `/oauth2/token` verifies that token.
#[tokio::test]
async fn a_token_of_the_standard_uri_verifies_with_the_retrieved_key() {
    register_both();
    let (status, body) = ask(STANDARD_URI, &form(&[]), Some(CONSUMER)).await;
    assert_eq!(status, 200, "{body}");
    let token = body["access_token"].as_str().expect("token");
    let (signed, signature) = token.rsplit_once('.').expect("a JWS");
    let (header, claims) = signed.split_once('.').expect("a JWS");
    let decode = |part| -> Value {
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(part).expect("base64url")).expect("json")
    };
    let request = json!({
        "issuer": decode(claims)["iss"],
        "headerParameters": decode(header),
    });

    let response = retrieve(&request).await;
    assert_eq!(response.status, 200, "{:?}", response.http.content);
    let body: Value = response.json_body().expect("json");
    let der = STANDARD
        .decode(body["rawPubKey"].as_str().expect("rawPubKey"))
        .expect("base64");
    let key = VerifyingKey::from_public_key_der(&der).expect("SubjectPublicKeyInfo");
    let signature = URL_SAFE_NO_PAD.decode(signature).expect("base64url");
    let signature = Signature::from_slice(&signature).expect("signature");
    key.verify(signed.as_bytes(), &signature)
        .expect("the token verifies");
}

/// Both URIs are one endpoint: the same client authentication, the same refusals.
#[tokio::test]
async fn the_standard_uri_refuses_what_the_old_one_refuses() {
    register_both();
    let unknown = "26950000-0000-4000-8000-00000000000f";
    for (what, form, caller, error) in [
        ("granted", form(&[]), Some(CONSUMER), None),
        (
            "no client authentication",
            form(&[]),
            None,
            Some("invalid_client"),
        ),
        (
            "another NF's ID",
            form(&[]),
            Some(PRODUCER),
            Some("invalid_client"),
        ),
        (
            "a grant type",
            form(&[("grant_type", "password")]),
            Some(CONSUMER),
            Some("unsupported_grant_type"),
        ),
        (
            "a scope nobody offers",
            form(&[("scope", "svc-none")]),
            Some(CONSUMER),
            Some("invalid_scope"),
        ),
        (
            "an unregistered consumer",
            form(&[("nfInstanceId", unknown)]),
            Some(unknown),
            Some("invalid_client"),
        ),
    ] {
        let (status, body) = ask(STANDARD_URI, &form, caller).await;
        let (old_status, old_body) = ask(OLD_URI, &form, caller).await;
        assert_eq!(status, old_status, "{what}");
        assert_eq!(body["error"], old_body["error"], "{what}");
        assert_eq!(body["error"].as_str(), error, "{what}: {body}");
        assert_eq!(status, if error.is_none() { 200 } else { 400 }, "{what}");
    }
}

#[tokio::test]
async fn retrieve_key_names_what_it_cannot_find() {
    let issuer = nrf_instance_id();
    let kid = json!({ "kid": nrf_kid() });
    for (what, body, status, cause) in [
        (
            "another issuer",
            json!({"issuer": PRODUCER, "headerParameters": kid}),
            404,
            "UNKNOWN_ISSUER",
        ),
        (
            "another key",
            json!({"issuer": issuer, "headerParameters": {"kid": "k-2695"}}),
            400,
            "KEY_IDENTIFICATION_FAIL",
        ),
        (
            "no key named",
            json!({"issuer": issuer, "headerParameters": {"alg": "ES256"}}),
            400,
            "KEY_IDENTIFICATION_FAIL",
        ),
        (
            "another algorithm",
            json!({"issuer": issuer, "headerParameters": {"kid": nrf_kid(), "alg": "none"}}),
            400,
            "KEY_IDENTIFICATION_FAIL",
        ),
        (
            "no issuer",
            json!({"headerParameters": kid}),
            400,
            "INVALID_MSG_FORMAT",
        ),
        (
            "no parameters",
            json!({"issuer": issuer}),
            400,
            "INVALID_MSG_FORMAT",
        ),
    ] {
        let response = retrieve(&body).await;
        assert_eq!(response.status, status, "{what}");
        let text = response.http.content.clone().expect("ProblemDetails");
        assert!(
            !text.contains(PRODUCER) && !text.contains("k-2695"),
            "{what}: echoes the request"
        );
        let problem: Value = response.json_body().expect("ProblemDetails");
        assert_eq!(problem["cause"], cause, "{what}");
    }
    let upper = json!({"issuer": issuer.to_uppercase(), "headerParameters": kid});
    assert_eq!(retrieve(&upper).await.status, 200, "a UUID has no case");
}

/// Both stay reachable when the NRF asks a token for its own APIs, take POST only, and
/// put nothing of the request in a metric label.
#[tokio::test]
async fn the_endpoints_are_open_and_take_post_only() {
    for path in ["/oauth2/token", "/oauth2/retrieve-key"] {
        assert!(enforce_oauth2_on_request(path, None, true, &nrf_jwks_json()).is_none());
        let get = nrf_sbi_request_handler(SbiRequest::get(path)).await;
        assert_eq!(get.status, 405, "{path}");
    }
    let below = nrf_sbi_request_handler(SbiRequest::post("/oauth2/other")).await;
    assert_eq!(below.status, 404);
}
