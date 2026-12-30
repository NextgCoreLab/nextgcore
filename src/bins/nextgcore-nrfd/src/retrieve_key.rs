//! `POST /oauth2/retrieve-key`: the key that validates an access token of this NRF
//! (TS 29.510 §5.4.2.3, §6.3.4.3).
//!
//! It is reachable without a token, like the token endpoint: who needs the key cannot
//! check one yet. So the answer is made from what the NRF holds, nothing is stored,
//! and what the caller sent is neither logged nor repeated in the answer.

use super::{nrf_instance_id, nrf_kid, nrf_signing_key};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use nextgcore_nrfd::nnrf_handler::same_nf_instance_id;
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::server::{send_bad_request, send_error, send_not_found};
use p256::pkcs8::EncodePublicKey;
use serde::Deserialize;
use std::collections::HashMap;

/// TS 29.510 Table 6.3.5.2.7-1.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RetrieveKeyReq {
    issuer: String,
    /// Header parameters of the token, by name.
    header_parameters: HashMap<String, String>,
}

/// Answer a RetrieveKeyReq with the public key, as `rawPubKey`.
///
/// TS 29.510 has "the base64 encoded Raw Public Key" and names no encoding of the key
/// itself. This NRF reads it as RFC 7250 does: the DER SubjectPublicKeyInfo, which
/// also names the algorithm and the curve.
///
/// The tokens of this NRF name their key with `kid`, so the request has to give it. An
/// `alg` is compared too; other parameters do not identify a key here.
pub(super) fn handle_retrieve_key(request: &SbiRequest) -> SbiResponse {
    let Some(body) = request.http.content.as_deref() else {
        return send_bad_request("Missing request body", Some("MISSING_BODY"));
    };
    let Ok(wanted) = serde_json::from_str::<RetrieveKeyReq>(body) else {
        return send_bad_request(
            "the body is not a RetrieveKeyReq with issuer and headerParameters",
            Some("INVALID_MSG_FORMAT"),
        );
    };
    if !same_nf_instance_id(&wanted.issuer, nrf_instance_id()) {
        return send_not_found("the issuer is not this NRF", Some("UNKNOWN_ISSUER"));
    }
    let parameter = |name: &str| wanted.header_parameters.get(name).map(String::as_str);
    if parameter("kid") != Some(nrf_kid()) || !matches!(parameter("alg"), None | Some("ES256")) {
        return send_bad_request(
            "no key of this NRF has these header parameters",
            Some("KEY_IDENTIFICATION_FAIL"),
        );
    }
    match nrf_signing_key().verifying_key().to_public_key_der() {
        Ok(der) => SbiResponse::with_status(200).with_body(
            serde_json::json!({ "rawPubKey": STANDARD.encode(der.as_bytes()) }).to_string(),
            "application/json",
        ),
        Err(e) => {
            log::error!("the public key of the NRF cannot be encoded: {e}");
            send_error(
                500,
                "Internal Server Error",
                "the public key cannot be encoded",
                Some("SYSTEM_FAILURE"),
            )
        }
    }
}
