//! With `NEXTGCORE_SBI_TOKEN_ISSUERS` an NF accepts the tokens of these NRFs only. The setting
//! is read once in a process, so this test has one of its own.

use nextgcore_sbi::message::SbiRequest;
use nextgcore_sbi::oauth::AccessTokenClaims;
use nextgcore_sbi::server::{bearer_decision, BearerRefusal};

#[test]
fn only_a_token_of_a_listed_nrf_is_accepted_2913() {
    std::env::set_var("NEXTGCORE_SBI_TOKEN_ISSUERS", "nrf-1, nrf-2");
    for (iss, accepted) in [("nrf-2", true), ("nrf-3", false)] {
        let claims: AccessTokenClaims = serde_json::from_value(serde_json::json!({
            "iss": iss, "sub": "amf-1", "aud": "UDM", "scope": "nudm-sdm", "exp": 1
        }))
        .expect("claims");
        let request = SbiRequest::get("/nudm-sdm/v2/x").with_header("Authorization", "Bearer x");
        match bearer_decision(&request, Ok(claims), Some("UDM"), Some("nudm-sdm")) {
            Ok(sub) => assert!(accepted && sub == "amf-1", "{iss}"),
            Err(refusal) => {
                let named = matches!(refusal, BearerRefusal::ClaimMismatch { claim: "iss", .. });
                assert!(!accepted && named, "{iss}: {refusal:?}");
                assert_eq!(refusal.into_response().status, 403);
            }
        }
    }
}
