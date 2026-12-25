//! Whether the access token that a consumer sent serves its request
//! (TS 29.500 §6.10.11.2.1), or the SCP has to request one.

use nextgcore_sbi::constants::custom_header;
use nextgcore_sbi::message::SbiRequest;

/// Whether `request` has an access token to pass on as it is.
///
/// Without `3gpp-Sbi-Access-Scope` the consumer says that its token is the right
/// one. With the header, the token has to grant every scope in it; if it cannot be
/// read, that is not shown and the SCP requests a new one. The producer verifies
/// the token in any case, so nothing here depends on its signature.
pub fn consumer_token_serves(request: &SbiRequest, now: u64) -> bool {
    let Some(token) = request
        .http
        .get_header("Authorization")
        .and_then(|value| bearer(value))
    else {
        return false;
    };
    let claims = claims(token);
    let expired = claims
        .as_ref()
        .and_then(|c| c.get("exp"))
        .and_then(|exp| exp.as_u64())
        .is_some_and(|exp| exp <= now);
    if expired {
        return false;
    }
    let Some(needed) = request.http.get_header(custom_header::ACCESS_SCOPE) else {
        return true;
    };
    let granted: Vec<&str> = claims
        .as_ref()
        .and_then(|c| c.get("scope"))
        .and_then(|scope| scope.as_str())
        .unwrap_or_default()
        .split_whitespace()
        .collect();
    needed
        .split_whitespace()
        .all(|scope| granted.contains(&scope))
}

/// The token of a `Bearer` credential (RFC 6750 §2.1).
fn bearer(authorization: &str) -> Option<&str> {
    let (scheme, token) = authorization.trim().split_once(' ')?;
    let token = token.trim();
    (scheme.eq_ignore_ascii_case("bearer") && !token.is_empty()).then_some(token)
}

/// The claims of a JWS access token, not verified. `None` for an opaque token.
fn claims(token: &str) -> Option<serde_json::Value> {
    use base64::Engine;
    let payload = token.split('.').nth(1)?;
    let json = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .ok()?;
    serde_json::from_slice(&json).ok()
}

/// An unsigned access token with these claims.
#[cfg(test)]
pub fn test_token(claims: &serde_json::Value) -> String {
    use base64::Engine;
    let part = |v: &str| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(v);
    format!(
        "{}.{}.{}",
        part(r#"{"alg":"ES256"}"#),
        part(&claims.to_string()),
        part("signature")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_000;

    fn serves(authorization: Option<&str>, access_scope: Option<&str>) -> bool {
        let mut request = SbiRequest::get("/nudm-sdm/v2/x");
        if let Some(value) = authorization {
            request.http.set_header("Authorization", value);
        }
        if let Some(scope) = access_scope {
            request.http.set_header(custom_header::ACCESS_SCOPE, scope);
        }
        consumer_token_serves(&request, NOW)
    }

    #[test]
    fn a_token_without_an_access_scope_header_serves() {
        let valid = test_token(&serde_json::json!({"scope": "x", "exp": NOW + 1}));
        assert!(serves(Some(&format!("Bearer {valid}")), None));
        assert!(serves(Some(&format!("bearer  {valid} ")), None));
        assert!(serves(Some("Bearer opaque"), None));
        let expired = test_token(&serde_json::json!({"scope": "x", "exp": NOW}));
        assert!(!serves(Some(&format!("Bearer {expired}")), None));
    }

    #[test]
    fn no_token_does_not_serve() {
        for value in [
            None,
            Some(""),
            Some("Bearer"),
            Some("Bearer "),
            Some("Basic YTpi"),
        ] {
            assert!(!serves(value, None), "{value:?}");
        }
    }

    #[test]
    fn a_token_has_to_grant_every_scope_of_the_header() {
        let token = test_token(&serde_json::json!({
            "scope": "nudm-sdm nudm-sdm:am-data:read", "exp": NOW + 1
        }));
        let header = format!("Bearer {token}");
        for (scope, expected) in [
            ("nudm-sdm", true),
            ("nudm-sdm:am-data:read nudm-sdm", true),
            ("nudm-sdm nudm-sdm:sm-data:read", false),
            ("nudm", false),
            ("nudm-uecm", false),
        ] {
            assert_eq!(serves(Some(&header), Some(scope)), expected, "{scope}");
        }
    }

    /// What the token grants cannot be seen: it does not show the scope.
    #[test]
    fn an_unreadable_token_does_not_show_a_scope() {
        let no_scope = test_token(&serde_json::json!({"exp": NOW + 1}));
        for token in ["opaque", "a.!.c", "a.e30.c", no_scope.as_str()] {
            assert!(
                !serves(Some(&format!("Bearer {token}")), Some("nudm-sdm")),
                "{token}"
            );
        }
    }
}
