//! The access tokens that an ECS issued to an EEC: `ees.eec_tokens` (#3186).
//!
//! TS 33.558 §6.2 and §6.3: the ECS gives an EEC an OAuth 2.0 access token for each EES, a
//! JWT with the ECS FQDN (`iss`), the EEC ID (`client_id`), the GPSI of the UE (`sub`), the
//! EES services (`scope`), the EES FQDN (`aud`) and its end (`exp`). So the token says which
//! UE the EEC is on, and no entry in `ees.eec_policy` is needed for it.
//!
//! # Two sources of trust
//! The keys of the ECSs are not those of `--oauth2-jwks-file`, and neither opens what the
//! other is for. A token that names a configured ECS as its issuer is checked with the keys
//! of that ECS only, and is good for the services of TS 24.558 only, which are those for an
//! EEC. Every other token is checked with the other keys only.
//!
//! # The consumer
//! What an EEC creates is bound to the ECS, `client_id` and `sub` of its token, so it stays
//! its own with the next token. The three are kept as an HMAC: a GPSI is short enough to be
//! found from a plain hash. The key is drawn at start-up. That is enough, since the bindings
//! and what they are for are held in memory only and end with the process.

use std::sync::{Arc, LazyLock, RwLock};

use hmac::{Hmac, Mac};
use nextgcore_sbi::message::SbiRequest;
use nextgcore_sbi::oauth::{
    check_audience, check_token_scope, decode_jwt_parts, parse_es256_jwk,
    verify_access_token_with_jwks,
};
use nextgcore_sbi::owner_binding::check_token_holder;
use nextgcore_sbi::server::BearerRefusal;
use serde::Deserialize;

use crate::auth;

/// The config key, under the `ees:` block.
pub const KEY: &str = "eec_tokens";

/// The services of TS 24.558, by scope.
const EEC_SERVICES: [&str; 5] = [
    auth::SCOPE_EECREGISTRATION,
    auth::SCOPE_EASDISCOVERY,
    auth::SCOPE_ACREVENTS,
    auth::SCOPE_APPCTXTRELOC,
    auth::SCOPE_EASINFOPROV,
];

/// What the identity of an EEC with a token starts with. No other token may have such a `sub`.
const PREFIX: &str = "eec-token:";

/// `ees.eec_tokens`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Block {
    /// The FQDN of this EES, as the ECSs know it.
    audience: String,
    issuers: Vec<IssuerBlock>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct IssuerBlock {
    /// The FQDN of the ECS.
    issuer: String,
    /// Its public keys, a JWK Set (RFC 7517).
    jwks_file: String,
}

/// The ECSs whose tokens this EES takes. The default takes none.
#[derive(Default)]
pub struct EecTokens {
    audience: String,
    issuers: Vec<Issuer>,
}

struct Issuer {
    issuer: String,
    jwks: serde_json::Value,
}

impl EecTokens {
    /// From the config root. `others` are the keys of `--oauth2-jwks-file`: none of them may
    /// be one of an ECS. Anything malformed fails start-up, without a word of the key files.
    pub fn from_root(
        root: &serde_yaml::Value,
        others: Option<&serde_json::Value>,
    ) -> Result<Self, String> {
        let block = match root.get("ees").and_then(|ees| ees.get(KEY)) {
            None | Some(serde_yaml::Value::Null) => return Ok(Self::default()),
            Some(block) => Block::deserialize(block).map_err(|e| format!("ees.{KEY}: {e}"))?,
        };
        if block.audience.trim().is_empty() {
            return Err(format!("ees.{KEY}.audience is empty"));
        }
        if block.issuers.is_empty() {
            return Err(format!("ees.{KEY}.issuers is empty"));
        }
        let other_keys: Vec<_> = others.into_iter().flat_map(keys_of).flatten().collect();
        let mut issuers: Vec<Issuer> = Vec::with_capacity(block.issuers.len());
        for IssuerBlock { issuer, jwks_file } in block.issuers {
            if issuer.trim().is_empty() || issuers.iter().any(|i| i.issuer == issuer) {
                return Err(format!(
                    "ees.{KEY}.issuers: {issuer:?} is empty or there twice"
                ));
            }
            let wrong = |why: String| format!("ees.{KEY}: {jwks_file}: {why}");
            let text = std::fs::read_to_string(&jwks_file).map_err(|e| wrong(e.to_string()))?;
            let jwks: serde_json::Value =
                serde_json::from_str(&text).map_err(|_| wrong("not JSON".to_string()))?;
            let keys: Option<Vec<_>> = keys_of(&jwks).collect();
            let keys = keys.filter(|keys| !keys.is_empty());
            let keys = keys.ok_or_else(|| wrong("no JWK Set of ES256 keys".to_string()))?;
            if keys.iter().any(|key| other_keys.contains(key)) {
                let why = "a key is in --oauth2-jwks-file too: a token of one issuer would be \
                           taken as one of the other";
                return Err(wrong(why.to_string()));
            }
            issuers.push(Issuer { issuer, jwks });
        }
        Ok(Self {
            audience: block.audience,
            issuers,
        })
    }

    /// The ECSs, for the log.
    pub fn issuers(&self) -> Vec<&str> {
        self.issuers.iter().map(|i| i.issuer.as_str()).collect()
    }
}

/// The public keys in `jwks`; `None` for one that is not an ES256 key.
fn keys_of(jwks: &serde_json::Value) -> impl Iterator<Item = Option<Box<[u8]>>> + '_ {
    let keys = jwks.get("keys").and_then(|keys| keys.as_array());
    keys.into_iter().flatten().map(|jwk| {
        let key = parse_es256_jwk(jwk).ok()?;
        Some(key.to_encoded_point(false).to_bytes())
    })
}

static TOKENS: RwLock<Option<Arc<EecTokens>>> = RwLock::new(None);

/// Publish the configured ECSs. Called once at start-up.
pub fn set_tokens(tokens: EecTokens) {
    *TOKENS.write().unwrap_or_else(|e| e.into_inner()) = Some(Arc::new(tokens));
}

pub fn tokens() -> Arc<EecTokens> {
    let set = TOKENS.read().unwrap_or_else(|e| e.into_inner()).clone();
    set.unwrap_or_default()
}

/// The claims that [`verify_access_token_with_jwks`] does not read.
#[derive(Deserialize)]
struct EecClaims {
    #[serde(default)]
    client_id: String,
    nbf: Option<f64>,
}

impl EecTokens {
    /// The decision on the token of `request` for the service `scope`: `None` when it does not
    /// say that one of these ECSs issued it, else the identity of the EEC or the refusal.
    pub fn decide(
        &self,
        request: &SbiRequest,
        scope: &str,
    ) -> Option<Result<String, BearerRefusal>> {
        let header = request.http.get_header("authorization")?;
        let bearer = header.strip_prefix("Bearer ");
        let token = bearer.or_else(|| header.strip_prefix("bearer "))?.trim();
        let (_, payload, _) = decode_jwt_parts(token).ok()?;
        let claimed: serde_json::Value = serde_json::from_slice(&payload).ok()?;
        let issuer = claimed.get("iss")?.as_str()?;
        let issuer = self.issuers.iter().find(|known| known.issuer == issuer)?;
        Some(self.verify(issuer, request, token, &payload, scope))
    }

    fn verify(
        &self,
        issuer: &Issuer,
        request: &SbiRequest,
        token: &str,
        payload: &[u8],
        scope: &str,
    ) -> Result<String, BearerRefusal> {
        let invalid = |why: &str| BearerRefusal::InvalidToken(why.to_string());
        // The signature, the algorithm and the end.
        let claims = verify_access_token_with_jwks(token, &issuer.jwks)
            .map_err(|e| BearerRefusal::InvalidToken(e.to_string()))?;
        let more: EecClaims = serde_json::from_slice(payload)
            .map_err(|_| invalid("a claim of the token is of a wrong type"))?;
        if claims.sub.trim().is_empty() || more.client_id.trim().is_empty() {
            return Err(invalid("the token names no UE or no EEC"));
        }
        if more
            .nbf
            .is_some_and(|nbf| nbf > crate::types::now_epoch() as f64)
        {
            return Err(invalid("the token is not valid yet"));
        }
        if let Err(e) = check_audience(&claims.aud, &self.audience) {
            return Err(BearerRefusal::ClaimMismatch {
                claim: "aud",
                detail: e.to_string(),
            });
        }
        let granted = check_token_scope(&claims.scope, scope).is_ok();
        if !granted || !EEC_SERVICES.contains(&scope) {
            return Err(BearerRefusal::InsufficientScope {
                scope: scope.to_string(),
                detail: "the token of an EEC does not cover this service".to_string(),
            });
        }
        let body = request.http.content.as_deref().unwrap_or_default();
        if let Some(claim) = other_than(body, &more.client_id, &claims.sub) {
            return Err(BearerRefusal::ClaimMismatch {
                claim,
                detail: "the request is for another EEC or UE than the token".to_string(),
            });
        }
        let identity = identity(&issuer.issuer, &more.client_id, &claims.sub);
        check_token_holder(request, &identity)?;
        Ok(identity)
    }
}

/// The claim that does not fit the EEC and the UEs that a request body names. A body that
/// is not a JSON object names none; the handler refuses it. The `requestorId` of a discovery
/// is an object, in which `easId` and `eesId` are not for an EEC.
fn other_than(body: &str, client_id: &str, sub: &str) -> Option<&'static str> {
    let body: serde_json::Value = serde_json::from_str(body).ok()?;
    let is = |value: &serde_json::Value, wanted: &str| value.is_null() || value == wanted;
    let eec = |name| body.get(name).is_none_or(|value| is(value, client_id));
    let ue = |name| match body.get(name) {
        Some(serde_json::Value::Array(ues)) => ues.iter().all(|value| is(value, sub)),
        value => value.is_none_or(|value| is(value, sub)),
    };
    let requestor = match body.get("requestorId") {
        Some(serde_json::Value::Object(one)) => {
            one.get("eecId").is_none_or(|value| value == client_id)
                && !one.contains_key("easId")
                && !one.contains_key("eesId")
        }
        _ => eec("requestorId"),
    };
    if !requestor || !eec("eecId") {
        return Some("client_id");
    }
    (!["ueId", "ueIds", "appGrpUeIds"].into_iter().all(ue)).then_some("sub")
}

/// The identity of an EEC, see the head of this module.
fn identity(issuer: &str, client_id: &str, sub: &str) -> String {
    static SECRET: LazyLock<[u8; 32]> = LazyLock::new(rand::random);
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(&*SECRET).expect("any length is a key");
    // With the lengths, ("ab", "c") and ("a", "bc") are not the same input.
    for part in [issuer, client_id, sub] {
        mac.update(&(part.len() as u64).to_be_bytes());
        mac.update(part.as_bytes());
    }
    let digest = mac.finalize().into_bytes();
    let digits: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    format!("{PREFIX}{digits}")
}

/// Whether `consumer` is an EEC with a token: then its requests name no other UE.
pub fn is_eec(consumer: &str) -> bool {
    consumer
        .trim_start()
        .get(..PREFIX.len())
        .is_some_and(|start| start.eq_ignore_ascii_case(PREFIX))
}

#[cfg(test)]
#[path = "eec_token_tests.rs"]
mod tests;
