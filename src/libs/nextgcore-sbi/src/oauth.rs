//! OAuth2 Token Exchange for 5G SBA
//!
//! Implements the OAuth2 client credentials grant flow (RFC 6749 Section 4.4)
//! as used in 3GPP TS 29.510 for NRF-based access token management.
//!
//! In 5G SBA, the NRF acts as the Authorization Server. NF service consumers
//! request access tokens using the client credentials grant before calling
//! NF service producers.

use std::collections::HashMap;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;
use tokio_rustls::TlsConnector;

use crate::client::{parse_connect_target, ConnectTarget};
use crate::error::{SbiError, SbiResult};
use crate::message::PlmnId;
use crate::types::{NfType, UriScheme};

// ============================================================================
// The access token URI (TS 29.510 §5.4.2.2, §6.3)
// ============================================================================

/// Environment variable that pins the access token URI of new [`OAuth2Client`]s:
/// `true` (also `1`, `yes`, `on`) asks only [`OAuth2Client::TOKEN_PATH_STANDARD`],
/// `false` (`0`, `no`, `off`) only [`OAuth2Client::TOKEN_PATH_BESPOKE`]. Not set,
/// the standard one is asked, and the old one after a 404 (see `TokenUri`).
pub const OAUTH2_STANDARD_PATHS_ENV: &str = "NEXTGCORE_SBI_OAUTH2_STANDARD_PATHS";

/// How long a client keeps to the old token URI after the NRF answered 404 at the
/// standard one. Then it asks the standard one again, as the NRF may be a newer one.
const OLD_TOKEN_URI_TIME: Duration = Duration::from_secs(600);

/// Where a client asks for access tokens.
#[derive(Debug)]
enum TokenUri {
    /// This path and no other.
    Only(String),
    /// The standard path; after a 404, which is how an NRF without that path
    /// answers, the old one.
    StandardThenOld(OldTokenUri),
}

impl TokenUri {
    /// What [`OAUTH2_STANDARD_PATHS_ENV`] asks for.
    fn from_env() -> Self {
        let value = std::env::var(OAUTH2_STANDARD_PATHS_ENV).ok();
        Self::from_setting(value.as_deref()).unwrap_or_else(|| {
            log::warn!(
                "{OAUTH2_STANDARD_PATHS_ENV} is neither true nor false: it is not used, and \
                 access tokens are requested as if it were not set"
            );
            Self::default()
        })
    }

    /// `None` for a value that is neither true nor false.
    fn from_setting(value: Option<&str>) -> Option<Self> {
        match value.map(|v| v.trim().to_ascii_lowercase()).as_deref() {
            None | Some("") => Some(Self::default()),
            Some("1" | "true" | "yes" | "on") => {
                Some(Self::Only(OAuth2Client::TOKEN_PATH_STANDARD.to_string()))
            }
            Some("0" | "false" | "no" | "off") => {
                Some(Self::Only(OAuth2Client::TOKEN_PATH_BESPOKE.to_string()))
            }
            Some(_) => None,
        }
    }
}

impl Default for TokenUri {
    fn default() -> Self {
        Self::StandardThenOld(OldTokenUri::default())
    }
}

/// Whether a client is at the old token URI, and since when.
#[derive(Debug, Default)]
struct OldTokenUri {
    since: std::sync::Mutex<Option<Instant>>,
    logged: std::sync::atomic::AtomicBool,
}

impl OldTokenUri {
    fn since(&self) -> std::sync::MutexGuard<'_, Option<Instant>> {
        self.since
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn in_use(&self, now: Instant) -> bool {
        self.since()
            .is_some_and(|t| now.saturating_duration_since(t) < OLD_TOKEN_URI_TIME)
    }

    /// Keep to the old URI from `now` on. True the first time, for the log line.
    fn start(&self, now: Instant) -> bool {
        *self.since() = Some(now);
        !self.logged.swap(true, std::sync::atomic::Ordering::Relaxed)
    }

    fn stop(&self) {
        *self.since() = None;
    }
}

// ============================================================================
// ES256 key material (issue #64) — shared by the NRF's token-signing key and
// every NF's Client-Credentials-Assertion signing key
// ============================================================================

/// Load a hex-encoded ES256 (ECDSA P-256) private key from `path`, or generate
/// one and persist it there.
///
/// The format is the raw 32-byte scalar, hex-encoded. Deliberately not
/// PKCS#8/PEM: that needs a `p256` feature this build does not enable, and the
/// intended operator flow is to let the process generate the file on first
/// start and then mount it (as a Kubernetes Secret or equivalent) so restarts
/// and replicas share it — no externally-generated key has to be parsed.
///
/// **A malformed or wrong-length file is an error, never a silent
/// regeneration.** The distinction that matters is between *absent* and
/// *invalid*: absent legitimately means "create one", invalid means a human
/// needs to look at it. Quietly minting a replacement would invalidate every
/// credential other parties have already verified against the old key — for the
/// NRF's signing key that is exactly the defect issue #64 gap 4 fixed, and for
/// an NF's CCA key it would silently stop the NRF trusting that NF.
///
/// The file is created `0600` on Unix: it is a private key.
pub fn load_or_create_es256_key(path: &std::path::Path) -> SbiResult<p256::ecdsa::SigningKey> {
    if path.exists() {
        let text = std::fs::read_to_string(path).map_err(|e| {
            SbiError::ClientError(format!("failed to read ES256 key {}: {e}", path.display()))
        })?;
        if text.contains("-----BEGIN ") {
            return es256_key_from_pem(&text).ok_or_else(|| {
                SbiError::ClientError(format!(
                    "{} holds no P-256 private key in PEM (PKCS #8 or SEC 1, not encrypted)",
                    path.display()
                ))
            });
        }
        let raw = hex::decode(text.trim()).map_err(|e| {
            SbiError::ClientError(format!(
                "ES256 key {} is neither PEM nor hex ({e}); refusing to regenerate, because a new key \
                 would invalidate every credential already issued under the old one",
                path.display()
            ))
        })?;
        let key = p256::ecdsa::SigningKey::from_slice(&raw).map_err(|e| {
            SbiError::ClientError(format!(
                "ES256 key {} does not hold a valid P-256 scalar ({} bytes): {e}",
                path.display(),
                raw.len()
            ))
        })?;
        return Ok(key);
    }

    let key = generate_es256_key();
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| {
                SbiError::ClientError(format!(
                    "failed to create the directory for {}: {e}",
                    path.display()
                ))
            })?;
        }
    }
    std::fs::write(path, hex::encode(key.to_bytes()))
        .map_err(|e| SbiError::ClientError(format!("failed to write {}: {e}", path.display())))?;
    // Owner-only: this is a private key.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).map_err(|e| {
            SbiError::ClientError(format!(
                "failed to restrict permissions on {}: {e}",
                path.display()
            ))
        })?;
    }
    Ok(key)
}

/// The key in `text`, as a CA or OpenSSL writes it: `PRIVATE KEY`, or `EC PRIVATE KEY`, which
/// may come after `EC PARAMETERS`.
fn es256_key_from_pem(text: &str) -> Option<p256::ecdsa::SigningKey> {
    use p256::pkcs8::DecodePrivateKey;
    if let Some(at) = text.find("-----BEGIN EC PRIVATE KEY-----") {
        return p256::SecretKey::from_sec1_pem(&text[at..])
            .ok()
            .map(Into::into);
    }
    let at = text.find("-----BEGIN PRIVATE KEY-----")?;
    p256::ecdsa::SigningKey::from_pkcs8_pem(&text[at..]).ok()
}

/// Serialise an ES256 public key as an RFC 7517 EC JWK, the inverse of
/// [`parse_es256_jwk`].
///
/// `kid` is the owning NF's `nfInstanceId`, because that is the key under which
/// the NRF stores it (`nrf.sbi.oauth2.cca_trusted_keys`) and looks it up when
/// verifying a CCA (TS 33.501 §13.3.8.3).
pub fn es256_public_jwk(key: &p256::ecdsa::VerifyingKey, kid: &str) -> serde_json::Value {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;

    // Uncompressed SEC1: 0x04 || X (32) || Y (32) — the form `parse_es256_jwk`
    // reassembles from the x/y coordinates.
    let point = key.to_encoded_point(false);
    let bytes = point.as_bytes();
    let (x, y) = bytes[1..].split_at(32);
    serde_json::json!({
        "kty": "EC",
        "crv": "P-256",
        "alg": "ES256",
        "use": "sig",
        "kid": kid,
        "x": URL_SAFE_NO_PAD.encode(x),
        "y": URL_SAFE_NO_PAD.encode(y),
    })
}

/// Sidecar filename extension for the public half of a CCA signing key. The NRF
/// reads a directory of these (`nrf.sbi.oauth2.cca_trusted_keys_dir`).
pub const CCA_PUBLIC_JWK_EXTENSION: &str = "jwk";

/// Publish the PUBLIC half of this NF's CCA signing key as an RFC 7517 JWK, so
/// an NRF can be given a trust store without any private key leaving the NF and
/// without anything being committed to the repository (issue #187, criterion 4).
///
/// Written to `<dir>/<nf_instance_id>.jwk`. The NRF's directory loader keys the
/// entry by the file stem, which is why the filename is the instance ID.
///
/// Idempotent in the sense that matters: the file is REWRITTEN from the key that
/// is actually in use on every start, so it can never drift out of step with the
/// private key (a stale JWK would make the NRF reject this NF with
/// `invalid_client` and give no hint why). The *private* key is the thing that
/// must survive a restart, and [`load_or_create_es256_key`] already guarantees
/// that: an existing key file is loaded, never replaced. So a second start
/// republishes the SAME public key.
///
/// `0644`: a public key is not a secret, and the NRF runs as a different user.
pub fn publish_cca_public_jwk(
    key: &p256::ecdsa::SigningKey,
    nf_instance_id: &str,
    dir: &std::path::Path,
) -> SbiResult<std::path::PathBuf> {
    if nf_instance_id.trim().is_empty() {
        return Err(SbiError::ClientError(
            "cannot publish a CCA public JWK without an nfInstanceId to key it by".to_string(),
        ));
    }
    // A path separator in the instance ID would write outside `dir`. The ID
    // reaches us from configuration, so it is validated rather than trusted.
    if nf_instance_id.contains('/') || nf_instance_id.contains('\\') || nf_instance_id == ".." {
        return Err(SbiError::ClientError(format!(
            "nfInstanceId {nf_instance_id:?} is not usable as a filename; a CCA trust-store \
             entry is named after the instance ID it authenticates"
        )));
    }
    std::fs::create_dir_all(dir).map_err(|e| {
        SbiError::ClientError(format!(
            "failed to create the CCA public-key directory {}: {e}",
            dir.display()
        ))
    })?;
    let path = dir.join(format!("{nf_instance_id}.{CCA_PUBLIC_JWK_EXTENSION}"));
    let jwk = es256_public_jwk(key.verifying_key(), nf_instance_id);
    let body = serde_json::to_string_pretty(&jwk)
        .map_err(|e| SbiError::ClientError(format!("failed to serialise the CCA JWK: {e}")))?;
    write_atomically(&path, body.as_bytes())?;
    log::info!(
        "published the CCA public key for nfInstanceId {nf_instance_id} to {}",
        path.display()
    );
    Ok(path)
}

/// Write `body` to `path` so that a reader sees the old file or the new one, never
/// a partial one (#1684): the NRF reads the trust-store directory while NFs start
/// and publish into it. The body goes to a temporary file in the same directory
/// (same filesystem, so the rename is atomic on POSIX), made world-readable (0644:
/// the NRF reads it, and it is a public key), flushed, and renamed over `path`. The
/// temporary name ends in neither `.jwk` nor anything a reader takes for an entry,
/// and it is removed when any step fails, so a failed publish leaves `path` as it was
/// and nothing beside it.
fn write_atomically(path: &std::path::Path, body: &[u8]) -> SbiResult<()> {
    use std::io::Write as _;
    let dir = path.parent().unwrap_or_else(|| std::path::Path::new("."));
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("cca");
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or_default();
    let tmp = dir.join(format!(".{name}.{}.{nanos}.tmp", std::process::id()));
    /// Removes the temporary file unless it was renamed into place.
    struct Pending<'a>(Option<&'a std::path::Path>);
    impl Drop for Pending<'_> {
        fn drop(&mut self) {
            if let Some(tmp) = self.0 {
                let _ = std::fs::remove_file(tmp);
            }
        }
    }
    let mut pending = Pending(Some(&tmp));
    let fail = |what: &str, e: std::io::Error| {
        SbiError::ClientError(format!("failed to {what} {}: {e}", path.display()))
    };
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .map_err(|e| fail("create a temporary file for", e))?;
    file.write_all(body).map_err(|e| fail("write", e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o644))
            .map_err(|e| fail("set permissions on", e))?;
    }
    file.sync_all().map_err(|e| fail("flush", e))?;
    drop(file);
    std::fs::rename(&tmp, path).map_err(|e| fail("rename into", e))?;
    pending.0 = None;
    Ok(())
}

/// Environment variable naming the directory this NF publishes its CCA PUBLIC
/// JWK into (issue #187). Unset ⇒ nothing is published, which is the prior
/// behaviour.
///
/// Paired with [`CCA_SIGNING_KEY_FILE_ENV`]: that names the private key this NF
/// signs with, this names where the NRF can collect the public half. Keeping
/// them separate means the private key directory need not be shared at all.
pub const CCA_PUBLIC_JWK_DIR_ENV: &str = "NEXTGCORE_SBI_CCA_PUBLIC_JWK_DIR";

/// Publish `key`'s public half when [`CCA_PUBLIC_JWK_DIR_ENV`] names a
/// directory, and do nothing when it does not (the prior behaviour).
///
/// A publish failure is logged, never fatal, and never propagated: the NF can
/// still run. What it cannot do is be trusted by an NRF loading its trust store
/// from that directory — so the log names that consequence, because the symptom
/// an operator would otherwise see is a bare `invalid_client`.
fn publish_cca_public_jwk_if_configured(key: &p256::ecdsa::SigningKey, nf_instance_id: &str) {
    let Some(dir) = std::env::var(CCA_PUBLIC_JWK_DIR_ENV)
        .ok()
        .map(|d| d.trim().to_string())
        .filter(|d| !d.is_empty())
    else {
        return;
    };
    if let Err(e) = publish_cca_public_jwk(key, nf_instance_id, std::path::Path::new(&dir)) {
        log::error!(
            "could not publish this NF's CCA public key to {dir}: {e}. An NRF that loads its \
             CCA trust store from that directory will have no key for nfInstanceId \
             {nf_instance_id} and will reject this NF's access-token requests with \
             invalid_client (TS 33.501 §13.3.8.3)."
        );
    }
}

/// Resolve the CCA signing key from the environment AND publish its public half
/// when [`CCA_PUBLIC_JWK_DIR_ENV`] is set — the whole consumer-side provisioning
/// step, in one call an NF makes at startup (issue #187).
///
/// Returns whether a signing key is now configured. A *key* failure propagates,
/// because a malformed key file needs a human (see
/// [`load_or_create_es256_key`]); a publish failure does not, for the reason
/// given on `publish_cca_public_jwk_if_configured`.
///
/// `OAuth2Client::new` publishes too, so an NF that only constructs a client is
/// already covered. Call this when the NF wants the key resolved EAGERLY at
/// startup — a malformed key file then fails where it can be reported, instead
/// of at the first token request.
pub fn init_cca_client_credentials(nf_instance_id: &str) -> SbiResult<bool> {
    if !init_cca_signing_key_from_env()? {
        return Ok(false);
    }
    if let Some(key) = cca_signing_key_default() {
        publish_cca_public_jwk_if_configured(&key, nf_instance_id);
    }
    Ok(true)
}

/// Generate a fresh ES256 (ECDSA P-256) signing key.
pub fn generate_es256_key() -> p256::ecdsa::SigningKey {
    use rand::Rng;
    // Draw a random scalar; reject the (vanishingly rare) invalid ones.
    loop {
        let bytes = rand::rng().random::<[u8; 32]>();
        if let Ok(sk) = p256::ecdsa::SigningKey::from_slice(&bytes) {
            break sk;
        }
    }
}

// ============================================================================
// Client Credentials Assertion (CCA) — TS 33.501 §13.3.8
// ============================================================================

/// Default CCA lifetime. The assertion is presented once, immediately, on a
/// single token request, so it is deliberately short: TS 33.501 §13.3.8.3 has
/// the NRF validate the timestamp, and a long-lived assertion is a replayable
/// bearer credential.
pub const CCA_DEFAULT_LIFETIME_SECS: u64 = 60;

/// Build a signed Client Credentials Assertion (TS 33.501 §13.3.8.2).
///
/// The CCA is how an NF proves its identity to the NRF's access-token endpoint
/// when the NRF cannot see a mutually-authenticated client certificate — for
/// example when an SCP terminates TLS, or on a deployment where the NRF's
/// listener does not surface the peer certificate. Without it the endpoint has
/// nothing to authenticate and can only trust a self-asserted `nfInstanceId`,
/// which is issue #64 gaps 1 and 2.
///
/// Claims are exactly what the receiving NRF validates: `sub` and `iss` are the
/// asserting NF's own instance ID (the assertion is self-issued), `aud` is the
/// receiving NF's *type* (`"NRF"` for the token endpoint), plus `iat` and `exp`.
/// The signature is ES256 over `base64url(header) "." base64url(payload)`
/// (RFC 7515 §5.2), with the fixed 64-byte `r||s` form of RFC 7518 §3.4.
///
/// # `x5c` (issue #393)
///
/// §13.3.8.2 is unconditional about the certificate reference:
///
/// > The signed CCA shall include one of the following fields: the X.509 URL
/// > (x5u) […] or the X.509 Certificate Chain (x5c) […]
///
/// (`6g_docs/specs/33501-k20.txt:14370-14380`). `chain` supplies the `x5c` arm:
/// the DER certificates of the chain that certifies `key`, leaf first. It is
/// emitted per RFC 7515 §4.1.6 — a JSON array of **standard** base64 (NOT
/// base64url, and this is the one place in the JOSE header where that is true).
///
/// Passing an empty chain omits `x5c` and reproduces the pre-#393 header
/// byte-for-byte, which is the no-PKI path: the NRF then falls back to its
/// `cca_trusted_keys` store. That is a documented deviation from §13.3.8.2, kept
/// because a deployment with no PKI is a real deployment (§13.3.8.1 at
/// `:14342` notes the CCA already depends on cross-certification to cross a PLMN
/// boundary) and because removing it would regress issue #187's overlay.
///
/// The certificate must certify **this** `key` and carry the NF Instance ID in a
/// URI SubjectAltName as `urn:uuid:<id>` (TS 33.310 `33310-j50.txt:734`), because
/// the receiving NRF verifies the JWS against the leaf's public key and compares
/// that SAN to `sub` (§13.3.8.3's last bullet). A chain over some *other* key —
/// the NF's TLS certificate, say — would assert a binding that does not exist.
pub fn mint_cca(
    key: &p256::ecdsa::SigningKey,
    nf_instance_id: &str,
    audience: &str,
    now: u64,
    lifetime_secs: u64,
    chain: &[Vec<u8>],
) -> String {
    sign_cca(
        key,
        nf_instance_id,
        audience.into(),
        now,
        lifetime_secs,
        chain,
    )
}

/// The CCA of a request whose producer an SCP is to find: for the NRF, which the SCP asks for
/// the token, and for the producer (TS 33.501 §13.4.1.3.2).
pub(crate) fn mint_delegation_cca(
    key: &p256::ecdsa::SigningKey,
    nf_instance_id: &str,
    producer: NfType,
    chain: &[Vec<u8>],
) -> String {
    let audiences = serde_json::json!([NfType::Nrf.to_str(), producer.to_str()]);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let lifetime = CCA_DEFAULT_LIFETIME_SECS;
    sign_cca(key, nf_instance_id, audiences, now, lifetime, chain)
}

/// `audience` is a string or an array of them (RFC 7519 §4.1.3).
fn sign_cca(
    key: &p256::ecdsa::SigningKey,
    nf_instance_id: &str,
    audience: serde_json::Value,
    now: u64,
    lifetime_secs: u64,
    chain: &[Vec<u8>],
) -> String {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    use p256::ecdsa::{signature::Signer, Signature};

    // Built rather than a fixed literal (issue #393 criterion 1) so `x5c` can be
    // carried. With no chain the bytes are identical to the former literal:
    // `serde_json` preserves insertion order for a `json!` object (no
    // `preserve_order` feature is needed for a literal map) and emits no spaces.
    let header_json = if chain.is_empty() {
        serde_json::json!({"alg": "ES256", "typ": "JWT"})
    } else {
        serde_json::json!({
            "alg": "ES256",
            "typ": "JWT",
            // RFC 7515 §4.1.6: `x5c` is an array of base64-encoded (Section 4 of
            // RFC 4648 — i.e. STANDARD base64 WITH padding, not base64url) DER
            // certificates, the signing certificate first.
            "x5c": chain
                .iter()
                .map(|der| serde_json::Value::String(
                    base64::engine::general_purpose::STANDARD.encode(der)
                ))
                .collect::<Vec<_>>(),
        })
    };
    let header = URL_SAFE_NO_PAD.encode(header_json.to_string().as_bytes());
    let claims = serde_json::json!({
        "sub": nf_instance_id,
        "iss": nf_instance_id,
        "aud": audience,
        "iat": now,
        "exp": now.saturating_add(lifetime_secs),
    });
    let payload = URL_SAFE_NO_PAD.encode(claims.to_string().as_bytes());
    let signing_input = format!("{header}.{payload}");
    let signature: Signature = key.sign(signing_input.as_bytes());
    format!(
        "{signing_input}.{}",
        URL_SAFE_NO_PAD.encode(signature.to_bytes())
    )
}

/// Environment variable naming the PEM file holding the certificate chain that
/// certifies this NF's CCA signing key (issue #393), leaf first. Emitted as
/// `x5c` in every CCA this NF mints (TS 33.501 §13.3.8.2).
///
/// **This is NOT the NF's TLS certificate.** [`TlsPaths::CERT_ENV`]
/// certifies the TLS key pair; the CCA is signed with the separate ES256 key at
/// [`CCA_SIGNING_KEY_FILE_ENV`]. A chain over the TLS key would assert a binding
/// that does not exist — the NRF validates the chain and then verifies the JWS
/// against the leaf's public key, so the two must be the same key.
///
/// The certificate must also carry this NF's `nfInstanceId` in a URI
/// SubjectAltName as `urn:uuid:<id>` (TS 33.310 `33310-j50.txt:734`), or the NRF's
/// §13.3.8.3 binding check has nothing to compare against and refuses the
/// assertion.
///
/// Unset ⇒ no `x5c` is emitted and the NRF falls back to its `cca_trusted_keys`
/// store, which is the no-PKI path.
///
/// [`TlsPaths::CERT_ENV`]: crate::security::TlsPaths::CERT_ENV
pub const CCA_CERT_CHAIN_FILE_ENV: &str = "NEXTGCORE_SBI_CCA_CERT_FILE";

/// Process-wide CCA certificate chain, resolved once from
/// [`CCA_CERT_CHAIN_FILE_ENV`]. `Some(vec![])` is cached for "configured but
/// unusable" as well as "not configured", so a broken file is not re-read on
/// every token request.
static CCA_CHAIN_FROM_ENV: OnceLock<Arc<Vec<Vec<u8>>>> = OnceLock::new();

/// Test-only override of the process-wide CCA certificate chain. Production
/// resolves [`CCA_CERT_CHAIN_FILE_ENV`] instead; a test needs to inject a chain
/// it just generated, without writing a PEM file and mutating the environment
/// (which is process-global and therefore racy across the test binary).
#[cfg(test)]
pub(crate) static CCA_CHAIN_OVERRIDE: std::sync::RwLock<Option<Arc<Vec<Vec<u8>>>>> =
    std::sync::RwLock::new(None);

/// Serialises the tests that mutate [`CCA_CHAIN_OVERRIDE`].
///
/// Declared HERE, at module scope beside the global it protects, and NOT inside
/// `mod tests` — the #308 lesson: a lock inside a test submodule is unreachable
/// from a sibling module, so a reader in another module could never take it. Any
/// future test elsewhere that constructs an `OAuth2Client` and asserts something
/// about its `x5c` needs this same guard.
///
/// A `std` mutex rather than a `tokio` one because no guarded test awaits while
/// holding it (they only build clients and read the resolver), so
/// `clippy::await_holding_lock` does not apply. Poison is tolerated: a panicking
/// guarded test must not wedge every later one.
#[cfg(test)]
pub(crate) static CCA_CHAIN_GUARD: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Take [`CCA_CHAIN_GUARD`] and clear any override a previously-panicked guarded
/// test leaked, so each test starts from the shipped (env-driven) baseline.
#[cfg(test)]
pub(crate) fn lock_cca_chain() -> std::sync::MutexGuard<'static, ()> {
    let g = CCA_CHAIN_GUARD
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Ok(mut o) = CCA_CHAIN_OVERRIDE.write() {
        *o = None;
    }
    g
}

/// Load the DER certificates of a PEM chain, leaf first.
///
/// Rejects an empty file: a chain file that parses to zero certificates is a
/// misconfiguration, and returning `Ok(vec![])` would silently degrade the NF to
/// the no-`x5c` path — the "configured but not working" state that is hardest to
/// diagnose from the far end, where it shows up as a bare `invalid_client`.
pub fn load_cca_cert_chain(path: &std::path::Path) -> SbiResult<Vec<Vec<u8>>> {
    let chain = crate::tls::load_certs(&path.display().to_string())?;
    if chain.is_empty() {
        return Err(SbiError::ClientError(format!(
            "CCA certificate chain {} holds no certificates; an NF with this set but empty \
             would silently mint CCAs with no x5c (TS 33.501 §13.3.8.2)",
            path.display()
        )));
    }
    Ok(chain.into_iter().map(|c| c.as_ref().to_vec()).collect())
}

/// Resolve this NF's CCA certificate chain: the test override first, then
/// [`CCA_CERT_CHAIN_FILE_ENV`], else empty (no `x5c` emitted).
///
/// An unusable chain file is logged once and treated as absent rather than
/// fatal — the NF still runs and still authenticates via the trust-store path,
/// and the log names the consequence so the operator is not left reading an
/// `invalid_client` from the NRF with no local signal.
pub fn cca_cert_chain_default() -> Arc<Vec<Vec<u8>>> {
    #[cfg(test)]
    if let Ok(guard) = CCA_CHAIN_OVERRIDE.read() {
        if let Some(chain) = guard.as_ref() {
            return chain.clone();
        }
    }
    CCA_CHAIN_FROM_ENV
        .get_or_init(|| {
            let Ok(path) = std::env::var(CCA_CERT_CHAIN_FILE_ENV) else {
                return Arc::new(Vec::new());
            };
            match load_cca_cert_chain(std::path::Path::new(&path)) {
                Ok(chain) => {
                    log::info!(
                        "CCA certificate chain loaded from {path} ({} certificate(s)); CCAs will \
                         carry x5c (TS 33.501 §13.3.8.2)",
                        chain.len()
                    );
                    Arc::new(chain)
                }
                Err(e) => {
                    log::error!(
                        "CCA certificate chain {path} is unusable: {e}. CCAs will carry NO x5c, \
                         so an NRF that requires the certificate binding (TS 33.501 §13.3.8.3) \
                         will refuse this NF invalid_client."
                    );
                    Arc::new(Vec::new())
                }
            }
        })
        .clone()
}

/// Environment variable naming the file that holds this NF's ES256 CCA signing
/// key. Generated on first use if absent (see [`load_or_create_es256_key`]).
///
/// Resolved process-wide so a deployment gains client authentication without
/// touching any of the 16 `OAuth2Client::new` construction sites — the same
/// reasoning as the shared `--kill` helper: a knob duplicated per daemon stays
/// wrong in every one of them at once. Register the corresponding PUBLIC key
/// with the NRF under `nrf.sbi.oauth2.cca_trusted_keys`, keyed by this NF's
/// `nfInstanceId`, or the NRF cannot verify the assertion.
pub const CCA_SIGNING_KEY_FILE_ENV: &str = "NEXTGCORE_SBI_CCA_SIGNING_KEY_FILE";

/// Process-wide CCA signing key state: whether a programmatic override is in
/// force, and if so what it is.
enum CcaKeyOverride {
    /// No override — resolve [`CCA_SIGNING_KEY_FILE_ENV`].
    Unset,
    /// Explicitly no key: send token requests without a CCA even if the env var
    /// is set. Used by tests that assert the unauthenticated path.
    Disabled,
    /// Use this key.
    Key(Arc<p256::ecdsa::SigningKey>),
}

static CCA_KEY_OVERRIDE: std::sync::RwLock<CcaKeyOverride> =
    std::sync::RwLock::new(CcaKeyOverride::Unset);

/// Env-resolved key, computed at most once per process.
static CCA_KEY_FROM_ENV: OnceLock<Option<Arc<p256::ecdsa::SigningKey>>> = OnceLock::new();

/// Set the process-wide CCA signing key, overriding
/// [`CCA_SIGNING_KEY_FILE_ENV`]. Every subsequently-constructed
/// [`OAuth2Client`] signs its access-token requests with it.
pub fn set_cca_signing_key(key: Arc<p256::ecdsa::SigningKey>) {
    if let Ok(mut guard) = CCA_KEY_OVERRIDE.write() {
        *guard = CcaKeyOverride::Key(key);
    }
}

/// Force the process-wide CCA signing key OFF, so token requests carry no
/// assertion even when [`CCA_SIGNING_KEY_FILE_ENV`] is set.
pub fn disable_cca_signing_key() {
    if let Ok(mut guard) = CCA_KEY_OVERRIDE.write() {
        *guard = CcaKeyOverride::Disabled;
    }
}

/// Clear a programmatic override, restoring env-var-driven resolution.
pub fn reset_cca_signing_key() {
    if let Ok(mut guard) = CCA_KEY_OVERRIDE.write() {
        *guard = CcaKeyOverride::Unset;
    }
}

/// Resolve this NF's CCA signing key: the programmatic override first, then
/// [`CCA_SIGNING_KEY_FILE_ENV`], else `None` (no assertion is sent).
///
/// An unusable key file logs an `error!` naming the consequence and resolves to
/// `None` rather than aborting a request path that cannot report it; the NRF
/// then rejects the token request with `invalid_client` under its default
/// policy, so the misconfiguration is loud in both logs. Call
/// [`init_cca_signing_key_from_env`] at startup to fail fast instead.
pub fn cca_signing_key_default() -> Option<Arc<p256::ecdsa::SigningKey>> {
    if let Ok(guard) = CCA_KEY_OVERRIDE.read() {
        match &*guard {
            CcaKeyOverride::Disabled => return None,
            CcaKeyOverride::Key(k) => return Some(k.clone()),
            CcaKeyOverride::Unset => {}
        }
    }
    CCA_KEY_FROM_ENV
        .get_or_init(|| {
            let path = std::env::var(CCA_SIGNING_KEY_FILE_ENV).ok()?;
            let path = path.trim();
            if path.is_empty() {
                return None;
            }
            match load_or_create_es256_key(std::path::Path::new(path)) {
                Ok(key) => {
                    log::info!("CCA signing key loaded from {path}");
                    Some(Arc::new(key))
                }
                Err(e) => {
                    log::error!(
                        "CCA signing key {path} is unusable: {e}. Access-token requests will \
                         be sent WITHOUT client authentication, and an NRF running its \
                         default policy will reject them with invalid_client."
                    );
                    None
                }
            }
        })
        .clone()
}

/// Resolve [`CCA_SIGNING_KEY_FILE_ENV`] eagerly so a misconfigured key file
/// fails at startup rather than at the first token request. Returns whether a
/// key is now configured.
pub fn init_cca_signing_key_from_env() -> SbiResult<bool> {
    let Ok(path) = std::env::var(CCA_SIGNING_KEY_FILE_ENV) else {
        return Ok(false);
    };
    let path = path.trim().to_string();
    if path.is_empty() {
        return Ok(false);
    }
    let key = load_or_create_es256_key(std::path::Path::new(&path))?;
    set_cca_signing_key(Arc::new(key));
    log::info!("CCA signing key loaded from {path}");
    Ok(true)
}

/// Why an NRF refused an access token request, read from its answer. A text that is
/// none of the known codes is [`Self::Unknown`] and is not kept (#2626).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenRefusalCode {
    /// `invalid_request` (RFC 6749 §5.2, TS 29.510 AccessTokenErr), as the next five.
    InvalidRequest,
    /// `invalid_client`
    InvalidClient,
    /// `invalid_grant`
    InvalidGrant,
    /// `unauthorized_client`
    UnauthorizedClient,
    /// `unsupported_grant_type`
    UnsupportedGrantType,
    /// `invalid_scope`
    InvalidScope,
    /// `MISSING_PARAMETER`: the request lacked information on the requester. The SCP
    /// answers it with 400 (TS 29.500 §6.10.11.2.2).
    MissingParameter,
    /// `MISSING_BODY`: the ProblemDetails cause of nextgcore's NRF for an empty
    /// request.
    MissingBody,
    /// Another code or cause.
    Unknown,
    /// The answer names neither.
    Absent,
}

impl TokenRefusalCode {
    const KNOWN: [Self; 8] = [
        Self::InvalidRequest,
        Self::InvalidClient,
        Self::InvalidGrant,
        Self::UnauthorizedClient,
        Self::UnsupportedGrantType,
        Self::InvalidScope,
        Self::MissingParameter,
        Self::MissingBody,
    ];

    /// The code as the NRF writes it, or a note that there is none to show.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InvalidRequest => "invalid_request",
            Self::InvalidClient => "invalid_client",
            Self::InvalidGrant => "invalid_grant",
            Self::UnauthorizedClient => "unauthorized_client",
            Self::UnsupportedGrantType => "unsupported_grant_type",
            Self::InvalidScope => "invalid_scope",
            Self::MissingParameter => "MISSING_PARAMETER",
            Self::MissingBody => "MISSING_BODY",
            Self::Unknown => "(unknown code)",
            Self::Absent => "(no error code)",
        }
    }

    /// The code in a refusal's body: the `error` of an AccessTokenErr or the `cause`
    /// of a ProblemDetails. No other member is looked at.
    fn from_answer(body: &[u8]) -> Self {
        let answer: serde_json::Value = serde_json::from_slice(body).unwrap_or_default();
        let named: Vec<&serde_json::Value> = ["error", "cause"]
            .iter()
            .filter_map(|member| answer.get(member))
            .collect();
        if named.is_empty() {
            return Self::Absent;
        }
        Self::KNOWN
            .into_iter()
            .find(|code| named.iter().any(|v| v.as_str() == Some(code.as_str())))
            .unwrap_or(Self::Unknown)
    }
}

impl std::fmt::Display for TokenRefusalCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// `Some("<redacted>")` if there is a secret, for a `Debug` implementation.
fn redacted(secret: &Option<String>) -> Option<&'static str> {
    secret.as_ref().map(|_| "<redacted>")
}

/// OAuth2 access token response per RFC 6749 Section 4.4.3 and 3GPP TS 29.510.
#[derive(Clone, Serialize, Deserialize)]
pub struct AccessTokenResponse {
    /// The access token (JWT in 5G SBA)
    pub access_token: String,
    /// Token type, always "Bearer"
    pub token_type: String,
    /// Lifetime of the token in seconds
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_in: Option<u64>,
    /// Scope granted (space-delimited NF service names)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
}

/// The NRF's text, the token among it, is not shown.
impl std::fmt::Debug for AccessTokenResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccessTokenResponse")
            .field("expires_in", &self.expires_in)
            .finish_non_exhaustive()
    }
}

/// OAuth2 access token request per RFC 6749 Section 4.4.2 and 3GPP TS 29.510.
#[derive(Clone, Serialize, Deserialize)]
pub struct AccessTokenRequest {
    /// Grant type: must be "client_credentials"
    pub grant_type: String,
    /// NF Instance ID of the NF service consumer
    #[serde(rename = "nfInstanceId")]
    pub nf_instance_id: String,
    /// NF type of the NF service consumer
    #[serde(rename = "nfType")]
    pub nf_type: NfType,
    /// NF type of the target NF service producer
    #[serde(rename = "targetNfType")]
    pub target_nf_type: NfType,
    /// Requested scope (space-delimited NF service names)
    pub scope: String,
    /// Target NF Instance ID (optional)
    #[serde(rename = "targetNfInstanceId", skip_serializing_if = "Option::is_none")]
    pub target_nf_instance_id: Option<String>,
    /// The PLMN that the consumer asks for (see [`TokenPlmns`])
    #[serde(
        rename = "requesterPlmn",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub requester_plmn: Option<PlmnId>,
    /// The PLMN of the producer, when it is another one than the consumer's
    #[serde(
        rename = "targetPlmn",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub target_plmn: Option<PlmnId>,
    /// Client Credentials Assertion (TS 33.501 §13.3.8, TS 29.510 §6.7.5): a
    /// self-issued, ES256-signed JWT proving the requester really is
    /// `nf_instance_id`. Absent by default; populated by [`OAuth2Client`] when a
    /// CCA signing key is configured (see [`CCA_SIGNING_KEY_FILE_ENV`]).
    ///
    /// Without it the NRF has nothing to authenticate and can only trust a
    /// self-asserted `nfInstanceId` — issue #64 gaps 1 and 2 — so an NRF running
    /// its default policy rejects such a request with `invalid_client`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cca: Option<String>,
}

impl std::fmt::Debug for AccessTokenRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccessTokenRequest")
            .field("grant_type", &self.grant_type)
            .field("nf_instance_id", &self.nf_instance_id)
            .field("nf_type", &self.nf_type)
            .field("target_nf_type", &self.target_nf_type)
            .field("scope", &self.scope)
            .field("target_nf_instance_id", &self.target_nf_instance_id)
            .field("requester_plmn", &self.requester_plmn)
            .field("target_plmn", &self.target_plmn)
            .field("cca", &redacted(&self.cca))
            .finish()
    }
}

impl AccessTokenRequest {
    /// Create a new access token request for the given consumer/producer pair.
    pub fn new(
        nf_instance_id: impl Into<String>,
        nf_type: NfType,
        target_nf_type: NfType,
        scope: impl Into<String>,
    ) -> Self {
        Self {
            grant_type: "client_credentials".to_string(),
            nf_instance_id: nf_instance_id.into(),
            nf_type,
            target_nf_type,
            scope: scope.into(),
            target_nf_instance_id: None,
            requester_plmn: None,
            target_plmn: None,
            cca: None,
        }
    }

    /// Set the target NF instance ID.
    pub fn with_target_nf_instance_id(mut self, id: impl Into<String>) -> Self {
        self.target_nf_instance_id = Some(id.into());
        self
    }

    /// Attach a Client Credentials Assertion (TS 33.501 §13.3.8). Build one with
    /// [`mint_cca`].
    pub fn with_cca(mut self, cca: impl Into<String>) -> Self {
        self.cca = Some(cca.into());
        self
    }

    /// Encode the request as `application/x-www-form-urlencoded` body.
    pub fn to_form_body(&self) -> String {
        let mut parts = vec![
            format!("grant_type={}", url_encode(&self.grant_type)),
            format!("nfInstanceId={}", url_encode(&self.nf_instance_id)),
            format!("nfType={}", url_encode(self.nf_type.to_str())),
            format!("targetNfType={}", url_encode(self.target_nf_type.to_str())),
            format!("scope={}", url_encode(&self.scope)),
        ];
        if let Some(ref id) = self.target_nf_instance_id {
            parts.push(format!("targetNfInstanceId={}", url_encode(id)));
        }
        // TS 29.510 §6.3.5.2.2: a structured parameter is JSON in the form.
        for (name, plmn) in [
            ("requesterPlmn", &self.requester_plmn),
            ("targetPlmn", &self.target_plmn),
        ] {
            if let Some(json) = plmn.as_ref().and_then(|p| serde_json::to_string(p).ok()) {
                parts.push(format!("{name}={}", url_encode(&json)));
            }
        }
        // TS 29.510 §6.7.5: the CCA travels in the token request. It is a JWT —
        // base64url plus two `.` separators, all form-safe — but it is
        // percent-encoded like every other value so the encoding is uniform.
        if let Some(ref cca) = self.cca {
            parts.push(format!("cca={}", url_encode(cca)));
        }
        parts.join("&")
    }
}

/// OAuth2 error response per RFC 6749 Section 5.2.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessTokenError {
    /// Error code
    pub error: String,
    /// Human-readable description
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_description: Option<String>,
    /// URI for more information
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_uri: Option<String>,
}

/// A cached token with expiry tracking.
#[derive(Debug, Clone)]
struct CachedToken {
    response: AccessTokenResponse,
    obtained_at: Instant,
}

impl CachedToken {
    fn is_expired(&self) -> bool {
        let expires_in = self.response.expires_in.unwrap_or(3600);
        // Refresh 30 seconds before actual expiry to avoid race conditions
        let margin = Duration::from_secs(30);
        let lifetime = Duration::from_secs(expires_in).saturating_sub(margin);
        self.obtained_at.elapsed() >= lifetime
    }
}

/// The PLMNs that a token request names (TS 29.510 Table 6.3.5.2.2-1): both for a service
/// request from one PLMN into another (`requesterPlmn` and `targetPlmn`: "shall be included
/// when the NF service consumer in one PLMN requests a service access authorization for an NF
/// service producer from a different PLMN"), and `requesterPlmn` alone for a consumer that
/// serves several.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TokenPlmns {
    /// The consumer's PLMN, on behalf of which the requests are sent, if it is known.
    requester: Option<PlmnId>,
    /// The producer's PLMN, if it is another one.
    target: Option<PlmnId>,
}

impl TokenPlmns {
    /// The PLMNs of a request from `requester` to `target`. `None` inside one PLMN.
    pub fn between(requester: Option<PlmnId>, target: PlmnId) -> Option<Self> {
        (requester.as_ref() != Some(&target)).then_some(Self {
            requester,
            target: Some(target),
        })
    }

    /// Inside one network whose NF serves more than one PLMN ID: "the PLMN ID on behalf of
    /// which service requests using the requested access token will be sent".
    pub fn on_behalf_of(requester: PlmnId) -> Self {
        Self {
            requester: Some(requester),
            target: None,
        }
    }
}

/// The NF on whose behalf an access token is requested.
///
/// For an ordinary NF this is always itself, and [`OAuth2Client::get_token`]
/// supplies it implicitly. It is a distinct concept only on the SCP's Model D
/// delegated path (TS 33.501 §13.4.1.3.2), where the SCP requests a token *for
/// the NF Service Consumer that sent the request* — so the token's subject and
/// `nfType` must be the consumer's, not the SCP's.
#[derive(Clone, PartialEq, Eq)]
pub struct TokenConsumer {
    /// `nfInstanceId` asserted in the token request.
    pub nf_instance_id: String,
    /// `nfType` asserted in the token request.
    pub nf_type: NfType,
    /// The consumer's OWN Client Credentials Assertion, when it supplied one
    /// (conveyed to the SCP in `3gpp-Sbi-Client-Credentials`).
    ///
    /// This field is what makes asserting somebody else's identity legitimate:
    /// the NRF verifies the assertion against the **consumer's** registered
    /// key, so the `nfInstanceId` in the body is attested by the party it names.
    /// Signing that body with our own key instead would produce a CCA whose
    /// `sub` disagrees with the body, which a conformant NRF rejects — see
    /// [`OAuth2Client::request_token_on_behalf_of`].
    pub cca: Option<String>,
    /// The consumer's own client certificate, as an `x-forwarded-client-cert`
    /// value, when the requesting SCP verified it on the consumer's connection.
    /// Sent with the token request; an NRF believes it only from a TLS terminator
    /// it trusts. Never a value the consumer sent.
    pub forwarded_cert: Option<String>,
    /// The PLMNs that the token request names, see [`TokenPlmns`].
    pub plmns: Option<TokenPlmns>,
}

impl std::fmt::Debug for TokenConsumer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenConsumer")
            .field("nf_instance_id", &self.nf_instance_id)
            .field("nf_type", &self.nf_type)
            .field("cca", &redacted(&self.cca))
            .field("forwarded_cert", &redacted(&self.forwarded_cert))
            .field("plmns", &self.plmns)
            .finish()
    }
}

impl TokenConsumer {
    /// A consumer identified by instance id and type, with no assertion.
    pub fn new(nf_instance_id: impl Into<String>, nf_type: NfType) -> Self {
        Self {
            nf_instance_id: nf_instance_id.into(),
            nf_type,
            cca: None,
            forwarded_cert: None,
            plmns: None,
        }
    }

    /// Attach the consumer's own CCA (TS 29.500 `3gpp-Sbi-Client-Credentials`).
    pub fn with_cca(mut self, cca: impl Into<String>) -> Self {
        self.cca = Some(cca.into());
        self
    }

    /// Attach the consumer's certificate, see [`Self::forwarded_cert`].
    pub fn with_forwarded_cert(mut self, forwarded_cert: Option<String>) -> Self {
        self.forwarded_cert = forwarded_cert;
        self
    }

    /// Name these PLMNs in the token request. `None`: the consumer has one PLMN, and the
    /// producer is in it.
    pub fn with_plmns(mut self, plmns: Option<TokenPlmns>) -> Self {
        self.plmns = plmns;
        self
    }

    /// The consumer part of a token's cache key: the instance ID, a UUID without
    /// regard to case, the NF type the token was requested for, and the PLMNs that the
    /// request names: the producers and the claims of that token are others.
    fn cache_key(&self) -> String {
        let mut key = format!(
            "{}\u{1f}{}",
            self.nf_instance_id.trim().to_ascii_lowercase(),
            self.nf_type.to_str()
        );
        if let Some(TokenPlmns { requester, target }) = &self.plmns {
            let digits = |digits: &[u8]| -> String {
                digits.iter().map(|d| char::from(b'0' + d % 10)).collect()
            };
            for plmn in [requester.as_ref(), target.as_ref()] {
                key.push('\u{1f}');
                if let Some(plmn) = plmn {
                    key += &format!("{}-{}", digits(&plmn.mcc), digits(&plmn.mnc));
                }
            }
        }
        key
    }
}

/// Cache key for tokens: (consumer, target_nf_type_str, target_nf_instance_id,
/// scope). The consumer is [`TokenConsumer::cache_key`]; in
/// [`OAuth2Client::get_token_for_instance`], which only asks for this NF itself,
/// it is the plain instance ID.
///
/// The target instance is `None` for a token issued for every NF of the target
/// type. A token issued for one instance has that instance as its audience, so
/// the two are never served for each other.
///
/// The consumer component exists so a token minted for one consumer is never
/// replayed for another (nextgcore #101 criterion 4). For an ordinary NF the
/// consumer is always itself, so the key gains a constant component and caching
/// behaves exactly as it did before — a behaviour-preserving generalisation.
type CacheKey = (String, String, Option<String>, String);

/// OAuth2 token cache with automatic expiry.
///
/// Caches access tokens keyed by consumer, target (type and instance) and scope, so
/// repeated requests to the same service reuse the token until it expires.
pub struct TokenCache {
    tokens: RwLock<HashMap<CacheKey, CachedToken>>,
}

impl TokenCache {
    pub fn new() -> Self {
        Self {
            tokens: RwLock::new(HashMap::new()),
        }
    }

    fn key(consumer_id: &str, target_nf_type: NfType, scope: &str) -> CacheKey {
        Self::instance_key(consumer_id, target_nf_type, None, scope)
    }

    fn instance_key(
        consumer_id: &str,
        target_nf_type: NfType,
        target_nf_instance_id: Option<&str>,
        scope: &str,
    ) -> CacheKey {
        (
            consumer_id.to_string(),
            target_nf_type.to_str().to_string(),
            // A UUID, compared without case (TS 29.571 `NfInstanceId`).
            target_nf_instance_id.map(str::to_ascii_lowercase),
            scope.to_string(),
        )
    }

    /// The non-expired token held under `key`.
    async fn lookup(&self, key: &CacheKey) -> Option<AccessTokenResponse> {
        let tokens = self.tokens.read().await;
        tokens
            .get(key)
            .filter(|cached| !cached.is_expired())
            .map(|cached| cached.response.clone())
    }

    /// Hold `response` under `key`.
    async fn store(&self, key: CacheKey, response: AccessTokenResponse) {
        let cached = CachedToken {
            response,
            obtained_at: Instant::now(),
        };
        self.tokens.write().await.insert(key, cached);
    }

    /// Retrieve a non-expired cached token for the given key.
    pub async fn get(
        &self,
        consumer_id: &str,
        target_nf_type: NfType,
        scope: &str,
    ) -> Option<AccessTokenResponse> {
        self.lookup(&Self::key(consumer_id, target_nf_type, scope))
            .await
    }

    /// Store a token in the cache.
    pub async fn put(
        &self,
        consumer_id: &str,
        target_nf_type: NfType,
        scope: &str,
        response: AccessTokenResponse,
    ) {
        self.store(Self::key(consumer_id, target_nf_type, scope), response)
            .await;
    }

    /// Drop one consumer's token for one target/scope, leaving every other
    /// consumer's tokens intact. Used when a producer refuses a token: the
    /// refusal concerns that consumer, so evicting the whole cache would make
    /// one consumer's rejection re-mint tokens for all of them.
    pub async fn invalidate(&self, consumer_id: &str, target_nf_type: NfType, scope: &str) {
        let key = Self::key(consumer_id, target_nf_type, scope);
        let mut tokens = self.tokens.write().await;
        tokens.remove(&key);
    }

    /// #1676 (review m1): drop the token for one consumer, target and scope only
    /// while it is still `rejected`, the token a producer refused. Two requests
    /// refused concurrently then evict the refused token once: the second finds the
    /// fresh token the first one fetched, and keeps it. Returns whether it evicted.
    pub async fn invalidate_if(
        &self,
        consumer_id: &str,
        target_nf_type: NfType,
        scope: &str,
        rejected: &str,
    ) -> bool {
        let key = Self::key(consumer_id, target_nf_type, scope);
        let mut tokens = self.tokens.write().await;
        let held = tokens
            .get(&key)
            .is_some_and(|t| t.response.access_token == rejected);
        if held {
            tokens.remove(&key);
        }
        held
    }

    /// Remove expired entries from the cache.
    pub async fn purge_expired(&self) {
        let mut tokens = self.tokens.write().await;
        tokens.retain(|_, v| !v.is_expired());
    }

    /// Clear all cached tokens.
    pub async fn clear(&self) {
        let mut tokens = self.tokens.write().await;
        tokens.clear();
    }
}

impl Default for TokenCache {
    fn default() -> Self {
        Self::new()
    }
}

/// Validate that an access token response looks well-formed.
pub fn validate_token_response(response: &AccessTokenResponse) -> SbiResult<()> {
    if response.access_token.is_empty() {
        return Err(SbiError::AuthorizationFailed(
            "Empty access token in response".into(),
        ));
    }
    if !response.token_type.eq_ignore_ascii_case("bearer") {
        return Err(SbiError::AuthorizationFailed(
            "Unsupported token type (not Bearer)".into(),
        ));
    }
    Ok(())
}

/// Decode the three-part structure of a JWT access token.
/// Returns (header, payload, signature) as raw bytes.
/// This only checks structure — call [`verify_access_token`] (or
/// [`verify_access_token_with_jwks`]) to cryptographically verify the signature.
pub fn decode_jwt_parts(token: &str) -> SbiResult<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;

    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return Err(SbiError::AuthorizationFailed(
            "Access token is not a valid JWT (expected 3 dot-separated parts)".into(),
        ));
    }

    let header = URL_SAFE_NO_PAD
        .decode(parts[0])
        .map_err(|e| SbiError::AuthorizationFailed(format!("Invalid JWT header: {e}")))?;
    let payload = URL_SAFE_NO_PAD
        .decode(parts[1])
        .map_err(|e| SbiError::AuthorizationFailed(format!("Invalid JWT payload: {e}")))?;
    let signature = URL_SAFE_NO_PAD
        .decode(parts[2])
        .map_err(|e| SbiError::AuthorizationFailed(format!("Invalid JWT signature: {e}")))?;

    Ok((header, payload, signature))
}

/// JWT claims expected in a 5G SBA access token (3GPP TS 29.510 Section 6.3.5.2.4).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessTokenClaims {
    /// Issuer (NRF NF Instance ID)
    pub iss: String,
    /// Subject (NF Instance ID of the NF service consumer)
    pub sub: String,
    /// Audience (NF type or NF Instance ID of the NF service producer)
    pub aud: serde_json::Value,
    /// Scope (space-delimited service names)
    pub scope: String,
    /// Expiration time (seconds since epoch)
    pub exp: u64,
    /// What the token says of the producer.
    #[serde(flatten)]
    pub producer: crate::producer_claims::ProducerClaims,
}

/// Parses a single ES256 JWK (`kty=EC, crv=P-256`) into a P-256 verifying key.
pub fn parse_es256_jwk(jwk: &serde_json::Value) -> SbiResult<p256::ecdsa::VerifyingKey> {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;

    let err = |m: String| SbiError::AuthorizationFailed(format!("Invalid ES256 JWK: {m}"));
    if jwk.get("kty").and_then(|v| v.as_str()) != Some("EC")
        || jwk.get("crv").and_then(|v| v.as_str()) != Some("P-256")
    {
        return Err(err("expected kty=EC, crv=P-256".into()));
    }
    let x_b64 = jwk
        .get("x")
        .and_then(|v| v.as_str())
        .ok_or_else(|| err("missing x".into()))?;
    let y_b64 = jwk
        .get("y")
        .and_then(|v| v.as_str())
        .ok_or_else(|| err("missing y".into()))?;
    let x = URL_SAFE_NO_PAD
        .decode(x_b64)
        .map_err(|e| err(format!("x: {e}")))?;
    let y = URL_SAFE_NO_PAD
        .decode(y_b64)
        .map_err(|e| err(format!("y: {e}")))?;
    if x.len() != 32 || y.len() != 32 {
        return Err(err("x/y must each be 32 bytes".into()));
    }
    let point = p256::EncodedPoint::from_affine_coordinates(
        p256::FieldBytes::from_slice(&x),
        p256::FieldBytes::from_slice(&y),
        false,
    );
    p256::ecdsa::VerifyingKey::from_encoded_point(&point)
        .map_err(|e| err(format!("not a valid public key: {e}")))
}

/// Verifies an ES256 access token against a public key and returns its claims.
///
/// Checks: `alg=ES256`, the ECDSA signature over `header.payload`, and that the
/// token has not expired (`exp`). This is the verification that was previously
/// missing — [`decode_jwt_parts`] only checks structure.
pub fn verify_access_token(
    token: &str,
    key: &p256::ecdsa::VerifyingKey,
) -> SbiResult<AccessTokenClaims> {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    use p256::ecdsa::signature::Verifier;

    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return Err(SbiError::AuthorizationFailed(
            "Access token is not a valid JWT".into(),
        ));
    }

    let header_bytes = URL_SAFE_NO_PAD
        .decode(parts[0])
        .map_err(|e| SbiError::AuthorizationFailed(format!("Invalid JWT header: {e}")))?;
    let header: serde_json::Value = serde_json::from_slice(&header_bytes)
        .map_err(|e| SbiError::AuthorizationFailed(format!("Invalid JWT header JSON: {e}")))?;
    if header.get("alg").and_then(|v| v.as_str()) != Some("ES256") {
        return Err(SbiError::AuthorizationFailed(
            "token alg is not ES256".into(),
        ));
    }

    let sig_bytes = URL_SAFE_NO_PAD
        .decode(parts[2])
        .map_err(|e| SbiError::AuthorizationFailed(format!("Invalid JWT signature: {e}")))?;
    let signature = p256::ecdsa::Signature::from_slice(&sig_bytes)
        .map_err(|e| SbiError::AuthorizationFailed(format!("Malformed ES256 signature: {e}")))?;
    let signing_input = format!("{}.{}", parts[0], parts[1]);
    key.verify(signing_input.as_bytes(), &signature)
        .map_err(|_| SbiError::AuthorizationFailed("token signature verification failed".into()))?;

    let payload_bytes = URL_SAFE_NO_PAD
        .decode(parts[1])
        .map_err(|e| SbiError::AuthorizationFailed(format!("Invalid JWT payload: {e}")))?;
    // The parser's message can quote a claim.
    let claims: AccessTokenClaims = serde_json::from_slice(&payload_bytes).map_err(|_| {
        SbiError::AuthorizationFailed("a claim of the token is missing or of a wrong type".into())
    })?;

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    if claims.exp <= now {
        return Err(SbiError::AuthorizationFailed(
            "access token has expired".into(),
        ));
    }
    Ok(claims)
}

/// Error detail emitted when a token's `kid` has no match in the JWKS.
/// [`JwksCache::authorize`] keys its refresh-on-rotation retry off this text.
const KID_MISMATCH_MSG: &str = "no JWKS key matches token kid";

/// Verifies an access token against a JWKS document (as published by the NRF at
/// `/nnrf-oauth2/v1/jwks`), selecting the key by the token header's `kid` (or
/// the sole key when the header carries no `kid`).
pub fn verify_access_token_with_jwks(
    token: &str,
    jwks: &serde_json::Value,
) -> SbiResult<AccessTokenClaims> {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;

    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return Err(SbiError::AuthorizationFailed(
            "Access token is not a valid JWT".into(),
        ));
    }
    let header_bytes = URL_SAFE_NO_PAD
        .decode(parts[0])
        .map_err(|e| SbiError::AuthorizationFailed(format!("Invalid JWT header: {e}")))?;
    let header: serde_json::Value = serde_json::from_slice(&header_bytes)
        .map_err(|e| SbiError::AuthorizationFailed(format!("Invalid JWT header JSON: {e}")))?;
    let want_kid = header.get("kid").and_then(|v| v.as_str());

    let keys = jwks
        .get("keys")
        .and_then(|v| v.as_array())
        .ok_or_else(|| SbiError::AuthorizationFailed("JWKS has no 'keys' array".into()))?;
    let jwk = keys
        .iter()
        .find(|k| match want_kid {
            Some(kid) => k.get("kid").and_then(|v| v.as_str()) == Some(kid),
            None => true,
        })
        .ok_or_else(|| SbiError::AuthorizationFailed(KID_MISMATCH_MSG.into()))?;

    let key = parse_es256_jwk(jwk)?;
    verify_access_token(token, &key)
}

/// Extracts the bearer token from an `Authorization` header value and verifies
/// it against the JWKS. A missing or non-`Bearer` header is an authorization
/// failure. Used by the SBI server to enforce OAuth2 on incoming requests.
pub fn authorize_bearer(
    auth_header: Option<&str>,
    jwks: &serde_json::Value,
) -> SbiResult<AccessTokenClaims> {
    authorize_bearer_aud(auth_header, jwks, None)
}

/// Like [`authorize_bearer`], but additionally validates the token's `aud`
/// (audience) claim when `expected_audience` is `Some` (RFC 7519 §4.1.3,
/// TS 33.501 §13.4.1.2). `None` skips the audience check, preserving
/// [`authorize_bearer`]'s behaviour.
pub fn authorize_bearer_aud(
    auth_header: Option<&str>,
    jwks: &serde_json::Value,
    expected_audience: Option<&str>,
) -> SbiResult<AccessTokenClaims> {
    let token = auth_header
        .and_then(|h| {
            h.strip_prefix("Bearer ")
                .or_else(|| h.strip_prefix("bearer "))
        })
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .ok_or_else(|| SbiError::AuthorizationFailed("missing or malformed Bearer token".into()))?;
    let claims = verify_access_token_with_jwks(token, jwks)?;
    if let Some(expected) = expected_audience {
        check_audience(&claims.aud, expected)?;
    }
    Ok(claims)
}

/// Validate that a token's `aud` claim includes `expected`.
///
/// Per RFC 7519 §4.1.3 the `aud` claim is either a single string or an array
/// of strings; in 5G SBA (TS 29.510 §6.3.5.2.4) the NRF sets it to the target
/// NF's type or NF Instance ID. The token is accepted when any audience entry
/// equals `expected`. Returns `AuthorizationFailed` otherwise so the SBI
/// server maps it to 401. The answer passes other NFs, so the text of the error does not have
/// what the token says (#2629).
pub fn check_audience(aud: &serde_json::Value, expected: &str) -> SbiResult<()> {
    let matches = match aud {
        serde_json::Value::String(s) => s == expected,
        serde_json::Value::Array(items) => items
            .iter()
            .any(|v| v.as_str().map(|s| s == expected).unwrap_or(false)),
        _ => false,
    };
    if matches {
        Ok(())
    } else {
        Err(SbiError::AuthorizationFailed(format!(
            "the token's audience does not include '{expected}'"
        )))
    }
}

/// Verify that a token's space-delimited `scope` claim authorizes the invoked
/// SBI service.
///
/// TS 33.501 §13.4.1.2 / TS 29.510 §5.4.2.2.2: the NRF issues a token whose
/// `scope` lists the service name(s) the consumer is authorized to invoke on
/// the producer; the producer must reject a request whose service is not among
/// them. `required` is the invoked service name (apiName, e.g. `nudm-sdm`); the
/// token is accepted when its scope contains that exact entry. Returns
/// `AuthorizationFailed` (→ 401) otherwise.
pub fn check_token_scope(scope_claim: &str, required: &str) -> SbiResult<()> {
    if scope_claim.split_whitespace().any(|s| s == required) {
        Ok(())
    } else {
        Err(SbiError::AuthorizationFailed(format!(
            "the token's scope does not authorize the requested service '{required}'"
        )))
    }
}

// ============================================================================
// OAuth2 Client (Token exchange with NRF)
// ============================================================================

/// OAuth2 client for requesting tokens from the NRF (Authorization Server).
///
/// Implements the NF service consumer side of the client credentials grant
/// flow per 3GPP TS 29.510. Handles token requests, caching with automatic
/// expiry, and token refresh.
pub struct OAuth2Client {
    /// NRF URI (e.g., "http://127.0.0.10:7777")
    nrf_uri: String,
    /// This NF's instance ID
    nf_instance_id: String,
    /// This NF's type
    nf_type: NfType,
    /// Token cache
    cache: TokenCache,
    /// TLS connector used for `https://` NRF URIs; `None` keeps the cleartext
    /// `http://` path unchanged (the connector is consulted only for `https`).
    tls: Option<TlsConnector>,
    /// Where on the NRF the token requests go.
    token_uri: TokenUri,
    /// ES256 key this NF signs its Client Credentials Assertion with (issue #64
    /// gaps 1 and 2). Seeded from the process-wide
    /// [`cca_signing_key_default`]; override per instance with
    /// [`OAuth2Client::with_cca_signing_key`]. `None` sends token requests with
    /// no assertion, which an NRF running its default policy rejects.
    cca_signing_key: Option<Arc<p256::ecdsa::SigningKey>>,
    /// Issue #393: the certificate chain over `cca_signing_key`, emitted as the
    /// `x5c` JOSE header of every CCA this client mints (TS 33.501 §13.3.8.2).
    /// Seeded from the process-wide [`cca_cert_chain_default`]; empty means no
    /// `x5c`, which is the no-PKI path the NRF's trust store covers.
    cca_cert_chain: Arc<Vec<Vec<u8>>>,
    /// How long the NRF has to answer a token request, body included (#2910).
    answer_timeout: Duration,
}

impl OAuth2Client {
    /// The access token URI that nextgcore's NRF had before it served
    /// [`OAuth2Client::TOKEN_PATH_STANDARD`], and still has.
    pub const TOKEN_PATH_BESPOKE: &'static str = "/nnrf-oauth2/v1/access-token";
    /// The access token URI of TS 29.510 §6.3 (`POST {nrfApiRoot}/oauth2/token`).
    pub const TOKEN_PATH_STANDARD: &'static str = "/oauth2/token";

    /// Create a new OAuth2 client. It asks at
    /// [`OAuth2Client::TOKEN_PATH_STANDARD`], unless
    /// [`OAUTH2_STANDARD_PATHS_ENV`] or [`OAuth2Client::with_token_path`] says
    /// otherwise.
    ///
    /// Issue #187: this also PUBLISHES the public half of the resolved CCA
    /// signing key when [`CCA_PUBLIC_JWK_DIR_ENV`] is set, so an NRF can be given
    /// a trust store without any per-daemon wiring. Every NF already reaches its
    /// signing key through this constructor (guarded by
    /// `every_nf_builds_its_oauth2_client_through_the_shared_constructor`), which
    /// makes it the one place that knows both the key and the `nfInstanceId` the
    /// NRF will look it up under — so publishing here is the same
    /// one-implementation argument as seeding the key here.
    pub fn new(
        nrf_uri: impl Into<String>,
        nf_instance_id: impl Into<String>,
        nf_type: NfType,
    ) -> Self {
        let nf_instance_id = nf_instance_id.into();
        let cca_signing_key = cca_signing_key_default();
        if let Some(key) = cca_signing_key.as_ref() {
            publish_cca_public_jwk_if_configured(key, &nf_instance_id);
        }
        Self {
            nrf_uri: nrf_uri.into(),
            nf_instance_id,
            nf_type,
            cache: TokenCache::new(),
            tls: None,
            token_uri: TokenUri::from_env(),
            cca_signing_key,
            cca_cert_chain: cca_cert_chain_default(),
            answer_timeout: NRF_EXCHANGE_TIMEOUT,
        }
    }

    /// Test fixtures only: a client that neither reads nor writes process-wide
    /// CCA state. Unlike [`OAuth2Client::new`] it resolves no signing key or
    /// `x5c` chain (from the override or the environment, which a sibling test
    /// may have set) and publishes no public JWK. It sends token requests
    /// without a CCA, which only a stand-in NRF accepts.
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn isolated_for_test(
        nrf_uri: impl Into<String>,
        nf_instance_id: impl Into<String>,
        nf_type: NfType,
    ) -> Self {
        Self {
            nrf_uri: nrf_uri.into(),
            nf_instance_id: nf_instance_id.into(),
            nf_type,
            cache: TokenCache::new(),
            tls: None,
            token_uri: TokenUri::default(),
            cca_signing_key: None,
            cca_cert_chain: Arc::new(Vec::new()),
            answer_timeout: NRF_EXCHANGE_TIMEOUT,
        }
    }

    /// Sign this client's access-token requests with `key`, overriding the
    /// process-wide [`cca_signing_key_default`].
    ///
    /// The NRF verifies the assertion against the PUBLIC half, which it must
    /// hold under `nrf.sbi.oauth2.cca_trusted_keys` keyed by this NF's
    /// `nfInstanceId`; an issuer with no trusted key there is rejected
    /// fail-closed.
    pub fn with_cca_signing_key(mut self, key: Arc<p256::ecdsa::SigningKey>) -> Self {
        self.cca_signing_key = Some(key);
        self
    }

    /// Issue #393: carry `chain` as the `x5c` of every CCA this client mints
    /// (TS 33.501 §13.3.8.2), overriding the process-wide
    /// [`cca_cert_chain_default`]. DER certificates, leaf first.
    ///
    /// `chain` MUST certify the key set by [`OAuth2Client::with_cca_signing_key`]
    /// and MUST carry this client's `nfInstanceId` in a URI SubjectAltName
    /// (TS 33.310): the NRF verifies the JWS against the leaf's public key and
    /// compares that SAN to the assertion's `sub` (§13.3.8.3).
    pub fn with_cca_cert_chain(mut self, chain: Vec<Vec<u8>>) -> Self {
        self.cca_cert_chain = Arc::new(chain);
        self
    }

    /// Whether this client will attach an `x5c` certificate chain to its CCAs.
    pub fn has_cca_cert_chain(&self) -> bool {
        !self.cca_cert_chain.is_empty()
    }

    /// Send access-token requests WITHOUT a Client Credentials Assertion, even
    /// when one is configured process-wide. An NRF running its default policy
    /// rejects such a request with `invalid_client`.
    pub fn without_cca(mut self) -> Self {
        self.cca_signing_key = None;
        self
    }

    /// Whether this client can authenticate itself to the NRF token endpoint.
    pub fn has_cca_signing_key(&self) -> bool {
        self.cca_signing_key.is_some()
    }

    /// Mint the Client Credentials Assertion for a token request, when a signing
    /// key is configured. `aud` is the receiving NF's type, `"NRF"` for the
    /// access-token endpoint (TS 33.501 §13.3.8.3: the NRF checks the audience
    /// against its own NF type).
    ///
    /// Public (issue #187) so a deployment can assert what its NFs will actually
    /// present: the `sub` of this assertion is the exact string the NRF looks up
    /// in `cca_trusted_keys`, so a test that stops at "a key is configured"
    /// cannot tell a working pin from one that never reached the client.
    pub fn build_cca(&self) -> Option<String> {
        let key = self.cca_signing_key.as_ref()?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        Some(mint_cca(
            key,
            &self.nf_instance_id,
            NfType::Nrf.to_str(),
            now,
            CCA_DEFAULT_LIFETIME_SECS,
            &self.cca_cert_chain,
        ))
    }

    /// [`mint_delegation_cca`] of this NF. `None` without a signing key.
    pub(crate) fn build_delegation_cca(&self, producer: NfType) -> Option<String> {
        let (key, chain) = (self.cca_signing_key.as_ref()?, &self.cca_cert_chain);
        Some(mint_delegation_cca(
            key,
            &self.nf_instance_id,
            producer,
            chain,
        ))
    }

    /// Ask at `token_path` (with a leading slash) and at no other URI.
    pub fn with_token_path(mut self, token_path: impl Into<String>) -> Self {
        self.token_uri = TokenUri::Only(token_path.into());
        self
    }

    /// Enable TLS for `https://` NRF URIs. Default off (`None`) ⇒ the
    /// `http://` path is byte-for-byte unchanged; the connector is consulted
    /// only when the NRF URI scheme is `https`.
    pub fn with_tls(mut self, connector: TlsConnector) -> Self {
        self.tls = Some(connector);
        self
    }

    /// Convenience: enable TLS with a default server-auth (webpki-roots)
    /// connector. Use [`OAuth2Client::with_tls`] to supply a private-CA or
    /// mTLS connector instead.
    ///
    /// ```no_run
    /// # async fn f() -> nextgcore_sbi::SbiResult<()> {
    /// use nextgcore_sbi::oauth::OAuth2Client;
    /// use nextgcore_sbi::types::NfType;
    /// let c = OAuth2Client::new("https://nrf:7777", "amf-1", NfType::Amf).with_default_tls()?;
    /// # let _ = c; Ok(()) }
    /// ```
    pub fn with_default_tls(self) -> SbiResult<Self> {
        let cfg = crate::tls::build_client_config(None, false)?;
        Ok(self.with_tls(TlsConnector::from(Arc::new(cfg))))
    }

    /// The NF Instance ID this client requests tokens as (`nfInstanceId` of the
    /// AccessTokenReq, TS 29.510 §6.3.5.2.2), which the NRF issues as the token's
    /// `sub`. A producer that binds a resource to its consumer binds it to this
    /// (#1931).
    pub fn nf_instance_id(&self) -> &str {
        &self.nf_instance_id
    }

    /// Get the NRF URI.
    pub fn nrf_uri(&self) -> &str {
        &self.nrf_uri
    }

    /// Get a valid access token for the given target NF type and scope.
    ///
    /// Returns a cached token if available and not expired, otherwise
    /// requests a new one from the NRF.
    pub async fn get_token(&self, target_nf_type: NfType, scope: &str) -> SbiResult<String> {
        self.get_token_on_behalf_of(&self.self_consumer(), target_nf_type, scope)
            .await
    }

    /// Get a valid access token for **one** NF instance: the request carries
    /// `targetNfInstanceId` (TS 29.510 §6.3.5.2.2), so the NRF issues a token
    /// whose audience is that instance and no other NF of the type accepts it.
    ///
    /// Cached per instance, apart from the tokens of [`OAuth2Client::get_token`].
    pub async fn get_token_for_instance(
        &self,
        target_nf_type: NfType,
        target_nf_instance_id: &str,
        scope: &str,
    ) -> SbiResult<String> {
        let key = TokenCache::instance_key(
            &self.nf_instance_id,
            target_nf_type,
            Some(target_nf_instance_id),
            scope,
        );
        if let Some(cached) = self.cache.lookup(&key).await {
            return Ok(cached.access_token);
        }
        let response = self
            .request_token_for(
                &self.self_consumer(),
                target_nf_type,
                Some(target_nf_instance_id),
                scope,
            )
            .await?;
        let token = response.access_token.clone();
        self.cache.store(key, response).await;
        Ok(token)
    }

    /// This client's own identity as a token consumer.
    pub fn self_consumer(&self) -> TokenConsumer {
        TokenConsumer::new(&self.nf_instance_id, self.nf_type)
    }

    /// Get a valid access token **for another NF**, as the SCP does on the
    /// Model D delegated path (TS 33.501 §13.4.1.3.2).
    ///
    /// A separate method rather than a widened [`OAuth2Client::get_token`]: 13
    /// NFs reach `get_token` indirectly through
    /// [`crate::client::SbiClient::with_oauth2`], and this keeps the
    /// non-delegated path unchanged by construction rather than by review.
    ///
    /// The token is cached per consumer (instance ID and NF type). The cache is
    /// read before the NRF is asked, so the caller must have PROVED on this
    /// request that it comes from `consumer`: the assertion in it is not checked
    /// here. With no proof, use [`OAuth2Client::request_token_on_behalf_of`],
    /// which leaves the decision to the NRF each time.
    pub async fn get_token_on_behalf_of(
        &self,
        consumer: &TokenConsumer,
        target_nf_type: NfType,
        scope: &str,
    ) -> SbiResult<String> {
        // Check cache first
        if let Some(cached) = self
            .cache
            .get(&consumer.cache_key(), target_nf_type, scope)
            .await
        {
            return Ok(cached.access_token);
        }

        // Request new token from NRF
        let response = self
            .request_token_on_behalf_of(consumer, target_nf_type, scope)
            .await?;
        let token = response.access_token.clone();

        // Cache it
        self.cache
            .put(&consumer.cache_key(), target_nf_type, scope, response)
            .await;

        Ok(token)
    }

    /// Drop one consumer's cached token for a target/scope. See
    /// [`TokenCache::invalidate`].
    pub async fn invalidate_token(
        &self,
        consumer: &TokenConsumer,
        target_nf_type: NfType,
        scope: &str,
    ) {
        self.cache
            .invalidate(&consumer.cache_key(), target_nf_type, scope)
            .await;
    }

    /// #1676: [`TokenCache::invalidate_if`] for `consumer`: evict the cached token
    /// only while it is still the `rejected` one.
    pub async fn invalidate_token_if(
        &self,
        consumer: &TokenConsumer,
        target_nf_type: NfType,
        scope: &str,
        rejected: &str,
    ) -> bool {
        self.cache
            .invalidate_if(&consumer.cache_key(), target_nf_type, scope, rejected)
            .await
    }

    /// Request a new access token from the NRF.
    pub async fn request_token(
        &self,
        target_nf_type: NfType,
        scope: &str,
    ) -> SbiResult<AccessTokenResponse> {
        self.request_token_on_behalf_of(&self.self_consumer(), target_nf_type, scope)
            .await
    }

    /// Request a new access token from the NRF naming `consumer` as the
    /// requesting NF.
    ///
    /// **Never assert an identity you cannot attest.** The CCA is chosen by who
    /// the body names, not by what key happens to be loaded:
    ///
    /// * the consumer supplied its own CCA → forward it, because the NRF can
    ///   verify it against that consumer's registered key (TS 33.501
    ///   §13.4.1.3.2 conveys the consumer's CCA in Model D);
    /// * the body names *us* → sign with our own key, as before;
    /// * the body names a third party and they gave us no assertion → send
    ///   **no** assertion. [`OAuth2Client::build_cca`] mints `sub` =
    ///   `self.nf_instance_id`, so signing here would emit a CCA whose subject
    ///   contradicts the `nfInstanceId` in the body — worse than sending none,
    ///   because it presents a verifiable proof of the wrong claim.
    pub async fn request_token_on_behalf_of(
        &self,
        consumer: &TokenConsumer,
        target_nf_type: NfType,
        scope: &str,
    ) -> SbiResult<AccessTokenResponse> {
        self.request_token_for(consumer, target_nf_type, None, scope)
            .await
    }

    /// [`OAuth2Client::request_token_on_behalf_of`], for one target NF instance
    /// when `target_nf_instance_id` is given.
    async fn request_token_for(
        &self,
        consumer: &TokenConsumer,
        target_nf_type: NfType,
        target_nf_instance_id: Option<&str>,
        scope: &str,
    ) -> SbiResult<AccessTokenResponse> {
        let mut request = AccessTokenRequest::new(
            &consumer.nf_instance_id,
            consumer.nf_type,
            target_nf_type,
            scope,
        );
        request.target_nf_instance_id = target_nf_instance_id.map(str::to_string);
        if let Some(TokenPlmns { requester, target }) = &consumer.plmns {
            request.requester_plmn = requester.clone();
            request.target_plmn = target.clone();
        }
        // Issue #64 gaps 1+2: authenticate this NF to the token endpoint. Absent
        // a CCA (and absent a client certificate the NRF can see) the NRF has
        // only the self-asserted nfInstanceId in the body to go on.
        request.cca = match consumer.cca.clone() {
            Some(consumer_cca) => Some(consumer_cca),
            None if consumer.nf_instance_id == self.nf_instance_id => self.build_cca(),
            None => None,
        };

        let body = bytes::Bytes::from(request.to_form_body());

        // Cleartext for `http://`, TLS for `https://` (scheme-branched).
        // Boxed: this future is large, and without the box every SBI call of an NF holds
        // it on its stack, also when the token is in the cache.
        let mut sender = Box::pin(http2_connect(
            &self.nrf_uri,
            self.tls.as_ref(),
            Some(&self.nrf_uri),
            "OAuth2 HTTP/2 connection error",
        ))
        .await?;
        let cert = consumer.forwarded_cert.as_deref();

        let at = |path: &str| format!("{}{path}", self.nrf_uri);
        let mut answer = match &self.token_uri {
            TokenUri::Only(path) => {
                let uri = at(path);
                self.post_form(&mut sender, &uri, &body, cert).await?
            }
            TokenUri::StandardThenOld(old) if old.in_use(Instant::now()) => {
                let answer = self
                    .post_form(&mut sender, &at(Self::TOKEN_PATH_BESPOKE), &body, cert)
                    .await?;
                if answer.status == 404 {
                    old.stop();
                }
                answer
            }
            TokenUri::StandardThenOld(old) => {
                let answer = self
                    .post_form(&mut sender, &at(Self::TOKEN_PATH_STANDARD), &body, cert)
                    .await?;
                // Only an NRF that does not know the URI gets the credentials again.
                if answer.status == 404 {
                    let answer = self
                        .post_form(&mut sender, &at(Self::TOKEN_PATH_BESPOKE), &body, cert)
                        .await?;
                    if answer.status != 404 && old.start(Instant::now()) {
                        log::info!(
                            "The NRF {} does not serve {}: access tokens are requested at {}",
                            self.nrf_uri,
                            Self::TOKEN_PATH_STANDARD,
                            Self::TOKEN_PATH_BESPOKE
                        );
                    }
                    answer
                } else {
                    answer
                }
            }
        };
        // TS 29.510 §5.4.2.2.1: the NRF may send the request to another NRF instance (#3360).
        let mut other_nrf = None;
        for _ in 0..crate::other_nrfs::MAX_REDIRECTS {
            let Some(uri) = answer.redirected_to().map(String::from) else {
                break;
            };
            let what = "OAuth2 HTTP/2 connection error";
            let nrf = Some(self.nrf_uri.as_str());
            sender = Box::pin(http2_connect(&uri, self.tls.as_ref(), nrf, what)).await?;
            answer = self.post_form(&mut sender, &uri, &body, cert).await?;
            other_nrf = Some(uri);
        }
        let (status, body_bytes) = (answer.status, answer.body);

        if status != 200 {
            return Err(SbiError::TokenRequestRefused {
                status,
                code: TokenRefusalCode::from_answer(&body_bytes),
            });
        }

        // The answer holds a token: say where it is wrong and quote nothing of it, as
        // serde's own message would.
        let token_response: AccessTokenResponse =
            serde_json::from_slice(&body_bytes).map_err(|e| {
                SbiError::AuthorizationFailed(format!(
                    "Invalid token response ({:?} error at line {} column {})",
                    e.classify(),
                    e.line(),
                    e.column()
                ))
            })?;

        validate_token_response(&token_response)?;
        if let Some(uri) = other_nrf {
            crate::other_nrfs::learn_id(&uri, &token_response.access_token);
        }
        Ok(token_response)
    }

    /// POST the token request `form` to `path` of the NRF: the status and the body
    /// of its answer.
    async fn post_form(
        &self,
        sender: &mut hyper::client::conn::http2::SendRequest<http_body_util::Full<bytes::Bytes>>,
        uri: &str,
        form: &bytes::Bytes,
        forwarded_cert: Option<&str>,
    ) -> SbiResult<NrfAnswer> {
        let mut http_request = hyper::Request::builder()
            .method(hyper::Method::POST)
            .uri(uri)
            .header("content-type", "application/x-www-form-urlencoded");
        if let Some(cert) = forwarded_cert {
            http_request = http_request.header("x-forwarded-client-cert", cert);
        }
        let http_request = http_request
            .body(http_body_util::Full::new(form.clone()))
            .map_err(|e| SbiError::ClientError(e.to_string()))?;

        // #1681: an AccessTokenRsp (TS 29.510 §6.3.5.2.2) is a few KiB.
        exchange(
            sender,
            http_request,
            TOKEN_RESPONSE_MAX_BODY,
            "token response",
            self.answer_timeout,
        )
        .await
    }

    /// Invalidate all cached tokens.
    pub async fn clear_cache(&self) {
        self.cache.clear().await;
    }

    /// Purge expired tokens from the cache.
    pub async fn purge_expired(&self) {
        self.cache.purge_expired().await;
    }

    /// Build an Authorization header value for the given target.
    pub async fn authorization_header(
        &self,
        target_nf_type: NfType,
        scope: &str,
    ) -> SbiResult<String> {
        let token = self.get_token(target_nf_type, scope).await?;
        Ok(format!("Bearer {token}"))
    }
}

/// Where a request to `uri` goes. Read as the check of a redirect reads it
/// ([`crate::other_nrfs`]), so what is dialled is what was admitted. A configured NRF URI
/// may leave out the scheme: it is `http` then.
fn dial_target(uri: &str) -> SbiResult<ConnectTarget> {
    let target = if uri.contains("://") {
        parse_connect_target(uri)
    } else {
        parse_connect_target(&format!("http://{uri}"))
    };
    target.map_err(|_| {
        let origin = crate::log_redact::target_origin(uri);
        SbiError::InvalidUri(format!("no address of an NRF: {origin}"))
    })
}

/// Whether `target` is the host and the port of `nrf_uri`.
fn is_at(nrf_uri: Option<&str>, target: &ConnectTarget) -> bool {
    let nrf = nrf_uri.and_then(|uri| dial_target(uri).ok());
    nrf.is_some_and(|nrf| nrf.port == target.port && nrf.host.eq_ignore_ascii_case(&target.host))
}

/// Open an HTTP/2 connection to the authority in `uri` and return its request
/// sender.
///
/// * `http://`  → cleartext h2c (prior knowledge), byte-for-byte identical to
///   the previous inline connect code: no TLS, no ALPN. The `tls` connector is
///   ignored for this scheme.
/// * `https://` → a rustls TLS 1.2/1.3 handshake (ALPN `h2`) then HTTP/2, using
///   the supplied `tls` connector or, when `None`, the NRF client TLS
///   ([`crate::nrf_tls`]): the NRF's CA and this NF's client certificate.
///
/// `conn_label` names the spawned connection-driver error log so each call
/// site preserves its original message text.
///
/// `nrf_uri` is the NRF the endpoint belongs to: the NRF client TLS server name
/// ([`crate::nrf_tls::NRF_TLS_SERVER_NAME_ENV`]) stands in for the dialled host
/// only when `uri` names that NRF's authority (#1690 review m2), as
/// [`crate::client::SbiClient`] scopes it to its configured host. Any other host
/// is verified as itself.
async fn http2_connect(
    uri: &str,
    tls: Option<&TlsConnector>,
    nrf_uri: Option<&str>,
    conn_label: &'static str,
) -> SbiResult<hyper::client::conn::http2::SendRequest<http_body_util::Full<bytes::Bytes>>> {
    let target = dial_target(uri)?;
    // The token and key endpoints are the NRF's (it is the authorization
    // server, TS 33.501 §13.4.1.1), so without an explicit connector they are
    // dialled with the NRF client TLS: its CA, this NF's client certificate and
    // its server name (#1617). Public roots no longer stand in for the NRF's CA.
    // Resolved before dialling (#1690 review m5): an unusable TLS configuration
    // opens no connection.
    let tls_setup = if target.scheme == UriScheme::Https {
        Some(match tls {
            Some(c) => (c.clone(), None),
            None => {
                let nrf = crate::nrf_tls::nrf_client_tls();
                let name = nrf.server_name.clone();
                (nrf.connector()?, name.filter(|_| is_at(nrf_uri, &target)))
            }
        })
    } else {
        None
    };
    let stream = tokio::time::timeout(
        Duration::from_secs(5),
        tokio::net::TcpStream::connect((target.host.as_str(), target.port)),
    )
    .await
    .map_err(|_| SbiError::Timeout)?
    .map_err(|e| SbiError::ConnectionError(e.to_string()))?;

    if let Some((connector, verify_as)) = tls_setup {
        let server_name = verify_as.unwrap_or(target.host);
        let server_name = rustls::pki_types::ServerName::try_from(server_name)
            .map_err(|e| SbiError::TlsError(format!("Invalid server name: {e}")))?;
        let tls_stream = tokio::time::timeout(
            Duration::from_secs(5),
            connector.connect(server_name, stream),
        )
        .await
        .map_err(|_| SbiError::Timeout)?
        .map_err(|e| SbiError::TlsError(format!("TLS handshake failed: {e}")))?;
        let io = hyper_util::rt::TokioIo::new(tls_stream);
        let (sender, conn) =
            hyper::client::conn::http2::handshake(hyper_util::rt::TokioExecutor::new(), io)
                .await
                .map_err(|e| SbiError::ConnectionError(e.to_string()))?;
        tokio::spawn(async move {
            if let Err(e) = conn.await {
                log::error!("{conn_label} (TLS): {e}");
            }
        });
        Ok(sender)
    } else {
        // Cleartext h2c — byte-for-byte the previous inline connect code.
        let io = hyper_util::rt::TokioIo::new(stream);
        let (sender, conn) =
            hyper::client::conn::http2::handshake(hyper_util::rt::TokioExecutor::new(), io)
                .await
                .map_err(|e| SbiError::ConnectionError(e.to_string()))?;
        tokio::spawn(async move {
            if let Err(e) = conn.await {
                log::error!("{conn_label}: {e}");
            }
        });
        Ok(sender)
    }
}

/// Percent-encoding for `application/x-www-form-urlencoded` values.
///
/// Issue #101: was a local copy. It now delegates to the shared encoder, which
/// keeps the form encoding (space -> `+`) DISTINCT from the RFC 3986 query
/// encoding (space -> `%20`) rather than merging them -- the two are not
/// interchangeable, and this is the form-body surface. See
/// [`crate::uri_encode`].
fn url_encode(s: &str) -> String {
    crate::uri_encode::encode_form_value(s)
}

/// Whether an NF presents NRF-issued access tokens on its outbound service
/// requests (#1665): under the `production` SBI profile, or when the NF's own
/// `<nf>.sbi.oauth2.require` knob (or `NEXTGCORE_SBI_OAUTH2_REQUIRE`) is set.
///
/// The production profile makes the AMF, AUSF, SMF and UDM require a bearer on
/// every request (#63), and a consumer presents its token on each service request
/// (TS 33.501 §13.4.1.1.2), so a production NF that installs its token client only
/// under the knob is refused with 401 by those producers.
pub fn outbound_oauth2_enabled(profile: crate::security::SbiProfile, required: bool) -> bool {
    profile.is_production() || required
}

/// The process-wide outbound OAuth2 client an NF of type `nf_type` installs at
/// startup (#1665), or `None` when [`outbound_oauth2_enabled`] is false or no NRF
/// is configured (there is then no Authorization Server to ask).
///
/// One place for every NF, so the decision cannot drift between daemons the way
/// it had: four installed the client under the production profile and eleven
/// only under the knob. The client is built through [`OAuth2Client::new`], so the
/// process-wide CCA signing key is seeded as usual, under this process's
/// `nfInstanceId`.
pub fn outbound_oauth2_client(
    profile: crate::security::SbiProfile,
    required: bool,
    nrf_uri: Option<&str>,
    nf_type: NfType,
) -> Option<Arc<OAuth2Client>> {
    if !outbound_oauth2_enabled(profile, required) {
        return None;
    }
    let nrf_uri = nrf_uri.map(str::trim).filter(|u| !u.is_empty())?;
    let nf_instance_id = crate::nf_instance_id::nf_instance_id(nf_type).to_string();
    Some(Arc::new(OAuth2Client::new(
        nrf_uri,
        nf_instance_id,
        nf_type,
    )))
}

// ============================================================================
// JWKS client (auth stage 4b): fetch + cache the NRF's public keys
// ============================================================================

/// Fetches and caches the NRF's JWKS so an SBI server can verify access
/// tokens without a key provisioned at startup.
///
/// The document is fetched on first use and reused until `ttl` expires. From
/// 80 % of `ttl` on, a request starts the next fetch in the background, so a busy
/// NF does not wait for it. There is one fetch at a time, and every caller that
/// needs it waits for the same one.
///
/// While the NRF cannot be reached the last document stays in use up to
/// `max_age` (#2914): the producer has the key, so an NRF outage is no reason to
/// refuse a valid token. A fetch that succeeds replaces the document at once, so
/// a key the NRF has withdrawn is accepted longer than `ttl` only while the NRF
/// cannot be reached. A token's own expiry is checked as always. After a failed
/// fetch the next one waits 1 s, then 2 s, 4 s and so on.
///
/// When a token carries a `kid` that is not in the document (NRF key rotation or
/// restart), [`JwksCache::authorize`] fetches again before rejecting, but not more
/// often than every [`JwksCache::UNKNOWN_KID_INTERVAL`] (#2915): the `kid` is read
/// before the signature is checked, so anybody can send one.
///
/// The fetch speaks cleartext HTTP/2 (h2c prior knowledge) for `http://` JWKS
/// URIs; enable TLS for `https://` URIs with [`JwksCache::with_tls`] /
/// [`JwksCache::with_default_tls`].
///
/// A clone shares the document and the fetch.
#[derive(Clone)]
pub struct JwksCache {
    /// Full JWKS URI, e.g. `http://nrf:7777/nnrf-oauth2/v1/jwks`.
    jwks_uri: String,
    /// The document and the fetch in progress, shared by clones.
    state: Arc<std::sync::Mutex<JwksState>>,
    /// How long a fetched document is reused before re-fetching.
    ttl: Duration,
    /// How old a document may get while the NRF cannot be reached.
    max_age: Duration,
    /// The least time between two fetches for an unknown `kid`.
    unknown_kid_interval: Duration,
    /// TLS connector for `https://` JWKS URIs; `None` keeps the cleartext
    /// `http://` path unchanged.
    tls: Option<TlsConnector>,
    /// The NRF this cache was built for ([`JwksCache::for_nrf`]). `None` (an
    /// explicit JWKS URI) compares the JWKS host with the process's configured
    /// NRF URI instead, before applying the NRF client TLS server name.
    nrf_uri: Option<String>,
}

/// What [`JwksCache`] knows.
#[derive(Default)]
struct JwksState {
    /// The last document fetched and when.
    cached: Option<(serde_json::Value, Instant)>,
    /// The fetch in progress, if any.
    running: Option<JwksFetch>,
    /// Fetches that have failed since the last one that succeeded.
    failures: u32,
    /// No fetch before this instant (set by a failure).
    retry_at: Option<Instant>,
    /// When a fetch was last started for an unknown `kid`.
    unknown_kid_at: Option<Instant>,
}

/// The result of a fetch, `None` while it is running.
type JwksFetch = tokio::sync::watch::Receiver<Option<Result<serde_json::Value, JwksFailure>>>;

/// Why a fetch failed. It goes to every caller that waited, so it can be cloned,
/// which an [`SbiError`] cannot.
#[derive(Clone)]
enum JwksFailure {
    /// This NF's own TLS configuration for the NRF is unusable, or TLS failed.
    Tls(String),
    Other(String),
}

impl From<JwksFailure> for SbiError {
    fn from(failure: JwksFailure) -> Self {
        match failure {
            JwksFailure::Tls(why) => Self::TlsError(why),
            JwksFailure::Other(why) => Self::ServiceUnavailable(why),
        }
    }
}

/// How long a request waits for a fetch when an older document is still usable.
const JWKS_WAIT_WITH_KEYS: Duration = Duration::from_secs(2);

/// How long to wait after the `failures`-th failed fetch in a row. With no usable
/// key every request is refused, so the wait stays short.
fn jwks_retry_wait(failures: u32, usable: bool) -> Duration {
    let max = Duration::from_secs(if usable { 30 } else { 5 });
    Duration::from_secs(1u64 << failures.saturating_sub(1).min(5)).min(max)
}

impl JwksCache {
    /// Default reuse window for a fetched JWKS document.
    pub const DEFAULT_TTL: Duration = Duration::from_secs(300);
    /// Default of the oldest document used while the NRF cannot be reached
    /// (#2914), the lifetime of a token of nextgcore's NRF: after it no token
    /// issued before the outage is valid any more.
    pub const DEFAULT_MAX_AGE: Duration = Duration::from_secs(3600);
    /// Environment variable with that maximum age in seconds; less than
    /// [`JwksCache::DEFAULT_TTL`] means the document is never used past its TTL.
    pub const MAX_AGE_ENV: &'static str = "NEXTGCORE_SBI_KEY_MAX_AGE_SECS";
    /// The least time between two fetches for an unknown `kid` (#2915). A new key of the NRF
    /// waits that long at most, also behind a `kid` that somebody made up (#3963).
    pub const UNKNOWN_KID_INTERVAL: Duration = Duration::from_secs(2);
    /// The JWK Set (RFC 7517) with the keys of nextgcore's NRF. TS 29.510 has no
    /// such resource: its `/oauth2/retrieve-key` takes the header of one token and
    /// returns that token's key.
    pub const NRF_JWKS_PATH: &'static str = "/nnrf-oauth2/v1/jwks";

    /// Create a cache for an explicit JWKS URI.
    pub fn new(jwks_uri: impl Into<String>) -> Self {
        Self {
            jwks_uri: jwks_uri.into(),
            state: Arc::default(),
            ttl: Self::DEFAULT_TTL,
            max_age: crate::conn_limits::env_secs(Self::MAX_AGE_ENV, Self::DEFAULT_MAX_AGE),
            unknown_kid_interval: Self::UNKNOWN_KID_INTERVAL,
            tls: None,
            nrf_uri: None,
        }
    }

    /// Create a cache for the keys of the NRF at `nrf_uri`
    /// ([`JwksCache::NRF_JWKS_PATH`]).
    pub fn for_nrf(nrf_uri: &str) -> Self {
        let mut cache = Self::new(format!(
            "{}{}",
            nrf_uri.trim_end_matches('/'),
            Self::NRF_JWKS_PATH
        ));
        cache.nrf_uri = Some(nrf_uri.to_string());
        cache
    }

    /// Override the cache TTL.
    pub fn with_ttl(mut self, ttl: Duration) -> Self {
        self.ttl = ttl;
        self
    }

    /// Override how old the document may get while the NRF cannot be reached.
    pub fn with_max_age(mut self, max_age: Duration) -> Self {
        self.max_age = max_age;
        self
    }

    /// Enable TLS for an `https://` JWKS URI. Default off; the connector is
    /// consulted only when the JWKS URI scheme is `https`, so an `http://`
    /// cache is unaffected.
    pub fn with_tls(mut self, connector: TlsConnector) -> Self {
        self.tls = Some(connector);
        self
    }

    /// Convenience: enable TLS with a default server-auth (webpki-roots)
    /// connector.
    pub fn with_default_tls(self) -> SbiResult<Self> {
        let cfg = crate::tls::build_client_config(None, false)?;
        Ok(self.with_tls(TlsConnector::from(Arc::new(cfg))))
    }

    /// The JWKS URI this cache fetches from.
    pub fn jwks_uri(&self) -> &str {
        &self.jwks_uri
    }

    fn state(&self) -> std::sync::MutexGuard<'_, JwksState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Join the fetch in progress, or start one. The fetch is a task of its own,
    /// so a caller that gives up does not end it. It ends by itself within the
    /// time-outs of [`fetch_jwks_from`], and with the runtime.
    fn join_fetch(&self, state: &mut JwksState) -> JwksFetch {
        if let Some(running) = &state.running {
            // `has_changed` fails when the task is gone without a result, which
            // happens when the runtime it ran on was shut down.
            if running.has_changed().is_ok() {
                return running.clone();
            }
        }
        let (done, running) = tokio::sync::watch::channel(None);
        state.running = Some(running.clone());
        let cache = self.clone();
        tokio::spawn(async move {
            let fetched = cache.fetch().await;
            let _ = done.send(Some(cache.finish(fetched)));
        });
        running
    }

    async fn fetch(&self) -> SbiResult<serde_json::Value> {
        let nrf_uri = match &self.nrf_uri {
            Some(uri) => Some(uri.clone()),
            None => crate::context::global_context().get_nrf_uri().await,
        };
        fetch_jwks_from(
            &self.jwks_uri,
            self.tls.as_ref(),
            nrf_uri.as_deref(),
            NRF_EXCHANGE_TIMEOUT,
        )
        .await
    }

    /// Record how a fetch ended. The error is a text without the URI's path and
    /// query and without the NRF's answer.
    fn finish(
        &self,
        fetched: SbiResult<serde_json::Value>,
    ) -> Result<serde_json::Value, JwksFailure> {
        let from = crate::log_redact::target_origin(&self.jwks_uri);
        let now = Instant::now();
        let mut state = self.state();
        state.running = None;
        match fetched {
            Ok(doc) => {
                if state.failures > 0 {
                    log::info!("the token keys were fetched from {from} again");
                }
                state.cached = Some((doc.clone(), now));
                state.failures = 0;
                state.retry_at = None;
                Ok(doc)
            }
            Err(e) => {
                let tls = matches!(e, SbiError::TlsError(_));
                let why = match e {
                    SbiError::HttpError { status, .. } => format!("answered {status}"),
                    SbiError::InvalidUri(_) => "is not a usable URI".to_string(),
                    SbiError::InvalidResponse(_) => "sent no key set".to_string(),
                    e => format!("could not be asked: {e}"),
                };
                let why = format!("no token keys: the NRF {from} {why}");
                let age = state.cached.as_ref().map(|(_, at)| at.elapsed());
                let left = age.and_then(|age| self.max_age.max(self.ttl).checked_sub(age));
                state.failures = state.failures.saturating_add(1);
                state.retry_at = Some(now + jwks_retry_wait(state.failures, left.is_some()));
                match left {
                    // Once per outage, not once per attempt.
                    Some(left) if state.failures == 1 => {
                        log::warn!(
                            "{why}; the keys held stay in use for up to {} s more",
                            left.as_secs()
                        );
                    }
                    Some(_) => log::debug!("{why}"),
                    None => log::warn!("{why}; requests with a token are refused"),
                }
                Err(if tls {
                    JwksFailure::Tls(why)
                } else {
                    JwksFailure::Other(why)
                })
            }
        }
    }

    /// The result of `fetch`.
    async fn wait(mut fetch: JwksFetch) -> SbiResult<serde_json::Value> {
        let done = match fetch.wait_for(Option::is_some).await {
            Ok(done) => done.clone(),
            Err(_) => None,
        };
        let cancelled = || JwksFailure::Other("no token keys: the fetch was cancelled".to_string());
        done.unwrap_or_else(|| Err(cancelled())).map_err(Into::into)
    }

    /// Return the cached document, fetching it if absent or expired; see
    /// [`JwksCache`] for what happens when that fails.
    pub async fn get(&self) -> SbiResult<serde_json::Value> {
        let (held, fetch) = {
            let mut state = self.state();
            let state = &mut *state;
            let may_fetch = state.retry_at.is_none_or(|at| Instant::now() >= at);
            let usable = state
                .cached
                .as_ref()
                .filter(|(_, at)| at.elapsed() < self.max_age.max(self.ttl));
            match usable.cloned() {
                Some((doc, at)) => {
                    if at.elapsed() < self.ttl.mul_f32(0.8) {
                        return Ok(doc);
                    }
                    if !may_fetch {
                        return Ok(doc);
                    }
                    let fetch = self.join_fetch(state);
                    // Within the TTL, and while the NRF is known to be away, the
                    // fetch goes on behind the request.
                    if at.elapsed() < self.ttl || state.failures > 0 {
                        return Ok(doc);
                    }
                    (Some(doc), fetch)
                }
                None if may_fetch => (None, self.join_fetch(state)),
                None => {
                    return Err(SbiError::ServiceUnavailable(
                        "no token keys: the last fetch from the NRF failed".to_string(),
                    ))
                }
            }
        };
        match held {
            None => Self::wait(fetch).await,
            Some(doc) => match tokio::time::timeout(JWKS_WAIT_WITH_KEYS, Self::wait(fetch)).await {
                Ok(Ok(fresh)) => Ok(fresh),
                Ok(Err(_)) | Err(_) => Ok(doc),
            },
        }
    }

    /// Fetch now, or join the fetch in progress, and return its result. The
    /// document is replaced on success.
    pub async fn refresh(&self) -> SbiResult<serde_json::Value> {
        let fetch = self.join_fetch(&mut self.state());
        Self::wait(fetch).await
    }

    /// The document to try after `seen` did not hold a token's `kid`: a newer one
    /// if there is one, or one fetched now if the last such fetch is long enough
    /// ago; else `seen` again.
    async fn after_unknown_kid(&self, seen: serde_json::Value) -> SbiResult<serde_json::Value> {
        let fetch = {
            let mut state = self.state();
            let state = &mut *state;
            if let Some((doc, _)) = state.cached.as_ref().filter(|(doc, _)| *doc != seen) {
                return Ok(doc.clone());
            }
            let now = Instant::now();
            if state.running.is_none() {
                if state.retry_at.is_some_and(|at| now < at) {
                    // The key may be a new one: this NF cannot tell.
                    return Err(SbiError::ServiceUnavailable(
                        "the token names a key this NF does not hold, and the last fetch from \
                         the NRF failed"
                            .to_string(),
                    ));
                }
                if state
                    .unknown_kid_at
                    .is_some_and(|at| now.duration_since(at) < self.unknown_kid_interval)
                {
                    return Ok(seen);
                }
                state.unknown_kid_at = Some(now);
            }
            self.join_fetch(state)
        };
        Self::wait(fetch).await
    }

    /// Seed the cache without fetching (static provisioning / tests).
    pub async fn seed(&self, jwks: serde_json::Value) {
        self.state().cached = Some((jwks, Instant::now()));
    }

    /// Verify an `Authorization` header against the cached JWKS.
    ///
    /// On a `kid` miss the document is re-fetched and verification retried (at
    /// most once per [`JwksCache::UNKNOWN_KID_INTERVAL`]), so a rotated NRF key
    /// does not lock out fresh tokens for a full TTL. Fetch failures surface as
    /// non-`AuthorizationFailed` errors so callers can distinguish "bad token"
    /// (401) from "keys unavailable" (503).
    pub async fn authorize(&self, auth_header: Option<&str>) -> SbiResult<AccessTokenClaims> {
        self.authorize_aud(auth_header, None).await
    }

    /// Like [`JwksCache::authorize`], but additionally validates the token's
    /// `aud` claim against `expected_audience` when `Some` (T1.2). The
    /// kid-rotation refresh-and-retry behaviour is preserved.
    pub async fn authorize_aud(
        &self,
        auth_header: Option<&str>,
        expected_audience: Option<&str>,
    ) -> SbiResult<AccessTokenClaims> {
        let jwks = self.get().await?;
        match authorize_bearer_aud(auth_header, &jwks, expected_audience) {
            Err(SbiError::AuthorizationFailed(msg)) if msg == KID_MISMATCH_MSG => {
                let fresh = self.after_unknown_kid(jwks).await?;
                authorize_bearer_aud(auth_header, &fresh, expected_audience)
            }
            other => other,
        }
    }
}

/// Fetch a JWKS document and validate its shape, using TLS for `https://`
/// URIs and cleartext HTTP/2 for `http://`. `tls = None` uses the
/// NRF client TLS ([`crate::nrf_tls`]) for `https` (and is ignored for `http`).
pub async fn fetch_jwks_with(
    jwks_uri: &str,
    tls: Option<&TlsConnector>,
) -> SbiResult<serde_json::Value> {
    let nrf_uri = crate::context::global_context().get_nrf_uri().await;
    fetch_jwks_from(jwks_uri, tls, nrf_uri.as_deref(), NRF_EXCHANGE_TIMEOUT).await
}

/// #1681: the largest access-token answer read from the NRF. An AccessTokenRsp
/// (TS 29.510 §6.3.5.2.2) is a JWS of a few claims plus three short members.
pub const TOKEN_RESPONSE_MAX_BODY: usize = 64 * 1024;

/// #1681: the largest JWKS document read from the NRF: a handful of public keys.
pub const JWKS_MAX_BODY: usize = 256 * 1024;

/// How long the NRF has to answer a token or key request, body included (#2910).
const NRF_EXCHANGE_TIMEOUT: Duration = Duration::from_secs(10);

/// What the NRF answered to a token or key request.
struct NrfAnswer {
    status: u16,
    location: Option<String>,
    body: bytes::Bytes,
}

impl NrfAnswer {
    /// The other NRF instance's URI that this answer sends the request to, if it is followed.
    fn redirected_to(&self) -> Option<&str> {
        crate::other_nrfs::redirected_to(self.status, self.location.as_deref())
    }
}

/// Send `request` and read the whole answer: its status and at most `max` body
/// bytes, all within `limit` (#2910). The limit used to cover the headers only,
/// so an NRF that stalled in the body held the caller for ever.
async fn exchange(
    sender: &mut hyper::client::conn::http2::SendRequest<http_body_util::Full<bytes::Bytes>>,
    request: hyper::Request<http_body_util::Full<bytes::Bytes>>,
    max: usize,
    what: &str,
    limit: Duration,
) -> SbiResult<NrfAnswer> {
    tokio::time::timeout(limit, async {
        let response = sender
            .send_request(request)
            .await
            .map_err(|e| SbiError::HyperError(e.to_string()))?;
        let status = response.status().as_u16();
        let location = response.headers().get(hyper::header::LOCATION);
        Ok(NrfAnswer {
            status,
            location: location.and_then(|l| l.to_str().ok()).map(String::from),
            body: read_bounded_body(response, max, what).await?,
        })
    })
    .await
    .map_err(|_| SbiError::Timeout)?
}

/// Read `response`'s body, refusing one over `max` bytes (#1681): up front on a
/// larger `Content-Length`, and while reading otherwise, so a peer that streams
/// without a length cannot make this NF buffer it. The NRF's answers used to be
/// collected whole, with no limit.
async fn read_bounded_body(
    response: hyper::Response<hyper::body::Incoming>,
    max: usize,
    what: &str,
) -> SbiResult<bytes::Bytes> {
    use http_body_util::BodyExt;
    let announced = response
        .headers()
        .get(hyper::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<u64>().ok());
    if let Some(n) = announced.filter(|n| *n > max as u64) {
        return Err(SbiError::InvalidResponse(format!(
            "{what} of {n} bytes exceeds the {max}-byte limit"
        )));
    }
    Ok(http_body_util::Limited::new(response.into_body(), max)
        .collect()
        .await
        .map_err(|e| {
            SbiError::InvalidResponse(format!(
                "{what} over the {max}-byte limit or unreadable: {e}"
            ))
        })?
        .to_bytes())
}

/// [`fetch_jwks_with`] where `nrf_uri` names the NRF whose client TLS server
/// name may stand in for the JWKS host (only when the two authorities match).
async fn fetch_jwks_from(
    jwks_uri: &str,
    tls: Option<&TlsConnector>,
    nrf_uri: Option<&str>,
    limit: Duration,
) -> SbiResult<serde_json::Value> {
    let get = |uri: String| async move {
        let what = "JWKS HTTP/2 connection error";
        let mut sender = http2_connect(&uri, tls, nrf_uri, what).await?;
        let http_request = hyper::Request::builder()
            .method(hyper::Method::GET)
            .uri(uri)
            .body(http_body_util::Full::new(bytes::Bytes::new()))
            .map_err(|e| SbiError::ClientError(e.to_string()))?;
        exchange(&mut sender, http_request, JWKS_MAX_BODY, "JWKS", limit).await
    };
    let mut answer = get(jwks_uri.to_string()).await?;
    for _ in 0..crate::other_nrfs::MAX_REDIRECTS {
        let Some(uri) = answer.redirected_to().map(String::from) else {
            break;
        };
        answer = get(uri).await?;
    }
    let (status, body_bytes) = (answer.status, answer.body);

    if status != 200 {
        return Err(SbiError::HttpError {
            status,
            message: format!(
                "JWKS fetch failed: {}",
                String::from_utf8_lossy(&body_bytes)
            ),
        });
    }

    let doc: serde_json::Value = serde_json::from_slice(&body_bytes)
        .map_err(|e| SbiError::InvalidResponse(format!("Invalid JWKS JSON: {e}")))?;
    if doc.get("keys").and_then(|k| k.as_array()).is_none() {
        return Err(SbiError::InvalidResponse(
            "JWKS document has no 'keys' array".into(),
        ));
    }
    Ok(doc)
}

/// Fetch a JWKS document: cleartext HTTP/2 for `http://`, default TLS for
/// `https://`. Back-compat wrapper over [`fetch_jwks_with`].
pub async fn fetch_jwks(jwks_uri: &str) -> SbiResult<serde_json::Value> {
    fetch_jwks_with(jwks_uri, None).await
}

#[cfg(test)]
#[path = "oauth_key_tests.rs"]
mod key_tests;

#[cfg(test)]
mod tests {
    use super::*;

    /// For the process-wide CCA signing key (issue #64): tests that flip it must
    /// not perturb one asserting the default.
    static CCA_KEY_GUARD: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn lock_cca_key() -> std::sync::MutexGuard<'static, ()> {
        let g = CCA_KEY_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        reset_cca_signing_key();
        g
    }

    /// #1665: the production profile alone installs the outbound token client;
    /// the knob alone does too; neither leaves the NF token-free.
    #[test]
    fn the_production_profile_installs_the_outbound_oauth2_client_without_the_knob() {
        use crate::security::SbiProfile;
        let nrf = Some("http://nrf.example:7777");

        let production = outbound_oauth2_client(SbiProfile::Production, false, nrf, NfType::Pcf)
            .expect("production profile, knob off: the client must be installed");
        assert_eq!(production.self_consumer().nf_type, NfType::Pcf);
        assert_eq!(production.nrf_uri(), "http://nrf.example:7777");

        let knob = outbound_oauth2_client(SbiProfile::Dev, true, nrf, NfType::Pcf)
            .expect("dev profile, knob on: the client must be installed");
        assert_eq!(knob.self_consumer().nf_type, NfType::Pcf);

        assert!(outbound_oauth2_client(SbiProfile::Dev, false, nrf, NfType::Pcf).is_none());
        assert!(
            outbound_oauth2_client(SbiProfile::Production, true, Some("  "), NfType::Pcf).is_none(),
            "no NRF configured: there is no Authorization Server to ask"
        );
    }

    /// Issue #64 gaps 1+2: `mint_cca` must produce exactly the assertion the NRF
    /// validates — ES256 header, `sub == iss == nfInstanceId`, `aud` = the
    /// receiving NF type, `iat`/`exp` present — and its signature must verify
    /// against the public half.
    ///
    /// If this drifts, every NF silently loses the ability to authenticate to the
    /// token endpoint and the NRF's default policy refuses them all.
    #[test]
    fn mint_cca_is_verifiable_and_carries_the_claims_the_nrf_checks() {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use base64::Engine;
        use p256::ecdsa::signature::Verifier;

        let key = generate_es256_key();
        let now = 1_700_000_000u64;
        let cca = mint_cca(&key, "amf-1", "NRF", now, CCA_DEFAULT_LIFETIME_SECS, &[]);

        let parts: Vec<&str> = cca.split('.').collect();
        assert_eq!(parts.len(), 3, "a CCA is a three-part JWS");

        let header: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[0]).expect("header b64"))
                .expect("header JSON");
        assert_eq!(
            header["alg"], "ES256",
            "the NRF rejects any other alg, `none` included"
        );

        let claims: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).expect("payload b64"))
                .expect("claims JSON");
        assert_eq!(claims["sub"], "amf-1");
        assert_eq!(claims["iss"], "amf-1", "the assertion is self-issued");
        assert_eq!(claims["aud"], "NRF", "audience is the receiving NF's TYPE");
        assert_eq!(claims["iat"], now);
        assert_eq!(claims["exp"], now + CCA_DEFAULT_LIFETIME_SECS);

        // The signature covers `header.payload` and verifies with the public key.
        let sig = p256::ecdsa::Signature::from_slice(
            &URL_SAFE_NO_PAD.decode(parts[2]).expect("signature b64"),
        )
        .expect("64-byte r||s");
        let signing_input = format!("{}.{}", parts[0], parts[1]);
        key.verifying_key()
            .verify(signing_input.as_bytes(), &sig)
            .expect("the CCA signature must verify against the public key");

        // A tampered payload must not verify — the whole point of signing it.
        let tampered = format!("{}.{}", parts[0], URL_SAFE_NO_PAD.encode(br#"{"sub":"x"}"#));
        assert!(key
            .verifying_key()
            .verify(tampered.as_bytes(), &sig)
            .is_err());
    }

    /// Issue #64 gaps 1+2: a configured signing key puts a `cca` on the wire, and
    /// no key leaves the request unauthenticated.
    #[test]
    fn token_request_carries_a_cca_only_when_a_key_is_configured() {
        let key = Arc::new(generate_es256_key());

        // Per-instance key (no process-global state touched).
        let with_key = OAuth2Client::new("http://nrf:7777", "amf-1", NfType::Amf)
            .with_cca_signing_key(key.clone());
        assert!(with_key.has_cca_signing_key());
        let cca = with_key.build_cca().expect("a key means an assertion");
        let mut req = AccessTokenRequest::new("amf-1", NfType::Amf, NfType::Udm, "nudm-sdm");
        req.cca = Some(cca);
        let body = req.to_form_body();
        assert!(body.contains("cca="), "the CCA must reach the wire: {body}");
        // Still a well-formed form body alongside the mandatory parameters.
        assert!(body.contains("grant_type=client_credentials"));
        assert!(body.contains("nfInstanceId=amf-1"));

        // No key -> no assertion, and no `cca` parameter at all (rather than an
        // empty one, which the NRF would read as "a CCA was presented").
        let without = OAuth2Client::new("http://nrf:7777", "amf-1", NfType::Amf).without_cca();
        assert!(!without.has_cca_signing_key());
        assert!(without.build_cca().is_none());
        let bare = AccessTokenRequest::new("amf-1", NfType::Amf, NfType::Udm, "nudm-sdm");
        assert!(!bare.to_form_body().contains("cca="));
    }

    /// Issue #64: the signing key is resolved PROCESS-WIDE so a deployment gains
    /// client authentication without editing any of the 16 `OAuth2Client::new`
    /// construction sites — a knob duplicated per daemon stays wrong in every one
    /// of them at once.
    #[test]
    fn cca_signing_key_is_resolved_process_wide() {
        let _g = lock_cca_key();

        // Baseline: no override, and (in the test environment) no env var.
        assert!(
            cca_signing_key_default().is_none() || std::env::var(CCA_SIGNING_KEY_FILE_ENV).is_ok(),
            "with no override and no env var, no assertion is sent"
        );

        let key = Arc::new(generate_es256_key());
        set_cca_signing_key(key.clone());
        assert_eq!(
            cca_signing_key_default().map(|k| k.to_bytes()),
            Some(key.to_bytes()),
            "the override is what every new client picks up"
        );
        // A freshly-constructed client inherits it with no per-NF wiring.
        assert!(OAuth2Client::new("http://nrf:7777", "amf-1", NfType::Amf).has_cca_signing_key());

        disable_cca_signing_key();
        assert!(
            cca_signing_key_default().is_none(),
            "an explicit disable beats the env var"
        );

        reset_cca_signing_key();
    }

    /// **Issue #393.** The process-wide chain resolver feeds every newly-built
    /// `OAuth2Client`, so an NF gains `x5c` with no per-daemon wiring — the same
    /// one-implementation argument as the signing key itself.
    ///
    /// This is the reachability half of the criterion: `mint_cca` emitting `x5c`
    /// is useless if no production client ever passes a chain to it. Asserted via
    /// `build_cca`, which is what `request_token` actually calls.
    #[test]
    fn a_configured_chain_reaches_the_cca_a_client_actually_builds() {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use base64::Engine;

        let _g = lock_cca_chain();
        let _k = lock_cca_key();

        // Baseline: no chain configured ⇒ no x5c, which is the no-PKI path.
        let key = Arc::new(generate_es256_key());
        let bare = OAuth2Client::new("http://nrf:7777", "amf-1", NfType::Amf)
            .with_cca_signing_key(key.clone());
        assert!(
            !bare.has_cca_cert_chain(),
            "with nothing configured a client must attach no chain"
        );

        // A chain in the process-wide override reaches a FRESHLY BUILT client.
        let leaf = vec![0x30u8, 0x03, 0x02, 0x01, 0x07];
        if let Ok(mut o) = CCA_CHAIN_OVERRIDE.write() {
            *o = Some(Arc::new(vec![leaf.clone()]));
        }
        let client = OAuth2Client::new("http://nrf:7777", "amf-1", NfType::Amf)
            .with_cca_signing_key(key.clone());
        assert!(
            client.has_cca_cert_chain(),
            "a process-wide chain must reach every new client with no per-NF wiring"
        );

        // And it really lands in the assertion the client sends.
        let cca = client.build_cca().expect("a signing key is configured");
        let header: serde_json::Value = serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(cca.split('.').next().expect("header"))
                .expect("b64"),
        )
        .expect("json");
        let x5c = header["x5c"].as_array().expect("x5c must be present");
        assert_eq!(
            x5c[0].as_str().expect("entry"),
            base64::engine::general_purpose::STANDARD.encode(&leaf),
            "the DER must arrive as RFC 7515 §4.1.6 standard base64"
        );

        // A per-client chain overrides the process-wide one.
        let other = vec![0x30u8, 0x03, 0x02, 0x01, 0x08];
        let overridden = OAuth2Client::new("http://nrf:7777", "amf-1", NfType::Amf)
            .with_cca_signing_key(key)
            .with_cca_cert_chain(vec![other.clone()]);
        let cca = overridden.build_cca().expect("key");
        let header: serde_json::Value = serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(cca.split('.').next().expect("header"))
                .expect("b64"),
        )
        .expect("json");
        assert_eq!(
            header["x5c"][0].as_str().expect("entry"),
            base64::engine::general_purpose::STANDARD.encode(&other)
        );
    }

    /// **Issue #393.** A chain file that parses to ZERO certificates is an error,
    /// not an empty chain.
    ///
    /// The distinction matters for exactly the reason the signing-key loader
    /// distinguishes absent from invalid: returning `Ok(vec![])` would silently
    /// degrade an NF that was CONFIGURED for `x5c` to the no-`x5c` path, and the
    /// only symptom at the far end is a bare `invalid_client` from the NRF.
    #[test]
    fn an_empty_or_missing_cca_chain_file_is_an_error_not_an_empty_chain() {
        let dir = std::env::temp_dir().join(format!("sbi-cca-chain-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("mkdir");

        let empty = dir.join("empty.pem");
        std::fs::write(&empty, b"").expect("write");
        assert!(
            load_cca_cert_chain(&empty).is_err(),
            "a PEM file with no certificates must not yield an empty chain"
        );

        let not_pem = dir.join("garbage.pem");
        std::fs::write(&not_pem, b"this is not a certificate").expect("write");
        assert!(load_cca_cert_chain(&not_pem).is_err());

        assert!(load_cca_cert_chain(&dir.join("absent.pem")).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Issue #64: the shared ES256 key loader distinguishes ABSENT (create one)
    /// from INVALID (a human must look at it). Regenerating on a malformed file
    /// would invalidate every credential already issued under the old key — which
    /// for the NRF's signing key is precisely the gap-4 defect.
    #[test]
    fn load_or_create_es256_key_fails_on_invalid_and_creates_on_absent() {
        let dir = std::env::temp_dir().join(format!("sbi-cca-key-{}", std::process::id()));
        let path = dir.join("nested").join("cca.key");
        let _ = std::fs::remove_dir_all(&dir);

        // Absent -> created, including parent directories, and stable on reload.
        let first = load_or_create_es256_key(&path).expect("absent means create");
        assert!(path.exists());
        let second = load_or_create_es256_key(&path).expect("present means load");
        assert_eq!(
            first.to_bytes(),
            second.to_bytes(),
            "reloading must yield the identical key"
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path)
                .expect("metadata")
                .permissions()
                .mode();
            assert_eq!(
                mode & 0o777,
                0o600,
                "a private key must not be world-readable"
            );
        }

        // Invalid -> error, never a silent replacement. Both shapes: unparseable,
        // and right-encoding-wrong-length (the likelier real corruption, e.g. a
        // truncated write or a partially-mounted secret).
        std::fs::write(&path, "not-hex").expect("write");
        assert!(load_or_create_es256_key(&path).is_err());
        std::fs::write(&path, "aabbcc").expect("write");
        assert!(load_or_create_es256_key(&path).is_err());
        // The file is left untouched, so an operator can still recover it.
        assert_eq!(
            std::fs::read_to_string(&path).expect("read").trim(),
            "aabbcc",
            "a failed load must not overwrite the file it could not parse"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// #2931: the key of a certificate comes as PEM.
    #[test]
    fn an_es256_key_is_read_from_pem_2931() {
        use p256::pkcs8::{EncodePrivateKey, LineEnding};
        let dir = std::env::temp_dir().join(format!("sbi-cca-pem-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("a directory");
        let path = dir.join("cca.key");
        let key = generate_es256_key();
        let pkcs8 = key.to_pkcs8_pem(LineEnding::LF).expect("PKCS #8");
        let secret = p256::SecretKey::from(&key);
        let sec1 = secret.to_sec1_pem(LineEnding::LF).expect("SEC 1");
        // What `openssl ecparam -genkey` writes: the OID of P-256 first.
        let parameters = "-----BEGIN EC PARAMETERS-----\nBggqhkjOPQMBBw==\n\
                          -----END EC PARAMETERS-----\n";
        for text in [
            pkcs8.to_string(),
            pkcs8.replace('\n', "\r\n"),
            sec1.to_string(),
            format!("{parameters}{}", sec1.as_str()),
        ] {
            std::fs::write(&path, &text).expect("write");
            let read = load_or_create_es256_key(&path).expect("a key");
            assert!(read.to_bytes() == key.to_bytes());
        }
        let half = &pkcs8[..pkcs8.len() / 2];
        let encrypted = pkcs8.replace("PRIVATE KEY", "ENCRYPTED PRIVATE KEY");
        for text in [half, parameters, encrypted.as_str()] {
            std::fs::write(&path, text).expect("write");
            let refused = load_or_create_es256_key(&path).unwrap_err().to_string();
            assert!(refused.contains("cca.key"), "{refused}");
            // Nothing of the file in it, and the file is as it was.
            let body = pkcs8.lines().nth(1).unwrap();
            assert!(!refused.contains(&body[..8]), "{refused}");
            assert_eq!(std::fs::read_to_string(&path).expect("read"), text);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Issue #187: the published JWK must be the public half of the key that is
    /// actually signing, and must parse back through the SAME function the NRF
    /// uses to load its trust store (`parse_es256_jwk`).
    ///
    /// Asserted as a round trip rather than against a fixed vector because the
    /// failure that matters is a coordinate mix-up or an endianness slip, which
    /// produces a well-formed JWK for the WRONG key — the NRF would then reject
    /// every CCA this NF signs with `invalid_client` and nothing would say why.
    #[test]
    fn a_published_cca_jwk_is_the_public_half_of_the_signing_key() {
        let key = generate_es256_key();
        let jwk = es256_public_jwk(key.verifying_key(), "nf-187-jwk-roundtrip");

        assert_eq!(jwk["kty"], "EC");
        assert_eq!(jwk["crv"], "P-256");
        assert_eq!(jwk["alg"], "ES256");
        // The NRF keys its trust store by nfInstanceId, so the kid carries it.
        assert_eq!(jwk["kid"], "nf-187-jwk-roundtrip");

        let parsed = parse_es256_jwk(&jwk).expect("the NRF's own loader must accept what we emit");
        assert_eq!(
            &parsed,
            key.verifying_key(),
            "the published JWK must be THIS key's public half, or the NRF verifies CCAs \
             against the wrong key and rejects every one of them"
        );

        // And it really verifies a CCA this key signs (TS 33.501 §13.3.8.3).
        let cca = mint_cca(
            &key,
            "nf-187-jwk-roundtrip",
            NfType::Nrf.to_str(),
            1_000,
            60,
            &[],
        );
        let sig_input = {
            let mut p = cca.rsplitn(2, '.');
            let _sig = p.next();
            p.next().expect("signing input").to_string()
        };
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use base64::Engine;
        use p256::ecdsa::signature::Verifier;
        let sig_bytes = URL_SAFE_NO_PAD
            .decode(cca.rsplit('.').next().expect("signature"))
            .expect("base64url signature");
        let sig = p256::ecdsa::Signature::from_slice(&sig_bytes).expect("r||s signature");
        assert!(
            parsed.verify(sig_input.as_bytes(), &sig).is_ok(),
            "a CCA signed by the private key must verify under the published public JWK"
        );
    }

    /// Issue #187, criterion 4: publishing is idempotent — a second start
    /// republishes the same key rather than rotating it — and the private key it
    /// is derived from survives, because that is what an NRF trust store was
    /// provisioned against.
    #[test]
    fn publishing_a_cca_public_key_twice_republishes_the_same_key() {
        let dir = std::env::temp_dir().join(format!("sbi-cca-pub-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let key_path = dir.join("private").join("amf-cca.key");
        let jwk_dir = dir.join("public");

        // First "start": key created, public half published.
        let first = load_or_create_es256_key(&key_path).expect("absent means create");
        let p1 = publish_cca_public_jwk(&first, "nf-187-idempotent", &jwk_dir).expect("publish");
        assert_eq!(
            p1.file_name().and_then(|n| n.to_str()),
            Some("nf-187-idempotent.jwk"),
            "the NRF keys its trust store by the file stem, so it must be the instance ID"
        );
        let body1 = std::fs::read_to_string(&p1).expect("read");

        // Second "start": same private key loaded, same public JWK republished.
        let second = load_or_create_es256_key(&key_path).expect("present means load");
        assert_eq!(
            first.to_bytes(),
            second.to_bytes(),
            "a restart must reuse the existing private key, not replace it"
        );
        let p2 = publish_cca_public_jwk(&second, "nf-187-idempotent", &jwk_dir).expect("publish");
        assert_eq!(p1, p2);
        assert_eq!(
            body1,
            std::fs::read_to_string(&p2).expect("read"),
            "a second start must republish the SAME public key; a rotated one would silently \
             stop the NRF trusting this NF"
        );

        // A path separator in the instance ID must not escape the directory.
        assert!(
            publish_cca_public_jwk(&second, "../escape", &jwk_dir).is_err(),
            "an instance ID with a path separator must be refused, not written outside the \
             trust-store directory"
        );
        assert!(publish_cca_public_jwk(&second, "  ", &jwk_dir).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// **#1676 review m1.** A refused token is evicted only while it is still the
    /// cached one: a second request refused with the same old token finds the
    /// fresh token the first one fetched, and keeps it.
    ///
    /// REVERT-VERIFIED: with `invalidate_if` removing unconditionally, the fresh
    /// token is evicted and the assertion names it.
    #[tokio::test]
    async fn only_the_refused_token_is_evicted_1676() {
        let cache = TokenCache::new();
        let token = |t: &str| AccessTokenResponse {
            access_token: t.to_string(),
            token_type: "Bearer".to_string(),
            expires_in: Some(3600),
            scope: None,
        };
        cache
            .put("c", NfType::Udm, "nudm-sdm", token("fresh"))
            .await;
        assert!(
            !cache
                .invalidate_if("c", NfType::Udm, "nudm-sdm", "old")
                .await,
            "another token is not evicted"
        );
        assert_eq!(
            cache
                .get("c", NfType::Udm, "nudm-sdm")
                .await
                .map(|t| t.access_token),
            Some("fresh".to_string()),
            "the fresh token is kept"
        );
        assert!(
            cache
                .invalidate_if("c", NfType::Udm, "nudm-sdm", "fresh")
                .await
        );
        assert!(cache.get("c", NfType::Udm, "nudm-sdm").await.is_none());
    }

    /// #1684: a reader looping on the trust-store entry while it is republished
    /// (with alternating keys, so every write changes it) always reads a whole,
    /// usable ES256 JWK, through the NRF's own parser, and it is one of the two keys.
    /// The directory holds only the entry afterwards (no temporary file left), and
    /// the entry is world-readable.
    ///
    /// REVERT-VERIFIED: with `write_atomically` replaced by `std::fs::write`, the
    /// reader sees an empty or truncated file and the assertion names it.
    #[test]
    fn a_reader_never_sees_a_partial_cca_jwk_while_it_is_republished_1684() {
        let dir = std::env::temp_dir().join(format!(
            "sbi-cca-atomic-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or_default()
        ));
        let (a, b) = (generate_es256_key(), generate_es256_key());
        let path = publish_cca_public_jwk(&a, "nf-1684", &dir).expect("publish");
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let reader = {
            let (path, stop) = (path.clone(), std::sync::Arc::clone(&stop));
            let keys = (*a.verifying_key(), *b.verifying_key());
            std::thread::spawn(move || {
                let mut reads = 0usize;
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    let text = std::fs::read_to_string(&path).expect("the entry always exists");
                    let jwk: serde_json::Value = serde_json::from_str(&text)
                        .unwrap_or_else(|e| panic!("a partial JWK was read ({e}): {text:?}"));
                    let key = parse_es256_jwk(&jwk).expect("a usable JWK");
                    assert!(key == keys.0 || key == keys.1, "one of the two keys");
                    reads += 1;
                }
                reads
            })
        };
        for i in 0..2_000 {
            let key = if i % 2 == 0 { &b } else { &a };
            publish_cca_public_jwk(key, "nf-1684", &dir).expect("republish");
        }
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let reads = reader.join().expect("the reader saw only whole JWKs");
        assert!(reads > 0, "the reader ran");
        let left: Vec<_> = std::fs::read_dir(&dir)
            .expect("dir")
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(left, ["nf-1684.jwk"], "no temporary file is left behind");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).expect("meta").permissions().mode();
            assert_eq!(mode & 0o777, 0o644, "a public key the NRF reads");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// #1684 (failure path): a publish that cannot complete leaves the published
    /// entry as it was and no temporary file beside it. Here the rename fails
    /// because a directory sits where the entry goes.
    ///
    /// REVERT-VERIFIED: with the `Pending` guard's removal dropped, the temporary
    /// file is left and the listing assertion names it.
    #[test]
    fn a_failed_cca_jwk_publish_leaves_no_temporary_file_1684() {
        let dir = std::env::temp_dir().join(format!(
            "sbi-cca-fail-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or_default()
        ));
        std::fs::create_dir_all(dir.join("nf-1684b.jwk").join("occupied")).expect("blocker");
        let err = publish_cca_public_jwk(&generate_es256_key(), "nf-1684b", &dir);
        assert!(err.is_err(), "the rename onto a non-empty directory fails");
        let left: Vec<_> = std::fs::read_dir(&dir)
            .expect("dir")
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            left,
            ["nf-1684b.jwk"],
            "only the blocker: no temporary file"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_access_token_request_form_body() {
        let req = AccessTokenRequest::new(
            "nf-instance-123",
            NfType::Amf,
            NfType::Smf,
            "nsmf-pdusession",
        );
        let body = req.to_form_body();
        assert!(body.contains("grant_type=client_credentials"));
        assert!(body.contains("nfInstanceId=nf-instance-123"));
        assert!(body.contains("nfType=AMF"));
        assert!(body.contains("targetNfType=SMF"));
        assert!(body.contains("scope=nsmf-pdusession"));
    }

    #[test]
    fn test_access_token_response_serialization() {
        let response = AccessTokenResponse {
            access_token: "eyJhbGciOi.eyJpc3Mi.signature".to_string(),
            token_type: "Bearer".to_string(),
            expires_in: Some(3600),
            scope: Some("nsmf-pdusession".to_string()),
        };

        let json = serde_json::to_string(&response).unwrap();
        assert!(json.contains("Bearer"));
        assert!(json.contains("3600"));

        let parsed: AccessTokenResponse = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.access_token, response.access_token);
    }

    #[test]
    fn test_validate_token_response_ok() {
        let response = AccessTokenResponse {
            access_token: "some-token".to_string(),
            token_type: "Bearer".to_string(),
            expires_in: Some(3600),
            scope: None,
        };
        assert!(validate_token_response(&response).is_ok());
    }

    #[test]
    fn test_validate_token_response_empty_token() {
        let response = AccessTokenResponse {
            access_token: String::new(),
            token_type: "Bearer".to_string(),
            expires_in: None,
            scope: None,
        };
        assert!(validate_token_response(&response).is_err());
    }

    #[test]
    fn test_validate_token_response_bad_type() {
        let response = AccessTokenResponse {
            access_token: "some-token".to_string(),
            token_type: "MAC".to_string(),
            expires_in: None,
            scope: None,
        };
        assert!(validate_token_response(&response).is_err());
    }

    #[test]
    fn test_decode_jwt_parts() {
        // Build a simple JWT: header.payload.signature (base64url encoded)
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use base64::Engine;

        let header = URL_SAFE_NO_PAD.encode(b"{\"alg\":\"RS256\"}");
        let payload = URL_SAFE_NO_PAD.encode(b"{\"sub\":\"test\"}");
        let sig = URL_SAFE_NO_PAD.encode(b"fakesig");

        let token = format!("{header}.{payload}.{sig}");
        let result = decode_jwt_parts(&token);
        assert!(result.is_ok());

        let (h, p, s) = result.unwrap();
        assert_eq!(h, b"{\"alg\":\"RS256\"}");
        assert_eq!(p, b"{\"sub\":\"test\"}");
        assert_eq!(s, b"fakesig");
    }

    #[test]
    fn test_decode_jwt_parts_invalid() {
        assert!(decode_jwt_parts("not-a-jwt").is_err());
        assert!(decode_jwt_parts("a.b").is_err());
    }

    /// A token response with the given access token, for cache tests.
    fn token_response(access_token: &str, scope: Option<&str>) -> AccessTokenResponse {
        AccessTokenResponse {
            access_token: access_token.to_string(),
            token_type: "Bearer".to_string(),
            expires_in: Some(3600),
            scope: scope.map(str::to_string),
        }
    }

    #[tokio::test]
    async fn test_token_cache_basic() {
        let cache = TokenCache::new();
        let consumer = "amf-1";

        // Nothing cached yet
        assert!(cache
            .get(consumer, NfType::Smf, "nsmf-pdusession")
            .await
            .is_none());

        // Store a token
        let response = token_response("cached-token", Some("nsmf-pdusession"));
        cache
            .put(consumer, NfType::Smf, "nsmf-pdusession", response.clone())
            .await;

        // Should be retrievable
        let cached = cache.get(consumer, NfType::Smf, "nsmf-pdusession").await;
        assert!(cached.is_some());
        assert_eq!(cached.unwrap().access_token, "cached-token");

        // Different key should miss — on any of the three components
        assert!(cache
            .get(consumer, NfType::Amf, "nsmf-pdusession")
            .await
            .is_none());
        assert!(cache
            .get(consumer, NfType::Smf, "other-scope")
            .await
            .is_none());
        assert!(cache
            .get("smf-9", NfType::Smf, "nsmf-pdusession")
            .await
            .is_none());
    }

    #[tokio::test]
    async fn test_token_cache_clear() {
        let cache = TokenCache::new();
        cache
            .put("amf-1", NfType::Smf, "scope", token_response("token", None))
            .await;
        assert!(cache.get("amf-1", NfType::Smf, "scope").await.is_some());

        cache.clear().await;
        assert!(cache.get("amf-1", NfType::Smf, "scope").await.is_none());
    }

    /// nextgcore #101 criterion 4: two distinct consumers of the SAME
    /// (target, scope) must hold two distinct tokens, not share one. Before the
    /// key gained its consumer component, the second `get` here returned the
    /// FIRST consumer's token — which is how one consumer received another's
    /// authorisation scope at the producer.
    #[tokio::test]
    async fn two_consumers_of_one_target_scope_do_not_share_a_token() {
        let cache = TokenCache::new();
        let (target, scope) = (NfType::Udm, "nudm-sdm");

        cache
            .put(
                "amf-1",
                target,
                scope,
                token_response("token-for-amf", None),
            )
            .await;
        cache
            .put(
                "smf-2",
                target,
                scope,
                token_response("token-for-smf", None),
            )
            .await;

        assert_eq!(
            cache
                .get("amf-1", target, scope)
                .await
                .unwrap()
                .access_token,
            "token-for-amf"
        );
        assert_eq!(
            cache
                .get("smf-2", target, scope)
                .await
                .unwrap()
                .access_token,
            "token-for-smf"
        );

        // A third consumer gets nothing rather than inheriting either token.
        assert!(cache.get("pcf-3", target, scope).await.is_none());
    }

    /// Invalidating one consumer's token must leave every other consumer's
    /// intact: a producer refusing one consumer's token says nothing about the
    /// others, and evicting all of them would re-mint the whole fleet's tokens
    /// on a single 401.
    #[tokio::test]
    async fn invalidate_is_scoped_to_one_consumer() {
        let cache = TokenCache::new();
        let (target, scope) = (NfType::Udm, "nudm-sdm");
        cache
            .put("amf-1", target, scope, token_response("a", None))
            .await;
        cache
            .put("smf-2", target, scope, token_response("b", None))
            .await;

        cache.invalidate("amf-1", target, scope).await;

        assert!(cache.get("amf-1", target, scope).await.is_none());
        assert_eq!(
            cache
                .get("smf-2", target, scope)
                .await
                .unwrap()
                .access_token,
            "b"
        );
    }

    #[test]
    fn test_access_token_error_serialization() {
        let error = AccessTokenError {
            error: "invalid_scope".to_string(),
            error_description: Some("The requested scope is invalid".to_string()),
            error_uri: None,
        };

        let json = serde_json::to_string(&error).unwrap();
        let parsed: AccessTokenError = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.error, "invalid_scope");
    }

    #[test]
    fn test_access_token_claims_serialization() {
        let claims = AccessTokenClaims {
            iss: "nrf-instance-id".to_string(),
            sub: "amf-instance-id".to_string(),
            aud: serde_json::Value::String("SMF".to_string()),
            scope: "nsmf-pdusession".to_string(),
            exp: 1700000000,
            producer: Default::default(),
        };

        let json = serde_json::to_string(&claims).unwrap();
        let parsed: AccessTokenClaims = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.iss, "nrf-instance-id");
        assert_eq!(parsed.scope, "nsmf-pdusession");
    }

    #[test]
    fn test_url_encode() {
        assert_eq!(url_encode("hello"), "hello");
        assert_eq!(url_encode("hello world"), "hello+world");
        assert_eq!(url_encode("a=b&c=d"), "a%3Db%26c%3Dd");
    }

    /// #3360: the address that is dialled, and the name the certificate has to carry.
    #[test]
    fn a_request_goes_to_the_address_that_was_checked_3360() {
        for (uri, scheme, host, port) in [
            ("https://nrf2.example", "https", "nrf2.example", 443),
            (
                "http://nrf2.example/oauth2/token",
                "http",
                "nrf2.example",
                80,
            ),
            ("https://[fd00::2]/oauth2/token", "https", "fd00::2", 443),
            ("https://[fd00::2]:7777", "https", "fd00::2", 7777),
            (
                "https://nrf2.example:7777?a=b",
                "https",
                "nrf2.example",
                7777,
            ),
            ("https://nrf2.example?a=b", "https", "nrf2.example", 443),
            ("https://NRF2.example.:7777/", "https", "nrf2.example", 7777),
            // The forms of a configured NRF URI.
            ("http://127.0.0.10:7777", "http", "127.0.0.10", 7777),
            ("https://nrf.local:443", "https", "nrf.local", 443),
            ("http://nrf:7777/some/path", "http", "nrf", 7777),
            ("nrf:7777", "http", "nrf", 7777),
        ] {
            let target = dial_target(uri).expect(uri);
            let read = (target.scheme.as_str(), target.host.as_str(), target.port);
            assert_eq!(read, (scheme, host, port), "{uri}");
            rustls::pki_types::ServerName::try_from(target.host).expect(uri);
        }
        for bad in [
            "http://",
            "ftp://nrf:7777",
            "https://a@nrf:7777",
            "https://nrf:x",
        ] {
            assert!(dial_target(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn test_oauth2_client_creation() {
        let client = OAuth2Client::new("http://127.0.0.10:7777", "amf-instance-001", NfType::Amf);
        assert_eq!(client.nrf_uri(), "http://127.0.0.10:7777");
    }

    // --- ES256 access-token verification (NRF auth stage 3) ---

    fn build_es256_token(sk: &p256::ecdsa::SigningKey, kid: &str, exp: u64) -> String {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use base64::Engine;
        use p256::ecdsa::{signature::Signer, Signature};

        let header = format!(r#"{{"alg":"ES256","typ":"JWT","kid":"{kid}"}}"#);
        let claims = serde_json::json!({
            "iss": "NRF", "sub": "amf-1", "aud": "UDM", "scope": "nudm-sdm", "exp": exp, "iat": 0
        })
        .to_string();
        let h = URL_SAFE_NO_PAD.encode(header.as_bytes());
        let p = URL_SAFE_NO_PAD.encode(claims.as_bytes());
        let sig: Signature = sk.sign(format!("{h}.{p}").as_bytes());
        let s = URL_SAFE_NO_PAD.encode(sig.to_bytes());
        format!("{h}.{p}.{s}")
    }

    fn jwks_for(sk: &p256::ecdsa::SigningKey, kid: &str) -> serde_json::Value {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use base64::Engine;
        let point = sk.verifying_key().to_encoded_point(false);
        serde_json::json!({"keys":[{
            "kty":"EC","crv":"P-256","use":"sig","alg":"ES256","kid":kid,
            "x": URL_SAFE_NO_PAD.encode(point.x().unwrap()),
            "y": URL_SAFE_NO_PAD.encode(point.y().unwrap()),
        }]})
    }

    fn future_exp() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 3600
    }

    #[test]
    fn test_verify_valid_token_against_jwks() {
        let sk = p256::ecdsa::SigningKey::from_slice(&[7u8; 32]).unwrap();
        let token = build_es256_token(&sk, "nrf-es256", future_exp());
        let claims = verify_access_token_with_jwks(&token, &jwks_for(&sk, "nrf-es256"))
            .expect("valid token verifies");
        assert_eq!(claims.iss, "NRF");
        assert_eq!(claims.scope, "nudm-sdm");
    }

    #[test]
    fn test_verify_rejects_tampered_token() {
        let sk = p256::ecdsa::SigningKey::from_slice(&[7u8; 32]).unwrap();
        let token = build_es256_token(&sk, "nrf-es256", future_exp());
        let jwks = jwks_for(&sk, "nrf-es256");
        let mut parts: Vec<&str> = token.split('.').collect();
        let tampered_payload = format!("{}x", parts[1]);
        parts[1] = tampered_payload.as_str();
        assert!(verify_access_token_with_jwks(&parts.join("."), &jwks).is_err());
    }

    #[test]
    fn test_verify_rejects_wrong_key() {
        let sk = p256::ecdsa::SigningKey::from_slice(&[7u8; 32]).unwrap();
        let other = p256::ecdsa::SigningKey::from_slice(&[9u8; 32]).unwrap();
        let token = build_es256_token(&sk, "nrf-es256", future_exp());
        assert!(verify_access_token_with_jwks(&token, &jwks_for(&other, "nrf-es256")).is_err());
    }

    #[test]
    fn test_verify_rejects_expired_token() {
        let sk = p256::ecdsa::SigningKey::from_slice(&[7u8; 32]).unwrap();
        let token = build_es256_token(&sk, "nrf-es256", 1); // exp in 1970
        let err = verify_access_token_with_jwks(&token, &jwks_for(&sk, "nrf-es256")).unwrap_err();
        assert!(format!("{err:?}").contains("expired"));
    }

    #[test]
    fn test_authorize_bearer_header() {
        let sk = p256::ecdsa::SigningKey::from_slice(&[7u8; 32]).unwrap();
        let token = build_es256_token(&sk, "nrf-es256", future_exp());
        let jwks = jwks_for(&sk, "nrf-es256");

        // Valid "Bearer <token>" authorizes.
        let header = format!("Bearer {token}");
        assert!(authorize_bearer(Some(&header), &jwks).is_ok());

        // Missing header, non-bearer scheme, and a bad token are all rejected.
        assert!(authorize_bearer(None, &jwks).is_err());
        assert!(authorize_bearer(Some("Basic abc"), &jwks).is_err());
        assert!(authorize_bearer(Some("Bearer not.a.jwt"), &jwks).is_err());
    }

    // --- audience ('aud') validation (T1.2, RFC 7519 / TS 33.501 §13.4.1.2) ---

    #[test]
    fn test_check_audience_string_and_array() {
        // Single-string aud: exact match accepted, mismatch rejected.
        assert!(check_audience(&serde_json::json!("UDM"), "UDM").is_ok());
        assert!(check_audience(&serde_json::json!("UDM"), "AMF").is_err());

        // Array aud: accepted when any entry matches.
        let arr = serde_json::json!(["AMF", "UDM", "SMF"]);
        assert!(check_audience(&arr, "UDM").is_ok());
        assert!(check_audience(&arr, "PCF").is_err());

        // Non-string/array aud (malformed) is rejected.
        assert!(check_audience(&serde_json::json!(42), "UDM").is_err());
    }

    /// #2629: the answer that has these texts passes other NFs, so they say what is expected and
    /// not what the token has.
    #[test]
    fn a_refusal_does_not_quote_the_token_2629() {
        let sk = p256::ecdsa::SigningKey::from_slice(&[7u8; 32]).unwrap();
        let of_wrong_type = {
            use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
            use p256::ecdsa::{signature::Signer, Signature};
            let claims = r#"{"iss":"i","sub":"s","aud":"a","scope":"s","exp":"HIDDEN"}"#;
            let input = format!(
                "{}.{}",
                URL_SAFE_NO_PAD.encode(r#"{"alg":"ES256","kid":"k"}"#),
                URL_SAFE_NO_PAD.encode(claims)
            );
            let signature: Signature = sk.sign(input.as_bytes());
            let token = format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature.to_bytes()));
            verify_access_token_with_jwks(&token, &jwks_for(&sk, "k"))
        };
        for (refusal, says) in [
            (of_wrong_type.map(|_| ()), "a claim of the token"),
            (
                check_audience(&serde_json::json!(["HIDDEN"]), "UDM"),
                "'UDM'",
            ),
            (check_token_scope("HIDDEN", "nudm-sdm"), "'nudm-sdm'"),
        ] {
            let text = refusal.expect_err("refused").to_string();
            assert!(text.contains(says) && !text.contains("HIDDEN"), "{text}");
        }
    }

    /// The fixed test token (see `build_es256_token`) has `aud == "UDM"`.
    #[test]
    fn test_authorize_bearer_aud_matching_accepted() {
        let sk = p256::ecdsa::SigningKey::from_slice(&[7u8; 32]).unwrap();
        let token = build_es256_token(&sk, "nrf-es256", future_exp());
        let jwks = jwks_for(&sk, "nrf-es256");
        let header = format!("Bearer {token}");

        // Matching expected audience: accepted.
        let claims = authorize_bearer_aud(Some(&header), &jwks, Some("UDM"))
            .expect("matching aud authorizes");
        assert_eq!(claims.aud, serde_json::json!("UDM"));
    }

    #[test]
    fn test_authorize_bearer_aud_wrong_rejected() {
        let sk = p256::ecdsa::SigningKey::from_slice(&[7u8; 32]).unwrap();
        let token = build_es256_token(&sk, "nrf-es256", future_exp());
        let jwks = jwks_for(&sk, "nrf-es256");
        let header = format!("Bearer {token}");

        // Wrong expected audience: rejected even though signature/exp are good.
        let err = authorize_bearer_aud(Some(&header), &jwks, Some("AMF")).unwrap_err();
        assert!(matches!(err, SbiError::AuthorizationFailed(_)));
    }

    #[test]
    fn test_authorize_bearer_aud_absent_expectation_skips() {
        let sk = p256::ecdsa::SigningKey::from_slice(&[7u8; 32]).unwrap();
        let token = build_es256_token(&sk, "nrf-es256", future_exp());
        let jwks = jwks_for(&sk, "nrf-es256");
        let header = format!("Bearer {token}");

        // No expected audience: audience check skipped (prior behaviour).
        assert!(authorize_bearer_aud(Some(&header), &jwks, None).is_ok());
        // And plain authorize_bearer still works (delegates with None).
        assert!(authorize_bearer(Some(&header), &jwks).is_ok());
    }

    #[tokio::test]
    async fn test_jwks_cache_authorize_aud() {
        let sk = p256::ecdsa::SigningKey::from_slice(&[7u8; 32]).unwrap();
        let cache = JwksCache::new("http://127.0.0.1:1/unused");
        cache.seed(jwks_for(&sk, "nrf-es256")).await;

        let token = build_es256_token(&sk, "nrf-es256", future_exp());
        let header = format!("Bearer {token}");

        // Matching aud through the cache path.
        assert!(cache
            .authorize_aud(Some(&header), Some("UDM"))
            .await
            .is_ok());
        // Wrong aud rejected.
        assert!(matches!(
            cache.authorize_aud(Some(&header), Some("AMF")).await,
            Err(SbiError::AuthorizationFailed(_))
        ));
        // No expectation skips.
        assert!(cache.authorize_aud(Some(&header), None).await.is_ok());
    }

    // --- JWKS fetch + cache (NRF auth stage 4b) ---

    /// Serve `jwks` on every request over cleartext HTTP/2 from an ephemeral
    /// local port.
    async fn serve_jwks(jwks: serde_json::Value) -> std::net::SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let body = jwks.to_string();
                tokio::spawn(async move {
                    let io = hyper_util::rt::TokioIo::new(stream);
                    let svc = hyper::service::service_fn(move |_req| {
                        let body = body.clone();
                        async move {
                            Ok::<_, std::convert::Infallible>(hyper::Response::new(
                                http_body_util::Full::new(bytes::Bytes::from(body)),
                            ))
                        }
                    });
                    let _ = hyper::server::conn::http2::Builder::new(
                        hyper_util::rt::TokioExecutor::new(),
                    )
                    .serve_connection(io, svc)
                    .await;
                });
            }
        });
        addr
    }

    #[test]
    fn test_jwks_cache_uri_construction() {
        assert_eq!(
            JwksCache::for_nrf("http://nrf:7777").jwks_uri(),
            "http://nrf:7777/nnrf-oauth2/v1/jwks"
        );
        assert_eq!(
            JwksCache::for_nrf("http://nrf:7777/").jwks_uri(),
            "http://nrf:7777/nnrf-oauth2/v1/jwks"
        );
    }

    #[tokio::test]
    async fn test_jwks_cache_seeded_authorize() {
        let sk = p256::ecdsa::SigningKey::from_slice(&[7u8; 32]).unwrap();
        let cache = JwksCache::new("http://127.0.0.1:1/unused");
        cache.seed(jwks_for(&sk, "nrf-es256")).await;

        let token = build_es256_token(&sk, "nrf-es256", future_exp());
        let header = format!("Bearer {token}");
        assert!(cache.authorize(Some(&header)).await.is_ok());
        assert!(matches!(
            cache.authorize(Some("Bearer not.a.jwt")).await,
            Err(SbiError::AuthorizationFailed(_))
        ));
    }

    #[tokio::test]
    async fn test_fetch_jwks_live() {
        let sk = p256::ecdsa::SigningKey::from_slice(&[7u8; 32]).unwrap();
        let addr = serve_jwks(jwks_for(&sk, "nrf-es256")).await;
        let doc = fetch_jwks(&format!("http://{addr}/nnrf-oauth2/v1/jwks"))
            .await
            .expect("live JWKS fetch succeeds");
        assert_eq!(doc["keys"][0]["kid"], "nrf-es256");
    }

    // --- sbi-01: TLS for OAuth2 token + JWKS over https:// ---

    #[test]
    fn test_oauth2_client_tls_default_off() {
        let c = OAuth2Client::new("http://127.0.0.10:7777", "amf-1", NfType::Amf);
        assert!(c.tls.is_none());
    }

    #[test]
    fn test_jwks_cache_tls_default_off() {
        assert!(JwksCache::new("http://nrf:7777/jwks").tls.is_none());
        assert!(JwksCache::for_nrf("http://nrf:7777").tls.is_none());
    }

    #[tokio::test]
    async fn test_fetch_jwks_http_ignores_tls_connector() {
        // Load-bearing matched-sim guard: passing a real TLS connector to an
        // http:// URI must be a no-op — the cleartext path is taken and the
        // connector is never consulted, so the plaintext fetch still succeeds
        // (a TLS handshake against this plaintext h2c server would fail).
        let sk = p256::ecdsa::SigningKey::from_slice(&[7u8; 32]).unwrap();
        let addr = serve_jwks(jwks_for(&sk, "nrf-es256")).await;
        let connector = TlsConnector::from(Arc::new(
            crate::tls::build_client_config(None, false).unwrap(),
        ));
        let doc = fetch_jwks_with(
            &format!("http://{addr}/nnrf-oauth2/v1/jwks"),
            Some(&connector),
        )
        .await
        .expect("http:// path ignores the TLS connector");
        assert_eq!(doc["keys"][0]["kid"], "nrf-es256");
    }

    /// Serve `jwks` over HTTP/2-in-TLS (self-signed "localhost" cert) from an
    /// ephemeral local port.
    async fn serve_jwks_tls(jwks: serde_json::Value) -> std::net::SocketAddr {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer};
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_der = CertificateDer::from(cert.cert.der().to_vec());
        let key_der = PrivateKeyDer::try_from(cert.key_pair.serialize_der()).unwrap();
        let server_config = crate::tls::build_server_config(vec![cert_der], key_der).unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let acceptor = acceptor.clone();
                let body = jwks.to_string();
                tokio::spawn(async move {
                    let Ok(tls_stream) = acceptor.accept(stream).await else {
                        return;
                    };
                    let io = hyper_util::rt::TokioIo::new(tls_stream);
                    let svc = hyper::service::service_fn(move |_req| {
                        let body = body.clone();
                        async move {
                            Ok::<_, std::convert::Infallible>(hyper::Response::new(
                                http_body_util::Full::new(bytes::Bytes::from(body)),
                            ))
                        }
                    });
                    let _ = hyper::server::conn::http2::Builder::new(
                        hyper_util::rt::TokioExecutor::new(),
                    )
                    .serve_connection(io, svc)
                    .await;
                });
            }
        });
        addr
    }

    #[tokio::test]
    async fn test_fetch_jwks_over_tls() {
        let sk = p256::ecdsa::SigningKey::from_slice(&[7u8; 32]).unwrap();
        let addr = serve_jwks_tls(jwks_for(&sk, "nrf-es256")).await;
        // Self-signed server cert ⇒ an insecure client connector skips verify.
        let connector = TlsConnector::from(Arc::new(
            crate::tls::build_client_config(None, true).unwrap(),
        ));
        let doc = fetch_jwks_with(
            &format!("https://{addr}/nnrf-oauth2/v1/jwks"),
            Some(&connector),
        )
        .await
        .expect("https:// JWKS fetch over TLS succeeds");
        assert_eq!(doc["keys"][0]["kid"], "nrf-es256");
    }

    #[tokio::test]
    async fn test_jwks_cache_over_tls_with_connector() {
        let sk = p256::ecdsa::SigningKey::from_slice(&[7u8; 32]).unwrap();
        let addr = serve_jwks_tls(jwks_for(&sk, "nrf-es256")).await;
        let connector = TlsConnector::from(Arc::new(
            crate::tls::build_client_config(None, true).unwrap(),
        ));
        let cache =
            JwksCache::new(format!("https://{addr}/nnrf-oauth2/v1/jwks")).with_tls(connector);
        let token = build_es256_token(&sk, "nrf-es256", future_exp());
        let claims = cache
            .authorize(Some(&format!("Bearer {token}")))
            .await
            .expect("TLS JWKS cache verifies a token");
        assert_eq!(claims.iss, "NRF");
    }

    #[tokio::test]
    async fn test_jwks_cache_lazy_fetch_and_authorize() {
        let sk = p256::ecdsa::SigningKey::from_slice(&[7u8; 32]).unwrap();
        let addr = serve_jwks(jwks_for(&sk, "nrf-es256")).await;
        let cache = JwksCache::new(format!("http://{addr}/nnrf-oauth2/v1/jwks"));

        let token = build_es256_token(&sk, "nrf-es256", future_exp());
        let header = format!("Bearer {token}");
        let claims = cache
            .authorize(Some(&header))
            .await
            .expect("lazy fetch + verify succeeds");
        assert_eq!(claims.iss, "NRF");
    }

    #[tokio::test]
    async fn test_jwks_cache_refreshes_on_kid_rotation() {
        // The NRF rotated its key: the cache holds the old document, the
        // server publishes the new one, and a fresh token uses the new kid.
        let old_sk = p256::ecdsa::SigningKey::from_slice(&[7u8; 32]).unwrap();
        let new_sk = p256::ecdsa::SigningKey::from_slice(&[9u8; 32]).unwrap();
        let addr = serve_jwks(jwks_for(&new_sk, "nrf-es256-v2")).await;

        let cache = JwksCache::new(format!("http://{addr}/nnrf-oauth2/v1/jwks"));
        cache.seed(jwks_for(&old_sk, "nrf-es256-v1")).await;

        let token = build_es256_token(&new_sk, "nrf-es256-v2", future_exp());
        let header = format!("Bearer {token}");
        let claims = cache
            .authorize(Some(&header))
            .await
            .expect("kid miss triggers refresh and the new key verifies");
        assert_eq!(claims.iss, "NRF");
    }

    #[tokio::test]
    async fn test_jwks_fetch_failure_is_not_authorization_failed() {
        // Nothing listens on the target: the error must be a transport
        // error, not AuthorizationFailed, so servers can answer 503 not 401.
        let cache = JwksCache::new("http://127.0.0.1:1/nnrf-oauth2/v1/jwks");
        let err = cache.authorize(Some("Bearer a.b.c")).await.unwrap_err();
        assert!(!matches!(err, SbiError::AuthorizationFailed(_)));
    }

    /// #2910: an NRF that sends the headers of its answer and then nothing, or
    /// half the body, does not hold a token or key request past its limit.
    #[tokio::test]
    async fn a_stalled_nrf_answer_ends_token_and_key_requests() {
        const LIMIT: Duration = Duration::from_millis(300);
        for sent in [&b""[..], &b"{\"keys\":["[..]] {
            let (addr, seen) = crate::test_support::stalling_peer(200, sent).await;
            let nrf = format!("http://{addr}");
            let mut client = OAuth2Client::isolated_for_test(&nrf, "amf-1", NfType::Amf);
            client.answer_timeout = LIMIT;
            let token = client.get_token(NfType::Udm, "nudm-sdm");
            let token = tokio::time::timeout(Duration::from_secs(20), token)
                .await
                .expect("the token request ends by itself");
            assert!(matches!(token, Err(SbiError::Timeout)), "{token:?}");

            let uri = format!("{nrf}/jwks");
            let keys = fetch_jwks_from(&uri, None, None, LIMIT);
            let keys = tokio::time::timeout(Duration::from_secs(20), keys)
                .await
                .expect("the key request ends by itself");
            assert!(matches!(keys, Err(SbiError::Timeout)), "{keys:?}");
            assert_eq!(seen.load(std::sync::atomic::Ordering::SeqCst), 2);
        }
    }

    // --- the access token URI (#2695) ---

    /// An NRF that answers `status` at the standard token URI and issues tokens at
    /// the old one, unless `status` is 200: then it has the standard one only. It
    /// notes the URI of each request.
    async fn token_uris_nrf(
        status: u16,
    ) -> (
        crate::server::SbiServer,
        String,
        Arc<std::sync::Mutex<Vec<String>>>,
    ) {
        let (listener, addr) = crate::test_support::bound_listener().into_parts();
        let server = crate::server::SbiServer::on_listener(
            crate::server::SbiServerConfig::new(addr),
            listener,
        );
        let asked = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = asked.clone();
        server
            .start(move |request: crate::message::SbiRequest| {
                let path = request.header.uri.clone();
                seen.lock().unwrap().push(path.clone());
                async move {
                    let status = match path.as_str() {
                        OAuth2Client::TOKEN_PATH_STANDARD => status,
                        OAuth2Client::TOKEN_PATH_BESPOKE if status != 200 => 200,
                        _ => 404,
                    };
                    let body = if status == 200 {
                        r#"{"access_token":"tok","token_type":"Bearer","expires_in":3600}"#
                    } else {
                        "{}"
                    };
                    crate::message::SbiResponse::with_status(status)
                        .with_body(body, "application/json")
                }
            })
            .await
            .expect("the NRF starts");
        (server, format!("http://{addr}"), asked)
    }

    /// Ask for a token `times` times: the statuses, 200 for a token.
    async fn ask_for_tokens(client: &OAuth2Client, times: usize) -> Vec<u16> {
        let mut statuses = Vec::new();
        for _ in 0..times {
            statuses.push(match client.request_token(NfType::Udm, "nudm-sdm").await {
                Ok(_) => 200,
                Err(SbiError::TokenRequestRefused { status, .. }) => status,
                Err(e) => panic!("{e}"),
            });
        }
        statuses
    }

    /// A body streamed in chunks with no size hint, so hyper sends no
    /// `Content-Length` and only the streamed cap can stop it (#1681).
    struct Chunked1681(std::collections::VecDeque<bytes::Bytes>);

    impl hyper::body::Body for Chunked1681 {
        type Data = bytes::Bytes;
        type Error = std::convert::Infallible;
        fn poll_frame(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
            std::task::Poll::Ready(self.0.pop_front().map(|b| Ok(hyper::body::Frame::data(b))))
        }
    }

    /// An NRF stand-in answering every request 200 with `json` padded with
    /// trailing spaces (still valid JSON) to `total` bytes, streamed in 4 KiB
    /// chunks with no `Content-Length` (#1681).
    async fn serve_padded_json_1681(json: &'static str, total: usize) -> std::net::SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let io = hyper_util::rt::TokioIo::new(stream);
                    let svc = hyper::service::service_fn(
                        move |_req: hyper::Request<hyper::body::Incoming>| async move {
                            let mut body = json.as_bytes().to_vec();
                            body.resize(total.max(json.len()), b' ');
                            let chunks = body
                                .chunks(4096)
                                .map(bytes::Bytes::copy_from_slice)
                                .collect();
                            let mut resp = hyper::Response::new(Chunked1681(chunks));
                            resp.headers_mut().insert(
                                hyper::header::CONTENT_TYPE,
                                "application/json".parse().unwrap(),
                            );
                            Ok::<_, std::convert::Infallible>(resp)
                        },
                    );
                    let _ = hyper::server::conn::http2::Builder::new(
                        hyper_util::rt::TokioExecutor::new(),
                    )
                    .serve_connection(io, svc)
                    .await;
                });
            }
        });
        addr
    }

    /// #1681: the NRF's access-token answer is read with a bound, while streaming:
    /// a valid AccessTokenRsp padded one byte past [`TOKEN_RESPONSE_MAX_BODY`] is
    /// refused, the same answer at the bound is accepted.
    ///
    /// REVERT-VERIFIED: with the token read back to an unbounded `collect`, the
    /// over-cap answer parses and `expect_err` fails.
    #[tokio::test]
    async fn the_nrf_token_answer_is_read_with_a_bound_1681() {
        const TOKEN: &str = r#"{"access_token":"tok","token_type":"Bearer","expires_in":3600}"#;
        let client = |addr: std::net::SocketAddr| {
            OAuth2Client::new(format!("http://{addr}"), "amf-1", NfType::Amf)
        };
        let at = serve_padded_json_1681(TOKEN, TOKEN_RESPONSE_MAX_BODY).await;
        let ok = client(at)
            .request_token(NfType::Udm, "nudm-sdm")
            .await
            .expect("an answer at the bound is read");
        assert_eq!(ok.access_token, "tok");
        let over = serve_padded_json_1681(TOKEN, TOKEN_RESPONSE_MAX_BODY + 1).await;
        let err = client(over)
            .request_token(NfType::Udm, "nudm-sdm")
            .await
            .expect_err("one byte over the bound is refused");
        assert!(
            err.to_string().contains(&format!(
                "token response over the {TOKEN_RESPONSE_MAX_BODY}-byte limit"
            )),
            "{err}"
        );
    }

    async fn token_error_2626(status: u16, body: &'static str) -> SbiError {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let svc = hyper::service::service_fn(move |_req| async move {
                hyper::Response::builder()
                    .status(status)
                    .body(http_body_util::Full::new(bytes::Bytes::from_static(
                        body.as_bytes(),
                    )))
            });
            let _ = hyper::server::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
                .serve_connection(hyper_util::rt::TokioIo::new(stream), svc)
                .await;
        });
        OAuth2Client::new(format!("http://{addr}"), "amf-1", NfType::Amf)
            .request_token(NfType::Udm, "nudm-sdm")
            .await
            .expect_err("the answer is not a token")
    }

    /// #2626: a refusal keeps its status and a known code, from `error` or `cause`.
    #[tokio::test]
    async fn a_refused_token_request_keeps_the_code_only_2626() {
        use TokenRefusalCode as C;
        for (body, code) in [
            (r#"{"error":"invalid_request"}"#, C::InvalidRequest),
            (
                r#"{"error":"invalid_client","error_description":"peer-text"}"#,
                C::InvalidClient,
            ),
            (r#"{"error":"invalid_grant"}"#, C::InvalidGrant),
            (r#"{"error":"unauthorized_client"}"#, C::UnauthorizedClient),
            (
                r#"{"error":"unsupported_grant_type"}"#,
                C::UnsupportedGrantType,
            ),
            (r#"{"error":"invalid_scope"}"#, C::InvalidScope),
            (r#"{"error":"MISSING_PARAMETER"}"#, C::MissingParameter),
            (
                r#"{"title":"peer-text","cause":"MISSING_PARAMETER"}"#,
                C::MissingParameter,
            ),
            (r#"{"status":400,"cause":"MISSING_BODY"}"#, C::MissingBody),
            (r#"{"error":"peer-text"}"#, C::Unknown),
            (r#"{"error":"invalid_client peer-text"}"#, C::Unknown),
            (r#"{"cause":["MISSING_BODY","peer-text"]}"#, C::Unknown),
            (r#"{"detail":"peer-text MISSING_PARAMETER"}"#, C::Absent),
            ("peer-text", C::Absent),
            ("", C::Absent),
        ] {
            let e = token_error_2626(400, body).await;
            assert!(
                matches!(e, SbiError::TokenRequestRefused { status: 400, code: c } if c == code),
                "{body}: {e:?}"
            );
            assert_eq!(e.status_code(), Some(403), "as AuthorizationFailed");
            assert_eq!(
                e.to_string(),
                format!("Authorization failed: NRF token request failed (HTTP 400): {code}")
            );
            assert!(!format!("{e} {e:?}").contains("peer-text"), "{e:?}");
        }
    }

    /// #2626: an unusable 200 says where it is wrong and quotes nothing.
    #[tokio::test]
    async fn an_unusable_token_response_is_not_quoted_2626() {
        for (body, says) in [
            (
                r#"{"access_token":"t","token_type":"Bearer","expires_in":"peer-text"}"#,
                "Invalid token response (Data error at line 1 column",
            ),
            ("peer-text", "Invalid token response (Syntax error"),
            (
                r#"{"access_token":"t","token_type":"peer-text"}"#,
                "Unsupported token type",
            ),
        ] {
            let e = token_error_2626(200, body).await;
            assert!(matches!(e, SbiError::AuthorizationFailed(_)), "{e:?}");
            assert!(e.to_string().contains(says), "{e}");
            assert!(!format!("{e} {e:?}").contains("peer-text"), "{e:?}");
        }
    }

    /// #2626: `Debug` of what carries a token or an assertion shows neither.
    #[test]
    fn debug_shows_no_token_and_no_assertion_2626() {
        let response = AccessTokenResponse {
            access_token: "secret-text".into(),
            token_type: "secret-text".into(),
            expires_in: Some(60),
            scope: Some("secret-text".into()),
        };
        let request = AccessTokenRequest::new("amf-1", NfType::Amf, NfType::Udm, "nudm-sdm")
            .with_cca("secret-text");
        let consumer = TokenConsumer {
            cca: Some("secret-text".into()),
            ..TokenConsumer::new("amf-1", NfType::Amf)
        };
        let shown = format!("{response:?} {request:?} {consumer:?}");
        assert!(!shown.contains("secret-text"), "{shown}");
        assert!(shown.contains("expires_in: Some(60)"), "{shown}");
        assert_eq!(
            shown.matches(r#"cca: Some("<redacted>")"#).count(),
            2,
            "{shown}"
        );
        assert!(format!("{:?}", TokenConsumer::new("amf-1", NfType::Amf)).contains("cca: None"));
    }

    /// #1681: the JWKS document is read with a bound too.
    ///
    /// REVERT-VERIFIED: with the JWKS read back to an unbounded `collect`, the
    /// over-cap document is accepted and `expect_err` fails.
    #[tokio::test]
    async fn the_nrf_jwks_is_read_with_a_bound_1681() {
        const JWKS: &str = r#"{"keys":[]}"#;
        let at = serve_padded_json_1681(JWKS, JWKS_MAX_BODY).await;
        let uri = format!("http://{at}/nnrf-oauth2/v1/jwks");
        let doc = fetch_jwks_from(&uri, None, None, NRF_EXCHANGE_TIMEOUT)
            .await
            .expect("at the bound");
        assert_eq!(doc["keys"], serde_json::json!([]));
        let over = serve_padded_json_1681(JWKS, JWKS_MAX_BODY + 1).await;
        let uri = format!("http://{over}/nnrf-oauth2/v1/jwks");
        let err = fetch_jwks_from(&uri, None, None, NRF_EXCHANGE_TIMEOUT)
            .await
            .expect_err("one byte over the bound is refused");
        assert!(
            err.to_string()
                .contains(&format!("JWKS over the {JWKS_MAX_BODY}-byte limit")),
            "{err}"
        );
    }

    /// The standard URI (TS 29.510 §6.3) is asked. An NRF without it, which says so
    /// with 404, is asked at the old one, and then only there for a while (#2695).
    #[tokio::test]
    async fn tokens_come_from_the_standard_uri_and_after_a_404_from_the_old_one_2695() {
        const NEW: &str = OAuth2Client::TOKEN_PATH_STANDARD;
        const OLD: &str = OAuth2Client::TOKEN_PATH_BESPOKE;
        let (_nrf, uri, asked) = token_uris_nrf(200).await;
        let client = OAuth2Client::isolated_for_test(&uri, "amf-1", NfType::Amf);
        assert_eq!(ask_for_tokens(&client, 2).await, [200, 200]);
        assert_eq!(*asked.lock().unwrap(), [NEW, NEW]);

        let (_nrf, uri, asked) = token_uris_nrf(404).await;
        let client = OAuth2Client::isolated_for_test(&uri, "amf-1", NfType::Amf);
        assert_eq!(ask_for_tokens(&client, 3).await, [200, 200, 200]);
        assert_eq!(*asked.lock().unwrap(), [NEW, OLD, OLD, OLD]);
        let TokenUri::StandardThenOld(old) = &client.token_uri else {
            panic!("{:?}", client.token_uri)
        };
        let now = Instant::now();
        assert!(old.in_use(now) && !old.in_use(now + OLD_TOKEN_URI_TIME));
        assert!(!old.start(now), "the change is logged once");

        // An NRF that no longer has the old URI is asked at the standard one again.
        let (_nrf, uri, asked) = token_uris_nrf(200).await;
        let client = OAuth2Client::isolated_for_test(&uri, "amf-1", NfType::Amf);
        if let TokenUri::StandardThenOld(old) = &client.token_uri {
            old.start(now);
        }
        assert_eq!(ask_for_tokens(&client, 2).await, [404, 200]);
        assert_eq!(*asked.lock().unwrap(), [OLD, NEW]);
    }

    /// Any answer but 404 is the NRF's decision: the credentials are not sent again.
    /// Nor is another URI asked when one was chosen.
    #[tokio::test]
    async fn no_other_answer_than_404_moves_the_token_request_2695() {
        const NEW: &str = OAuth2Client::TOKEN_PATH_STANDARD;
        for status in [400, 401, 403, 405, 500, 503] {
            let (_nrf, uri, asked) = token_uris_nrf(status).await;
            let client = OAuth2Client::isolated_for_test(&uri, "amf-1", NfType::Amf);
            assert_eq!(ask_for_tokens(&client, 1).await, [status]);
            assert_eq!(*asked.lock().unwrap(), [NEW], "{status}");
        }
        let (_nrf, uri, asked) = token_uris_nrf(404).await;
        let client =
            OAuth2Client::isolated_for_test(&uri, "amf-1", NfType::Amf).with_token_path(NEW);
        assert_eq!(ask_for_tokens(&client, 1).await, [404]);
        assert_eq!(*asked.lock().unwrap(), [NEW]);
    }

    #[test]
    fn the_token_uri_setting_2695() {
        let path = |value| match TokenUri::from_setting(value) {
            Some(TokenUri::Only(path)) => path,
            Some(TokenUri::StandardThenOld(_)) => "both".to_string(),
            None => "refused".to_string(),
        };
        for value in [None, Some(""), Some(" ")] {
            assert_eq!(path(value), "both", "{value:?}");
        }
        for value in ["1", "true", "Yes", " on "] {
            assert_eq!(path(Some(value)), "/oauth2/token", "{value}");
        }
        for value in ["0", "FALSE", "no", "off"] {
            assert_eq!(path(Some(value)), "/nnrf-oauth2/v1/access-token", "{value}");
        }
        assert_eq!(path(Some("standard")), "refused");
    }

    /// The cache key tells consumers apart by instance ID and by NF type, and
    /// reads a UUID without regard to case. `Debug` shows no assertion and no
    /// certificate.
    #[test]
    fn token_consumer_cache_key_and_debug() {
        let key = |id: &str, t| TokenConsumer::new(id, t).cache_key();
        assert_eq!(key("0A-b", NfType::Amf), key("0a-B", NfType::Amf));
        assert_ne!(key("0a-b", NfType::Amf), key("0a-b", NfType::Smf));
        assert_ne!(key("0a-b", NfType::Amf), key("0a-c", NfType::Amf));
        let shown = format!(
            "{:?}",
            TokenConsumer::new("id", NfType::Amf)
                .with_cca("the-cca")
                .with_forwarded_cert(Some("the-cert".into()))
        );
        assert_eq!(shown.matches("<redacted>").count(), 2, "{shown}");
        assert!(
            !shown.contains("the-cca") && !shown.contains("the-cert"),
            "{shown}"
        );
    }
}
