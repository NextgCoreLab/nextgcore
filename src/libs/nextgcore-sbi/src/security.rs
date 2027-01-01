//! SBI Security Configuration (Items 115-119)
//!
//! Provides shared security configuration for all NFs:
//! - TLS/mTLS defaults (Item 115)
//! - OAuth2 Bearer token middleware (Item 116)
//! - NRF-specific TLS configuration (Item 117)
//! - PQC hybrid cipher suite configuration (Item 119)
//!
//! Per 3GPP TS 33.501 (Security architecture and procedures for 5G System),
//! all SBI communication between NFs SHALL use TLS with mutual authentication.

use crate::error::{SbiError, SbiResult};
use crate::oauth::AccessTokenClaims;
use crate::types::NfType;

// ============================================================================
// SBI Security Policy (Item 115: TLS/mTLS by default)
// ============================================================================

/// SBI security policy for NF communication
#[derive(Debug, Clone)]
pub struct SbiSecurityPolicy {
    /// Require TLS for all SBI connections (TS 33.501 §13.1)
    pub tls_required: bool,
    /// Require mutual TLS (client certificate verification)
    pub mtls_required: bool,
    /// Require OAuth2 Bearer tokens on incoming requests
    pub oauth2_required: bool,
    /// Allow insecure connections (testing/development only)
    pub allow_insecure: bool,
    /// PQC configuration
    pub pqc: PqcTlsConfig,
    /// TLS certificate paths
    pub tls_paths: TlsPaths,
}

/// TLS certificate file paths
#[derive(Debug, Clone)]
pub struct TlsPaths {
    /// Server certificate path
    pub cert: String,
    /// Server private key path
    pub key: String,
    /// CA certificate for client verification (mTLS)
    pub ca_cert: String,
    /// Client certificate for outgoing mTLS connections
    pub client_cert: Option<String>,
    /// Client key for outgoing mTLS connections
    pub client_key: Option<String>,
}

impl Default for TlsPaths {
    fn default() -> Self {
        Self {
            cert: "/etc/nextgcore/tls/server.crt".to_string(),
            key: "/etc/nextgcore/tls/server.key".to_string(),
            ca_cert: "/etc/nextgcore/tls/ca.crt".to_string(),
            client_cert: Some("/etc/nextgcore/tls/client.crt".to_string()),
            client_key: Some("/etc/nextgcore/tls/client.key".to_string()),
        }
    }
}

impl TlsPaths {
    /// Environment variables overriding each certificate path, so a deployment
    /// can mount its SBI certificates wherever it likes (issue #63).
    ///
    /// Kubernetes Secret mounts, Docker bind mounts and distro packaging all put
    /// these in different places, and the compiled-in `/etc/nextgcore/tls`
    /// default cannot be right for all of them. Without an override the
    /// production profile would be unusable anywhere it does not match — and
    /// "unusable" in practice means an operator selects the dev profile instead,
    /// which is the opposite of the intent.
    pub const CERT_ENV: &'static str = "NEXTGCORE_SBI_TLS_CERT";
    pub const KEY_ENV: &'static str = "NEXTGCORE_SBI_TLS_KEY";
    pub const CA_ENV: &'static str = "NEXTGCORE_SBI_TLS_CA";
    /// The certificate this NF presents when it DIALS a peer. Under mTLS an NF is
    /// both a server and a client, and a deployment may well mount the two roles'
    /// material separately.
    pub const CLIENT_CERT_ENV: &'static str = "NEXTGCORE_SBI_TLS_CLIENT_CERT";
    pub const CLIENT_KEY_ENV: &'static str = "NEXTGCORE_SBI_TLS_CLIENT_KEY";

    /// [`TlsPaths::default`] with each path overridden by its environment
    /// variable when that variable is set and non-empty.
    pub fn from_env() -> Self {
        let or_env = |var: &str, fallback: String| -> String {
            match std::env::var(var) {
                Ok(v) if !v.trim().is_empty() => v.trim().to_string(),
                _ => fallback,
            }
        };
        let or_env_opt = |var: &str, fallback: Option<String>| -> Option<String> {
            match std::env::var(var) {
                Ok(v) if !v.trim().is_empty() => Some(v.trim().to_string()),
                _ => fallback,
            }
        };
        let d = Self::default();
        Self {
            cert: or_env(Self::CERT_ENV, d.cert),
            key: or_env(Self::KEY_ENV, d.key),
            ca_cert: or_env(Self::CA_ENV, d.ca_cert),
            client_cert: or_env_opt(Self::CLIENT_CERT_ENV, d.client_cert),
            client_key: or_env_opt(Self::CLIENT_KEY_ENV, d.client_key),
        }
    }
}

impl Default for SbiSecurityPolicy {
    fn default() -> Self {
        Self::production()
    }
}

impl SbiSecurityPolicy {
    /// Production security policy: TLS + mTLS + OAuth2 required (TS 33.501)
    pub fn production() -> Self {
        Self {
            tls_required: true,
            mtls_required: true,
            oauth2_required: true,
            allow_insecure: false,
            pqc: PqcTlsConfig::default(),
            tls_paths: TlsPaths::default(),
        }
    }

    /// #1795: this policy narrowed to server-side TLS: no client certificate
    /// demanded or presented, and no access token required. For the
    /// application-enablement servers (PIN, EES) that share the SBI stack but
    /// whose callers are UEs and application servers, which hold neither an
    /// operator client certificate nor an NRF-issued token (TS 23.542,
    /// TS 23.558, TS 33.558). Under `production` such a server still serves
    /// TLS from these paths and never falls back to cleartext.
    pub fn server_tls_only(&self) -> Self {
        let mut policy = Self {
            mtls_required: false,
            oauth2_required: false,
            ..self.clone()
        };
        policy.tls_paths.client_cert = None;
        policy.tls_paths.client_key = None;
        policy
    }

    /// Development security policy: TLS optional, no mTLS/OAuth2
    pub fn development() -> Self {
        Self {
            tls_required: false,
            mtls_required: false,
            oauth2_required: false,
            allow_insecure: true,
            pqc: PqcTlsConfig::default(),
            tls_paths: TlsPaths::default(),
        }
    }

    /// Testing security policy: TLS with insecure verify, no OAuth2
    pub fn testing() -> Self {
        Self {
            tls_required: true,
            mtls_required: false,
            oauth2_required: false,
            allow_insecure: true,
            pqc: PqcTlsConfig::default(),
            tls_paths: TlsPaths::default(),
        }
    }

    /// The policy for a resolved [`SbiProfile`], with certificate paths taken
    /// from the environment ([`TlsPaths::from_env`]) so a deployment can mount
    /// them where it likes.
    ///
    /// This is the **runtime** entry point that gives
    /// [`SbiSecurityPolicy::production`] a non-test caller (issue #63 criterion
    /// 4); before this it was defined and reachable only from unit tests, so the
    /// intended production posture was dead code.
    pub fn for_profile(profile: SbiProfile) -> Self {
        let mut policy = match profile {
            SbiProfile::Production => Self::production(),
            SbiProfile::Dev => Self::development(),
        };
        policy.tls_paths = TlsPaths::from_env();
        policy
    }

    /// Check if a given configuration meets the security policy
    pub fn validate(&self) -> Result<(), Vec<String>> {
        let mut violations = Vec::new();

        if self.tls_required && self.allow_insecure {
            violations.push(
                "TLS is required but allow_insecure is set; this weakens security".to_string(),
            );
        }

        if self.mtls_required && !self.tls_required {
            violations.push("mTLS requires TLS to be enabled".to_string());
        }

        if violations.is_empty() {
            Ok(())
        } else {
            Err(violations)
        }
    }
}

// ============================================================================
// SBI security profile (issue #63) — one resolved posture per process
// ============================================================================

/// Which security posture an NF starts in (issue #63, TS 33.501 §13.1.0).
///
/// **`Production` is the default**, so an NF that is simply started serves SBI
/// over mutually-authenticated TLS and requires an OAuth2 access token. The
/// previous behaviour — cleartext h2c with no token verification — is still
/// reachable, but only by asking for it by name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SbiProfile {
    /// TLS + mTLS + OAuth2 required (TS 33.501 §13.1.0, §13.4.1.1).
    Production,
    /// Cleartext h2c, no client-certificate verification, no token
    /// verification. For local development and the matched-simulator E2E only.
    Dev,
}

/// Environment variable selecting the profile, process-wide.
///
/// `dev`, `development`, `insecure`, `local` and `test` select
/// [`SbiProfile::Dev`]; `production` and `prod` select
/// [`SbiProfile::Production`]. **Anything else — including the variable being
/// unset — is `Production`**: an unrecognised value must not silently downgrade
/// security, which is the failure mode this issue is about.
pub const SBI_PROFILE_ENV: &str = nextgcore_core::sbi_profile::SBI_PROFILE_ENV;

// Tri-state programmatic override of the profile: `0` = consult
// [`SBI_PROFILE_ENV`], `1` = force [`SbiProfile::Dev`], `2` = force
// [`SbiProfile::Production`]. #2056: kept in `nextgcore_core::sbi_profile` so
// `nextgcore-metrics` (below this crate) reads the same answer, override
// included.
use nextgcore_core::sbi_profile::SBI_PROFILE_MODE;

/// Force the process-wide profile, overriding [`SBI_PROFILE_ENV`].
///
/// Exists for tests that exercise production code paths against a loopback
/// **plaintext** peer: such a test is describing a dev-profile deployment, and
/// saying so explicitly is better than depending on whatever the environment
/// happens to hold. Storing the same value from several threads is benign, so
/// parallel tests that all want `Dev` do not need to serialise.
pub fn set_sbi_profile_override(profile: SbiProfile) {
    SBI_PROFILE_MODE.store(
        match profile {
            SbiProfile::Dev => 1,
            SbiProfile::Production => 2,
        },
        std::sync::atomic::Ordering::Relaxed,
    );
}

/// Clear an override set by [`set_sbi_profile_override`], restoring env-driven
/// resolution.
pub fn reset_sbi_profile_override() {
    SBI_PROFILE_MODE.store(0, std::sync::atomic::Ordering::Relaxed);
}

impl SbiProfile {
    /// Resolve the process-wide profile: the programmatic override
    /// ([`set_sbi_profile_override`]) first, then [`SBI_PROFILE_ENV`].
    pub fn resolve() -> Self {
        match SBI_PROFILE_MODE.load(std::sync::atomic::Ordering::Relaxed) {
            1 => Self::Dev,
            2 => Self::Production,
            _ => Self::from_env_value(std::env::var(SBI_PROFILE_ENV).ok().as_deref()),
        }
    }

    /// Pure resolution of an env value, unit-testable without touching the
    /// process environment.
    ///
    /// An unrecognised non-empty value resolves to `Production` **and warns**:
    /// a typo like `NEXTGCORE_SBI_PROFILE=devel` must not be read as "insecure
    /// is fine", but it also must not pass silently, because the operator
    /// clearly meant something.
    pub fn from_env_value(value: Option<&str>) -> Self {
        let Some(raw) = value else {
            return Self::Production;
        };
        let v = raw.trim();
        if v.is_empty() {
            return Self::Production;
        }
        match v.to_ascii_lowercase().as_str() {
            dev if nextgcore_core::sbi_profile::DEV_PROFILE_VALUES.contains(&dev) => Self::Dev,
            "production" | "prod" => Self::Production,
            other => {
                log::warn!(
                    "{SBI_PROFILE_ENV}={other:?} is not a recognised profile; using \
                     'production'. Accepted values: production, prod, dev, development, \
                     insecure, local, test."
                );
                Self::Production
            }
        }
    }

    /// Whether this profile serves SBI over TLS.
    pub fn is_production(&self) -> bool {
        matches!(self, Self::Production)
    }
}

/// The end of a message with which an NF refuses to start under the production profile.
pub const LAB_PROFILE_HINT: &str =
    "The profile is production when NEXTGCORE_SBI_PROFILE is not set. For a lab without \
     certificates set NEXTGCORE_SBI_PROFILE=dev for every NF (cleartext h2c, no token \
     verification)";

/// Apply the resolved [`SbiProfile`] to an NF's SBI **server** configuration
/// (issue #63 criteria 1-4, 7).
///
/// Under [`SbiProfile::Production`] this is the single place that turns
/// [`SbiSecurityPolicy::production`] into concrete listener settings: TLS from
/// the policy's certificate paths, `verify_client` for mTLS, `require_oauth2`
/// with the NRF's JWKS as the verification source, and the NF's own type as the
/// expected token audience. Under [`SbiProfile::Dev`] the config is returned
/// **untouched**, so the cleartext h2c path is byte-for-byte what it was.
///
/// Centralised deliberately. The four core NFs each build their listener at a
/// different site, and a posture expressed as four copies of the same twenty
/// lines is a posture that will disagree with itself — the same failure shape as
/// the `--kill` flag that was duplicated across twelve daemons and wrong in all
/// twelve. Since #1795 every SBI NF's listener goes through it, or
/// through [`apply_sbi_security_policy`] with a narrowed policy (SCP/SEPP:
/// no token of their own; EES/PIN: [`SbiSecurityPolicy::server_tls_only`]).
///
/// # Errors
///
/// Fails when the production profile is selected but its certificate, key or CA
/// file is missing or unreadable. That is deliberate: it surfaces at startup,
/// naming the path, rather than as a TLS handshake failure on the first peer
/// connection — and it must never fall back to cleartext, because a security
/// posture that degrades when a file is absent is not a posture.
pub fn apply_sbi_security_profile(
    config: crate::server::SbiServerConfig,
    profile: SbiProfile,
    nf_type: NfType,
    nrf_uri: &str,
) -> SbiResult<crate::server::SbiServerConfig> {
    let policy = SbiSecurityPolicy::for_profile(profile);
    apply_sbi_security_policy(config, profile, &policy, nf_type, nrf_uri)
}

/// What the listener of `config` lacks under [`SbiProfile::Dev`], for the log: with `--tls`
/// it serves TLS there too (#3689).
fn dev_profile_notice(config: &crate::server::SbiServerConfig) -> String {
    let (serves, exposed) = match config.scheme {
        crate::types::UriScheme::Https => ("TLS", "anyone who can reach this NF"),
        crate::types::UriScheme::Http => ("cleartext h2c", "anything on the path"),
    };
    let certificates = match config.verify_client {
        true => "",
        false => "no client-certificate verification and ",
    };
    format!(
        "SBI security profile is DEV ({SBI_PROFILE_ENV}): serving {serves} with {certificates}no \
         access-token verification. Subscriber identifiers, authentication vectors and session \
         context are readable and modifiable by {exposed}. Do not run this in production."
    )
}

/// [`apply_sbi_security_profile`] against an explicit policy.
///
/// Split out so the production path is testable without writing to the policy's
/// real certificate directory: a test supplies a policy whose [`TlsPaths`] point
/// at generated certificates in a temporary directory. Production code should
/// call [`apply_sbi_security_profile`], which resolves the policy from the
/// profile and the environment.
pub fn apply_sbi_security_policy(
    config: crate::server::SbiServerConfig,
    profile: SbiProfile,
    policy: &SbiSecurityPolicy,
    nf_type: NfType,
    nrf_uri: &str,
) -> SbiResult<crate::server::SbiServerConfig> {
    crate::scp::check_configured().map_err(SbiError::ServerError)?;
    crate::other_nrfs::check_configured().map_err(SbiError::ServerError)?;
    crate::delegated::check_configured(nf_type).map_err(SbiError::ServerError)?;
    if profile == SbiProfile::Dev {
        log::warn!("{}", dev_profile_notice(&config));
        return Ok(config);
    }

    // Self-check the policy before acting on it, so a contradictory policy is a
    // startup error rather than a surprising listener.
    if let Err(violations) = policy.validate() {
        return Err(SbiError::TlsError(format!(
            "the production SBI security policy is self-contradictory: {}",
            violations.join("; ")
        )));
    }

    // Every file the posture needs, checked at startup so a missing one names
    // itself here rather than surfacing later as a handshake error. Under mTLS an
    // NF is both server and client, so the client material it presents when
    // DIALLING a peer is just as required as the server material -- omitting it
    // from this check is how "the listener came up fine" turns into every
    // outbound call failing.
    let paths = &policy.tls_paths;
    let mut required: Vec<(&str, &str, &str)> = vec![
        ("certificate", TlsPaths::CERT_ENV, paths.cert.as_str()),
        ("private key", TlsPaths::KEY_ENV, paths.key.as_str()),
    ];
    // The CA is what client certificates are verified against, so only a
    // policy that verifies them needs it (#1848: `server_tls_only` does not).
    if policy.mtls_required {
        let ca = paths.ca_cert.as_str();
        required.push(("client CA certificate", TlsPaths::CA_ENV, ca));
    }
    if let Some(cc) = paths.client_cert.as_deref() {
        required.push(("client certificate", TlsPaths::CLIENT_CERT_ENV, cc));
    }
    if let Some(ck) = paths.client_key.as_deref() {
        required.push(("client private key", TlsPaths::CLIENT_KEY_ENV, ck));
    }
    let missing: Vec<String> = required
        .iter()
        .filter(|(_, _, path)| !std::path::Path::new(path).is_file())
        .map(|(label, env, path)| format!("the {label} {path} ({env})"))
        .collect();
    if !missing.is_empty() {
        return Err(SbiError::TlsError(format!(
            "the SBI profile is production, which needs TLS files that do not exist: {}. Put \
             them there, or name others with the variables. {LAB_PROFILE_HINT}.",
            missing.join(", ")
        )));
    }

    let mut config = config.with_tls(&paths.key, &paths.cert);
    if policy.mtls_required {
        config.verify_client = true;
        config.verify_client_cacert = Some(paths.ca_cert.clone());
    }

    if policy.oauth2_required {
        config.require_oauth2 = true;
        // The verification source is the NRF's JWKS. An ALREADY-configured source
        // wins: an NF that set a static `oauth2_jwks`, or derived a JWKS URI from
        // its own config, has said something more specific than "use the NRF".
        //
        // With neither configured this stays None, and the server then rejects
        // every request with 503 rather than serving unauthenticated (see
        // `OAuthVerifier::from_config`) -- so an absent NRF is safe to leave to
        // the server rather than special-casing here.
        if config.oauth2_jwks.is_none() && config.oauth2_jwks_uri.is_none() {
            let uri = nrf_uri.trim();
            if !uri.is_empty() {
                config.oauth2_jwks_uri =
                    Some(crate::oauth::JwksCache::for_nrf(uri).jwks_uri().to_string());
            }
        }
        // TS 33.501 §13.4.1.2: a token minted for another producer must not be
        // accepted here. Again, an explicit audience already set wins.
        if config.oauth2_expected_audience.is_none() {
            config = config.with_expected_audience_nf_type(nf_type);
        }
    }

    log::info!(
        "SBI security profile PRODUCTION for {}: TLS cert={} mTLS={} \
         require_oauth2={} JWKS={}",
        nf_type.to_str(),
        paths.cert,
        config.verify_client,
        config.require_oauth2,
        config.oauth2_jwks_uri.as_deref().unwrap_or("UNCONFIGURED"),
    );
    Ok(config)
}

/// The client configuration for DIALLING a peer NF under the resolved profile
/// (issue #63, the outbound half of criterion 1).
///
/// An NF is both a server and a client on the SBI. Configuring only the listener
/// leaves a "secure by default" posture that cannot talk to itself: the callee
/// requires mutually-authenticated TLS while the caller still dials cleartext
/// http with no certificate, so every inter-NF request fails at the TLS layer —
/// and it fails on the *callee* side, with nothing pointing at the caller's
/// scheme.
///
/// Under [`SbiProfile::Production`] this returns an `https` config presenting
/// this NF's client certificate and verifying the peer against the configured CA.
/// Under [`SbiProfile::Dev`] it is cleartext, as `SbiClientConfig::new`.
///
/// #2933: an answer is read up to [`crate::context::PEER_MAX_RESPONSE_BODY`]; a
/// caller that needs more sets `with_max_response_body`.
///
/// **Scheme comes from the profile, not from a discovered URI.** In a uniformly
/// production deployment every peer is `https`; in a uniformly dev one every peer
/// is `http`. A deployment that mixes the two per-NF is not supported here — it
/// was already broken before this, since the scheme was hardcoded `http`
/// regardless of what a peer advertised.
pub fn sbi_client_config_for_profile(
    host: &str,
    port: u16,
    profile: SbiProfile,
) -> crate::client::SbiClientConfig {
    let config = crate::client::SbiClientConfig::new(host, port)
        .with_max_response_body(crate::context::PEER_MAX_RESPONSE_BODY);
    if profile == SbiProfile::Dev {
        return config;
    }
    let paths = TlsPaths::from_env();
    let mut config = config.with_https();
    config.ca_cert = Some(paths.ca_cert);
    config.client_cert = paths.client_cert;
    config.client_key = paths.client_key;
    config
}

/// [`sbi_client_config_for_profile`] with the profile resolved from the
/// environment.
///
/// The requests go through the SCP of [`crate::scp::SCP_ENV`], if there is one.
pub fn sbi_peer_client_config(host: &str, port: u16) -> crate::client::SbiClientConfig {
    let mut config = sbi_client_config_for_profile(host, port, SbiProfile::resolve());
    config.scps = crate::scp::configured();
    config
}

// ============================================================================
// NRF-specific TLS Configuration (Item 117)
// ============================================================================

/// NRF-specific security configuration
///
/// The NRF has additional security requirements per TS 33.501 §13.3:
/// - Must verify client certificates (all NFs register via mTLS)
/// - Must issue and validate OAuth2 access tokens
/// - Acts as the Authorization Server in 5G SBA
#[derive(Debug, Clone)]
pub struct NrfSecurityConfig {
    /// Base security policy
    pub policy: SbiSecurityPolicy,
    /// NRF Instance ID (used as OAuth2 issuer)
    pub nrf_instance_id: String,
    /// Token lifetime in seconds (default: 3600)
    pub token_lifetime_secs: u64,
    /// Maximum tokens per NF consumer (rate limiting)
    pub max_tokens_per_nf: u32,
    /// Allowed NF types for registration
    pub allowed_nf_types: Vec<NfType>,
}

impl Default for NrfSecurityConfig {
    fn default() -> Self {
        Self {
            policy: SbiSecurityPolicy::production(),
            nrf_instance_id: String::new(),
            token_lifetime_secs: 3600,
            max_tokens_per_nf: 100,
            allowed_nf_types: vec![
                NfType::Amf,
                NfType::Smf,
                NfType::Upf,
                NfType::Ausf,
                NfType::Udm,
                NfType::Udr,
                NfType::Pcf,
                NfType::Bsf,
                NfType::Nssf,
                NfType::Scp,
                NfType::Sepp,
            ],
        }
    }
}

impl NrfSecurityConfig {
    /// Create NRF security config with instance ID
    pub fn new(nrf_instance_id: impl Into<String>) -> Self {
        Self {
            nrf_instance_id: nrf_instance_id.into(),
            ..Default::default()
        }
    }

    /// Set token lifetime
    pub fn with_token_lifetime(mut self, secs: u64) -> Self {
        self.token_lifetime_secs = secs;
        self
    }
}

// ============================================================================
// OAuth2 Bearer Token Middleware (Item 116)
// ============================================================================

/// Extract Bearer token from Authorization header
pub fn extract_bearer_token(auth_header: &str) -> Option<&str> {
    let trimmed = auth_header.trim();
    if trimmed.len() > 7 && trimmed[..7].eq_ignore_ascii_case("bearer ") {
        Some(trimmed[7..].trim())
    } else {
        None
    }
}

/// OAuth2 middleware for SBI request handling.
///
/// Cryptographically verifies the Bearer token against the NRF's JWKS
/// (signature, `alg=ES256`, expiry — via [`crate::oauth::authorize_bearer`])
/// and then enforces the required scope. There is intentionally NO
/// signature-skipping variant: 3GPP TS 33.501 §13.4.1 requires NF service
/// producers to validate the token's signature before serving a request.
/// (The former `validate_bearer_token`, which decoded the JWT without
/// verifying the signature, was removed in the nrfd remediation.)
///
/// Returns Ok(Some(claims)) when authorized, Ok(None) when the policy does
/// not require OAuth2, Err otherwise.
/// `expected_audience` is the producer's own identity (TS 29.510 `NfType` token,
/// e.g. `"UDR"`). Issue #64 gap 3: this used to call the audience-SKIPPING
/// `authorize_bearer`, so a token the NRF minted for producer A verified happily at
/// producer B — an authorisation bypass (TS 33.501 §13.4.1.2 requires the producer
/// to verify it is the intended audience). It is a required parameter rather than an
/// `Option` so a caller cannot omit it by accident; pass the NF's own type.
pub fn authorize_sbi_request(
    auth_header: Option<&str>,
    required_scope: &str,
    expected_audience: &str,
    policy: &SbiSecurityPolicy,
    jwks: &serde_json::Value,
) -> SbiResult<Option<AccessTokenClaims>> {
    if !policy.oauth2_required {
        return Ok(None);
    }

    // Signature + expiry verification against the NRF public key set, plus the
    // audience binding.
    let claims = crate::oauth::authorize_bearer_aud(auth_header, jwks, Some(expected_audience))?;

    // Scope enforcement (TS 29.510 §6.3.5.2.4: space-delimited service names).
    let scopes: Vec<&str> = claims.scope.split_whitespace().collect();
    if !scopes.contains(&required_scope) {
        return Err(SbiError::AuthorizationFailed(format!(
            "Token scope '{}' does not include required scope '{}'",
            claims.scope, required_scope
        )));
    }

    Ok(Some(claims))
}

// ============================================================================
// PQC Hybrid TLS Configuration (Item 119)
// ============================================================================

/// Post-Quantum Cryptography TLS configuration
///
/// Supports hybrid key exchange combining classical ECDH with
/// ML-KEM (FIPS 203) for quantum-resistant key establishment,
/// and ML-DSA-65 (FIPS 204) for quantum-resistant signatures.
///
/// Per 3GPP TR 33.875 (Study on post-quantum cryptography for 5G security).
#[derive(Debug, Clone)]
pub struct PqcTlsConfig {
    /// Enable PQC hybrid mode
    pub enabled: bool,
    /// Preferred key exchange: X25519_MLKEM768 (hybrid classical + PQC)
    pub hybrid_kex: PqcKeyExchange,
    /// Preferred signature: ML-DSA-65 (hybrid with ECDSA-P256 fallback)
    pub hybrid_sig: PqcSignature,
    /// Minimum TLS version (TLS 1.3 required for PQC)
    pub min_tls_version: TlsVersion,
}

impl Default for PqcTlsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            hybrid_kex: PqcKeyExchange::X25519MlKem768,
            hybrid_sig: PqcSignature::MlDsa65,
            min_tls_version: TlsVersion::Tls13,
        }
    }
}

impl PqcTlsConfig {
    /// Enable PQC hybrid mode
    pub fn enabled() -> Self {
        Self {
            enabled: true,
            ..Default::default()
        }
    }

    /// Get the cipher suite identifiers for TLS configuration
    pub fn cipher_suite_names(&self) -> Vec<&'static str> {
        let suites = vec![
            "TLS_AES_256_GCM_SHA384",
            "TLS_AES_128_GCM_SHA256",
            "TLS_CHACHA20_POLY1305_SHA256",
        ];

        // The hybrid ML-KEM exchange lives in the key-exchange groups (see
        // kex_group_names), not in the cipher-suite list: TLS 1.3 keeps the
        // standard suites. No fabricated "…_MLKEM768" suite is advertised.
        suites
    }

    /// Get the key exchange group names
    pub fn kex_group_names(&self) -> Vec<&'static str> {
        let mut groups = vec!["x25519", "secp256r1", "secp384r1"];

        if self.enabled {
            // IETF/rustls group name for the default hybrid suite that
            // tls.rs::select_provider offers first under the `pqc-tls`
            // feature (issue #17). Pure-ML-KEM mode negotiates "MLKEM768"
            // instead; this advisory list covers the hybrid default.
            groups.insert(0, "X25519MLKEM768");
        }

        groups
    }

    /// Get the signature algorithm names
    pub fn sig_alg_names(&self) -> Vec<&'static str> {
        let algs = vec![
            "ecdsa_secp256r1_sha256",
            "ecdsa_secp384r1_sha384",
            "rsa_pss_rsae_sha256",
            "ed25519",
        ];

        // Signature algorithms stay classical even with PQC enabled: rustls
        // 0.23 ships no ML-DSA certificate support (see tls.rs). "mldsa65"
        // is deliberately NOT advertised until it can actually be negotiated.
        algs
    }
}

/// PQC key exchange algorithms
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PqcKeyExchange {
    /// X25519 + ML-KEM-768 hybrid (FIPS 203)
    X25519MlKem768,
    /// X25519 + ML-KEM-1024 hybrid (higher security level)
    X25519MlKem1024,
}

/// PQC signature algorithms
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PqcSignature {
    /// ML-DSA-65 (FIPS 204, ~128-bit post-quantum security)
    MlDsa65,
    /// ML-DSA-87 (FIPS 204, ~192-bit post-quantum security)
    MlDsa87,
}

/// TLS version
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum TlsVersion {
    /// TLS 1.2 (minimum for 5G SBI)
    Tls12,
    /// TLS 1.3 (required for PQC)
    Tls13,
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod profile_tests {
    use super::*;
    use crate::server::SbiServerConfig;
    use crate::types::UriScheme;
    use std::net::SocketAddr;

    fn cfg() -> SbiServerConfig {
        SbiServerConfig::new(SocketAddr::from(([127, 0, 0, 1], 7777)))
    }

    /// **Issue #63.** An unrecognised or absent profile value resolves to
    /// PRODUCTION.
    ///
    /// This is the load-bearing assertion of the whole posture change. The
    /// defect being fixed is that the secure path was opt-in, so anything that
    /// makes it opt-in again — including a typo like `NEXTGCORE_SBI_PROFILE=devel`
    /// silently reading as "insecure is fine" — reintroduces it. Absent, empty
    /// and garbage must all mean production.
    #[test]
    fn unrecognised_or_absent_profile_resolves_to_production() {
        for value in [None, Some(""), Some("   ")] {
            assert_eq!(
                SbiProfile::from_env_value(value),
                SbiProfile::Production,
                "absent/blank must not downgrade: {value:?}"
            );
        }
        for typo in ["devel", "dv", "off", "0", "false", "no", "yes", "1", "prd"] {
            assert_eq!(
                SbiProfile::from_env_value(Some(typo)),
                SbiProfile::Production,
                "an unrecognised value must not downgrade security: {typo:?}"
            );
        }
        for dev in ["dev", "DEV", " Development ", "insecure", "local", "test"] {
            assert_eq!(
                SbiProfile::from_env_value(Some(dev)),
                SbiProfile::Dev,
                "explicit opt-out must be honoured: {dev:?}"
            );
        }
        for prod in ["production", "PROD", " Production "] {
            assert_eq!(
                SbiProfile::from_env_value(Some(prod)),
                SbiProfile::Production
            );
        }
    }

    /// **Issue #63 criterion 7.** The dev profile leaves the listener exactly as
    /// it was: cleartext h2c, no client-certificate verification, no token
    /// verification. Existing dev/E2E flows depend on this being byte-identical.
    #[test]
    fn dev_profile_leaves_the_listener_untouched() {
        let before = cfg();
        let after = apply_sbi_security_profile(before.clone(), SbiProfile::Dev, NfType::Amf, "")
            .expect("dev never fails");
        assert_eq!(after.scheme, UriScheme::Http, "dev stays cleartext h2c");
        assert!(after.cert.is_none() && after.private_key.is_none());
        assert!(!after.verify_client);
        assert!(!after.require_oauth2, "dev verifies no tokens");
        assert!(after.oauth2_expected_audience.is_none());
        // And nothing else drifted.
        assert_eq!(after.addr, before.addr);
        assert_eq!(after.max_request_body_size, before.max_request_body_size);
    }

    #[test]
    fn the_dev_notice_says_what_the_listener_serves_3689() {
        let clear = dev_profile_notice(&cfg());
        assert!(clear.contains("serving cleartext h2c with no client-certificate verification"));
        assert!(clear.contains("by anything on the path"));
        let mut tls = cfg().with_tls("k", "c");
        let notice = dev_profile_notice(&tls);
        assert!(notice.contains("serving TLS with no client-certificate verification and no"));
        assert!(!notice.contains("clear") && notice.contains("by anyone who can reach"));
        tls.verify_client = true;
        assert!(dev_profile_notice(&tls).contains("serving TLS with no access-token"));
    }

    /// **Issue #63.** The production profile refuses to start when its
    /// certificates are missing — it never falls back to cleartext.
    ///
    /// A posture that degrades when a file is absent is not a posture. The error
    /// must name the missing path, because the alternative is a TLS handshake
    /// failure on the first peer connection that looks like a peer problem.
    #[test]
    fn production_profile_fails_closed_on_missing_certificates() {
        let missing = SbiSecurityPolicy {
            tls_paths: TlsPaths {
                cert: "/nonexistent/nextgcore-test/server.crt".to_string(),
                key: "/nonexistent/nextgcore-test/server.key".to_string(),
                ca_cert: "/nonexistent/nextgcore-test/ca.crt".to_string(),
                ..TlsPaths::default()
            },
            ..SbiSecurityPolicy::production()
        };
        let err = apply_sbi_security_policy(
            cfg(),
            SbiProfile::Production,
            &missing,
            NfType::Amf,
            "http://nrf:7777",
        )
        .expect_err("missing certificates must fail startup, not degrade");
        let msg = err.to_string();
        // #3991: all of them at once, each with the variable that names another file.
        for (path, env) in [
            ("server.crt", TlsPaths::CERT_ENV),
            ("server.key", TlsPaths::KEY_ENV),
            ("ca.crt", TlsPaths::CA_ENV),
        ] {
            let file = format!("/nonexistent/nextgcore-test/{path} ({env})");
            assert!(msg.contains(&file), "the error must name {file}: {msg}");
        }
        assert!(
            msg.contains(&format!("{SBI_PROFILE_ENV}=dev")),
            "and say how to opt out deliberately: {msg}"
        );
    }

    /// **Issue #63 criteria 1-4.** With certificates present, the production
    /// profile produces a TLS + mTLS listener that requires an OAuth2 token
    /// bound to this NF's own audience.
    #[test]
    fn production_profile_configures_tls_mtls_and_oauth2() {
        let dir = std::env::temp_dir().join(format!("sbi-profile-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let cert = dir.join("server.crt");
        let key = dir.join("server.key");
        let ca = dir.join("ca.crt");
        for p in [&cert, &key, &ca] {
            std::fs::write(p, b"placeholder").expect("write");
        }

        let policy = SbiSecurityPolicy {
            tls_paths: TlsPaths {
                cert: cert.display().to_string(),
                key: key.display().to_string(),
                ca_cert: ca.display().to_string(),
                // The production posture needs client material too (an NF dials
                // peers as well as serving them), so these must exist.
                client_cert: Some(cert.display().to_string()),
                client_key: Some(key.display().to_string()),
            },
            ..SbiSecurityPolicy::production()
        };
        let out = apply_sbi_security_policy(
            cfg(),
            SbiProfile::Production,
            &policy,
            NfType::Udm,
            "http://nrf.example:7777",
        )
        .expect("present certificates");

        // Criterion 1/2: TLS, and mTLS client verification.
        assert_eq!(out.scheme, UriScheme::Https);
        assert_eq!(
            out.cert.as_deref(),
            Some(cert.display().to_string().as_str())
        );
        assert!(out.verify_client, "the production profile mandates mTLS");
        assert_eq!(
            out.verify_client_cacert.as_deref(),
            Some(ca.display().to_string().as_str())
        );
        // Criterion 3: tokens required, verified against the NRF's JWKS.
        assert!(out.require_oauth2);
        assert_eq!(
            out.oauth2_jwks_uri.as_deref(),
            Some("http://nrf.example:7777/nnrf-oauth2/v1/jwks")
        );
        // TS 33.501 §13.4.1.2: bound to THIS producer's audience.
        assert_eq!(out.oauth2_expected_audience.as_deref(), Some("UDM"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Issue #63 criterion 3: with `require_oauth2` on and no JWKS source, the
    /// server must fail closed (503) rather than serve unauthenticated. The
    /// profile deliberately leaves that to the server rather than refusing to
    /// start, so an NRF that is merely not yet reachable does not block boot.
    #[test]
    fn production_profile_with_no_nrf_leaves_the_server_to_fail_closed() {
        let dir = std::env::temp_dir().join(format!("sbi-profile-nonrf-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let (cert, key, ca) = (
            dir.join("server.crt"),
            dir.join("server.key"),
            dir.join("ca.crt"),
        );
        for p in [&cert, &key, &ca] {
            std::fs::write(p, b"placeholder").expect("write");
        }
        let policy = SbiSecurityPolicy {
            tls_paths: TlsPaths {
                cert: cert.display().to_string(),
                key: key.display().to_string(),
                ca_cert: ca.display().to_string(),
                // The production posture needs client material too (an NF dials
                // peers as well as serving them), so these must exist.
                client_cert: Some(cert.display().to_string()),
                client_key: Some(key.display().to_string()),
            },
            ..SbiSecurityPolicy::production()
        };
        let out =
            apply_sbi_security_policy(cfg(), SbiProfile::Production, &policy, NfType::Amf, "")
                .expect("an unreachable NRF must not block startup");
        assert!(out.require_oauth2, "tokens are still required");
        assert!(
            out.oauth2_jwks_uri.is_none() && out.oauth2_jwks.is_none(),
            "no key source, so the server rejects every request with 503 rather than \
             serving unauthenticated"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Issue #63: an explicitly-configured JWKS source or audience wins over the
    /// profile's NRF-derived default. An NF that said something more specific
    /// than "use the NRF" must not have it overwritten.
    #[test]
    fn an_explicit_jwks_source_and_audience_survive_the_profile() {
        let dir = std::env::temp_dir().join(format!("sbi-profile-explicit-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let (cert, key, ca) = (
            dir.join("server.crt"),
            dir.join("server.key"),
            dir.join("ca.crt"),
        );
        for p in [&cert, &key, &ca] {
            std::fs::write(p, b"placeholder").expect("write");
        }
        let policy = SbiSecurityPolicy {
            tls_paths: TlsPaths {
                cert: cert.display().to_string(),
                key: key.display().to_string(),
                ca_cert: ca.display().to_string(),
                // The production posture needs client material too (an NF dials
                // peers as well as serving them), so these must exist.
                client_cert: Some(cert.display().to_string()),
                client_key: Some(key.display().to_string()),
            },
            ..SbiSecurityPolicy::production()
        };

        let mut pre = cfg();
        pre.oauth2_jwks_uri = Some("https://elsewhere/jwks".to_string());
        pre.oauth2_expected_audience = Some("custom-aud".to_string());
        let out = apply_sbi_security_policy(
            pre,
            SbiProfile::Production,
            &policy,
            NfType::Udm,
            "http://nrf.example:7777",
        )
        .expect("present certificates");
        assert_eq!(
            out.oauth2_jwks_uri.as_deref(),
            Some("https://elsewhere/jwks")
        );
        assert_eq!(out.oauth2_expected_audience.as_deref(), Some("custom-aud"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Issue #63 criterion 4: `SbiSecurityPolicy::production()` now has a real
    /// runtime caller, reached through `for_profile`, and its certificate paths
    /// are environment-overridable so a deployment can mount them anywhere.
    #[test]
    fn for_profile_adopts_the_production_policy() {
        let p = SbiSecurityPolicy::for_profile(SbiProfile::Production);
        assert!(p.tls_required && p.mtls_required && p.oauth2_required);
        assert!(!p.allow_insecure);
        let d = SbiSecurityPolicy::for_profile(SbiProfile::Dev);
        assert!(!d.tls_required && !d.mtls_required && !d.oauth2_required);
    }
}

/// **Issue #63 criterion 6.** An SBI transaction between two NFs over mTLS with
/// OAuth2, end to end, plus the negative case where the token endpoint is down.
///
/// This is the criterion the issue itself called the expensive one, and it is the
/// only test here that exercises the production posture as a whole rather than
/// one setting at a time: a real TLS handshake with client-certificate
/// verification, a real token minted by a stub NRF and fetched over the wire, and
/// a real signature check against a JWKS.
///
/// **Scope limit, stated rather than implied:** this drives the same
/// `SbiServer`/`SbiClient` stack the four core NFs use, in one process, against
/// generated certificates. It is not two containers running `nextgcore-amfd` and
/// `nextgcore-udmd` — CI skips the Docker E2E jobs, so that variant would not run
/// anywhere. What this proves is that the library path the NFs were just wired
/// onto works; what it cannot prove is that each daemon's startup wiring reaches
/// it. The per-NF wiring is covered by the `every_core_nf_applies_the_sbi_profile`
/// source guard instead.
#[cfg(test)]
mod mtls_oauth2_e2e {
    use super::*;
    use crate::client::{SbiClient, SbiClientConfig};
    use crate::message::{SbiRequest, SbiResponse};
    use crate::oauth::OAuth2Client;
    use crate::server::{SbiServer, SbiServerConfig};
    use std::sync::Arc;

    /// A CA plus a server leaf and a client leaf signed by it, written as PEM.
    /// mTLS needs a real chain: the server verifies the client leaf against the
    /// CA and vice versa, so self-signed leaves would not do.
    struct Pki {
        dir: std::path::PathBuf,
        ca: String,
        server_cert: String,
        server_key: String,
        client_cert: String,
        client_key: String,
    }

    impl Drop for Pki {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    /// [`pki`] with a URI SubjectAltName on the CLIENT leaf, so the server can
    /// recover an NF Instance ID from it (issue #186, TS 33.310).
    fn pki_with_uri_san(tag: &str, client_uri: &str) -> Pki {
        pki_inner(tag, Some(client_uri), None)
    }

    /// [`pki_with_uri_san`] whose client leaf also carries an RFC 9310 NFTypes
    /// extension naming `nf_types` (#1522, TS 33.310 §6.1.3c.2), or none.
    fn pki_with_uri_san_and_nf_types(
        tag: &str,
        client_uri: &str,
        nf_types: Option<&[&str]>,
    ) -> Pki {
        pki_inner(tag, Some(client_uri), nf_types)
    }

    fn pki(tag: &str) -> Pki {
        pki_inner(tag, None, None)
    }

    fn pki_inner(tag: &str, client_uri: Option<&str>, client_nf_types: Option<&[&str]>) -> Pki {
        use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair};

        let dir = std::env::temp_dir().join(format!("sbi-e2e-{}-{tag}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");

        let mut ca_params = CertificateParams::new(Vec::new()).expect("ca params");
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "nextgcore-test-ca");
        let ca_key = KeyPair::generate().expect("ca key");
        let ca_cert = ca_params.self_signed(&ca_key).expect("self-signed ca");

        let leaf = |name: &str, uri: Option<&str>, nf_types: Option<&[&str]>| -> (String, String) {
            let mut params =
                CertificateParams::new(vec!["localhost".to_string()]).expect("leaf params");
            params.distinguished_name.push(DnType::CommonName, name);
            if let Some(u) = uri {
                params
                    .subject_alt_names
                    .push(rcgen::SanType::URI(u.try_into().expect("ia5 uri")));
            }
            if let Some(types) = nf_types {
                params
                    .custom_extensions
                    .push(rcgen::CustomExtension::from_oid_content(
                        &[1, 3, 6, 1, 5, 5, 7, 1, 34],
                        crate::peer_cert::tests::nf_types_der(types),
                    ));
            }
            let key = KeyPair::generate().expect("leaf key");
            let cert = params
                .signed_by(&key, &ca_cert, &ca_key)
                .expect("ca-signed leaf");
            (cert.pem(), key.serialize_pem())
        };
        let (server_cert_pem, server_key_pem) = leaf("nextgcore-test-producer", None, None);
        let (client_cert_pem, client_key_pem) =
            leaf("nextgcore-test-consumer", client_uri, client_nf_types);

        let write = |name: &str, contents: &str| -> String {
            let p = dir.join(name);
            std::fs::write(&p, contents).expect("write pem");
            p.display().to_string()
        };
        Pki {
            ca: write("ca.crt", &ca_cert.pem()),
            server_cert: write("server.crt", &server_cert_pem),
            server_key: write("server.key", &server_key_pem),
            client_cert: write("client.crt", &client_cert_pem),
            client_key: write("client.key", &client_key_pem),
            dir,
        }
    }

    /// The RFC 7517 JWKS a producer verifies tokens against, for one ES256 key.
    fn jwks(key: &p256::ecdsa::VerifyingKey) -> serde_json::Value {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use base64::Engine;
        let point = key.to_encoded_point(false);
        serde_json::json!({"keys": [{
            "kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig",
            "kid": "test-es256",
            "x": URL_SAFE_NO_PAD.encode(point.x().expect("x")),
            "y": URL_SAFE_NO_PAD.encode(point.y().expect("y")),
        }]})
    }

    /// Mint an NRF-style ES256 access token.
    fn mint_token(key: &p256::ecdsa::SigningKey, aud: &str, scope: &str) -> String {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use base64::Engine;
        use p256::ecdsa::{signature::Signer, Signature};
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_secs();
        let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"ES256","typ":"JWT","kid":"test-es256"}"#);
        let claims = URL_SAFE_NO_PAD.encode(
            serde_json::json!({
                "iss": "nrf-test", "sub": "consumer-1", "aud": [aud],
                "scope": scope, "iat": now, "exp": now + 300,
            })
            .to_string()
            .as_bytes(),
        );
        let signing_input = format!("{header}.{claims}");
        let sig: Signature = key.sign(signing_input.as_bytes());
        format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(sig.to_bytes()))
    }

    /// A stub NRF that answers the access-token endpoint with `token`.
    async fn start_stub_nrf(token: String) -> (SbiServer, u16) {
        let (listener, addr) = crate::test_support::bound_listener().into_parts();
        let port = addr.port();
        let server = SbiServer::on_listener(SbiServerConfig::new(addr), listener);
        server
            .start(move |_req: SbiRequest| {
                let token = token.clone();
                async move {
                    SbiResponse::with_status(200)
                        .with_json_body(&serde_json::json!({
                            "access_token": token,
                            "token_type": "Bearer",
                            "expires_in": 300,
                            "scope": "nudm-sdm",
                        }))
                        .expect("token response")
                }
            })
            .await
            .expect("stub NRF starts");
        (server, port)
    }

    /// The producer: mTLS listener that requires an OAuth2 token whose audience
    /// is its own NF type, configured through the PRODUCTION profile.
    async fn start_producer(pki: &Pki, jwks: serde_json::Value) -> (SbiServer, u16) {
        let (listener, addr) = crate::test_support::bound_listener().into_parts();
        let port = addr.port();
        let policy = SbiSecurityPolicy {
            tls_paths: TlsPaths {
                cert: pki.server_cert.clone(),
                key: pki.server_key.clone(),
                ca_cert: pki.ca.clone(),
                client_cert: Some(pki.client_cert.clone()),
                client_key: Some(pki.client_key.clone()),
            },
            ..SbiSecurityPolicy::production()
        };
        let mut cfg = SbiServerConfig::new(addr);
        // A static JWKS stands in for the NRF's live one, so the producer's
        // verification is exercised without a second network dependency.
        cfg.oauth2_jwks = Some(jwks);
        let cfg = apply_sbi_security_policy(
            cfg,
            SbiProfile::Production,
            &policy,
            NfType::Udm,
            "http://unused",
        )
        .expect("production profile applies");
        assert!(cfg.verify_client && cfg.require_oauth2);

        let server = SbiServer::on_listener(cfg, listener);
        server
            .start(|_req: SbiRequest| async move { SbiResponse::ok() })
            .await
            .expect("producer starts");
        (server, port)
    }

    fn consumer_config(pki: &Pki, port: u16) -> SbiClientConfig {
        let mut cfg = SbiClientConfig::new("localhost", port).with_https();
        cfg.ca_cert = Some(pki.ca.clone());
        cfg.client_cert = Some(pki.client_cert.clone());
        cfg.client_key = Some(pki.client_key.clone());
        cfg
    }

    /// The consumer config **as the NFs actually build it** — through
    /// `sbi_client_config_for_profile`, with the certificate paths supplied via
    /// the same env vars a deployment would use.
    ///
    /// [`consumer_config`] hand-builds the equivalent, which proves the transport
    /// works but not that the helper the NFs call produces it. This closes that
    /// gap: if the helper stopped setting `https`, or dropped the client
    /// certificate, this test would fail where the hand-built one would not.
    /// Serialised because it mutates process environment.
    fn consumer_config_via_profile_helper(pki: &Pki, port: u16) -> SbiClientConfig {
        static ENV_GUARD: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _g = ENV_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        std::env::set_var(TlsPaths::CA_ENV, &pki.ca);
        std::env::set_var(TlsPaths::CLIENT_CERT_ENV, &pki.client_cert);
        std::env::set_var(TlsPaths::CLIENT_KEY_ENV, &pki.client_key);
        let cfg = sbi_client_config_for_profile("localhost", port, SbiProfile::Production);
        std::env::remove_var(TlsPaths::CA_ENV);
        std::env::remove_var(TlsPaths::CLIENT_CERT_ENV);
        std::env::remove_var(TlsPaths::CLIENT_KEY_ENV);
        cfg
    }

    /// **Issue #63, the outbound half of criterion 1.** The transaction succeeds
    /// with the consumer built by the profile helper the NFs call — not by hand.
    ///
    /// Before this, the four core NFs dialled peers with `SbiClient::with_host_port`
    /// (cleartext http, no client certificate) while their own listeners required
    /// mutually-authenticated TLS, so a call between two production-profile NFs
    /// failed at the TLS layer. That made the production default a configuration
    /// that could not work.
    #[tokio::test]
    async fn peer_client_built_by_the_profile_helper_completes_the_transaction() {
        let pki = pki("helper");
        let signing = crate::oauth::generate_es256_key();
        let token = mint_token(&signing, "UDM", "nudm-sdm");

        let (nrf, nrf_port) = start_stub_nrf(token).await;
        let (producer, producer_port) = start_producer(&pki, jwks(signing.verifying_key())).await;

        let cfg = consumer_config_via_profile_helper(&pki, producer_port);
        // The helper must have produced a TLS config carrying THIS NF's client
        // certificate; without the certificate the mTLS listener refuses it, and
        // without https it never gets that far.
        assert_eq!(cfg.scheme, crate::types::UriScheme::Https);
        assert!(cfg.client_cert.is_some() && cfg.client_key.is_some());

        let oauth2 = Arc::new(OAuth2Client::new(
            format!("http://127.0.0.1:{nrf_port}"),
            "consumer-1",
            NfType::Amf,
        ));
        let resp = SbiClient::new(cfg)
            .with_oauth2(oauth2, NfType::Udm)
            .send_request(SbiRequest::get("/nudm-sdm/v1/imsi-001010000000001/am-data"))
            .await
            .expect("the profile-built peer client must complete the transaction");
        assert_eq!(resp.status, 200);

        producer.stop().await.ok();
        nrf.stop().await.ok();
    }

    /// Issue #63: under the dev profile the peer client is byte-identical to
    /// today's cleartext one, so existing deployments and tests are untouched.
    #[test]
    fn dev_profile_peer_client_stays_cleartext() {
        let cfg = sbi_client_config_for_profile("peer", 7777, SbiProfile::Dev);
        assert_eq!(cfg.scheme, crate::types::UriScheme::Http);
        assert!(cfg.ca_cert.is_none());
        assert!(cfg.client_cert.is_none() && cfg.client_key.is_none());
        assert_eq!(cfg.base_uri(), "http://peer:7777");
    }

    #[tokio::test]
    async fn sbi_transaction_over_mtls_with_oauth2_end_to_end() {
        let pki = pki("ok");
        let signing = crate::oauth::generate_es256_key();
        let token = mint_token(&signing, "UDM", "nudm-sdm");

        let (nrf, nrf_port) = start_stub_nrf(token).await;
        let (producer, producer_port) = start_producer(&pki, jwks(signing.verifying_key())).await;

        // The consumer authenticates at the transport with its client certificate
        // and carries an NRF-issued token it fetched over the wire.
        let oauth2 = Arc::new(OAuth2Client::new(
            format!("http://127.0.0.1:{nrf_port}"),
            "consumer-1",
            NfType::Amf,
        ));
        let client =
            SbiClient::new(consumer_config(&pki, producer_port)).with_oauth2(oauth2, NfType::Udm);

        let resp = client
            .send_request(SbiRequest::get("/nudm-sdm/v1/imsi-001010000000001/am-data"))
            .await
            .expect("the mTLS + OAuth2 transaction must complete");
        assert_eq!(
            resp.status, 200,
            "authenticated request over mTLS must be served"
        );

        producer.stop().await.ok();
        nrf.stop().await.ok();
    }

    /// **The negative case criterion 6 names.** With the token endpoint down, the
    /// transaction must FAIL — not proceed unauthenticated.
    ///
    /// This guards PR 181's fix from the outside: before it, token-acquisition
    /// failure logged a warning and sent the request anyway, so an operator who
    /// had configured OAuth2 could silently lose SBI authentication. Here the
    /// producer would then reject it 401, which looks like a token problem rather
    /// than a client that gave up on authenticating.
    #[tokio::test]
    async fn transaction_fails_when_the_token_endpoint_is_unavailable() {
        let pki = pki("notoken");
        let signing = crate::oauth::generate_es256_key();
        let (producer, producer_port) = start_producer(&pki, jwks(signing.verifying_key())).await;

        // Port 1 on loopback: nothing listens, so token acquisition cannot succeed.
        let oauth2 = Arc::new(OAuth2Client::new(
            "http://127.0.0.1:1",
            "consumer-1",
            NfType::Amf,
        ));
        let client =
            SbiClient::new(consumer_config(&pki, producer_port)).with_oauth2(oauth2, NfType::Udm);

        let err = client
            .send_request(SbiRequest::get("/nudm-sdm/v1/imsi-001010000000001/am-data"))
            .await
            .expect_err("an unobtainable token must fail the call, not downgrade it");
        assert!(
            matches!(err, SbiError::AuthenticationFailed(_)),
            "the failure must name authentication, so it is distinguishable from a \
             transport error and from a producer rejection: {err:?}"
        );

        producer.stop().await.ok();
    }

    /// Issue #63 criterion 3: a request carrying NO token is rejected by a
    /// production-profile producer, even though its client certificate verified.
    /// Transport authentication is not service authorisation.
    #[tokio::test]
    async fn producer_rejects_a_request_with_no_access_token() {
        let pki = pki("notok");
        let signing = crate::oauth::generate_es256_key();
        let (producer, producer_port) = start_producer(&pki, jwks(signing.verifying_key())).await;

        // Same mTLS identity, but no OAuth2 client -> no Authorization header.
        let client = SbiClient::new(consumer_config(&pki, producer_port));
        let resp = client
            .send_request(SbiRequest::get("/nudm-sdm/v1/imsi-001010000000001/am-data"))
            .await
            .expect("the connection itself succeeds; the request is refused");
        assert_eq!(
            resp.status, 401,
            "a tokenless request must be refused by a producer that requires OAuth2"
        );

        producer.stop().await.ok();
    }

    /// **Issue #186.** A DIRECT mTLS connection now yields the peer's NF identity,
    /// with no forwarded-certificate header and no trusted terminator involved.
    ///
    /// This is what was missing: rustls verified the client's chain, and the
    /// verified certificate was then discarded, so an NF that terminated TLS
    /// itself learned nothing about who connected. The consequence was concrete —
    /// `require_client_cert_binding` could only ever *reject* on a direct
    /// connection, so a deployment that had done the hard part (per-NF
    /// certificates, mutual TLS everywhere) still could not use it.
    ///
    /// Revert-verified: dropping the `peer_certificates()` extraction at the
    /// accept site makes the identity `None` and fails this.
    #[tokio::test]
    async fn direct_mtls_surfaces_the_peer_nf_instance_id() {
        // The NF the token is issued to (#2912).
        let pki = pki_with_uri_san("peercert", "urn:uuid:consumer-1");
        let signing = crate::oauth::generate_es256_key();

        let (listener, addr) = crate::test_support::bound_listener().into_parts();
        let port = addr.port();
        let policy = SbiSecurityPolicy {
            tls_paths: TlsPaths {
                cert: pki.server_cert.clone(),
                key: pki.server_key.clone(),
                ca_cert: pki.ca.clone(),
                client_cert: Some(pki.client_cert.clone()),
                client_key: Some(pki.client_key.clone()),
            },
            ..SbiSecurityPolicy::production()
        };
        let mut cfg = SbiServerConfig::new(addr);
        cfg.oauth2_jwks = Some(jwks(signing.verifying_key()));
        let cfg = apply_sbi_security_policy(
            cfg,
            SbiProfile::Production,
            &policy,
            NfType::Udm,
            "http://unused",
        )
        .expect("production profile applies");

        // The handler reports back what identity the server saw.
        let server = SbiServer::on_listener(cfg, listener);
        server
            .start(|req: SbiRequest| async move {
                let seen = req.peer_cert_nf_instance_id.clone().unwrap_or_default();
                SbiResponse::with_status(200)
                    .with_json_body(
                        &serde_json::json!({"peer": seen, "present": req.peer_cert_present}),
                    )
                    .expect("body")
            })
            .await
            .expect("producer starts");

        let token = mint_token(&signing, "UDM", "nudm-sdm");
        let mut client_cfg = SbiClientConfig::new("localhost", port).with_https();
        client_cfg.ca_cert = Some(pki.ca.clone());
        client_cfg.client_cert = Some(pki.client_cert.clone());
        client_cfg.client_key = Some(pki.client_key.clone());
        let mut req = SbiRequest::get("/nudm-sdm/v1/imsi-001010000000001/am-data");
        req.http
            .set_header("authorization", format!("Bearer {token}"));
        let resp = SbiClient::new(client_cfg)
            .send_request(req)
            .await
            .expect("mTLS request completes");
        assert_eq!(resp.status, 200, "body: {:?}", resp.http.content);

        let body: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).expect("json");
        assert_eq!(
            body["peer"], "consumer-1",
            "the server must see the client NF Instance ID from its verified certificate, \
             with the urn:uuid: prefix stripped"
        );
        // #1990: and that a verified certificate was presented at all, which the
        // NRF reads to refuse a directly authenticated client's XFCC header.
        //
        // REVERT-VERIFIED: with `peer_cert_present` not threaded onto the
        // request, this is false and fails.
        assert_eq!(body["present"], true);

        server.stop().await.ok();
    }

    /// #1611: the RFC 9310 NF types of the verified client certificate reach the
    /// handler on the request, beside the NF Instance ID, so the NRF can bind an
    /// NFRegister's nfType to them (TS 33.310 §6.1.3c.3). Without an NFTypes
    /// extension the list is empty.
    ///
    /// REVERT-VERIFIED: with `convert_request` not given the NF types, the first
    /// case sees an empty list.
    #[tokio::test]
    async fn direct_mtls_surfaces_the_peer_nf_types_1611() {
        for (tag, types, expected) in [
            (
                "nftypes-1611",
                Some(&["AMF", "SMF"][..]),
                vec!["AMF", "SMF"],
            ),
            ("no-nftypes-1611", None, vec![]),
        ] {
            let pki = pki_with_uri_san_and_nf_types(tag, "urn:uuid:consumer-1611", types);
            let (listener, addr) = crate::test_support::bound_listener().into_parts();
            let port = addr.port();
            let mut cfg = SbiServerConfig::new(addr).with_tls(&pki.server_key, &pki.server_cert);
            cfg.verify_client = true;
            cfg.verify_client_cacert = Some(pki.ca.clone());
            let server = SbiServer::on_listener(cfg, listener);
            server
                .start(|req: SbiRequest| async move {
                    SbiResponse::with_status(200)
                        .with_json_body(&serde_json::json!({
                            "peer": req.peer_cert_nf_instance_id,
                            "types": req.peer_cert_nf_types,
                        }))
                        .expect("body")
                })
                .await
                .expect("producer starts");
            let mut client_cfg = SbiClientConfig::new("localhost", port).with_https();
            client_cfg.ca_cert = Some(pki.ca.clone());
            client_cfg.client_cert = Some(pki.client_cert.clone());
            client_cfg.client_key = Some(pki.client_key.clone());
            let resp = SbiClient::new(client_cfg)
                .send_request(SbiRequest::get("/ntest/v1/x"))
                .await
                .expect("mTLS request completes");
            server.stop().await.ok();
            let body: serde_json::Value =
                serde_json::from_str(resp.http.content.as_deref().unwrap()).expect("json");
            assert_eq!(body["peer"], "consumer-1611", "{tag}");
            assert_eq!(body["types"], serde_json::json!(expected), "{tag}");
        }
    }

    /// Issue #186: a plaintext connection carries no peer certificate, so the
    /// identity is `None` rather than anything a caller could act on.
    #[tokio::test]
    async fn a_plaintext_connection_surfaces_no_peer_identity() {
        let (listener, addr) = crate::test_support::bound_listener().into_parts();
        let port = addr.port();
        let server = SbiServer::on_listener(SbiServerConfig::new(addr), listener);
        server
            .start(|req: SbiRequest| async move {
                let present = req.peer_cert_nf_instance_id.is_some();
                SbiResponse::with_status(200)
                    .with_json_body(&serde_json::json!({"present": present}))
                    .expect("body")
            })
            .await
            .expect("starts");

        let resp = SbiClient::with_host_port("127.0.0.1", port)
            .send_request(SbiRequest::get("/ntest/v1/x"))
            .await
            .expect("plaintext request completes");
        let body: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).expect("json");
        assert_eq!(
            body["present"], false,
            "a plaintext peer presents no certificate and therefore no identity"
        );

        server.stop().await.ok();
    }

    /// #1522: one token-less callback, POSTed over TLS to an OAuth2-required
    /// listener that registers a [`OAuth2CallbackExemption::for_verified_peer`]
    /// route admitting only peer `udm-1522` with token `GOOD`. `mtls` decides
    /// whether the listener verifies client certificates. The client presents the
    /// PKI's client leaf, whose URI SAN is `client_uri`. Returns the status.
    async fn verified_peer_callback_status(
        tag: &str,
        client_uri: &str,
        nf_types: Option<&[&str]>,
        mtls: bool,
        token: &str,
    ) -> u16 {
        use crate::server::OAuth2CallbackExemption;
        const GOOD: &str = "0123456789abcdef0123456789abcdef";
        let pki = pki_with_uri_san_and_nf_types(tag, client_uri, nf_types);
        let signing = crate::oauth::generate_es256_key();
        let (listener, addr) = crate::test_support::bound_listener().into_parts();
        let port = addr.port();
        let policy = SbiSecurityPolicy {
            mtls_required: mtls,
            tls_paths: TlsPaths {
                cert: pki.server_cert.clone(),
                key: pki.server_key.clone(),
                ca_cert: pki.ca.clone(),
                client_cert: Some(pki.client_cert.clone()),
                client_key: Some(pki.client_key.clone()),
            },
            ..SbiSecurityPolicy::production()
        };
        let mut cfg = SbiServerConfig::new(addr).with_oauth2_callback_exemption(
            OAuth2CallbackExemption::for_verified_peer(
                "POST",
                "/nx-callback/v1/{var}/dereg-notify/{token}",
                |cb, peer| async move {
                    cb.vars == ["imsi-001010000015220"]
                        && cb.token == GOOD
                        && peer.nf_instance_id == "udm-1522"
                        && peer.has_nf_type("UDM")
                },
            ),
        );
        cfg.oauth2_jwks = Some(jwks(signing.verifying_key()));
        let cfg = apply_sbi_security_policy(
            cfg,
            SbiProfile::Production,
            &policy,
            NfType::Amf,
            "http://unused",
        )
        .expect("production profile applies");
        assert!(cfg.require_oauth2, "the listener requires OAuth2");
        let server = SbiServer::on_listener(cfg, listener);
        server
            .start(|req: SbiRequest| async move {
                assert!(req.oauth2_subject.is_none(), "no bearer was verified");
                SbiResponse::no_content()
            })
            .await
            .expect("server starts");
        let mut client_cfg = SbiClientConfig::new("localhost", port).with_https();
        client_cfg.ca_cert = Some(pki.ca.clone());
        client_cfg.client_cert = Some(pki.client_cert.clone());
        client_cfg.client_key = Some(pki.client_key.clone());
        let req = SbiRequest::post(format!(
            "/nx-callback/v1/imsi-001010000015220/dereg-notify/{token}"
        ))
        .with_body("{}", "application/json");
        let resp = SbiClient::new(client_cfg)
            .send_request(req)
            .await
            .expect("the TLS request completes");
        server.stop().await.ok();
        resp.status
    }

    /// #1522: a verified-peer callback exemption admits a token-less notification
    /// only from the named peer's VERIFIED mutual-TLS certificate whose RFC 9310
    /// NFTypes extension (TS 33.310 §6.1.3c.2) names UDM, with the current token.
    /// The same identity with NFTypes=AMF or with no NFTypes extension, another
    /// peer, a stale token, or a TLS listener that verifies no client certificate is
    /// held to the bearer: 401.
    ///
    /// REVERT-VERIFIED: with the server passing no NF types from the certificate,
    /// the NFTypes=UDM case is 401; with no peer at all, the same.
    #[tokio::test]
    async fn a_verified_peer_callback_is_admitted_only_from_that_peer_1522() {
        const GOOD: &str = "0123456789abcdef0123456789abcdef";
        const UDM: Option<&[&str]> = Some(&["UDM"]);
        let udm_san = "urn:uuid:udm-1522";
        assert_eq!(
            verified_peer_callback_status("vp-udm", udm_san, UDM, true, GOOD).await,
            204,
            "the verified UDM (NFTypes=UDM) with the current token needs no bearer"
        );
        assert_eq!(
            verified_peer_callback_status("vp-amf-type", udm_san, Some(&["AMF"]), true, GOOD).await,
            401,
            "the UDM's identity with NFTypes=AMF needs a bearer"
        );
        assert_eq!(
            verified_peer_callback_status("vp-no-type", udm_san, None, true, GOOD).await,
            401,
            "a certificate without the NFTypes extension needs a bearer"
        );
        assert_eq!(
            verified_peer_callback_status("vp-other", "urn:uuid:amf-1522", UDM, true, GOOD).await,
            401,
            "another verified peer needs a bearer"
        );
        assert_eq!(
            verified_peer_callback_status(
                "vp-stale",
                udm_san,
                UDM,
                true,
                "ffffffffffffffffffffffffffffffff"
            )
            .await,
            401,
            "a stale token from the UDM needs a bearer"
        );
        assert_eq!(
            verified_peer_callback_status("vp-tls", udm_san, UDM, false, GOOD).await,
            401,
            "without client-certificate verification there is no peer identity"
        );
    }

    /// Issue #63 criterion 1: the client CERTIFICATE is genuinely required, not
    /// merely accepted when offered.
    ///
    /// Without this case the rest of this module would pass just as happily
    /// against `verify_client = false` — a TLS-only listener serves a client that
    /// brings no certificate, so "mTLS" would be untested. A TLS client that
    /// trusts the CA but presents no certificate of its own must be refused at
    /// the handshake.
    #[tokio::test]
    async fn tls_client_without_a_certificate_is_refused() {
        let pki = pki("noclientcert");
        let signing = crate::oauth::generate_es256_key();
        let (producer, producer_port) = start_producer(&pki, jwks(signing.verifying_key())).await;

        // https and the right CA, but no client_cert/client_key.
        let mut cfg = SbiClientConfig::new("localhost", producer_port).with_https();
        cfg.ca_cert = Some(pki.ca.clone());
        let result = SbiClient::new(cfg)
            .send_request(SbiRequest::get("/nudm-sdm/v1/imsi-001010000000001/am-data"))
            .await;
        assert!(
            result.is_err(),
            "an mTLS listener must refuse a client that presents no certificate, but got \
             {:?}",
            result.map(|r| r.status)
        );

        producer.stop().await.ok();
    }

    /// Issue #63 criterion 2, second half: a cleartext h2c client cannot talk to
    /// a production-profile listener. This is what "a plaintext connection to a
    /// core NF producer is refused" means in practice.
    #[tokio::test]
    async fn cleartext_client_cannot_reach_a_tls_producer() {
        let pki = pki("plain");
        let signing = crate::oauth::generate_es256_key();
        let (producer, producer_port) = start_producer(&pki, jwks(signing.verifying_key())).await;

        // http:// against an https listener.
        let plain = SbiClient::with_host_port("127.0.0.1", producer_port);
        let result = plain
            .send_request(SbiRequest::get("/nudm-sdm/v1/imsi-001010000000001/am-data"))
            .await;
        assert!(
            result.is_err(),
            "cleartext h2c must not be served by a TLS listener, but got {:?}",
            result.map(|r| r.status)
        );

        producer.stop().await.ok();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_production_policy() {
        let policy = SbiSecurityPolicy::production();
        assert!(policy.tls_required);
        assert!(policy.mtls_required);
        assert!(policy.oauth2_required);
        assert!(!policy.allow_insecure);
    }

    #[test]
    fn test_development_policy() {
        let policy = SbiSecurityPolicy::development();
        assert!(!policy.tls_required);
        assert!(!policy.mtls_required);
        assert!(!policy.oauth2_required);
        assert!(policy.allow_insecure);
    }

    #[test]
    fn test_testing_policy() {
        let policy = SbiSecurityPolicy::testing();
        assert!(policy.tls_required);
        assert!(!policy.mtls_required);
        assert!(!policy.oauth2_required);
        assert!(policy.allow_insecure);
    }

    #[test]
    fn test_policy_validation() {
        let policy = SbiSecurityPolicy::production();
        assert!(policy.validate().is_ok());

        // mTLS without TLS should warn
        let mut bad = SbiSecurityPolicy::development();
        bad.mtls_required = true;
        let result = bad.validate();
        assert!(result.is_err());
    }

    #[test]
    fn test_extract_bearer_token() {
        assert_eq!(
            extract_bearer_token("Bearer eyJhbGciOi"),
            Some("eyJhbGciOi")
        );
        assert_eq!(extract_bearer_token("bearer  token123  "), Some("token123"));
        assert_eq!(extract_bearer_token("Basic dXNlcjpwYXNz"), None);
        assert_eq!(extract_bearer_token(""), None);
        assert_eq!(extract_bearer_token("Bearer"), None);
    }

    /// Builds an ES256-signed token + matching JWKS for middleware tests.
    fn signed_token_and_jwks(scope: &str, exp: u64) -> (String, serde_json::Value) {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use base64::Engine;
        use p256::ecdsa::{signature::Signer, Signature, SigningKey};

        let key = SigningKey::from_slice(&[7u8; 32]).expect("valid P-256 scalar");
        let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"ES256","kid":"test-key"}"#);
        let claims = serde_json::json!({
            "iss": "nrf-instance-1",
            "sub": "amf-instance-1",
            "aud": "SMF",
            "scope": scope,
            "exp": exp,
        });
        let payload = URL_SAFE_NO_PAD.encode(claims.to_string().as_bytes());
        let signing_input = format!("{header}.{payload}");
        let sig: Signature = key.sign(signing_input.as_bytes());
        let token = format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(sig.to_bytes()));

        let point = key.verifying_key().to_encoded_point(false);
        let jwks = serde_json::json!({
            "keys": [{
                "kty": "EC", "crv": "P-256", "alg": "ES256", "kid": "test-key",
                "x": URL_SAFE_NO_PAD.encode(point.x().unwrap()),
                "y": URL_SAFE_NO_PAD.encode(point.y().unwrap()),
            }]
        });
        (token, jwks)
    }

    #[test]
    fn test_authorize_sbi_request_verifies_signature_and_scope() {
        let policy = SbiSecurityPolicy::production();
        let (token, jwks) = signed_token_and_jwks("nsmf-pdusession nsmf-event", 9999999999);
        let auth = format!("Bearer {token}");

        // Properly signed token with the right scope is accepted.
        let claims = authorize_sbi_request(Some(&auth), "nsmf-pdusession", "SMF", &policy, &jwks)
            .expect("signed token authorizes")
            .expect("claims returned");
        assert_eq!(claims.iss, "nrf-instance-1");
        assert_eq!(claims.sub, "amf-instance-1");

        // Wrong scope is rejected even with a valid signature.
        assert!(authorize_sbi_request(Some(&auth), "nausf-auth", "SMF", &policy, &jwks).is_err());

        // A token whose signature does not verify is rejected: there is no
        // signature-skipping path anymore.
        let mut tampered = token.clone();
        tampered.replace_range(0..1, "f");
        let tampered_auth = format!("Bearer {tampered}");
        assert!(authorize_sbi_request(
            Some(&tampered_auth),
            "nsmf-pdusession",
            "SMF",
            &policy,
            &jwks
        )
        .is_err());

        // An unsigned/garbage-signature token is rejected too.
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use base64::Engine;
        let parts: Vec<&str> = token.split('.').collect();
        let forged = format!(
            "{}.{}.{}",
            parts[0],
            parts[1],
            URL_SAFE_NO_PAD.encode([0u8; 64])
        );
        let forged_auth = format!("Bearer {forged}");
        assert!(authorize_sbi_request(
            Some(&forged_auth),
            "nsmf-pdusession",
            "SMF",
            &policy,
            &jwks
        )
        .is_err());

        // Expired token is rejected.
        let (expired, jwks2) = signed_token_and_jwks("nsmf-pdusession", 1);
        let expired_auth = format!("Bearer {expired}");
        assert!(authorize_sbi_request(
            Some(&expired_auth),
            "nsmf-pdusession",
            "SMF",
            &policy,
            &jwks2
        )
        .is_err());
    }

    #[test]
    fn test_authorize_sbi_request_not_required() {
        let policy = SbiSecurityPolicy::development();
        let jwks = serde_json::json!({"keys": []});
        let result = authorize_sbi_request(None, "any-scope", "SMF", &policy, &jwks);
        assert!(result.is_ok());
        assert!(result.unwrap().is_none());
    }

    #[test]
    fn test_authorize_sbi_request_missing_header() {
        let policy = SbiSecurityPolicy::production();
        let jwks = serde_json::json!({"keys": []});
        let result = authorize_sbi_request(None, "nsmf-pdusession", "SMF", &policy, &jwks);
        assert!(result.is_err());
    }

    #[test]
    fn test_nrf_security_config() {
        let config = NrfSecurityConfig::new("nrf-001").with_token_lifetime(7200);
        assert_eq!(config.nrf_instance_id, "nrf-001");
        assert_eq!(config.token_lifetime_secs, 7200);
        assert!(config.policy.tls_required);
    }

    #[test]
    fn test_pqc_tls_config_disabled() {
        let pqc = PqcTlsConfig::default();
        assert!(!pqc.enabled);
        let suites = pqc.cipher_suite_names();
        assert!(!suites.iter().any(|s| s.contains("MLKEM")));
        let groups = pqc.kex_group_names();
        assert!(!groups.iter().any(|s| s.contains("MLKEM")));
    }

    #[test]
    fn test_pqc_tls_config_enabled() {
        let pqc = PqcTlsConfig::enabled();
        assert!(pqc.enabled);
        // TLS 1.3 keeps standard suites: the hybrid lives in the kx groups.
        let suites = pqc.cipher_suite_names();
        assert!(!suites.iter().any(|s| s.contains("MLKEM")));
        let groups = pqc.kex_group_names();
        assert_eq!(groups[0], "X25519MLKEM768");
        // Signatures stay classical until rustls ships ML-DSA support.
        let algs = pqc.sig_alg_names();
        assert!(!algs.iter().any(|s| s.contains("mldsa")));
    }

    #[test]
    fn test_tls_paths_default() {
        let paths = TlsPaths::default();
        assert!(paths.cert.contains("server.crt"));
        assert!(paths.key.contains("server.key"));
        assert!(paths.ca_cert.contains("ca.crt"));
    }
}

#[cfg(test)]
mod audience_binding_guards {
    /// Issue #64 gap 3: every NF that enforces OAuth2 must also assert the token's
    /// audience, or it accepts tokens the NRF minted for a different producer.
    ///
    /// This guard is the thing that would have caught the UDR: 15 daemons set
    /// `require_oauth2 = true` and only 13 set an expected audience, and nothing
    /// compared the two lists. Read from the daemon sources so a new NF cannot enable
    /// enforcement without making an explicit choice about `aud`.
    #[test]
    fn every_oauth2_enforcing_nf_asserts_an_audience() {
        // pind is deliberately exempt AND documents why in-source: it is not a
        // TS 29.510 NfType, so there is no NF-type `aud` for the NRF to mint or for
        // it to assert. Any other exemption must be argued the same way, here.
        const DOCUMENTED_EXEMPTIONS: &[&str] = &["nextgcore-pind"];

        let bins = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(2)
            .expect("crate is at <root>/libs/nextgcore-sbi")
            .join("bins");
        assert!(bins.is_dir(), "expected {} to exist", bins.display());

        let mut enforcing = Vec::new();
        let mut asserting = Vec::new();

        for entry in std::fs::read_dir(&bins).expect("read bins/") {
            let path = entry.expect("dir entry").path();
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            let src = path.join("src");
            if !src.is_dir() {
                continue;
            }
            let mut enforces = false;
            let mut asserts = false;
            for file in std::fs::read_dir(&src).expect("read src/") {
                let f = file.expect("file entry").path();
                if f.extension().is_none_or(|e| e != "rs") {
                    continue;
                }
                let text = std::fs::read_to_string(&f).unwrap_or_default();
                if text.contains("require_oauth2 = true") {
                    enforces = true;
                }
                if text.contains("with_expected_audience") {
                    asserts = true;
                }
            }
            if enforces && !DOCUMENTED_EXEMPTIONS.contains(&name.as_str()) {
                enforcing.push(name.clone());
                if asserts {
                    asserting.push(name);
                }
            }
        }

        assert!(
            !enforcing.is_empty(),
            "expected to find NFs enforcing OAuth2; the guard found none, so it is no \
             longer checking anything"
        );
        enforcing.sort();
        asserting.sort();
        assert_eq!(
            enforcing, asserting,
            "these NFs verify OAuth2 tokens WITHOUT asserting the audience, so a token \
             minted for another producer is accepted (TS 33.501 13.4.1.2). Set \
             with_expected_audience_nf_type(<own NfType>), or add a documented \
             exemption to this guard explaining why the NF has no NF-type aud."
        );
    }

    /// **Issue #63 criterion 1.** Each of the four core NFs applies the SBI
    /// security profile at startup.
    ///
    /// The library-level E2E in `mtls_oauth2_e2e` proves the mTLS + OAuth2 path
    /// works; it cannot prove that amfd/smfd/ausfd/udmd actually reach it, because
    /// each builds its listener at its own site and CI skips the Docker E2E that
    /// would run the real daemons. This guard closes that gap by reading their
    /// sources — the same shape as the audience guard above, and the reason it is
    /// a guard rather than a comment is that a future refactor of any one of these
    /// four startup paths could silently drop the call and leave that NF back on
    /// cleartext h2c with no test failing.
    #[test]
    fn every_core_nf_applies_the_sbi_profile() {
        const CORE_NFS: &[&str] = &[
            "nextgcore-amfd",
            "nextgcore-smfd",
            "nextgcore-ausfd",
            "nextgcore-udmd",
        ];

        let bins = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(2)
            .expect("crate is at <root>/libs/nextgcore-sbi")
            .join("bins");

        let mut missing = Vec::new();
        for nf in CORE_NFS {
            let src = bins.join(nf).join("src");
            assert!(src.is_dir(), "expected {} to exist", src.display());
            let mut applies = false;
            for file in std::fs::read_dir(&src).expect("read src/") {
                let f = file.expect("file entry").path();
                if f.extension().is_none_or(|e| e != "rs") {
                    continue;
                }
                let text = std::fs::read_to_string(&f).unwrap_or_default();
                if text.contains("apply_sbi_security_profile") {
                    applies = true;
                }
            }
            if !applies {
                missing.push(*nf);
            }
        }

        assert!(
            missing.is_empty(),
            "these core NFs never apply the SBI security profile, so they serve cleartext \
             h2c with no access-token verification regardless of {}: {missing:?}. Call \
             nextgcore_sbi::security::apply_sbi_security_profile on the SbiServerConfig \
             before building the SbiServer.",
            crate::security::SBI_PROFILE_ENV
        );
    }

    /// `text` without its top-level `#[cfg(test)] mod ... { .. }` blocks, for the
    /// source guards below. A test module ends at the first `}` in column 0.
    fn production_text(text: &str) -> String {
        const MARKER: &str = "#[cfg(test)]\nmod ";
        let mut out = String::new();
        let mut rest = text;
        while let Some(i) = rest.find(MARKER) {
            out.push_str(&rest[..i]);
            let after = &rest[i..];
            let line_end = after[MARKER.len()..]
                .find('\n')
                .map_or(after.len(), |j| MARKER.len() + j);
            if after[..line_end].trim_end().ends_with(';') {
                // `mod tests;`: the module lives in its own file.
                rest = &after[line_end..];
                continue;
            }
            rest = after.find("\n}\n").map_or("", |j| &after[j + 3..]);
        }
        out.push_str(rest);
        out
    }

    /// #1666: the peer-NF clients of the peripheral NFs follow the SBI security
    /// profile (`https` with this NF's client certificate under `production`)
    /// rather than dialling cleartext in every profile. Service requests and
    /// notifications alike: a notification target is an NF listener as well.
    ///
    /// The clients are built inside functions that the loopback tests drive with
    /// the profile set to `dev`, so the scheme each one picks is pinned here, in
    /// the source, the same way the #63 guard below pins the core NFs.
    #[test]
    fn peripheral_nf_peer_clients_follow_the_sbi_profile() {
        let bins = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(2)
            .expect("crate is at <root>/libs/nextgcore-sbi")
            .join("bins");
        // Each file, and the profile-aware constructors its production code must
        // use instead (how many of each the fix introduced). The last number is that of the
        // clients from a `CallbackUri`, where the scheme of the consumer decides (#3666).
        let files: [(&str, usize, usize, usize); 19] = [
            ("nextgcore-bsfd/src/lib.rs", 0, 0, 1),
            ("nextgcore-bsfd/src/stale.rs", 0, 0, 1),
            ("nextgcore-dccfd/src/coordination.rs", 1, 0, 0),
            ("nextgcore-dccfd/src/main.rs", 0, 0, 1),
            ("nextgcore-easdfd/src/dns_report.rs", 0, 0, 1),
            ("nextgcore-lmfd/src/main.rs", 0, 0, 1),
            ("nextgcore-lmfd/src/namf_client.rs", 0, 1, 0),
            ("nextgcore-mbsmfd/src/namf_client.rs", 0, 1, 0),
            ("nextgcore-nefd/src/main.rs", 0, 2, 0),
            ("nextgcore-nsacfd/src/main.rs", 0, 0, 1),
            ("nextgcore-nssfd/src/main.rs", 0, 0, 1),
            ("nextgcore-nwdafd/src/model_artefact.rs", 0, 1, 0),
            // Its download moved to model_artefact.rs (nextgsim#482).
            ("nextgcore-nwdafd/src/model_retrain.rs", 0, 0, 0),
            ("nextgcore-nwdafd/src/notification_dispatcher.rs", 0, 1, 0),
            ("nextgcore-pcfd/src/sbi_path.rs", 0, 2, 1),
            ("nextgcore-senfd/src/notify.rs", 0, 0, 1),
            ("nextgcore-tsctsf/src/main.rs", 0, 0, 1),
            ("nextgcore-ucmfd/src/main.rs", 0, 0, 1),
            ("nextgcore-udrd/src/data_store.rs", 0, 0, 1),
        ];
        for (rel, for_peer, peer_config, callback) in files {
            let path = bins.join(rel);
            let text = std::fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
            let production = production_text(&text);
            for cleartext in ["SbiClient::with_host_port(", "SbiClientConfig::new("] {
                assert!(
                    !production.contains(cleartext),
                    "{rel} builds a peer client with {cleartext}..), which is cleartext http \
                     with no client certificate in every SBI profile (#1666). Use \
                     SbiClient::for_peer or security::sbi_peer_client_config."
                );
            }
            assert!(
                production.matches("SbiClient::for_peer(").count() >= for_peer
                    && production.matches("sbi_peer_client_config(").count() >= peer_config
                    && production.matches("client_config()").count() >= callback,
                "{rel} should reach its peers through the profile-aware constructors; if \
                 the calls moved, move this guard with them rather than deleting it"
            );
        }
    }

    /// **Issue #63, the outbound half of criterion 1.** The files that hold the
    /// core NFs' peer-call code must not build cleartext clients.
    ///
    /// `SbiClient::with_host_port` is plain http always, on purpose — tests that
    /// start a loopback plaintext server need it. That makes it exactly the thing
    /// a future edit could reach for in production code without noticing, putting
    /// that NF back to dialling cleartext while its own listener demands mTLS.
    /// These two files contain only peer-call code (their test modules use
    /// separate helpers), so a hit here is unambiguous.
    #[test]
    fn core_nf_peer_call_paths_do_not_build_cleartext_clients() {
        let bins = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(2)
            .expect("crate is at <root>/libs/nextgcore-sbi")
            .join("bins");

        // (file, first line of its test module) — everything before it is
        // production peer-call code.
        let files = [
            ("nextgcore-amfd/src/sbi_path.rs", "mod tests {"),
            ("nextgcore-smfd/src/policy.rs", "mod tests {"),
        ];
        for (rel, test_marker) in files {
            let path = bins.join(rel);
            let text = std::fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
            let production = match text.find(test_marker) {
                Some(i) => &text[..i],
                None => &text[..],
            };
            assert!(
                !production.contains("SbiClient::with_host_port"),
                "{rel} builds a peer client with SbiClient::with_host_port, which is \
                 cleartext http with no client certificate regardless of the SBI security \
                 profile. Use SbiClient::for_peer (or \
                 security::sbi_peer_client_config) so the call follows the profile."
            );
            assert!(
                production.contains("for_peer") || production.contains("sbi_peer_client_config"),
                "{rel} should reach peers through the profile-aware helper; if its peer \
                 calls moved elsewhere, move this guard with them rather than deleting it"
            );
        }
    }

    /// Issue #63 criterion 2: amfd must not hardcode the scheme it advertises.
    ///
    /// The AMF publishes its own endpoint in its NFProfile and in the callback
    /// URIs it registers with peers. If those keep saying `http` while the
    /// listener moves to TLS, peers discover an unusable URL and the failure
    /// surfaces on THEIR side as a connection error, with nothing pointing back at
    /// the AMF's registration. A literal `"scheme": "http"` is therefore a defect,
    /// not a default.
    #[test]
    fn amfd_does_not_hardcode_its_advertised_scheme() {
        let sbi_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(2)
            .expect("crate is at <root>/libs/nextgcore-sbi")
            .join("bins/nextgcore-amfd/src/sbi_path.rs");
        let text = std::fs::read_to_string(&sbi_path).expect("read amfd sbi_path.rs");

        assert!(
            !text.contains(r#""scheme": "http""#),
            "amfd advertises a hardcoded http scheme in its NFProfile; it must follow the \
             listener via advertised_sbi_scheme()"
        );
        assert!(
            !text.contains(r#"format!("http://{addr}:{port}")"#),
            "amfd builds a hardcoded http:// base URL; it must follow the listener via \
             advertised_sbi_scheme()"
        );
        assert!(
            text.contains("fn advertised_sbi_scheme"),
            "the scheme helper must exist for the two sites above to use"
        );
    }

    /// #1665: the eleven NFs that used to install their outbound OAuth2 client only
    /// under the `sbi.oauth2.require` knob now install it through
    /// `outbound_oauth2_client` with the RESOLVED profile, so the production profile
    /// alone gives them tokens. Each NF's own test pins its wrapper; this pins the
    /// one argument those tests cannot reach, the profile `main` passes.
    #[test]
    fn every_nf_installs_its_outbound_oauth2_client_under_the_resolved_profile() {
        let bins = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(2)
            .expect("crate is at <root>/libs/nextgcore-sbi")
            .join("bins");
        let files = [
            "nextgcore-bsfd/src/lib.rs",
            "nextgcore-dccfd/src/main.rs",
            "nextgcore-lmfd/src/main.rs",
            "nextgcore-mbsmfd/src/main.rs",
            "nextgcore-nefd/src/main.rs",
            "nextgcore-nsacfd/src/main.rs",
            "nextgcore-nssfd/src/main.rs",
            "nextgcore-nwdafd/src/main.rs",
            "nextgcore-pcfd/src/app.rs",
            "nextgcore-tsctsf/src/main.rs",
            "nextgcore-smsfd/src/main.rs",
            "nextgcore-ucmfd/src/main.rs",
            "nextgcore-udrd/src/main.rs",
        ];
        for rel in files {
            let path = bins.join(rel);
            let text = std::fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
            // #1795: `main` resolves the profile once into `sbi_profile`, which
            // both this client and the listener (`sbi_listener_config`) take.
            let resolved = "let sbi_profile = nextgcore_sbi::security::SbiProfile::resolve();";
            assert_eq!(
                text.matches(resolved).count(),
                1,
                "{rel} must resolve the SBI profile once, into `sbi_profile` (#1665, #1795)"
            );
            // Whitespace-insensitive: rustfmt folds the call onto one line or not.
            let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
            assert_eq!(
                compact
                    .matches("outbound_oauth2_client(sbi_profile,")
                    .count(),
                1,
                "{rel} must install its outbound OAuth2 client exactly once, with the \
                 resolved `sbi_profile`: under the production profile the AMF, AUSF, SMF \
                 and UDM refuse a token-less service request (#1665)"
            );
            assert!(
                !text.contains("OAUTH2_CLIENT.set(Some(Arc::new(")
                    && !text.contains("OAUTH2_CLIENT.set(Arc::new("),
                "{rel} installs an OAuth2Client it built itself; install it through \
                 nextgcore_sbi::oauth::outbound_oauth2_client so the profile decides (#1665)"
            );
        }
    }

    /// Every `.rs` file under `dir`, recursively, as `(path relative to root, text)`.
    fn rust_sources(root: &std::path::Path, dir: &std::path::Path) -> Vec<(String, String)> {
        let mut out = Vec::new();
        let Ok(entries) = std::fs::read_dir(dir) else {
            return out;
        };
        for entry in entries {
            let path = entry.expect("dir entry").path();
            if path.is_dir() {
                if path.file_name().is_some_and(|n| n == "target") {
                    continue;
                }
                out.extend(rust_sources(root, &path));
            } else if path.extension().is_some_and(|e| e == "rs") {
                let text = std::fs::read_to_string(&path)
                    .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
                let rel = path
                    .strip_prefix(root)
                    .expect("under root")
                    .to_string_lossy()
                    .replace('\\', "/");
                out.push((rel, text));
            }
        }
        out
    }

    /// Files that install an outbound `OAUTH2_CLIENT` and deliberately do NOT
    /// give it to their NRF calls, each with its reason. eesd: its client is
    /// installed whenever an NRF URI is set, not under the profile or the knob,
    /// so its NRF calls would fail closed in a deployment that never asked for
    /// OAuth2. nrfd: it is the NRF; its own client is the self client
    /// (`nrf_tls::set_nrf_client_tls_override`), not an NRF consumer's.
    const NRF_OAUTH2_INSTALL_EXEMPT: [&str; 2] = [
        "bins/nextgcore-eesd/src/nrf_af.rs",
        "bins/nextgcore-nrfd/src/sbi_path.rs",
    ];

    /// Whether the `#[cfg(...)]` attribute starting at `at` is test-only: its
    /// predicate names `test` (`test`, `all(test, ..)`, `any(test, ..)`) and does
    /// not negate it. A token scan, not a cfg evaluator: `any(test, feature =
    /// "x")` counts as test-only, which is the stricter reading for this guard.
    fn is_test_cfg(text: &str, at: usize) -> Option<usize> {
        let rest = &text[at..];
        let end = rest.find(")]")? + 2;
        let attr = &rest[..end];
        let names_test = attr
            .split(|c: char| !(c.is_alphanumeric() || c == '_'))
            .any(|w| w == "test");
        (names_test && !attr.contains("not(test")).then_some(end)
    }

    /// Byte ranges of the items a test-only `#[cfg(..)]` annotates in `text`
    /// ([`is_test_cfg`]): from the attribute to the brace closing the item's
    /// first `{`. An item that ends in `;` first (`#[cfg(test)] mod tests;`) has
    /// no span here; [`out_of_line_test_modules`] covers its file. Braces are
    /// counted naively (no string or comment awareness); good enough for source
    /// guards over this workspace.
    fn cfg_test_spans(text: &str) -> Vec<std::ops::Range<usize>> {
        let mut spans = Vec::new();
        for (at, _) in text.match_indices("#[cfg(") {
            if is_test_cfg(text, at).is_none() {
                continue;
            }
            let rest = &text[at..];
            let (Some(open), semi) = (rest.find('{'), rest.find(';')) else {
                continue;
            };
            if semi.is_some_and(|semi| semi < open) {
                continue;
            }
            let mut depth = 0usize;
            for (i, c) in rest[open..].char_indices() {
                match c {
                    '{' => depth += 1,
                    '}' => {
                        depth -= 1;
                        if depth == 0 {
                            spans.push(at..at + open + i + 1);
                            break;
                        }
                    }
                    _ => {}
                }
            }
        }
        spans
    }

    /// The files of out-of-line test modules: for `#[cfg(test)] mod NAME;` in
    /// `rel`, `NAME.rs` and `NAME/mod.rs` beside it (or under its stem directory
    /// when `rel` is not a `main.rs` / `lib.rs` / `mod.rs`).
    fn out_of_line_test_modules(sources: &[(String, String)]) -> Vec<String> {
        let mut out = Vec::new();
        for (rel, text) in sources {
            let (dir, file) = rel.rsplit_once('/').unwrap_or(("", rel.as_str()));
            let base = match file {
                "main.rs" | "lib.rs" | "mod.rs" => dir.to_string(),
                other => format!("{dir}/{}", other.trim_end_matches(".rs")),
            };
            for (at, _) in text.match_indices("#[cfg(") {
                let Some(end) = is_test_cfg(text, at) else {
                    continue;
                };
                let item = text[at + end..].trim_start();
                let item = item.strip_prefix("pub ").unwrap_or(item);
                let Some(decl) = item.strip_prefix("mod ") else {
                    continue;
                };
                let name: String = decl
                    .chars()
                    .take_while(|c| c.is_alphanumeric() || *c == '_')
                    .collect();
                if decl[name.len()..].trim_start().starts_with(';') {
                    out.push(format!("{base}/{name}.rs"));
                    out.push(format!("{base}/{name}/mod.rs"));
                }
            }
        }
        out
    }

    const NRF_OAUTH2_INSTALL: &str = "nextgcore_sbi::nrf_tls::set_nrf_oauth2_client(OAUTH2_CLIENT";

    /// Daemons with no `OAUTH2_CLIENT` static that install the client a helper
    /// builds, each with its one install call (`file`, call prefix). easdfd has
    /// no outbound SBI client of its own (#1677).
    const NRF_OAUTH2_HELPER_INSTALLS: [(&str, &str); 1] = [(
        "bins/nextgcore-easdfd/src/main.rs",
        "nextgcore_sbi::nrf_tls::set_nrf_oauth2_client(easdf_nrf_oauth2_client(sbi_profile,",
    )];

    /// The workspace's `src/` directory (this crate is `src/libs/nextgcore-sbi`).
    fn workspace_src() -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(2)
            .expect("crate is at <root>/libs/nextgcore-sbi")
            .to_path_buf()
    }

    /// #1667: every NF that installs an outbound OAuth2 client also gives it to
    /// its own NRF calls (`nrf_tls::set_nrf_oauth2_client`), exactly once, so a
    /// deployment whose NRF gates nnrf-nfm / nnrf-disc does not lock it out of
    /// registration. #1750 (R7 MINOR of #1749): the installing files are derived
    /// from the workspace (every `OAUTH2_CLIENT.set(` under `bins/`), not a
    /// hand-kept list, so a new NF is checked the day it installs one; the named
    /// exemptions must still install one (a stale exemption fails too).
    ///
    /// REVERT-VERIFIED: deleting the install from any one daemon fails this, and
    /// so does an exemption naming a file that no longer installs a client.
    #[test]
    fn every_nf_with_an_outbound_oauth2_client_gives_it_to_its_nrf_calls_1667() {
        let root = workspace_src();
        let installing: Vec<(String, String)> = rust_sources(&root, &root.join("bins"))
            .into_iter()
            .filter(|(_, text)| text.contains("OAUTH2_CLIENT.set("))
            .collect();
        for exempt in NRF_OAUTH2_INSTALL_EXEMPT {
            assert!(
                installing.iter().any(|(rel, _)| rel == exempt),
                "{exempt} is exempt but no longer installs an OAUTH2_CLIENT: drop the exemption"
            );
        }
        let checked: Vec<&(String, String)> = installing
            .iter()
            .filter(|(rel, _)| !NRF_OAUTH2_INSTALL_EXEMPT.contains(&rel.as_str()))
            .collect();
        assert!(
            checked.len() >= 16,
            "the walk found only {} installing files: {:?}",
            checked.len(),
            checked.iter().map(|(r, _)| r).collect::<Vec<_>>()
        );
        for (rel, text) in checked {
            assert_eq!(
                text.matches(NRF_OAUTH2_INSTALL).count(),
                1,
                "{rel} must give its outbound OAuth2 client to its NRF calls once (#1667)"
            );
        }
        // easdfd keeps no OAUTH2_CLIENT static (it has no outbound SBI client of
        // its own), so it installs the client its helper builds (#1677).
        for (rel, install) in NRF_OAUTH2_HELPER_INSTALLS {
            let path = root.join(rel);
            let text = std::fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
            assert_eq!(
                text.matches(install).count(),
                1,
                "{rel} must give its outbound OAuth2 client to its NRF calls once (#1667, #1677)"
            );
        }
    }

    /// #1750 (R7 MINOR of #1749): `nrf_tls::set_nrf_oauth2_client` writes a
    /// process-global with no test lock. That is safe only while no test sets
    /// it: a test that did would make every concurrent `for_nrf_uri` in its
    /// binary attach (or fail closed on) another client's tokens. So the only
    /// calls in the workspace are the daemons' one install each, in a file that
    /// installs an `OAUTH2_CLIENT` (or a named helper install,
    /// `NRF_OAUTH2_HELPER_INSTALLS`), outside every test-only `#[cfg(..)]` item
    /// and out-of-line test module, and none under a `tests/` directory
    /// (the workspace-level `src/tests/` included).
    ///
    /// REVERT-VERIFIED: a `set_nrf_oauth2_client(None)` added to a test module
    /// (and, separately, to an integration test) fails this.
    #[test]
    fn no_test_sets_the_process_global_nrf_oauth2_client_1750() {
        let root = workspace_src();
        let mut sources = rust_sources(&root, &root.join("bins"));
        sources.extend(rust_sources(&root, &root.join("libs")));
        sources.extend(rust_sources(&root, &root.join("tests")));
        let test_files = out_of_line_test_modules(&sources);
        let mut calls = 0;
        for (rel, text) in &sources {
            if rel == "libs/nextgcore-sbi/src/security.rs" {
                continue; // this guard's own pattern literals
            }
            let tests = cfg_test_spans(text);
            for (at, _) in text.match_indices("set_nrf_oauth2_client(") {
                let line_start = text[..at].rfind('\n').map_or(0, |i| i + 1);
                let line = text[line_start..].lines().next().unwrap_or_default();
                if line
                    .trim_start()
                    .starts_with("pub fn set_nrf_oauth2_client(")
                    && rel == "libs/nextgcore-sbi/src/nrf_tls.rs"
                {
                    continue; // the definition
                }
                calls += 1;
                let in_tests_dir = rel.starts_with("tests/") || rel.contains("/tests/");
                assert!(
                    !in_tests_dir
                        && !test_files.contains(rel)
                        && !tests.iter().any(|t| t.contains(&at)),
                    "{rel}: a test sets the process-global NRF OAuth2 client: {line}"
                );
                let qualified = at
                    .checked_sub("nextgcore_sbi::nrf_tls::".len())
                    .and_then(|from| text.get(from..))
                    .is_some_and(|t| t.starts_with(NRF_OAUTH2_INSTALL));
                let helper = NRF_OAUTH2_HELPER_INSTALLS.iter().any(|(file, install)| {
                    rel == file
                        && at
                            .checked_sub("nextgcore_sbi::nrf_tls::".len())
                            .and_then(|from| text.get(from..))
                            .is_some_and(|t| t.starts_with(install))
                });
                assert!(
                    helper || (qualified && text.contains("OAUTH2_CLIENT.set(")),
                    "{rel}: set_nrf_oauth2_client outside a daemon's install: {line}"
                );
            }
        }
        assert!(calls >= 16, "found only {calls} installs");
    }

    /// #1791: every NF that registers an NFProfile advertises, in
    /// `nfServices[].scheme`, the scheme its SBI listener serves (TS 29.510
    /// `NFService.scheme`), not a hard-coded `http`. Each daemon captures its
    /// final listener config's scheme just before building the server, and hands
    /// it to the NRF registration. Each NF's own
    /// `the_nf_profile_advertises_the_listener_scheme_1791` test pins that its
    /// builder honours the scheme; this guard pins `main`'s wiring.
    ///
    /// REVERT-VERIFIED: `let sbi_scheme = UriScheme::Http;` in any one daemon, a
    /// capture moved above `apply_sbi_security_profile` (udmd, R19), a shadowing
    /// `let sbi_scheme`, the NES driver passing `Http`, or a builder advertising
    /// `"http"` again, fails this.
    #[test]
    fn every_nf_advertises_its_listener_scheme_1791() {
        let bins = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(2)
            .expect("crate is at <root>/libs/nextgcore-sbi")
            .join("bins");
        let read = |rel: &str| {
            let path = bins.join(rel);
            std::fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
        };
        // (main file, listener config variable, the registration call in main)
        for (rel, cfg, register) in [
            (
                "nextgcore-ausfd/src/app.rs",
                "sbi_server_config",
                "register_with_nrf(&host, port, sbi_scheme)",
            ),
            (
                "nextgcore-dccfd/src/main.rs",
                "sbi_config",
                "register_with_nrf(&host, sbi_port, &id, sbi_scheme, &offered)",
            ),
            (
                "nextgcore-easdfd/src/main.rs",
                "sbi_server_config",
                "register_with_nrf(ctx, &host, sbi_port, &id, sbi_scheme)",
            ),
            (
                "nextgcore-lmfd/src/main.rs",
                "sbi_server_config",
                "register_with_nrf(&host, sbi_port, &id, sbi_scheme)",
            ),
            (
                "nextgcore-mbsmfd/src/main.rs",
                "sbi_server_config",
                "register_with_nrf(&host, sbi_port, &id, sbi_scheme)",
            ),
            (
                "nextgcore-nefd/src/main.rs",
                "sbi_server_config",
                "register_with_nrf(ctx, &host, port, &id, sbi_scheme)",
            ),
            (
                "nextgcore-nsacfd/src/main.rs",
                "sbi_server_config",
                "register_with_nrf(&host, sbi_port, &id, sbi_scheme)",
            ),
            (
                "nextgcore-nssfd/src/main.rs",
                "sbi_server_config",
                "register_with_nrf(&host, port, sbi_scheme)",
            ),
            (
                "nextgcore-nwdafd/src/main.rs",
                "sbi_server_config",
                "register_with_nrf(ctx, &host, sbi_port, sbi_scheme, &id, &allowed)",
            ),
            (
                "nextgcore-smfd/src/main.rs",
                "sbi_server_config",
                "smf_nrf_register(&host, port, sbi_scheme)",
            ),
            (
                "nextgcore-senfd/src/main.rs",
                "sbi_server_config",
                "register_with_nrf(ctx, &host, sbi_port, &id, sbi_scheme)",
            ),
            (
                "nextgcore-tsctsf/src/main.rs",
                "sbi_server_config",
                "register_with_nrf(ctx, &host, port, &id, sbi_scheme)",
            ),
            (
                "nextgcore-smsfd/src/main.rs",
                "sbi_config",
                "register_with_nrf(&host, port, sbi_scheme, &id)",
            ),
            (
                "nextgcore-ucmfd/src/main.rs",
                "sbi_config",
                "register_with_nrf(&host, port, sbi_scheme, &id)",
            ),
            (
                "nextgcore-udmd/src/app.rs",
                "sbi_server_config",
                "register_with_nrf(&host, port, sbi_scheme)",
            ),
            (
                "nextgcore-udrd/src/main.rs",
                "sbi_server_config",
                "register_with_nrf(&host, port, sbi_scheme)",
            ),
        ] {
            let text = read(rel);
            let capture = format!("let sbi_scheme = {cfg}.scheme;");
            assert_eq!(
                text.matches(&capture).count(),
                1,
                "{rel} must take the advertised scheme from its listener config `{cfg}` (#1791)"
            );
            assert_eq!(
                text.matches("let sbi_scheme").count(),
                1,
                "{rel} must bind `sbi_scheme` once, so nothing shadows the captured scheme (#1791)"
            );
            // R19: the capture must be of the FINAL config, so the next code line
            // (blank and comment lines skipped) builds the server from it. A
            // capture above `apply_sbi_security_profile` or any later `{cfg} = ...`
            // would advertise http while the listener serves https.
            let after = &text[text.find(&capture).expect("found above") + capture.len()..];
            let next = after
                .lines()
                .map(str::trim)
                .find(|l| !l.is_empty() && !l.starts_with("//"))
                .unwrap_or_default();
            assert!(
                next.starts_with(&format!("let sbi_server = SbiServer::new({cfg}"))
                    || next.starts_with(&format!("let sbi_server = sbi_server({cfg}")),
                "{rel} must capture the scheme immediately before building the server from \
                 `{cfg}`, so it is the scheme the listener serves; the next line is {next:?} (#1791)"
            );
            assert_eq!(
                text.matches(register).count(),
                1,
                "{rel} must hand the listener's scheme to its NRF registration (#1791)"
            );
        }
        // udmd's NES resume re-registers with the scheme `main` handed it.
        let app = read("nextgcore-udmd/src/app.rs");
        assert!(
            app.contains(
                "nes_host,\n                        port,\n                        sbi_scheme,\n"
            ),
            "nextgcore-udmd/src/app.rs must hand the listener's scheme to the NES driver (#1791)"
        );
        let nes = read("nextgcore-udmd/src/nes_driver.rs");
        for needle in [
            "let sbi_scheme = self.sbi_scheme;",
            "register_with_nrf_id(&id, &sbi_addr, sbi_port, sbi_scheme)",
            "        sbi_port,\n        sbi_scheme,\n    };",
        ] {
            assert_eq!(
                nes.matches(needle).count(),
                1,
                "nextgcore-udmd/src/nes_driver.rs must re-register with the listener's scheme: \
                 {needle:?} (#1791)"
            );
        }
        // (file, NFService builder): each takes `scheme` and advertises it.
        for (rel, builder) in [
            ("nextgcore-ausfd/src/app.rs", "fn build_nf_profile("),
            ("nextgcore-dccfd/src/main.rs", "fn build_dccf_nf_profile("),
            ("nextgcore-easdfd/src/main.rs", "fn build_nf_profile("),
            ("nextgcore-lmfd/src/main.rs", "fn build_lmf_nf_profile("),
            ("nextgcore-mbsmfd/src/main.rs", "fn build_mbsmf_nf_profile("),
            // #2178: nefd's profile is built by the shared
            // `nextgcore_sbi::nf_profiles::nef` (checked below). #2271: its
            // nnef-ueid service is in that builder too; the D445A demo only adds
            // AF to it (`ueid::admit_af`), so nefd has no service builder of its own.
            ("nextgcore-nsacfd/src/main.rs", "fn build_nsacf_nf_profile("),
            ("nextgcore-nssfd/src/main.rs", "fn build_nssf_nf_profile("),
            ("nextgcore-nwdafd/src/main.rs", "fn nwdaf_services("),
            (
                "nextgcore-nwdafd/src/model_monitor.rs",
                "pub fn nf_service(",
            ),
            (
                "nextgcore-nwdafd/src/ran_congestion.rs",
                "pub fn nf_service(",
            ),
            ("nextgcore-smfd/src/main.rs", "fn build_smf_nf_profile("),
            ("nextgcore-senfd/src/nrf.rs", "pub fn build_nf_profile("),
            ("nextgcore-tsctsf/src/main.rs", "fn build_nf_profile("),
            (
                "nextgcore-udmd/src/sbi_path.rs",
                "pub fn build_udm_nf_profile(",
            ),
            ("nextgcore-udrd/src/main.rs", "fn build_udr_nf_profile("),
            ("nextgcore-ucmfd/src/main.rs", "fn nf_profile("),
            ("nextgcore-smsfd/src/main.rs", "fn nf_profile("),
        ] {
            let text = read(rel);
            let start = text
                .find(builder)
                .unwrap_or_else(|| panic!("{rel}: `{builder}` not found"));
            let body = &text[start..];
            let body = &body[..body.find("\n}\n").expect("fn end")];
            assert!(
                !body.contains("\"scheme\": \"http\"")
                    && body.contains("\"scheme\": scheme.as_str()"),
                "{rel} `{builder}` must advertise the listener's scheme, not a literal (#1791)"
            );
        }
        // #2178: the NEF profile nefd registers, now shared in nextgcore-sbi; and
        // nefd passes its listener's scheme to it.
        let shared = include_str!("nf_profiles.rs");
        let nef = &shared[shared.find("pub fn nef(").expect("nf_profiles::nef")..];
        let nef = &nef[..nef.find("\n}\n").expect("fn end")];
        assert!(
            !nef.contains("\"scheme\": \"http\"") && nef.contains("\"scheme\": scheme.as_str()"),
            "nf_profiles::nef must advertise the listener's scheme, not a literal (#1791)"
        );
        let nefd = read("nextgcore-nefd/src/main.rs");
        assert!(
            nefd.contains(
                "nextgcore_sbi::nf_profiles::nef(nf_instance_id, sbi_addr, sbi_port, scheme)"
            ),
            "nefd's build_nf_profile passes the listener's scheme to nf_profiles::nef (#1791)"
        );
    }

    /// Issue #64 gaps 1+2: every NF acquires its OAuth2 client through
    /// `OAuth2Client::new`, which is where the process-wide CCA signing key is
    /// seeded — so a deployment turns on client authentication in ONE place.
    ///
    /// A struct literal would bypass that seeding silently: the NF would still
    /// compile, still request tokens, and be rejected by an NRF running its
    /// default policy with nothing pointing at the cause. This is the same failure
    /// shape as the `--kill` flag that was duplicated across 12 daemons and
    /// therefore wrong in 12 places at once.
    #[test]
    fn every_nf_builds_its_oauth2_client_through_the_shared_constructor() {
        let bins = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(2)
            .expect("crate is at <root>/libs/nextgcore-sbi")
            .join("bins");
        assert!(bins.is_dir(), "expected {} to exist", bins.display());

        let mut constructing = Vec::new();
        let mut bypassing = Vec::new();

        for entry in std::fs::read_dir(&bins).expect("read bins/") {
            let path = entry.expect("dir entry").path();
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            let src = path.join("src");
            if !src.is_dir() {
                continue;
            }
            for file in std::fs::read_dir(&src).expect("read src/") {
                let f = file.expect("file entry").path();
                if f.extension().is_none_or(|e| e != "rs") {
                    continue;
                }
                let text = std::fs::read_to_string(&f).unwrap_or_default();
                if text.contains("OAuth2Client::new") {
                    constructing.push(name.clone());
                }
                // A struct literal skips `new`, so it skips the key seeding.
                if text.contains("OAuth2Client {") {
                    bypassing.push(name.clone());
                }
            }
        }

        assert!(
            !constructing.is_empty(),
            "expected to find NFs constructing an OAuth2Client; the guard found none, so \
             it is no longer checking anything"
        );
        bypassing.sort();
        bypassing.dedup();
        assert!(
            bypassing.is_empty(),
            "these NFs build an OAuth2Client by struct literal, bypassing \
             OAuth2Client::new and therefore the process-wide CCA signing key: {bypassing:?}. \
             They would request tokens with no client authentication and be rejected by an \
             NRF running its default policy. Use OAuth2Client::new (plus \
             with_cca_signing_key when a per-instance key is wanted)."
        );
    }

    /// Issue #187: no daemon mints its own `nfInstanceId`.
    ///
    /// Two defects this prevents, both of which were live at `6ba388d`:
    ///
    /// * **Unpinnable.** A locally minted UUID changes on every restart, so no
    ///   NRF-side CCA trust store — which is keyed by `nfInstanceId`
    ///   (TS 33.501 §13.3.8.3) — can be provisioned in advance. That is why the
    ///   docker OAuth2 overlay had to set `require_client_auth: false`.
    /// * **Several identities per process.** `amfd` minted at three separate
    ///   sites, so the ID its CCA asserted was not the ID it registered under.
    ///   The token endpoint refuses an unregistered requester, so the
    ///   authenticated path could not work at all.
    ///
    /// A guard rather than a comment because the failure is silent: a new daemon
    /// that mints its own ID compiles, runs, registers, and is then refused
    /// `invalid_client` by the NRF with nothing pointing at the cause. Same
    /// reasoning as the sibling `OAuth2Client::new` guard above.
    #[test]
    fn no_daemon_mints_its_own_nf_instance_id() {
        let bins = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(2)
            .expect("crate is at <root>/libs/nextgcore-sbi")
            .join("bins");
        assert!(bins.is_dir(), "expected {} to exist", bins.display());

        let mut offenders = Vec::new();
        let mut scanned = 0usize;

        for entry in std::fs::read_dir(&bins).expect("read bins/") {
            let path = entry.expect("dir entry").path();
            let crate_name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            let src = path.join("src");
            if !src.is_dir() {
                continue;
            }
            for file in std::fs::read_dir(&src).expect("read src/") {
                let f = file.expect("file entry").path();
                if f.extension().is_none_or(|e| e != "rs") {
                    continue;
                }
                let text = std::fs::read_to_string(&f).unwrap_or_default();
                scanned += 1;
                let lines: Vec<&str> = text.lines().collect();
                for (n, line) in lines.iter().enumerate() {
                    if !line.contains("Uuid::new_v4()") {
                        continue;
                    }
                    // Decide by the ASSIGNMENT this UUID flows into, not by the
                    // one line it appears on: the real offenders included
                    //
                    //     let nf_instance_id = args
                    //         .nf_instance_id
                    //         .clone()
                    //         .unwrap_or_else(|| format!("nef-{}", Uuid::new_v4()));
                    //
                    // where the `Uuid::new_v4()` line names no identity at all.
                    // A same-line-only check silently passed four of those, so
                    // look back over the statement this line belongs to.
                    //
                    // A UUID for a subscription, correlation or session id is
                    // unrelated and must stay allowed, so the window stops at the
                    // nearest preceding `let`/assignment.
                    let start = n.saturating_sub(6);
                    let mut statement = String::new();
                    for prev in lines[start..=n].iter().rev() {
                        statement.insert_str(0, prev);
                        statement.insert(0, '\n');
                        if prev.contains("let ") || prev.contains(" = ") {
                            break;
                        }
                    }
                    let lower = statement.to_ascii_lowercase();
                    // `nsi_id`, `registration_id`, `config_id` etc. are other
                    // things entirely; only this NF's OWN identity is guarded.
                    let names_own_identity = lower.contains("nf_instance_id")
                        || lower.contains("nf_id")
                        || lower.contains("ees_id")
                        || lower.contains("self_instance");
                    if !names_own_identity {
                        continue;
                    }
                    // `nf_instance_id` appearing as a FUNCTION PARAMETER (and the
                    // UUID being assigned to some other field in the same struct
                    // literal) is not this NF minting its own identity. Verified
                    // case: `udmd/context.rs`'s subscription constructors take
                    // `nf_instance_id: Option<String>` and separately mint the
                    // SUBSCRIPTION's `id`. Requiring the assignment target itself
                    // to name an identity keeps the guard honest — a guard that
                    // cries wolf gets the real signal muted.
                    let assigns_identity = statement.lines().any(|l| {
                        let l = l.trim();
                        l.contains("Uuid::new_v4()")
                            && (l.contains("nf_instance_id")
                                || l.contains("nf_id")
                                || l.contains("ees_id"))
                    }) || statement.lines().any(|l| {
                        let t = l.trim();
                        (t.starts_with("let ") || t.starts_with('.') || t.contains("=>"))
                            && (t.contains("nf_instance_id")
                                || t.contains("nf_id")
                                || t.contains("ees_id")
                                || t.contains("self_instance"))
                    });
                    if !assigns_identity {
                        continue;
                    }
                    offenders.push(format!(
                        "{crate_name}/{}:{}",
                        f.file_name().unwrap_or_default().to_string_lossy(),
                        n + 1
                    ));
                }
            }
        }

        assert!(
            scanned > 0,
            "the guard scanned no daemon sources, so it is no longer checking anything"
        );
        offenders.sort();
        assert!(
            offenders.is_empty(),
            "these sites mint an nfInstanceId locally instead of resolving the shared one: \
             {offenders:?}. A locally minted id cannot be pinned by an operator (so no NRF \
             CCA trust store can be provisioned for it) and can differ from the id the same \
             process registers under. Call \
             nextgcore_sbi::nf_instance_id::nf_instance_id(NfType::X) instead."
        );
    }

    /// Issue #392: each daemon performs **exactly ONE** NF registration.
    ///
    /// A daemon with two registration paths PUTs two NFProfiles to
    /// `/nnrf-nfm/v1/nf-instances/{id}` per startup. Since #187 both carry the
    /// same `nfInstanceId`, so the second is an idempotent overwrite rather than a
    /// duplicate entry — which makes the defect SILENT: the profile the NRF serves
    /// to discovery is whichever PUT landed last, and the two profiles are never
    /// identical in practice. PR #237 found this for `pcfd` ("each profile missing
    /// what the other had"); #392 found `bsfd` still doing it and `udmd` carrying a
    /// dead second registration function.
    ///
    /// A source guard rather than a runtime assertion because the second PUT is
    /// only observable against a live NRF, and the Docker E2E that stands one up is
    /// `schedule || workflow_dispatch` — so a PR could not see it. Counted per
    /// crate: a `put_json`/`SbiRequest::put` whose path is
    /// `/nnrf-nfm/v1/nf-instances/{...}` and whose body is an NF profile.
    #[test]
    fn each_daemon_registers_with_the_nrf_exactly_once() {
        let bins = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(2)
            .expect("crate is at <root>/libs/nextgcore-sbi")
            .join("bins");
        assert!(bins.is_dir(), "expected {} to exist", bins.display());

        // The registration path literal. A PUT to this resource with a profile
        // body IS an NFRegister (TS 29.510 §5.2.2.2.1); a PATCH to it is a
        // heartbeat and a DELETE is a deregister, so only PUT is counted.
        const REG_PATH: &str = "/nnrf-nfm/v1/nf-instances/";

        let mut per_crate: Vec<(String, Vec<String>)> = Vec::new();

        for entry in std::fs::read_dir(&bins).expect("read bins/") {
            let path = entry.expect("dir entry").path();
            let crate_name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            // nrfd is the NRF: it SERVES this resource rather than registering.
            if crate_name == "nextgcore-nrfd" {
                continue;
            }
            let src = path.join("src");
            if !src.is_dir() {
                continue;
            }
            let mut sites = Vec::new();
            for file in std::fs::read_dir(&src).expect("read src/") {
                let f = file.expect("file entry").path();
                if f.extension().is_none_or(|e| e != "rs") {
                    continue;
                }
                let text = std::fs::read_to_string(&f).unwrap_or_default();
                let lines: Vec<&str> = text.lines().collect();
                for (n, line) in lines.iter().enumerate() {
                    if !line.contains(REG_PATH) {
                        continue;
                    }
                    // Only a `let <var> = format!(".../nf-instances/{...}")`
                    // that is then PUT. Look ahead a short window for the PUT so
                    // doc comments, heartbeat PATCHes and deregister DELETEs on
                    // the same literal are not counted.
                    if line.trim_start().starts_with("//") || line.trim_start().starts_with("///") {
                        continue;
                    }
                    let window = lines[n..lines.len().min(n + 12)].join("\n");
                    let is_put = window.contains(".put_json(")
                        || window.contains("SbiRequest::put(")
                        || window.contains("SbiRequest::put(&");
                    if !is_put {
                        continue;
                    }
                    // A PUT of a *profile*, not of some other resource that
                    // happens to sit below in the window.
                    let puts_a_profile = window.contains("nf_profile")
                        || window.contains("&body")
                        || window.contains("profile");
                    if !puts_a_profile {
                        continue;
                    }
                    sites.push(format!(
                        "{}:{}",
                        f.file_name().unwrap_or_default().to_string_lossy(),
                        n + 1
                    ));
                }
            }
            if !sites.is_empty() {
                sites.sort();
                per_crate.push((crate_name, sites));
            }
        }

        assert!(
            !per_crate.is_empty(),
            "the guard found no NF registration at all, so it is no longer checking anything \
             — the path literal {REG_PATH:?} has probably moved behind a helper"
        );

        // POSITIVE: the ten crates #392 names must each still register. A crate
        // that registers ZERO times would satisfy a "no duplicate" check while
        // being undiscoverable, which is worse than the defect.
        for expected in [
            "nextgcore-amfd",
            "nextgcore-ausfd",
            "nextgcore-bsfd",
            "nextgcore-dccfd",
            "nextgcore-lmfd",
            "nextgcore-mbsmfd",
            "nextgcore-nssfd",
            "nextgcore-smfd",
            "nextgcore-udmd",
            "nextgcore-udrd",
        ] {
            assert!(
                per_crate.iter().any(|(c, _)| c == expected),
                "{expected} performs NO NRF registration; #392 requires exactly one. \
                 An NF that never registers is undiscoverable, so this is not an \
                 improvement over registering twice."
            );
        }

        let duplicates: Vec<_> = per_crate
            .iter()
            .filter(|(_, sites)| sites.len() > 1)
            .collect();
        assert!(
            duplicates.is_empty(),
            "these daemons PUT more than one NFProfile to {REG_PATH}{{id}} per startup: \
             {duplicates:?}. Both PUTs carry the same nfInstanceId since #187, so the second \
             silently overwrites the first and the profile the NRF serves is decided by \
             ordering rather than by anyone's intent (#392). Register ONCE, from a single \
             serialiser fed by one service table, after the SBI listener accepts."
        );
    }
}
